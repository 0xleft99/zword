//! Lift byte-wide operations to the ordinary, simultaneous-effect IR.
//! The only new location needed is a byte whose address is itself an
//! expression (e.g. two pointer bytes with separate zero-page wrapping).
//! No register passing convention is assumed for a raw ROM.

use super::{
    Compact, Cpu, Insn, Known,
    Operand::{self, *},
    mcs51,
};
use crate::{
    analysis::{Block, InstructionRecord},
    ir::{
        BinaryOp::{self, *},
        ControlTarget, Effect, EffectiveAddressParts, InstructionIr, LiftStatus, Location,
        MipsPredicate::{self, *},
        RegisterSlice, SelectCondition, Value, opaque, register_root_bits,
    },
};
use iced_x86::FlowControl;

mod intel;
mod mos;

pub(crate) const MOS_A: &str = "mos_a";
pub(crate) const MOS_OPERAND: &str = "mos_operand";
pub(crate) const M51_A: &str = "m51_a";

pub(crate) fn bits(root: &str) -> Option<u8> {
    match root {
        "mos_c" | "mos_z" | "mos_n" | "mos_v" | "mos_i" | "mos_d" => Some(1),
        MOS_A | MOS_OPERAND | "mos_x" | "mos_y" | "mos_sp" | M51_A | "m51_b" | "m51_sp"
        | "m51_psw" => Some(8),
        "m51_dptr" => Some(16),
        _ => None,
    }
}

fn slice(root: &str, low_bit: u8, bits: u8) -> Location {
    Location::Register {
        slice: RegisterSlice {
            root: root.into(),
            low_bit,
            bits,
        },
    }
}

fn reg(root: &str) -> Location {
    slice(root, 0, register_root_bits(root))
}
fn read(location: Location) -> Value {
    Value::Read {
        location: Box::new(location),
    }
}
fn get(root: &str) -> Value {
    read(reg(root))
}
fn write(destination: Location, value: Value) -> Effect {
    Effect::Write {
        destination,
        value,
        zero_extend_upper: false,
    }
}
fn set(root: &str, value: Value) -> Effect {
    write(reg(root), value)
}

fn mem(absolute: u64) -> Location {
    Location::Memory {
        address: EffectiveAddressParts {
            base: None,
            index: None,
            segment: None,
            linear_bits: None,
            displacement: 0,
            index_signed: false,
            scale: 1,
            absolute: Some(absolute),
            address_bits: if absolute < 0x10000 { 16 } else { 32 },
        }
        .into(),
        bits: 8,
    }
}
fn at(address: Value) -> Location {
    Location::ComputedByte {
        address: Box::new(address),
    }
}
fn c(value: u64, bits: u16) -> Value {
    Value::Constant { value, bits }
}
fn byte(value: u8) -> Value {
    c(u64::from(value), 8)
}
fn cast(v: Value, bits: u16) -> Value {
    Value::Extend {
        value: Box::new(v),
        bits,
        signed: false,
    }
}
fn bin(op: BinaryOp, left: Value, right: Value, bits: u16) -> Value {
    Value::Binary {
        op,
        left: Box::new(left),
        right: Box::new(right),
        bits,
    }
}
fn b(op: BinaryOp, left: Value, right: Value) -> Value {
    bin(op, left, right, 8)
}
fn invert(v: Value) -> Value {
    bin(Xor, v, c(1, 1), 1)
}
fn bit(v: Value, n: u8) -> Value {
    cast(if n == 0 { v } else { b(ShiftRight, v, byte(n)) }, 1)
}
fn test(predicate: MipsPredicate, left: Value, right: Value) -> Value {
    Value::Select {
        condition: SelectCondition::Compare {
            predicate,
            operands: Box::new([cast(left, 32), cast(right, 32)]),
        },
        when_true: Box::new(c(1, 1)),
        when_false: Box::new(c(0, 1)),
        bits: 1,
    }
}
fn pair(lo: Value, hi: Value) -> Value {
    bin(
        Or,
        cast(lo, 16),
        bin(ShiftLeft, cast(hi, 16), c(8, 16), 16),
        16,
    )
}
fn branch(target: u64, predicate: MipsPredicate, left: Value, right: Value) -> Effect {
    Effect::RiscvBranch {
        target,
        predicate,
        left: cast(left, 32),
        right: Box::new(cast(right, 32)),
    }
}
fn bit_branch(target: u64, flag: Value, when_set: bool) -> Effect {
    branch(target, if when_set { Ne } else { Eq }, flag, c(0, 1))
}
fn indirect(value: Value) -> Effect {
    Effect::Branch {
        target: ControlTarget::Indirect { value },
        condition: None,
    }
}

// For addition and subtraction result bit 8 of the widened operation is
// respectively carry and borrow. The sign test uses the input sign before
// adding carry, including +127 + 0 + 1 and -128 - 0 - 1.
struct Arithmetic {
    value: Value,
    carry: Value,
    overflow: Value,
    aux: Value,
}
fn arithmetic(a: Value, rhs: Value, carry: Value, subtract: bool) -> Arithmetic {
    let op = if subtract { Subtract } else { Add };
    let wide = bin(
        op,
        bin(op, cast(a.clone(), 16), cast(rhs.clone(), 16), 16),
        cast(carry, 16),
        16,
    );
    let value = cast(wide.clone(), 8);
    let carry = cast(bin(ShiftRight, wide, c(8, 16), 16), 1);
    let inputs = b(Xor, a.clone(), rhs);
    let aux = bit(b(Xor, inputs.clone(), value.clone()), 4);
    let signs = if subtract {
        inputs
    } else {
        b(Xor, inputs, byte(0xff))
    };
    let overflow = bit(b(And, signs, b(Xor, a, value.clone())), 7);
    Arithmetic {
        value,
        carry,
        overflow,
        aux,
    }
}

type Lifted = Option<(LiftStatus, Vec<Effect>)>;
fn exact(effects: Vec<Effect>) -> Lifted {
    Some((LiftStatus::Exact, effects))
}
fn partial(effects: Vec<Effect>) -> Lifted {
    Some((LiftStatus::Partial, effects))
}

fn lift(cpu: Cpu, pc: u16, i: Insn, k: &Known) -> Lifted {
    if i.name == "nop" {
        return exact(vec![Effect::Nop]);
    }
    if let Some(address) = i.target() {
        let target = ControlTarget::Direct { address };
        match i.flow {
            FlowControl::Call => {
                return partial(vec![
                    Effect::Call { target },
                    Effect::Opaque {
                        reason: format!(
                            "{} call has no declared register or stack convention",
                            cpu.name()
                        ),
                    },
                ]);
            }
            FlowControl::UnconditionalBranch => {
                return exact(vec![Effect::Branch {
                    target,
                    condition: None,
                }]);
            }
            _ => {}
        }
    }
    match cpu {
        Cpu::I8051 => intel::lift(pc, i, k),
        _ => mos::lift(cpu, i, k),
    }
}

/// Only DIV AB with its complete effect set has the defined status
/// results despite possibly undefined data. Other partial instructions
/// still clobber unknown state.
pub(crate) fn guarded_divide(row: &InstructionIr) -> bool {
    row.status == LiftStatus::Partial
        && row.size == 1
        && row.bytes == "84"
        && row.effects == intel::divide()
}

pub(crate) fn guarded_arithmetic(row: &InstructionIr) -> bool {
    if guarded_divide(row) {
        return true;
    }
    let [Effect::MosArithmetic { cmos, .. }] = row.effects.as_slice() else {
        return false;
    };
    if row.status != LiftStatus::Partial
        || !(2..=3).contains(&row.size)
        || row.bytes.len() != 2 * row.size as usize
    {
        return false;
    }
    let Some(bytes) = crate::ir::decode_hex(row.bytes.as_str()) else {
        return false;
    };
    let cpu = if *cmos { Cpu::W65c02 } else { Cpu::Mos6502 };
    let Some(i) = Compact::decode(cpu, row.address, &bytes).insn() else {
        return false;
    };
    usize::from(i.len) == bytes.len()
        && matches!(i.name, "adc" | "sbc")
        && mos::lift(cpu, i, &Known::default())
            .is_some_and(|(status, effects)| status == row.status && effects == row.effects)
}

pub(crate) fn operand_register() -> Value {
    get(MOS_OPERAND)
}

pub(crate) fn instruction(cpu: Cpu, record: &InstructionRecord) -> Option<Insn> {
    let bytes = record.bytes.as_slice();
    let insn = Compact::decode(cpu, record.address, bytes).insn()?;
    (record.flow != "invalid"
        && usize::from(insn.len) == bytes.len()
        && u32::from(insn.len) == record.size)
        .then_some(insn)
}

#[cfg(test)]
pub(crate) fn lift_block(block: &Block, cpu: Cpu) -> Vec<InstructionIr> {
    lift_from(block, cpu, Known::default())
}

pub(crate) fn lift_from(block: &Block, cpu: Cpu, mut known: Known) -> Vec<InstructionIr> {
    let mut next = Some(block.start);
    block
        .instructions
        .iter()
        .map(|record| {
            if next != Some(record.address) {
                known = Known::default();
            }
            next = record.address.checked_add(u64::from(record.size));
            let Some(i) = instruction(cpu, record) else {
                known = Known::default();
                return opaque(record, "invalid or truncated 8-bit instruction");
            };
            let Some((status, effects)) = lift(cpu, record.address as u16, i, &known) else {
                known = Known::default();
                let reason = format!("{} {} effects are not modelled", cpu.name(), i.name);
                return opaque(record, &reason);
            };
            known.step(cpu, i);
            InstructionIr {
                address: record.address,
                size: record.size,
                bytes: record.bytes.as_str().into(),
                pe_import: None,
                status,
                effects,
            }
        })
        .collect()
}
