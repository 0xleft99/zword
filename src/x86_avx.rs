//! x86-64 VEX and a subset of unmasked EVEX vector operations (IR schema 62).
//! XMMn is retained as the low 128 bits of YMMn. The other 128 bits
//! have a separate root: the machine reads both before committing any
//! writes of the instruction. Each 256-bit memory transfer is two ordered
//! little-endian 16-byte accesses. Legacy SSE preserves the high root,
//! VEX.128 register destinations clear it, and stores leave it untouched.
//! EVEX masking and the upper 256 bits of a ZMM are outside this model.
use super::{operand, write, xmm};
use crate::ir::{
    BinaryOp, Effect, Location, PackedBinaryOp, RegisterSlice, Value, X86PackedOp, binary,
    effective_address_with_absolute, read,
};
use iced_x86::{EncodingKind, Instruction, Mnemonic, OpKind, Register};

pub(in crate::ir) fn upper_index(root: &str) -> Option<usize> {
    let n = root.strip_prefix("ymm")?.strip_suffix("_hi")?;
    if n.is_empty()
        || n.len() > 2
        || n.len() == 2 && n.starts_with('0')
        || !n.as_bytes()[0].is_ascii_digit()
    {
        return None;
    }
    n.parse::<usize>().ok().filter(|&n| n < 16)
}

fn upper(n: usize) -> Location {
    Location::Register {
        slice: RegisterSlice {
            root: format!("ymm{n}_hi").into(),
            low_bit: 0,
            bits: 128,
        },
    }
}

fn xmm_part(reg: Register, high: bool) -> Location {
    if high {
        upper(reg.number())
    } else {
        Location::Register {
            slice: xmm(reg, 128),
        }
    }
}

fn wide(reg: Register) -> Option<bool> {
    if reg.number() >= 16 {
        return None;
    }
    if reg.is_ymm() {
        Some(true)
    } else if reg.is_xmm() {
        Some(false)
    } else {
        None
    }
}

fn piece(i: &Instruction, op: u32, full: bool, high: bool) -> Option<Location> {
    if high && !full {
        return None;
    }
    match i.op_kind(op) {
        OpKind::Register => {
            let reg = i.op_register(op);
            (wide(reg)? == full).then(|| xmm_part(reg, high))
        }
        OpKind::Memory if i.memory_size().size() == if full { 32 } else { 16 } => {
            let mut address = effective_address_with_absolute(i, true)?;
            if high {
                // A split access with address-size override needs an
                // offset applied *after* wrapping the start address.
                if address.address_bits != 64 {
                    return None;
                }
                if let Some(x) = address.absolute {
                    address.absolute = Some(x.checked_add(16)?);
                } else {
                    address.displacement = address.displacement.wrapping_add(16);
                }
            }
            Some(Location::Memory { address, bits: 128 })
        }
        _ => None,
    }
}

fn number(value: u64) -> Value {
    Value::Constant { value, bits: 128 }
}

fn ones() -> Value {
    Value::Extend {
        value: Box::new(Value::Constant {
            value: u64::MAX,
            bits: 64,
        }),
        bits: 128,
        signed: true,
    }
}

// Even when the operation itself is not implemented, an opaque vector
// definition must not leave a stale high half for a subsequent YMM read.
pub(in crate::ir) fn invalidate_upper(i: &Instruction, effects: &mut [Effect]) {
    if !matches!(
        i.encoding(),
        EncodingKind::VEX | EncodingKind::EVEX | EncodingKind::XOP
    ) {
        return;
    }
    for effect in effects {
        if let Effect::BoundedOpaque { registers, .. } = effect {
            let n = registers.len();
            for k in 0..n {
                if let Some(index) = registers[k]
                    .strip_prefix("xmm")
                    .and_then(|v| v.parse::<usize>().ok())
                    && index < 16
                {
                    registers.push(format!("ymm{index}_hi"));
                }
            }
            registers.sort_unstable();
            registers.dedup();
        }
    }
}

fn lanes(op: PackedBinaryOp, lane_bits: u16, left: Value, right: Value) -> Value {
    Value::PackedBinary {
        op,
        lane_bits,
        bits: 128,
        left: Box::new(left),
        right: Box::new(right),
    }
}

fn operation(i: &Instruction) -> Option<(PackedBinaryOp, u16)> {
    use Mnemonic::*;
    use PackedBinaryOp::{Add, Multiply, Subtract, X86};
    let unpack = |high, bits| (X86(X86PackedOp::Interleave { high }), bits);
    Some(match i.mnemonic() {
        Vpminuq => (X86(X86PackedOp::MinimumUnsigned), 64),
        Vpmaxuq => (X86(X86PackedOp::MaximumUnsigned), 64),
        Vpminsq => (X86(X86PackedOp::MinimumSigned), 64),
        Vpmaxsq => (X86(X86PackedOp::MaximumSigned), 64),
        Vpaddb => (Add, 8),
        Vpaddw => (Add, 16),
        Vpaddd => (Add, 32),
        Vpaddq => (Add, 64),
        Vpsubb => (Subtract, 8),
        Vpsubw => (Subtract, 16),
        Vpsubd => (Subtract, 32),
        Vpsubq => (Subtract, 64),
        Vpmullw => (Multiply, 16),
        Vpmulld => (Multiply, 32),
        Vpunpcklbw => unpack(false, 8),
        Vpunpcklwd => unpack(false, 16),
        Vpunpckldq | Vunpcklps => unpack(false, 32),
        Vpunpcklqdq | Vunpcklpd => unpack(false, 64),
        Vpunpckhbw => unpack(true, 8),
        Vpunpckhwd => unpack(true, 16),
        Vpunpckhdq | Vunpckhps => unpack(true, 32),
        Vpunpckhqdq | Vunpckhpd => unpack(true, 64),
        _ => return super::packed::operation(i),
    })
}

// Both writes in a memory broadcast refer to the same read, including
// its address and width. The two halves must see one snapshot of memory.
// Match just the shallow, fixed-size shapes emitted below. In particular,
// never perform a recursive comparison on arbitrary deserialized IR.
pub(in crate::ir) fn broadcast_read(effects: &[Effect]) -> Option<([&Location; 2], &Value)> {
    let [
        Effect::Write {
            destination: lo,
            value: first,
            zero_extend_upper: false,
        },
        Effect::Write {
            destination: hi,
            value: second,
            zero_extend_upper: false,
        },
    ] = effects
    else {
        return None;
    };
    let (Location::Register { slice: a }, Location::Register { slice: b }) = (lo, hi) else {
        return None;
    };
    if a.bits != 128
        || a.low_bit != 0
        || b.bits != 128
        || b.low_bit != 0
        || a.root.strip_prefix("xmm")? != b.root.strip_prefix("ymm")?.strip_suffix("_hi")?
        || upper_index(&b.root).is_none()
    {
        return None;
    }
    fn source(value: &Value) -> Option<(&crate::ir::EffectiveAddress, u16)> {
        let (bits, v) = match value {
            Value::RepeatLane {
                bits: 128,
                lane_bits: w @ (8 | 16 | 32 | 64),
                value,
            } => (*w, value.as_ref()),
            _ => (128, value),
        };
        let Value::Read { location } = v else {
            return None;
        };
        let Location::Memory {
            address,
            bits: width,
        } = location.as_ref()
        else {
            return None;
        };
        (*width == bits).then_some((address, bits))
    }
    (source(first)? == source(second)?).then_some(([lo, hi], first))
}

fn compute(i: &Instruction, full: bool, high: bool) -> Option<Value> {
    use Mnemonic::*;
    let m = i.mnemonic();
    let input = |n, hi| piece(i, n, full, hi).map(read);
    let imm = i
        .op_count()
        .checked_sub(1)
        .filter(|&last| i.op_kind(last) == OpKind::Immediate8)
        .map(|_| i.immediate8());
    if let Some(widened) = super::packed::widen(i, full, high) {
        return Some(widened);
    }
    match m {
        Vcmpss | Vcmpsd if !full => return super::packed::scalar_mask(i, 1, 2),
        Vpinsrb | Vpinsrw | Vpinsrd | Vpinsrq if !full && i.op_count() == 4 => {
            let width: u8 = match m {
                Vpinsrb => 8,
                Vpinsrw => 16,
                Vpinsrd => 32,
                _ => 64,
            };
            let n = match i.op2_kind() {
                OpKind::Register => width.max(32),
                OpKind::Memory if i.memory_size().size() * 8 == usize::from(width) => width,
                _ => return None,
            };
            let index = imm? % (128 / width);
            return Some(lanes(
                PackedBinaryOp::X86(X86PackedOp::InsertLane { index }),
                u16::from(width),
                input(1, false)?,
                Value::Extend {
                    value: Box::new(read(operand(i, 2, n)?)),
                    bits: 128,
                    signed: false,
                },
            ));
        }
        Vpblendd if i.op_count() == 4 => {
            let mask = (imm? >> if high { 4 } else { 0 }) & 15;
            return Some(lanes(
                PackedBinaryOp::X86(X86PackedOp::BlendDwords { mask }),
                32,
                input(1, high)?,
                input(2, high)?,
            ));
        }
        Vpermd | Vpermps if full && i.op_count() == 3 && i.op2_kind() == OpKind::Register => {
            // Each output dword selects from either input half, even
            // when destination and indices are the very same register.
            let part = |half| {
                Some(lanes(
                    PackedBinaryOp::X86(X86PackedOp::PermutePart { high: half }),
                    32,
                    input(1, high)?,
                    input(2, half)?,
                ))
            };
            return Some(binary(BinaryOp::Or, part(false)?, part(true)?, 128));
        }
        Vmovdqu | Vmovdqa | Vmovaps | Vmovapd | Vmovups | Vmovupd | Vlddqu if i.op_count() == 2 => {
            return input(1, high);
        }
        Vmovd | Vmovq if !full && i.op_count() == 2 => {
            let bits = if m == Vmovd { 32 } else { 64 };
            if i.op1_kind() == OpKind::Memory && i.memory_size().size() * 8 != bits as usize {
                return None;
            }
            let value = read(operand(i, 1, bits)?);
            return Some(Value::Extend {
                value: Box::new(value),
                bits: 128,
                signed: false,
            });
        }
        Vbroadcasti128 | Vbroadcastf128
            if full && i.op_count() == 2 && i.op1_kind() == OpKind::Memory =>
        {
            return Some(read(piece(i, 1, false, false)?));
        }
        Vpbroadcastb | Vpbroadcastw | Vpbroadcastd | Vpbroadcastq | Vbroadcastss | Vbroadcastsd
            if i.op_count() == 2 =>
        {
            let bits = match m {
                Vpbroadcastb => 8,
                Vpbroadcastw => 16,
                Vpbroadcastd | Vbroadcastss => 32,
                _ => 64,
            };
            match i.op1_kind() {
                OpKind::Register if !wide(i.op1_register())? => {}
                OpKind::Memory if i.memory_size().size() * 8 == usize::from(bits) => {}
                _ => return None,
            }
            return Some(Value::RepeatLane {
                value: Box::new(read(operand(i, 1, bits)?)),
                bits: 128,
                lane_bits: u16::from(bits),
            });
        }
        Vpshuflw | Vpshufhw if i.op_count() == 3 => {
            return Some(lanes(
                PackedBinaryOp::X86(X86PackedOp::ShuffleWords {
                    high: m == Vpshufhw,
                }),
                16,
                input(1, high)?,
                number(u64::from(imm?)),
            ));
        }
        Vpshufd if i.op_count() == 3 => {
            return Some(lanes(
                PackedBinaryOp::X86(X86PackedOp::ShuffleDwords),
                32,
                input(1, high)?,
                number(u64::from(imm?)),
            ));
        }
        Vpslldq | Vpsrldq if i.op_count() == 3 && i.op1_kind() == OpKind::Register => {
            let v = input(1, high)?;
            let bytes = u64::from(imm?);
            if bytes >= 16 {
                return Some(number(0));
            }
            let op = if m == Vpslldq {
                BinaryOp::ShiftLeft
            } else {
                BinaryOp::ShiftRight
            };
            return Some(binary(op, v, number(bytes * 8), 128));
        }
        Vperm2i128 | Vperm2f128
            if full && i.op_count() == 4 && i.op2_kind() == OpKind::Register =>
        {
            let selector = imm? >> (if high { 4 } else { 0 });
            if selector & 8 != 0 {
                return Some(number(0));
            }
            return input(1 + u32::from((selector >> 1) & 1), selector & 1 != 0);
        }
        Vinserti128 | Vinsertf128 if full && i.op_count() == 4 => {
            return if (imm? & 1 != 0) == high {
                Some(read(piece(i, 2, false, false)?))
            } else {
                input(1, high)
            };
        }
        _ => {}
    }
    let shifted = matches!(
        m,
        Vpsllw | Vpslld | Vpsllq | Vpsrlw | Vpsrld | Vpsrlq | Vpsraw | Vpsrad
    );
    if shifted && i.op_count() == 3 {
        // The same unsigned 64-bit count controls both halves of a YMM.
        // Do not duplicate a memory read for a 256-bit variable shift.
        let count = if let Some(n) = imm {
            number(u64::from(n))
        } else if !full || i.op2_kind() == OpKind::Register {
            read(piece(i, 2, false, false)?)
        } else {
            return None;
        };
        let (op, width) = operation(i)?;
        return Some(lanes(op, width, input(1, high)?, count));
    }
    if matches!(m, Vpalignr | Vpblendw) {
        if i.op_count() != 4 || imm.is_none() {
            return None;
        }
    } else if i.op_count() != 3 || imm.is_some() {
        return None;
    }
    let a = input(1, high)?;
    let b = input(2, high)?;
    let same = i.op1_kind() == OpKind::Register
        && i.op2_kind() == OpKind::Register
        && i.op1_register() == i.op2_register();
    Some(match m {
        Vpxor | Vxorps | Vxorpd if same => number(0),
        Vpcmpeqb | Vpcmpeqw | Vpcmpeqd | Vpcmpeqq if same => ones(),
        Vpcmpgtb | Vpcmpgtw | Vpcmpgtd | Vpcmpgtq | Vpsubb | Vpsubw | Vpsubd | Vpsubq | Vpsubsb
        | Vpsubsw | Vpsubusb | Vpsubusw
            if same =>
        {
            number(0)
        }
        Vpxor | Vxorps | Vxorpd => binary(BinaryOp::Xor, a, b, 128),
        Vpand | Vandps | Vandpd => binary(BinaryOp::And, a, b, 128),
        Vpandn | Vandnps | Vandnpd => {
            binary(BinaryOp::And, binary(BinaryOp::Xor, a, ones(), 128), b, 128)
        }
        Vpor | Vorps | Vorpd => binary(BinaryOp::Or, a, b, 128),
        _ => {
            let (op, width) = operation(i)?;
            lanes(op, width, a, b)
        }
    })
}

/// PTEST checks both intersection and containment. Reduce each input
/// half just once, so even the memory form has exactly one read per
/// half. The final OR combines the two counterexamples independently.
pub(super) fn ptest(i: &Instruction) -> Option<Effect> {
    use crate::ir::FlagRule;
    if i.op_count() != 2
        || i.op0_kind() != OpKind::Register
        || i.has_lock_prefix()
        || i.is_invalid()
    {
        return None;
    }
    let full = wide(i.op0_register())?;
    match (i.mnemonic(), i.encoding()) {
        (Mnemonic::Ptest, EncodingKind::Legacy) if !full => {}
        (Mnemonic::Vptest, EncodingKind::VEX) => {}
        _ => return None,
    }
    let part = |high| {
        Some(lanes(
            PackedBinaryOp::X86(X86PackedOp::TestBits),
            8,
            read(piece(i, 0, full, high)?),
            read(piece(i, 1, full, high)?),
        ))
    };
    Some(Effect::Flags {
        op: BinaryOp::Or,
        rule: FlagRule::X86PackedTest,
        bits: 8,
        left: part(false)?,
        right: if full {
            part(true)?
        } else {
            Value::Constant { value: 0, bits: 8 }
        },
    })
}

/// Compact projection of up to 32 lane sign bits. The packed result has
/// zeroes above the low mask and the GPR write selects its low dword.
pub(in crate::ir) fn sign_mask(i: &Instruction) -> Option<Effect> {
    use Mnemonic::*;
    let bits = match i.mnemonic() {
        Pmovmskb | Vpmovmskb => 8,
        Movmskps | Vmovmskps => 32,
        Movmskpd | Vmovmskpd => 64,
        _ => return None,
    };
    if !matches!(i.encoding(), EncodingKind::VEX | EncodingKind::Legacy)
        || i.is_invalid()
        || i.has_lock_prefix()
        || i.op_count() != 2
        || i.op0_kind() != OpKind::Register
        || i.op1_kind() != OpKind::Register
    {
        return None;
    }
    let full = wide(i.op1_register())?;
    let slice = super::register_slice(i.op0_register())?;
    if !matches!(slice.bits, 32 | 64) || slice.low_bit != 0 {
        return None;
    }
    let zero_upper = slice.bits == 32;
    let left = read(piece(i, 1, full, false)?);
    let right = if full {
        read(piece(i, 1, true, true)?)
    } else {
        number(0)
    };
    Some(write(
        Location::Register { slice },
        lanes(
            PackedBinaryOp::X86(X86PackedOp::SignMask),
            bits,
            left,
            right,
        ),
        zero_upper,
    ))
}

pub(in crate::ir) fn lift(i: &Instruction) -> Option<Vec<Effect>> {
    use Mnemonic::*;
    if i.has_lock_prefix() || i.is_invalid() {
        return None;
    }
    let m = i.mnemonic();
    match i.encoding() {
        EncodingKind::VEX => {}
        // These four integer operations are independent per qword.
        // Only unmasked VL forms over the existing XMM/YMM roots.
        EncodingKind::EVEX
            if matches!(m, Vpminuq | Vpmaxuq | Vpminsq | Vpmaxsq)
                && !i.has_op_mask()
                && !i.zeroing_masking()
                && !i.is_broadcast()
                && !i.suppress_all_exceptions()
                && i.op_count() == 3 => {}
        _ => return None,
    }
    if matches!(m, Vzeroall | Vzeroupper) && i.op_count() == 0 {
        let mut writes = Vec::with_capacity(if m == Vzeroall { 32 } else { 16 });
        for n in 0..16 {
            if m == Vzeroall {
                writes.push(write(
                    Location::Register {
                        slice: RegisterSlice {
                            root: format!("xmm{n}").into(),
                            low_bit: 0,
                            bits: 128,
                        },
                    },
                    number(0),
                    false,
                ));
            }
            writes.push(write(upper(n), number(0), false));
        }
        return Some(writes);
    }
    if i.op_count() < 2 {
        return None;
    }
    if m == Vptest {
        return Some(vec![ptest(i)?]);
    }
    if matches!(m, Vpextrb | Vpextrw | Vpextrd | Vpextrq) {
        return Some(vec![crate::ir::x86_simd_shuffle::extract(i)?]);
    }
    if matches!(m, Vpmovmskb | Vmovmskps | Vmovmskpd) {
        return Some(vec![sign_mask(i)?]);
    }
    if matches!(m, Vextracti128 | Vextractf128)
        && i.op_count() == 3
        && i.op2_kind() == OpKind::Immediate8
        && i.op1_kind() == OpKind::Register
    {
        let mut writes = vec![write(
            piece(i, 0, false, false)?,
            read(piece(i, 1, true, i.immediate8() & 1 != 0)?),
            false,
        )];
        if i.op0_kind() == OpKind::Register {
            writes.push(write(upper(i.op0_register().number()), number(0), false));
        }
        return Some(writes);
    }
    if i.op0_kind() == OpKind::Memory && i.op_count() == 2 && i.op1_kind() == OpKind::Register {
        if matches!(m, Vmovd | Vmovq) && i.op1_register().is_xmm() {
            let bits = if m == Vmovd { 32 } else { 64 };
            if i.memory_size().size() * 8 != bits as usize {
                return None;
            }
            return Some(vec![write(
                operand(i, 0, bits)?,
                read(operand(i, 1, bits)?),
                false,
            )]);
        }
        // A non-temporal hint does not change the bytes committed on
        // a successful store. Cache behaviour and faults are unmodelled.
        if !matches!(
            m,
            Vmovdqu
                | Vmovdqa
                | Vmovaps
                | Vmovapd
                | Vmovups
                | Vmovupd
                | Vmovntdq
                | Vmovntps
                | Vmovntpd
        ) {
            return None;
        }
        let full = wide(i.op1_register())?;
        let destination = piece(i, 0, full, false)?;
        let first = read(piece(i, 1, full, false)?);
        if !full {
            return Some(vec![write(destination, first, false)]);
        }
        // A single transfer, not two independent definitions of memory.
        // StorePair derives the second address from the first (base + 16).
        let Location::Memory { address, .. } = destination else {
            return None;
        };
        if address.address_bits != 64 || address.segment.is_some() {
            return None;
        }
        let second = Box::new(read(piece(i, 1, full, true)?));
        return Some(vec![Effect::StorePair {
            address,
            element_bits: 128,
            first,
            second,
        }]);
    }
    if i.op0_kind() != OpKind::Register {
        return None;
    }
    let reg = i.op0_register();
    let full = wide(reg)?;
    let low = compute(i, full, false)?;
    let high = if full {
        compute(i, full, true)?
    } else {
        number(0)
    };
    Some(vec![
        write(xmm_part(reg, false), low, false),
        write(upper(reg.number()), high, false),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{decode_x86, test_x64_graph};
    use crate::decompile::eval::{self, Machine};
    use crate::ir::{X86_PACKED_IR_SCHEMA_VERSION, lift_function_for_schema};

    fn run(bytes: &[u8]) -> (Machine, Machine) {
        let mut code = bytes.to_vec();
        code.push(0xc3);
        let graph = test_x64_graph(&code, 0x1000, 0x1000);
        let ir = lift_function_for_schema(&graph, X86_PACKED_IR_SCHEMA_VERSION);
        assert_eq!(ir.opaque_count, 0, "{bytes:02x?}");
        assert_eq!(ir.partial_count, 0, "{bytes:02x?}");
        let after = eval::run_ir(&ir, 0x540a, 8).unwrap().machine;
        (Machine::new(0x540a), after)
    }

    #[test]
    fn scalar_masks_preserve_the_merge_source_and_obey_nan_predicates() {
        for lane in [32u16, 64] {
            let low = (1u128 << lane) - 1;
            let high = 0xdef1_0304_a5b6_c7d8_910a_bcd0_0000_0000u128 & !low;
            let samples = [f64::NEG_INFINITY, -1., -0., 0., 1., f64::INFINITY, f64::NAN];
            let encode = |x: f64| {
                if lane == 32 {
                    u128::from((x as f32).to_bits())
                } else {
                    u128::from(x.to_bits())
                }
            };
            for a in samples {
                for b in samples {
                    let unordered = a.is_nan() || b.is_nan();
                    for (predicate, yes) in [
                        a == b,
                        a < b,
                        a <= b,
                        unordered,
                        a != b,
                        unordered || a >= b,
                        unordered || a > b,
                        !unordered,
                        unordered || a == b,
                        unordered || a < b,
                        unordered || a <= b,
                        false,
                        !unordered && a != b,
                        a >= b,
                        a > b,
                        true,
                    ]
                    .into_iter()
                    .cycle()
                    .take(32)
                    .enumerate()
                    {
                        let op = X86PackedOp::ScalarCompare {
                            predicate: predicate as u8,
                        };
                        assert_eq!(
                            op.evaluate(high | encode(a), encode(b), lane),
                            Some(high | if yes { low } else { 0 })
                        );
                    }
                }
            }
            let prefix = if lane == 32 { 0xf3 } else { 0xf2 };
            let (before, after) = run(&[prefix, 0x0f, 0xc2, 0xc0, 7]);
            assert_eq!(after.register("ymm0_hi"), before.register("ymm0_hi"));
            let vex = if lane == 32 { 0xf2 } else { 0xf3 };
            for k in [0, 7, 8, 15, 16, 31, 32, 255] {
                let simd = decode_x86(64, &[prefix, 0x0f, 0xc2, 0xc2, k], 0);
                let avx = decode_x86(64, &[0xc5, vex, 0xc2, 0xc2, k], 0);
                assert_eq!(crate::ir::x86_simd::packed::lift(&simd).is_some(), k < 8);
                assert_eq!(lift(&avx).is_some(), k < 32);
            }
            let (before, after) = run(&[0xc5, vex, 0xc2, 0xc2, 1]);
            assert_eq!(after.register("ymm0_hi"), Some(0));
            assert_eq!(
                after.register("xmm0").unwrap() & !low,
                before.register("xmm1").unwrap() & !low
            );
            let ins = decode_x86(64, &[prefix, 0x0f, 0xc2, 0x01, 0], 0x1000);
            let Effect::Write {
                value: Value::PackedBinary { right, .. },
                ..
            } = crate::ir::x86_simd::packed::lift(&ins).unwrap()
            else {
                panic!()
            };
            let Value::Extend { value, .. } = *right else {
                panic!()
            };
            assert_eq!(*value, read(operand(&ins, 1, lane as u8).unwrap()));
        }
    }

    #[test]
    fn non_temporal_stores_do_not_modify_the_source() {
        for (prefix, op, full) in [
            (0xf9, 0xe7, false),
            (0xfd, 0xe7, true),
            (0xfc, 0x2b, true),
            (0xfd, 0x2b, true),
        ] {
            let (before, after) = run(&[0xc5, prefix, op, 1]);
            let address = before.register("rcx").unwrap() as u64;
            assert_eq!(after.load(address, 128), before.register("xmm0"));
            assert_eq!(
                after.load(address.wrapping_add(16), 128),
                if full {
                    before.register("ymm0_hi")
                } else {
                    before.load(address.wrapping_add(16), 128)
                }
            );
            for r in ["xmm0", "ymm0_hi"] {
                assert_eq!(before.register(r), after.register(r))
            }
        }
    }

    #[test]
    fn evex_minmax_only_admits_unmasked_vector_length_forms() {
        let samples = [
            0u64,
            1,
            u64::MAX,
            1 << 63,
            i64::MAX as u64,
            17,
            0xffff_0000_0000_0001,
        ];
        for opcode in [0x39, 0x3b, 0x3d, 0x3f] {
            let compare = |x: u64, y: u64| match opcode {
                0x39 => (x as i64).min(y as i64) as u64,
                0x3b => x.min(y),
                0x3d => (x as i64).max(y as i64) as u64,
                _ => x.max(y),
            };
            let pack = |a: u64, b: u64| u128::from(a) | (u128::from(b) << 64);
            for length in [0x08, 0x28] {
                let bytes = [0x62, 0xf2, 0xf5, length, opcode, 0xc2];
                let graph = test_x64_graph(&bytes, 0x1000, 0x1000);
                assert!(crate::ir::graph_has_x86_packed_lanes(&graph));
                let (before, after) = run(&bytes);
                for (a, b, out) in [("xmm1", "xmm2", "xmm0"), ("ymm1_hi", "ymm2_hi", "ymm0_hi")] {
                    let x = before.register(a).unwrap();
                    let y = before.register(b).unwrap();
                    let wanted = if length == 0x08 && out == "ymm0_hi" {
                        0
                    } else {
                        pack(
                            compare(x as u64, y as u64),
                            compare((x >> 64) as u64, (y >> 64) as u64),
                        )
                    };
                    assert_eq!(after.register(out), Some(wanted));
                }
                let (PackedBinaryOp::X86(op), 64) = operation(&decode_x86(64, &bytes, 0)).unwrap()
                else {
                    panic!()
                };
                for x in samples {
                    for y in samples {
                        assert_eq!(
                            op.evaluate(pack(x, y), pack(y, x), 64),
                            Some(pack(compare(x, y), compare(y, x)))
                        );
                    }
                }
            }
            for (length, modrm) in [(9, 0xc2), (0x89, 0xc2), (0x48, 0xc2), (0x18, 1)] {
                let bytes = [0x62, 0xf2, 0xf5, length, opcode, modrm];
                assert!(lift(&decode_x86(64, &bytes, 0)).is_none());
                assert!(!crate::ir::graph_has_x86_packed_lanes(&test_x64_graph(
                    &bytes, 0x1000, 0x1000
                )));
            }
        }
    }

    #[test]
    fn split_load_store_and_reload_at_two_offsets() {
        let (before, after) = run(&[
            0xc5, 0x7c, 0x10, 0x89, 0, 2, 0, 0, // vmovups ymm9,[rcx+0x200]
            0xc4, 0x41, 0x7c, 0x11, 0x48, 0x32, // vmovups [r8+0x32],ymm9
            0xc4, 0xc1, 0x7e, 0x6f, 0x40, 0x32, // vmovdqu ymm0,[r8+0x32]
        ]);
        let src = before.register("rcx").unwrap() as u64;
        let dest = before.register("r8").unwrap() as u64;
        for (offset, reg, reloaded) in [(0, "xmm9", "xmm0"), (16, "ymm9_hi", "ymm0_hi")] {
            let value = before.load(src.wrapping_add(0x200 + offset), 128);
            assert_ne!(value, None);
            assert_eq!(after.register(reg), value);
            assert_eq!(after.load(dest.wrapping_add(0x32 + offset), 128), value);
            assert_eq!(after.register(reloaded), value);
        }
    }
    #[test]
    fn packed_test_masks_combine_both_halves_before_testing_any_condition() {
        use crate::ir::FlagRule::X86PackedTest;
        let samples = [0, u128::MAX, 1, 1_u128 << 127, 0xffff_0000, u128::MAX - 1];
        for a in samples {
            for b in samples {
                let x = X86PackedOp::TestBits.evaluate(a, b, 8).unwrap();
                let y = X86PackedOp::TestBits.evaluate(b, a, 8).unwrap();
                let f =
                    eval::flags(X86PackedTest, BinaryOp::Or, Some(x), Some(y), 8, None).unwrap();
                assert_eq!(f.zf, Some((a & b) == 0));
                assert_eq!(f.cf, Some(a == b));
                for flag in [f.af, f.pf, f.of, f.sf] {
                    assert_eq!(flag, Some(false));
                }
                let partial =
                    eval::flags(X86PackedTest, BinaryOp::Or, None, Some(x), 8, None).unwrap();
                assert_eq!(partial.zf, ((a & b) != 0).then_some(false));
                assert_eq!(partial.cf, ((!a & b) != 0).then_some(false));
            }
        }
        assert!(eval::flags(X86PackedTest, BinaryOp::Or, Some(0), Some(0), 16, None).is_err());
        assert!(eval::flags(X86PackedTest, BinaryOp::Add, Some(0), Some(0), 8, None).is_err());
        for op in [
            &[0x66, 0x0f, 0x38, 0x17, 0xc1][..],
            &[0xc4, 0xe2, 0x79, 0x17, 0xc1][..],
            &[0xc4, 0xe2, 0x7d, 0x17, 0xc1][..],
            &[0xc4, 0xe2, 0x7d, 0x17, 0x02][..],
        ] {
            for code in 0..16 {
                let input = [op, &[0x0f, 0x90 + code, 0xc0, 0x0f, 0xb6, 0xc0]].concat();
                let (m, actual) = run(&input);
                let mut z = true;
                let mut c = true;
                for (j, reg) in ["xmm0", "ymm0_hi"].into_iter().enumerate() {
                    if j == 1 && op[2] != 0x7d {
                        break;
                    }
                    let a = m.register(reg).unwrap();
                    let b = if op[4] == 2 {
                        m.load(
                            (m.register("rdx").unwrap() as u64).wrapping_add((16 * j) as u64),
                            128,
                        )
                        .unwrap()
                    } else {
                        m.register(["xmm1", "ymm1_hi"][j]).unwrap()
                    };
                    z &= a & b == 0;
                    c &= !a & b == 0;
                    assert_eq!(actual.register(reg), Some(a));
                }
                let result = [
                    false,
                    true,
                    c,
                    !c,
                    z,
                    !z,
                    c || z,
                    !c && !z,
                    false,
                    true,
                    false,
                    true,
                    false,
                    true,
                    z,
                    !z,
                ];
                assert_eq!(
                    actual.register("rax"),
                    Some(u128::from(result[code as usize])),
                    "{input:x?}"
                );
            }
        }
    }

    #[test]
    fn widening_respects_operand_size_sign_and_both_destination_halves() {
        // Four input bytes, each widened independently to 64 bits.
        let (m, a) = run(&[0xc4, 0xe2, 0x7d, 0x32, 0x02]);
        let source = m.register("rdx").unwrap() as u64;
        for (j, reg) in ["xmm0", "ymm0_hi"].into_iter().enumerate() {
            let p = source.wrapping_add((j * 2) as u64);
            let expect = m.load(p, 8).unwrap() | (m.load(p.wrapping_add(1), 8).unwrap() << 64);
            assert_eq!(a.register(reg), Some(expect));
        }
        // VPMOVSXBW YMM0, XMM0 must consume both halves of the old XMM0.
        let (m, a) = run(&[0xc4, 0xe2, 0x7d, 0x20, 0xc0]);
        let old = m.register("xmm0").unwrap();
        for (j, reg) in ["xmm0", "ymm0_hi"].into_iter().enumerate() {
            let mut expected = 0;
            for i in 0..8 {
                let b = (old >> (64 * j + 8 * i)) as i8;
                expected |= u128::from(b as i16 as u16) << (16 * i);
            }
            assert_eq!(a.register(reg), Some(expected));
        }
        for (bytes, vex) in [
            (&[0x66, 0x0f, 0x38, 0x25, 0xc1][..], false),
            (&[0xc4, 0xe2, 0x79, 0x25, 0xc1][..], true),
        ] {
            let (m, a) = run(bytes);
            let v = m.register("xmm1").unwrap();
            let signed = |x: u128| u128::from(x as i32 as i64 as u64);
            assert_eq!(
                a.register("xmm0"),
                Some(signed(v) | (signed(v >> 32) << 64))
            );
            assert_eq!(
                a.register("ymm0_hi"),
                if vex { Some(0) } else { m.register("ymm0_hi") }
            );
        }
        // A split transfer cannot increment the address before wrapping.
        assert!(
            lift(&decode_x86(
                64,
                &[0x67, 0xc4, 0xe2, 0x7d, 0x32, 0x02],
                0x1000
            ))
            .is_none()
        );
    }

    #[test]
    fn inserts_blends_and_permutations_observe_original_indices() {
        // VPINSRD masks 0xfd to lane 1.
        let (m, a) = run(&[0xc4, 0xe3, 0x79, 0x22, 0xc0, 0xfd]);
        let word = u128::from(u32::MAX);
        let value = (m.register("xmm0").unwrap() & !(word << 32))
            | ((m.register("rax").unwrap() & word) << 32);
        assert_eq!(a.register("xmm0"), Some(value));
        assert_eq!(a.register("ymm0_hi"), Some(0));
        for (op, blend) in [
            (&[0xc4, 0xe3, 0x7d, 0x02, 0xc1, 0x89][..], true),
            (&[0xc4, 0xe2, 0x7d, 0x36, 0xc1][..], false),
        ] {
            let (m, a) = run(op);
            let src = [m.register("xmm1").unwrap(), m.register("ymm1_hi").unwrap()];
            for (j, reg) in ["xmm0", "ymm0_hi"].into_iter().enumerate() {
                let input = m.register(reg).unwrap();
                for i in 0..4 {
                    let index = (input >> (32 * i)) & word;
                    let k = if blend { j * 4 + i } else { index as usize & 7 };
                    let from = (src[k / 4] >> (32 * (k % 4))) & word;
                    let expected = if blend && (0x89 & (1 << k)) == 0 {
                        index
                    } else {
                        from
                    };
                    assert_eq!(a.register(reg).unwrap() >> (32 * i) & word, expected);
                }
            }
        }
        // Permuting from memory would need one shared snapshot of both halves.
        assert!(lift(&decode_x86(64, &[0xc4, 0xe2, 0x7d, 0x36, 0x02], 0x1000)).is_none());
    }

    #[test]
    fn broadcast_load_has_one_source_and_a_matching_pair_of_destinations() {
        for (opcode, bits) in [
            (0x78, 8u16),
            (0x79, 16),
            (0x58, 32),
            (0x59, 64),
            (0x18, 32),
            (0x19, 64),
            (0x5a, 128),
            (0x1a, 128),
        ] {
            let code = [0xc4, 0xe2, 0x7d, opcode, 0x02];
            let mut effects = lift(&decode_x86(64, &code, 0x1000)).unwrap();
            assert!(broadcast_read(&effects).is_some());
            let (before, after) = run(&code);
            let lane = before
                .load(before.register("rdx").unwrap() as u64, bits)
                .unwrap();
            let expected = (0..128 / bits).fold(0, |acc, i| acc | (lane << (i * bits)));
            for reg in ["xmm0", "ymm0_hi"] {
                assert_eq!(after.register(reg), Some(expected));
            }
            if let Effect::Write { destination, .. } = &mut effects[1] {
                *destination = upper(2);
            }
            assert!(broadcast_read(&effects).is_none());
        }
        // A two-address load must never be coalesced into a broadcast.
        assert!(
            broadcast_read(&lift(&decode_x86(64, &[0xc5, 0xfe, 0x6f, 0x02], 0x1000)).unwrap())
                .is_none()
        );
    }

    #[test]
    fn scalar_vector_projections_keep_both_input_halves_and_clear_the_high_gpr() {
        for (op, bits) in [(0xd7, 8), (0x50, 32)] {
            let (before, after) = run(&[0xc5, if bits == 8 { 0xfd } else { 0xfc }, op, 0xc0]);
            let mut expected = 0u128;
            for (n, reg) in ["xmm0", "ymm0_hi"].into_iter().enumerate() {
                let input = before.register(reg).unwrap();
                assert_eq!(after.register(reg), Some(input));
                for i in 0..128 / bits {
                    expected |= ((input >> (bits * (i + 1) - 1)) & 1) << (n * (128 / bits) + i);
                }
            }
            assert_eq!(after.register("rax"), Some(expected));
        }
        // Only the least significant bit of the selector chooses a qword.
        let (before, after) = run(&[0xc4, 0xe3, 0xf9, 0x16, 0xc0, 0xff]);
        assert_eq!(
            after.register("rax"),
            before.register("xmm0").map(|x| x >> 64)
        );
        assert_eq!(after.register("ymm0_hi"), before.register("ymm0_hi"));
    }

    #[test]
    fn overlapping_lanes_read_the_preinstruction_state() {
        for (code, lo, hi) in [
            (&[0xc4, 0xe3, 0x7d, 0x46, 0xc1, 0x21][..], "ymm0_hi", "xmm1"), // vperm2i128
            (&[0xc4, 0xe3, 0x7d, 0x46, 0xc1, 0x01], "ymm0_hi", "xmm0"),
            (&[0xc4, 0xe3, 0x7d, 0x38, 0xc1, 0], "xmm1", "ymm0_hi"), // vinserti128
            (&[0xc4, 0xe3, 0x7d, 0x38, 0xc1, 1], "xmm0", "xmm1"),
            (&[0xc4, 0xe3, 0x7d, 0x39, 0xc0, 1], "ymm0_hi", ""), // vextracti128
            (&[0xc5, 0xf9, 0xef, 0xc0], "", ""),                 // vpxor xmm0,xmm0,xmm0
            (&[0x66, 0x0f, 0xef, 0xc0], "", "ymm0_hi"),          // pxor xmm0,xmm0
            (&[0xc4, 0xe1, 0xf9, 0x6e, 0xc1], "rcx", ""),        // vmovq xmm0,rcx
            (&[0xc4, 0xc1, 0x79, 0xd6, 0x00], "xmm0", "ymm0_hi"), // vmovq [r8],xmm0
        ] {
            let (before, after) = run(code);
            let expected = |r: &str| {
                if r.is_empty() {
                    Some(0)
                } else {
                    before.register(r)
                }
            };
            assert_eq!(after.register("xmm0"), expected(lo), "{code:02x?}");
            assert_eq!(after.register("ymm0_hi"), expected(hi), "{code:02x?}");
        }
    }
    #[test]
    fn zero_upper_and_zero_all_are_distinct() {
        for prefix in [0xf8, 0xfc] {
            let (before, after) = run(&[0xc5, prefix, 0x77]);
            for n in 0..16 {
                let low = format!("xmm{n}");
                let high = format!("ymm{n}_hi");
                assert_eq!(crate::ir::register_root_bits(&high), 128);
                assert_eq!(after.register(&high), Some(0));
                assert_eq!(
                    after.register(&low),
                    if prefix == 0xfc {
                        Some(0)
                    } else {
                        before.register(&low)
                    }
                );
                assert_eq!(after.register("rcx"), before.register("rcx"));
            }
        }
        for malformed in ["ymm16_hi", "ymm1", "ymm01_hi", "ymm+0_hi", "ymm_hi"] {
            assert_eq!(upper_index(malformed), None);
        }
    }
    #[test]
    fn unimplemented_destinations_do_not_preserve_the_high_value() {
        let bytes = [0xc5, 0xf4, 0x58, 0xc2]; // vaddps ymm0,ymm1,ymm2
        let i = decode_x86(64, &bytes, 0x1000);
        assert!(lift(&i).is_none());
        let r = crate::ir::lone_record(&bytes, 0x1000).unwrap();
        let insn = crate::ir::lift_record_for_schema(&r, X86_PACKED_IR_SCHEMA_VERSION);
        assert_eq!(insn.status, crate::ir::LiftStatus::Opaque);
        assert!(
            insn.effects
                .iter()
                .any(|e| matches!(e, Effect::BoundedOpaque{registers,..}
            if registers.iter().any(|r|r=="xmm0") && registers.iter().any(|r|r=="ymm0_hi")))
        );
        for bytes in [
            &[0x67, 0xc5, 0xfe, 0x6f, 0x01][..],   // split 32-bit address
            &[0xc5, 0xfd, 0xf1, 0x02],             // m128 count shared by 2 halves
            &[0x62, 0xf1, 0x7e, 0x48, 0x6f, 0x01], // EVEX
            &[0x66, 0x0f, 0x6f, 0x01],             // legacy
        ] {
            assert!(
                lift(&decode_x86(64, bytes, 0x1000)).is_none(),
                "{bytes:02x?}"
            );
        }
    }
}
