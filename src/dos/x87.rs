//! x87 in real mode. The coprocessor stack, control/status words and
//! exceptional results remain external state. Each operation is ordered
//! and reports the operands that are actually in the instruction.
//! An 80-bit value must not be approximated by a host double.

use crate::ssa::Variable;
use iced_x86::{Instruction, Mnemonic, OpKind, Register};
use serde::{Deserialize, Serialize};

macro_rules! operations {
    ($($op:ident),+ $(,)?)=>{
        #[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
        #[serde(rename_all="lowercase")]
        enum Operation { $($op,)+ }
        impl Operation {
            fn decode(m:Mnemonic)->Option<Self>{
                match m { $(Mnemonic::$op=>Some(Self::$op),)+ _=>None }
            }
        }
    };
}

// Forms updating integer condition codes, environment save/restore
// operations and conditional moves require separate effects.
operations!(
    Fld, Fst, Fstp, Fild, Fist, Fistp, Fldcw, Fnstcw, Fnstsw, Fadd, Faddp, Fiadd, Fsub, Fsubp,
    Fsubr, Fsubrp, Fisub, Fisubr, Fmul, Fmulp, Fimul, Fdiv, Fdivp, Fdivr, Fdivrp, Fidiv, Fidivr,
    Fcom, Fcomp, Fcompp, Fucom, Fucomp, Fucompp, Ficom, Ficomp, Fld1, Fldpi, Fldz, Fldl2e, Fldl2t,
    Fldlg2, Fldln2, Fabs, Fchs, Fxch, Fsqrt, Frndint, Fscale, Ftst, Fxam, Fninit, Fnclex, Wait
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum WordReg {
    CS,
    DS,
    SS,
    ES,
    BP,
    BX,
    SI,
    DI,
}
impl WordReg {
    fn from_reg(r: Register) -> Option<Self> {
        Some(match r {
            Register::CS => Self::CS,
            Register::DS => Self::DS,
            Register::SS => Self::SS,
            Register::ES => Self::ES,
            Register::BP => Self::BP,
            Register::BX => Self::BX,
            Register::SI => Self::SI,
            Register::DI => Self::DI,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operand {
    Implicit,
    Ax,
    Stack {
        first: u8,
        second: Option<u8>,
    },
    Memory {
        bits: u8,
        segment: WordReg,
        base: Option<WordReg>,
        index: Option<WordReg>,
        displacement: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct X87 {
    operation: Operation,
    operand: Operand,
}

impl X87 {
    pub(crate) fn decode(i: &Instruction) -> Option<Self> {
        let operation = Operation::decode(i.mnemonic())?;
        let stack = |r: Register| r.is_st().then(|| r.number() as u8);
        let operand = match i.op_count() {
            0 if i.len() == if operation == Operation::Wait { 1 } else { 2 } => Operand::Implicit,
            1 if i.op0_kind() == OpKind::Memory => {
                let d = i.memory_displ_size() as usize;
                let prefix = usize::from(i.has_segment_prefix());
                if d > 2 || i.len() != 2 + prefix + d || i.memory_index_scale() != 1 {
                    return None;
                }
                let present = |r| {
                    if r == Register::None {
                        Some(None)
                    } else {
                        WordReg::from_reg(r).map(Some)
                    }
                };
                let size = i.memory_size().size();
                if !matches!(size, 2 | 4 | 8 | 10) {
                    return None;
                }
                Operand::Memory {
                    bits: (size * 8) as u8,
                    segment: WordReg::from_reg(i.memory_segment())?,
                    base: present(i.memory_base())?,
                    index: present(i.memory_index())?,
                    displacement: i.memory_displacement32() as u16,
                }
            }
            1 if i.len() == 2
                && i.op0_register() == Register::AX
                && operation == Operation::Fnstsw =>
            {
                Operand::Ax
            }
            1 if i.len() == 2 => Operand::Stack {
                first: stack(i.op0_register())?,
                second: None,
            },
            2 if i.len() == 2 => Operand::Stack {
                first: stack(i.op0_register())?,
                second: Some(stack(i.op1_register())?),
            },
            _ => return None,
        };
        Some(Self { operation, operand })
    }

    pub(crate) fn name(self) -> String {
        let name = format!("__x87_{:?}", self.operation).to_ascii_lowercase();
        match self.operand {
            Operand::Implicit => name,
            Operand::Ax => name + "_ax",
            Operand::Stack {
                first,
                second: None,
            } => format!("{name}_st{first}"),
            Operand::Stack {
                first,
                second: Some(second),
            } => format!("{name}_st{first}_st{second}"),
            Operand::Memory { bits, .. } => format!("{name}_m{bits}"),
        }
    }

    pub(crate) fn displacement(self) -> Option<u16> {
        if let Operand::Memory { displacement, .. } = self.operand {
            Some(displacement)
        } else {
            None
        }
    }

    pub(crate) fn stores(self) -> bool {
        use Operation::*;
        matches!(self.operand, Operand::Memory { .. })
            && matches!(self.operation, Fst | Fstp | Fist | Fistp | Fnstcw | Fnstsw)
    }

    pub(crate) fn status_ax(self) -> bool {
        self.operand == Operand::Ax
    }

    pub(crate) fn access(self) -> (Vec<Variable>, Vec<Variable>) {
        let mut reads = Vec::new();
        let mut writes = Vec::new();
        if let Operand::Memory {
            segment,
            base,
            index,
            ..
        } = self.operand
        {
            for r in [Some(segment), base, index].into_iter().flatten() {
                reads.push(Variable::Register {
                    root: format!("{r:?}"),
                });
            }
            reads.push(Variable::Memory);
            if self.stores() {
                writes.push(Variable::Memory);
            }
        }
        if self.status_ax() {
            writes.push(Variable::Register { root: "AX".into() });
        }
        (reads, writes)
    }
}

/// DOS emulators replace the leading WAIT/ESC with an interrupt. Decode
/// the implied coprocessor operation for analysis only. The original
/// instruction record always retains CD, the vector and all operand bytes.
/// Ralf Brown's Interrupt List, entries INT 34h through 3Dh.
#[derive(Clone, Copy)]
pub(crate) struct Emulated {
    pub(crate) instruction: Instruction,
    pub(crate) vector: u8,
    pub(crate) op: X87,
    pub(crate) size: usize,
}

impl Emulated {
    /// Advance the decoder by the verified operand bytes, never past a
    /// segment window, relocation word or truncated operand. On failure
    /// the original two-byte interrupt still terminates the path.
    pub(crate) fn consume(
        image: &crate::image::Image,
        decoder: &mut iced_x86::Decoder<'_>,
        bytes: &[u8],
        pos: usize,
        at: u64,
    ) -> Option<Self> {
        if !image.dos_x87 || decoder.position() != pos.checked_add(2)? {
            return None;
        }
        let emu = Self::decode(bytes.get(pos..)?, at)?;
        if image.dos_relocation_overlaps(at, emu.size) {
            return None;
        }
        let next = at.checked_add(emu.size as u64)?;
        decoder.set_position(pos.checked_add(emu.size)?).ok()?;
        decoder.set_ip(next);
        Some(emu)
    }

    pub(crate) fn decode(bytes: &[u8], at: u64) -> Option<Self> {
        let [0xcd, vector, tail @ ..] = bytes else {
            return None;
        };
        Self::from_tail(*vector, tail, at)
    }

    fn from_tail(vector: u8, tail: &[u8], at: u64) -> Option<Self> {
        let mut raw = [0u8; 5];
        let (n, tail) = match vector {
            0x34..=0x3b => {
                raw[0] = 0xd8 + (vector - 0x34);
                (1, tail)
            }
            0x3c => {
                let (&esc, tail) = tail.split_first()?;
                if !matches!(esc & 0x38, 0 | 0x18) || tail.first()? & 0xc0 == 0xc0 {
                    return None;
                }
                raw[0] = [0x3e, 0x36, 0x2e, 0x26][(esc >> 6) as usize];
                raw[1] = 0xd8 + (esc & 7);
                (2, tail)
            }
            0x3d => {
                raw[0] = 0x9b;
                (1, &[][..])
            }
            _ => return None,
        };
        let count = tail.len().min(3);
        raw[n..n + count].copy_from_slice(&tail[..count]);
        let instruction = crate::analysis::decode_x86(16, &raw[..n + count], at);
        let op = X87::decode(&instruction)?;
        // CD xx replaces one hardware opcode byte. With INT 3Ch, the
        // following byte carries both the segment and the ESC number.
        let size = instruction.len() + 1;
        if at & 0xffff > 0x10000 - size as u64 {
            return None;
        }
        Some(Self {
            instruction,
            vector,
            op,
            size,
        })
    }

    pub(crate) fn from_record(record: &crate::analysis::InstructionRecord) -> Option<Self> {
        let bytes = record.bytes.as_slice();
        let decoded = Self::decode(bytes, record.address)?;
        let next = record.address.checked_add(decoded.size as u64)?;
        (record.flow == "next"
            && record.successors.as_slice() == [next]
            && record.size as usize == decoded.size
            && bytes.len() == decoded.size)
            .then_some(decoded)
    }
}

/// Without an explicit emulator view, a vector alone cannot establish
/// the installed handler or consume any following operand byte.
pub(crate) fn interrupt_hint(vector: u8, tail: &[u8]) -> Option<String> {
    match vector {
        0x3d => return Some("possible DOS x87 emulation of FWAIT".into()),
        0x3f => return Some("possible DOS overlay transfer".into()),
        _ => {}
    }
    let emu = Emulated::from_tail(vector, tail, 0)?;
    Some(format!(
        "possible DOS x87 emulation of {} with {} following operand byte(s)",
        emu.op.name(),
        emu.size - 2
    ))
}
