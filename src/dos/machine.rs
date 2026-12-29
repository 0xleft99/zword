//! Explicit effects of DOS-era hardware instructions. No device is accessed.
//! The port number is either an immediate or the incoming DX. The byte
//! input form merges the unknown low byte with the old high byte of AX.
//! The interrupt mask and other machine-specific FLAGS bits are implicit
//! system state, so these operations retain partial status.

use crate::ssa::Variable;
use iced_x86::{Code, Instruction};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineOp {
    Cli,
    Sti,
    Pushf,
    Popf,
    In8(Option<u8>),
    In16(Option<u8>),
    Out8(Option<u8>),
    Out16(Option<u8>),
    Coprocessor(super::X87),
    Emulated { vector: u8, op: super::X87 },
}

impl MachineOp {
    pub(crate) fn decode(i: &Instruction) -> Option<Self> {
        // Only canonical 16-bit encodings. An operand-size override
        // may name EAX or EFLAGS, neither is a real-mode word here.
        let op = match i.code() {
            Code::Cli => Self::Cli,
            Code::Sti => Self::Sti,
            Code::Pushfw => Self::Pushf,
            Code::Popfw => Self::Popf,
            Code::In_AL_imm8 => Self::In8(Some(i.immediate8())),
            Code::In_AX_imm8 => Self::In16(Some(i.immediate8())),
            Code::In_AL_DX => Self::In8(None),
            Code::In_AX_DX => Self::In16(None),
            Code::Out_imm8_AL => Self::Out8(Some(i.immediate8())),
            Code::Out_imm8_AX => Self::Out16(Some(i.immediate8())),
            Code::Out_DX_AL => Self::Out8(None),
            Code::Out_DX_AX => Self::Out16(None),
            _ => return super::X87::decode(i).map(Self::Coprocessor),
        };
        (i.len() == 1 + usize::from(op.immediate().is_some())).then_some(op)
    }

    pub(crate) fn name(self) -> String {
        match self {
            Self::Cli => "__x86_cli",
            Self::Sti => "__x86_sti",
            Self::Pushf => "__x86_pushf16",
            Self::Popf => "__x86_popf16",
            Self::In8(_) => "__x86_in8",
            Self::In16(_) => "__x86_in16",
            Self::Out8(_) => "__x86_out8",
            Self::Out16(_) => "__x86_out16",
            Self::Coprocessor(op) => return op.name(),
            Self::Emulated { vector, op } => {
                return format!(
                    "__dos_int{vector:02x}_emulated_{}",
                    op.name().trim_start_matches('_')
                );
            }
        }
        .to_owned()
    }

    pub(crate) fn literal(self) -> Option<(&'static str, u16)> {
        match self {
            Self::Coprocessor(op) | Self::Emulated { op, .. } => {
                op.displacement().map(|d| ("disp16", d))
            }
            _ => self.immediate().map(|port| ("port", u16::from(port))),
        }
    }

    pub(crate) fn immediate(self) -> Option<u8> {
        match self {
            Self::In8(port) | Self::In16(port) | Self::Out8(port) | Self::Out16(port) => port,
            _ => None,
        }
    }

    pub(crate) fn access(self) -> (Vec<Variable>, Vec<Variable>) {
        use Variable::{DirectionFlag, Flags, Memory};
        let reg = |s: &str| Variable::Register { root: s.to_owned() };
        match self {
            Self::Cli | Self::Sti => (vec![], vec![]),
            Self::Coprocessor(op) | Self::Emulated { op, .. } => op.access(),
            Self::Pushf => (
                vec![reg("SS"), reg("SP"), Flags, DirectionFlag, Memory],
                vec![reg("SP"), Memory],
            ),
            Self::Popf => (
                vec![reg("SS"), reg("SP"), Memory],
                vec![reg("SP"), Flags, DirectionFlag],
            ),
            _ => {
                let mut reads = Vec::new();
                if self.immediate().is_none() {
                    reads.push(reg("DX"));
                }
                if !matches!(self, Self::In16(_)) {
                    reads.push(reg("AX"));
                }
                let writes = if matches!(self, Self::In8(_) | Self::In16(_)) {
                    vec![reg("AX")]
                } else {
                    vec![]
                };
                (reads, writes)
            }
        }
    }
}
