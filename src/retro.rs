//! Byte-addressed 8-bit CPUs with a 16-bit program counter. Disassembly,
//! control flow, references and lifting share one decode. In particular,
//! printed operand text is never parsed back into addresses.

use iced_x86::FlowControl;
use std::fmt::{self, Write};

mod known;
pub(crate) mod lift;
pub(crate) mod mcs51;
pub(crate) use known::Known;
pub(crate) mod banks;
mod mos;
pub(crate) mod view;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cpu {
    Mos6502,
    W65c02,
    I8051,
}

impl Cpu {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "6502" => Some(Self::Mos6502),
            "65c02" => Some(Self::W65c02),
            "8051" => Some(Self::I8051),
            _ => None,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Mos6502 => "6502",
            Self::W65c02 => "65c02",
            Self::I8051 => "8051",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operand {
    Empty,
    A,
    Imm(u8),
    Target(u16),
    // MOS address modes. Zero-page arithmetic is eight bits wide.
    Zp(u8),
    Zpx(u8),
    Zpy(u8),
    Abs(u16),
    AbsX(u16),
    AbsY(u16),
    IndX(u8),
    IndY(u8),
    ZpInd(u8),
    Ind(u16),
    AbsIndX(u16),
    // MCS-51 addresses. Direct and indirect accesses above 0x7f
    // designate different spaces. A bit address isn't a byte address.
    AB,
    Carry,
    Dptr,
    Reg(u8),
    AtReg(u8),
    AtDptr,
    AtADptr,
    AtAPc,
    Word(u16),
    Direct(u8),
    Bit(u8),
    NotBit(u8),
}

impl fmt::Display for Operand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use Operand::*;
        match self {
            Empty => Ok(()),
            A => f.write_str("a"),
            Imm(n) => write!(f, "#0x{n:02x}"),
            Target(n) | Abs(n) => write!(f, "0x{n:04x}"),
            Zp(n) => write!(f, "0x{n:02x}"),
            Zpx(n) => write!(f, "0x{n:02x},x"),
            Zpy(n) => write!(f, "0x{n:02x},y"),
            AbsX(n) => write!(f, "0x{n:04x},x"),
            AbsY(n) => write!(f, "0x{n:04x},y"),
            IndX(n) => write!(f, "(0x{n:02x},x)"),
            IndY(n) => write!(f, "(0x{n:02x}),y"),
            ZpInd(n) => write!(f, "(0x{n:02x})"),
            Ind(n) => write!(f, "(0x{n:04x})"),
            AbsIndX(n) => write!(f, "(0x{n:04x},x)"),
            AB => f.write_str("ab"),
            Carry => f.write_str("c"),
            Dptr => f.write_str("dptr"),
            Reg(n) => write!(f, "r{n}"),
            AtReg(n) => write!(f, "@r{n}"),
            AtDptr => f.write_str("@dptr"),
            AtADptr => f.write_str("@a+dptr"),
            AtAPc => f.write_str("@a+pc"),
            Word(n) => write!(f, "#0x{n:04x}"),
            Direct(n) => mcs51::direct_name(*n, f),
            Bit(n) | NotBit(n) => {
                if matches!(self, NotBit(_)) {
                    f.write_char('/')?;
                }
                mcs51::direct_name(mcs51::bit_byte(*n), f)?;
                write!(f, ".{}", n & 7)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Insn {
    pub name: &'static str,
    pub len: u8,
    pub operands: [Operand; 3],
    pub flow: FlowControl,
}

impl Insn {
    fn new(name: &'static str, len: u8, operands: [Operand; 3]) -> Self {
        let flow = match name {
            "jsr" | "lcall" | "acall" => FlowControl::Call,
            "rts" | "rti" | "ret" | "reti" => FlowControl::Return,
            "jmp" if !matches!(operands[0], Operand::Target(_)) => FlowControl::IndirectBranch,
            "jmp" | "bra" | "ljmp" | "ajmp" | "sjmp" => FlowControl::UnconditionalBranch,
            "brk" | "wai" | "stp" => FlowControl::Interrupt,
            "bpl" | "bmi" | "bvc" | "bvs" | "bcc" | "bcs" | "bne" | "beq" | "jz" | "jnz" | "jc"
            | "jnc" | "jb" | "jnb" | "jbc" | "djnz" | "cjne" => FlowControl::ConditionalBranch,
            n if n.starts_with("bbr") || n.starts_with("bbs") => FlowControl::ConditionalBranch,
            _ => FlowControl::Next,
        };
        Self {
            name,
            len,
            operands,
            flow,
        }
    }

    pub fn target(self) -> Option<u64> {
        self.operands.iter().find_map(|operand| match operand {
            Operand::Target(address) => Some(u64::from(*address)),
            _ => None,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Compact {
    cpu: Cpu,
    pc: u16,
    bytes: [u8; 3],
    pub(crate) len: u8,
    valid: bool,
}

impl Compact {
    pub(crate) fn decode(cpu: Cpu, address: u64, source: &[u8]) -> Self {
        let mut bytes = [0; 3];
        let available = source.len().min(3);
        bytes[..available].copy_from_slice(&source[..available]);
        let mut compact = Self {
            cpu,
            pc: address as u16,
            bytes,
            len: 1,
            valid: false,
        };
        if let Some(insn) = compact.spec() {
            compact.len = insn.len.min(available as u8).max(1);
            compact.valid = available >= usize::from(insn.len) && address <= 0xffff;
        }
        compact
    }
    fn spec(self) -> Option<Insn> {
        match self.cpu {
            Cpu::I8051 => mcs51::decode(self.pc, self.bytes),
            cpu => mos::decode(cpu, self.pc, self.bytes),
        }
    }
    pub(crate) fn insn(self) -> Option<Insn> {
        if self.valid { self.spec() } else { None }
    }
    pub(crate) fn next_ip(self, ip: u64) -> u64 {
        ip.wrapping_add(u64::from(self.len)) & 0xffff
    }
    pub(crate) fn flow(self) -> Option<FlowControl> {
        self.insn().map(|i| i.flow)
    }
    pub(crate) fn target(self) -> Option<u64> {
        self.insn()?.target()
    }
    pub(crate) fn unknown_flow(self) -> bool {
        !self.valid && self.spec().is_none()
    }
    pub(crate) fn text(self) -> String {
        let Some(insn) = self.insn() else {
            let problem = if self.spec().is_none() {
                "unrecognized"
            } else {
                "truncated"
            };
            return format!("{problem} {} instruction", self.cpu.name());
        };
        let mut result = String::from(insn.name);
        for (i, op) in insn
            .operands
            .iter()
            .take_while(|op| **op != Operand::Empty)
            .enumerate()
        {
            result.push_str(if i == 0 { " " } else { ", " });
            let _ = write!(result, "{op}");
        }
        result
    }
}

#[cfg(test)]
mod tests;
