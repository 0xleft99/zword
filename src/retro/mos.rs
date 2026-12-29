//! Documented NMOS instructions and the W65C02S extensions (WDC Table
//! 5-2). Reserved encodings deliberately stop the walk, including the
//! vendor-specific NOPs which may have different lengths on other parts.
use super::{Cpu, Insn, Operand::*};

pub(super) fn decode(cpu: Cpu, pc: u16, [op, lo, hi]: [u8; 3]) -> Option<Insn> {
    let word = u16::from_le_bytes([lo, hi]);
    let rel = |len: u16, byte: u8| {
        Target(
            pc.wrapping_add(len)
                .wrapping_add_signed(i16::from(byte as i8)),
        )
    };
    let group = usize::from(op >> 5);
    let mode = usize::from((op >> 2) & 7);
    let cmos = cpu == Cpu::W65c02;
    let memory = ["ora", "and", "eor", "adc", "sta", "lda", "cmp", "sbc"][group];
    let (name, operand) = match op {
        // The signature byte is consumed even though the NMOS core
        // ignores its value. Never start another instruction in it.
        0x00 => return Some(Insn::new("brk", 2, [Imm(lo), Empty, Empty])),
        0x20 => ("jsr", Target(word)),
        0x40 => ("rti", Empty),
        0x60 => ("rts", Empty),
        0x4c => ("jmp", Target(word)),
        0x6c => ("jmp", Ind(word)),
        0x24 => ("bit", Zp(lo)),
        0x2c => ("bit", Abs(word)),
        0x08 => ("php", Empty),
        0x28 => ("plp", Empty),
        0x48 => ("pha", Empty),
        0x68 => ("pla", Empty),
        0x18 => ("clc", Empty),
        0x38 => ("sec", Empty),
        0x58 => ("cli", Empty),
        0x78 => ("sei", Empty),
        0xb8 => ("clv", Empty),
        0xd8 => ("cld", Empty),
        0xf8 => ("sed", Empty),
        0x84 => ("sty", Zp(lo)),
        0x94 => ("sty", Zpx(lo)),
        0x8c => ("sty", Abs(word)),
        0x86 => ("stx", Zp(lo)),
        0x96 => ("stx", Zpy(lo)),
        0x8e => ("stx", Abs(word)),
        0xa0 => ("ldy", Imm(lo)),
        0xa4 => ("ldy", Zp(lo)),
        0xb4 => ("ldy", Zpx(lo)),
        0xac => ("ldy", Abs(word)),
        0xbc => ("ldy", AbsX(word)),
        0xa2 => ("ldx", Imm(lo)),
        0xa6 => ("ldx", Zp(lo)),
        0xb6 => ("ldx", Zpy(lo)),
        0xae => ("ldx", Abs(word)),
        0xbe => ("ldx", AbsY(word)),
        0xc0 => ("cpy", Imm(lo)),
        0xc4 => ("cpy", Zp(lo)),
        0xcc => ("cpy", Abs(word)),
        0xe0 => ("cpx", Imm(lo)),
        0xe4 => ("cpx", Zp(lo)),
        0xec => ("cpx", Abs(word)),
        0x88 => ("dey", Empty),
        0xc8 => ("iny", Empty),
        0xca => ("dex", Empty),
        0xe8 => ("inx", Empty),
        0x8a => ("txa", Empty),
        0x98 => ("tya", Empty),
        0xa8 => ("tay", Empty),
        0xaa => ("tax", Empty),
        0x9a => ("txs", Empty),
        0xba => ("tsx", Empty),
        0xea => ("nop", Empty),
        0x89 if cmos => ("bit", Imm(lo)),
        0x89 => return None,
        _ if op & 3 == 1 => (
            memory,
            [
                IndX(lo),
                Zp(lo),
                Imm(lo),
                Abs(word),
                IndY(lo),
                Zpx(lo),
                AbsY(word),
                AbsX(word),
            ][mode],
        ),
        _ if op & 0x1f == 0x10 => (
            ["bpl", "bmi", "bvc", "bvs", "bcc", "bcs", "bne", "beq"][group],
            rel(2, lo),
        ),
        _ if op & 3 == 2
            && !matches!(group, 4 | 5)
            && (matches!(mode, 1 | 3 | 5 | 7) || mode == 2 && group < 4) =>
        {
            (
                ["asl", "rol", "lsr", "ror", "", "", "dec", "inc"][group],
                [
                    Empty,
                    Zp(lo),
                    A,
                    Abs(word),
                    Empty,
                    Zpx(lo),
                    Empty,
                    AbsX(word),
                ][mode],
            )
        }
        _ if !cmos => return None,
        _ if op & 0x1f == 0x12 => (memory, ZpInd(lo)),
        _ if op & 15 == 7 => (
            [
                "rmb0", "rmb1", "rmb2", "rmb3", "rmb4", "rmb5", "rmb6", "rmb7", "smb0", "smb1",
                "smb2", "smb3", "smb4", "smb5", "smb6", "smb7",
            ][usize::from(op >> 4)],
            Zp(lo),
        ),
        _ if op & 15 == 15 => {
            return Some(Insn::new(
                [
                    "bbr0", "bbr1", "bbr2", "bbr3", "bbr4", "bbr5", "bbr6", "bbr7", "bbs0", "bbs1",
                    "bbs2", "bbs3", "bbs4", "bbs5", "bbs6", "bbs7",
                ][usize::from(op >> 4)],
                3,
                [Zp(lo), rel(3, hi), Empty],
            ));
        }
        0x04 => ("tsb", Zp(lo)),
        0x0c => ("tsb", Abs(word)),
        0x14 => ("trb", Zp(lo)),
        0x1c => ("trb", Abs(word)),
        0x34 => ("bit", Zpx(lo)),
        0x3c => ("bit", AbsX(word)),
        0x1a => ("inc", A),
        0x3a => ("dec", A),
        0x5a => ("phy", Empty),
        0x7a => ("ply", Empty),
        0xda => ("phx", Empty),
        0xfa => ("plx", Empty),
        0x64 => ("stz", Zp(lo)),
        0x74 => ("stz", Zpx(lo)),
        0x9c => ("stz", Abs(word)),
        0x9e => ("stz", AbsX(word)),
        0x7c => ("jmp", AbsIndX(word)),
        0x80 => ("bra", rel(2, lo)),
        0xcb => ("wai", Empty),
        0xdb => ("stp", Empty),
        _ => return None,
    };
    let len = match operand {
        Empty | A => 1,
        Target(_) if matches!(name, "jsr" | "jmp") => 3,
        Abs(_) | AbsX(_) | AbsY(_) | Ind(_) | AbsIndX(_) => 3,
        _ => 2,
    };
    Some(Insn::new(name, len, [operand, Empty, Empty]))
}
