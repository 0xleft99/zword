//! Intel MCS-51 instruction set, as in the MCS-51 family user's manual,
//! chapter 2. Only the standard core SFRs are named. Board-specific
//! addresses retain their numeric value.
use super::{Insn, Operand::*};
use std::fmt;

pub(crate) const XDATA: u64 = 0x10000;
pub(crate) const IDATA: u64 = 0x20000;
pub(crate) const SFR: u64 = 0x30000;

pub(crate) fn direct_address(address: u8) -> u64 {
    (if address < 0x80 { IDATA } else { SFR }) + u64::from(address)
}

pub(crate) fn bit_byte(bit: u8) -> u8 {
    if bit < 0x80 {
        0x20 + (bit >> 3)
    } else {
        bit & 0xf8
    }
}

pub(super) fn direct_name(n: u8, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match sfr(n) {
        Some(name) => f.write_str(name),
        None => write!(f, "0x{n:02x}"),
    }
}

fn sfr(n: u8) -> Option<&'static str> {
    Some(match n {
        0x80 => "p0",
        0x81 => "sp",
        0x82 => "dpl",
        0x83 => "dph",
        0x87 => "pcon",
        0x88 => "tcon",
        0x89 => "tmod",
        0x8a => "tl0",
        0x8b => "tl1",
        0x8c => "th0",
        0x8d => "th1",
        0x90 => "p1",
        0x98 => "scon",
        0x99 => "sbuf",
        0xa0 => "p2",
        0xa8 => "ie",
        0xb0 => "p3",
        0xb8 => "ip",
        0xd0 => "psw",
        0xe0 => "acc",
        0xf0 => "b",
        _ => return None,
    })
}

pub(crate) fn global_name(address: u64) -> Option<String> {
    match address {
        0..=0xffff => Some(format!("code_{address:04x}")),
        0x10000..=0x1ffff => Some(format!("xdata_{:04x}", address - XDATA)),
        0x20000..=0x200ff => Some(format!("idata_{:02x}", address - IDATA)),
        0x30080..=0x300ff => Some(match sfr(address as u8) {
            Some(name) => format!("sfr_{name}"),
            None => format!("sfr_{:02x}", address - SFR),
        }),
        _ => None,
    }
}

pub(super) fn decode(pc: u16, [op, b, c]: [u8; 3]) -> Option<Insn> {
    let word = u16::from_be_bytes([b, c]);
    let page = Target((pc.wrapping_add(2) & 0xf800) | (u16::from(op & 0xe0) << 3) | u16::from(b));
    let rel = |len: u16, byte: u8| {
        Target(
            pc.wrapping_add(len)
                .wrapping_add_signed(i16::from(byte as i8)),
        )
    };
    let jump = rel(2, b);
    let branch = rel(3, c);
    let direct = Direct(b);
    let (src, n) = match op & 15 {
        4 => (Imm(b), 2),
        5 => (direct, 2),
        6 | 7 => (AtReg(op & 1), 1),
        _ => (Reg(op & 7), 1),
    };
    let (name, len, x, y, z) = match op {
        0x00 => ("nop", 1, Empty, Empty, Empty),
        0x01 | 0x21 | 0x41 | 0x61 | 0x81 | 0xa1 | 0xc1 | 0xe1 => ("ajmp", 2, page, Empty, Empty),
        0x11 | 0x31 | 0x51 | 0x71 | 0x91 | 0xb1 | 0xd1 | 0xf1 => ("acall", 2, page, Empty, Empty),
        0x02 => ("ljmp", 3, Target(word), Empty, Empty),
        0x12 => ("lcall", 3, Target(word), Empty, Empty),
        0x22 => ("ret", 1, Empty, Empty, Empty),
        0x32 => ("reti", 1, Empty, Empty, Empty),
        0x03 => ("rr", 1, A, Empty, Empty),
        0x13 => ("rrc", 1, A, Empty, Empty),
        0x23 => ("rl", 1, A, Empty, Empty),
        0x33 => ("rlc", 1, A, Empty, Empty),
        0x04 => ("inc", 1, A, Empty, Empty),
        0x05..=0x0f => ("inc", n, src, Empty, Empty),
        0x14 => ("dec", 1, A, Empty, Empty),
        0x15..=0x1f => ("dec", n, src, Empty, Empty),
        0x10 => ("jbc", 3, Bit(b), branch, Empty),
        0x20 => ("jb", 3, Bit(b), branch, Empty),
        0x30 => ("jnb", 3, Bit(b), branch, Empty),
        0x24..=0x2f => ("add", n, A, src, Empty),
        0x34..=0x3f => ("addc", n, A, src, Empty),
        0x40 => ("jc", 2, jump, Empty, Empty),
        0x50 => ("jnc", 2, jump, Empty, Empty),
        0x60 => ("jz", 2, jump, Empty, Empty),
        0x70 => ("jnz", 2, jump, Empty, Empty),
        0x80 => ("sjmp", 2, jump, Empty, Empty),
        0x42 | 0x52 | 0x62 => (
            ["orl", "anl", "xrl"][usize::from((op >> 4) - 4)],
            2,
            direct,
            A,
            Empty,
        ),
        0x43 | 0x53 | 0x63 => (
            ["orl", "anl", "xrl"][usize::from((op >> 4) - 4)],
            3,
            direct,
            Imm(c),
            Empty,
        ),
        0x44..=0x4f => ("orl", n, A, src, Empty),
        0x54..=0x5f => ("anl", n, A, src, Empty),
        0x64..=0x6f => ("xrl", n, A, src, Empty),
        0x72 => ("orl", 2, Carry, Bit(b), Empty),
        0x82 => ("anl", 2, Carry, Bit(b), Empty),
        0xa0 => ("orl", 2, Carry, NotBit(b), Empty),
        0xb0 => ("anl", 2, Carry, NotBit(b), Empty),
        0x73 => ("jmp", 1, AtADptr, Empty, Empty),
        0x74 => ("mov", 2, A, Imm(b), Empty),
        0x75 => ("mov", 3, direct, Imm(c), Empty),
        0x76..=0x7f => ("mov", 2, src, Imm(b), Empty),
        0x83 => ("movc", 1, A, AtAPc, Empty),
        0x93 => ("movc", 1, A, AtADptr, Empty),
        0x84 => ("div", 1, AB, Empty, Empty),
        // Unlike the assembly syntax the source is encoded first.
        0x85 => ("mov", 3, Direct(c), direct, Empty),
        0x86..=0x8f => ("mov", 2, direct, src, Empty),
        0x90 => ("mov", 3, Dptr, Word(word), Empty),
        0x92 => ("mov", 2, Bit(b), Carry, Empty),
        0x94..=0x9f => ("subb", n, A, src, Empty),
        0xa2 => ("mov", 2, Carry, Bit(b), Empty),
        0xa3 => ("inc", 1, Dptr, Empty, Empty),
        0xa4 => ("mul", 1, AB, Empty, Empty),
        0xa5 => return None,
        0xa6..=0xaf => ("mov", 2, src, direct, Empty),
        0xb2 => ("cpl", 2, Bit(b), Empty, Empty),
        0xb3 => ("cpl", 1, Carry, Empty, Empty),
        0xb4 => ("cjne", 3, A, Imm(b), branch),
        0xb5 => ("cjne", 3, A, direct, branch),
        0xb6..=0xbf => ("cjne", 3, src, Imm(b), branch),
        0xc0 => ("push", 2, direct, Empty, Empty),
        0xc2 => ("clr", 2, Bit(b), Empty, Empty),
        0xc3 => ("clr", 1, Carry, Empty, Empty),
        0xc4 => ("swap", 1, A, Empty, Empty),
        0xc5..=0xcf => ("xch", n, A, src, Empty),
        0xd0 => ("pop", 2, direct, Empty, Empty),
        0xd2 => ("setb", 2, Bit(b), Empty, Empty),
        0xd3 => ("setb", 1, Carry, Empty, Empty),
        0xd4 => ("da", 1, A, Empty, Empty),
        0xd5 => ("djnz", 3, direct, branch, Empty),
        0xd6 | 0xd7 => ("xchd", 1, A, src, Empty),
        0xd8..=0xdf => ("djnz", 2, src, jump, Empty),
        0xe0 => ("movx", 1, A, AtDptr, Empty),
        0xe2 | 0xe3 => ("movx", 1, A, AtReg(op & 1), Empty),
        0xe4 => ("clr", 1, A, Empty, Empty),
        0xe5..=0xef => ("mov", n, A, src, Empty),
        0xf0 => ("movx", 1, AtDptr, A, Empty),
        0xf2 | 0xf3 => ("movx", 1, AtReg(op & 1), A, Empty),
        0xf4 => ("cpl", 1, A, Empty, Empty),
        0xf5..=0xff => ("mov", n, src, A, Empty),
    };
    Some(Insn::new(name, len, [x, y, z]))
}
