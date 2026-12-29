//! Pure integer MMI results from the EE Core Instruction Set Manual, chapter 5.
//! A single table specifies the operand order for disassembly and lifting.
//! The evaluator numbers lanes from the least significant end of each GPR.

use super::{Decoded, Word, effect, gpr, gpr_effect};
use crate::mips::register_mask;

#[derive(Clone, Copy)]
pub(crate) enum Inputs {
    Pair,
    RtRs,
    Rs,
    Rt,
    Shift,
    Funnel,
}

ee_ops! { R5900PackedOp, inputs, Inputs;
    0x008 Paddw "paddw" Pair
    0x048 Psubw "psubw" Pair
    0x088 Pcgtw "pcgtw" Pair
    0x0c8 Pmaxw "pmaxw" Pair
    0x108 Paddh "paddh" Pair
    0x148 Psubh "psubh" Pair
    0x188 Pcgth "pcgth" Pair
    0x1c8 Pmaxh "pmaxh" Pair
    0x208 Paddb "paddb" Pair
    0x248 Psubb "psubb" Pair
    0x288 Pcgtb "pcgtb" Pair
    0x408 Paddsw "paddsw" Pair
    0x448 Psubsw "psubsw" Pair
    0x488 Pextlw "pextlw" Pair
    0x4c8 Ppacw "ppacw" Pair
    0x508 Paddsh "paddsh" Pair
    0x548 Psubsh "psubsh" Pair
    0x588 Pextlh "pextlh" Pair
    0x5c8 Ppach "ppach" Pair
    0x608 Paddsb "paddsb" Pair
    0x648 Psubsb "psubsb" Pair
    0x688 Pextlb "pextlb" Pair
    0x6c8 Ppacb "ppacb" Pair
    0x0a8 Pceqw "pceqw" Pair
    0x0e8 Pminw "pminw" Pair
    0x128 Padsbh "padsbh" Pair
    0x1a8 Pceqh "pceqh" Pair
    0x1e8 Pminh "pminh" Pair
    0x2a8 Pceqb "pceqb" Pair
    0x428 Padduw "padduw" Pair
    0x468 Psubuw "psubuw" Pair
    0x4a8 Pextuw "pextuw" Pair
    0x528 Padduh "padduh" Pair
    0x568 Psubuh "psubuh" Pair
    0x5a8 Pextuh "pextuh" Pair
    0x628 Paddub "paddub" Pair
    0x668 Psubub "psubub" Pair
    0x6a8 Pextub "pextub" Pair
    0x6e8 Qfsrv "qfsrv" Funnel
    0x289 Pinth "pinth" Pair
    0x389 Pcpyld "pcpyld" Pair
    0x2a9 Pinteh "pinteh" Pair
    0x3a9 Pcpyud "pcpyud" Pair
    0x004 Plzcw "plzcw" Rs
    0x068 Pabsw "pabsw" Rt
    0x168 Pabsh "pabsh" Rt
    0x689 Pexeh "pexeh" Rt
    0x6a9 Pexch "pexch" Rt
    0x6c9 Prevh "prevh" Rt
    0x6e9 Pcpyh "pcpyh" Rt
    0x788 Pext5 "pext5" Rt
    0x789 Pexew "pexew" Rt
    0x7a9 Pexcw "pexcw" Rt
    0x7c8 Ppac5 "ppac5" Rt
    0x7c9 Prot3w "prot3w" Rt
    0x089 Psllvw "psllvw" RtRs
    0x0c9 Psrlvw "psrlvw" RtRs
    0x0e9 Psravw "psravw" RtRs
    0x034 Psllh "psllh" Shift
    0x036 Psrlh "psrlh" Shift
    0x037 Psrah "psrah" Shift
    0x03c Psllw "psllw" Shift
    0x03e Psrlw "psrlw" Shift
    0x03f Psraw "psraw" Shift
}

impl R5900PackedOp {
    pub(crate) fn decode(raw: u32) -> Option<Self> {
        let w = Word(raw);
        if w.opcode() != 0x1c {
            return None;
        }
        // Immediate shifts use shamt as a count, not a subopcode.
        let code = match w.function() {
            0x34 | 0x36 | 0x37 | 0x3c | 0x3e | 0x3f => u32::from(w.function()),
            _ => raw & 0x7ff,
        };
        let op = Self::from_code(code)?;
        match op.inputs() {
            Inputs::Rs if w.rt() != 0 => None,
            Inputs::Rt | Inputs::Shift if w.rs() != 0 => None,
            _ => Some(op),
        }
    }

    pub(super) fn disassemble(self, w: Word) -> Decoded {
        let (rs, rt, rd) = (w.rs(), w.rt(), w.rd());
        let name = self.mnemonic();
        let (args, read) = match self.inputs() {
            Inputs::Pair | Inputs::Funnel => return gpr_effect(name, rd, rs, rt),
            Inputs::RtRs => return gpr_effect(name, rd, rt, rs),
            Inputs::Rs => (gpr(rs).to_owned(), rs),
            Inputs::Rt => (gpr(rt).to_owned(), rt),
            Inputs::Shift => (format!("{}, {:#x}", gpr(rt), w.sa()), rt),
        };
        effect(
            format!("{name} {}, {args}", gpr(rd)),
            register_mask(read),
            register_mask(rd),
        )
    }

    pub(crate) fn operand_bits(self) -> &'static [u16] {
        match self.inputs() {
            Inputs::Rs => &[64],
            Inputs::Rt => &[128],
            Inputs::Pair | Inputs::RtRs => &[128, 128],
            Inputs::Shift => &[128, 8],
            Inputs::Funnel => &[128, 128, 64],
        }
    }

    pub(crate) fn result_bits(self) -> u16 {
        if self == Self::Plzcw { 64 } else { 128 }
    }
}

fn lane(x: u128, bits: u32, index: u32) -> u128 {
    (x >> (index * bits)) & ((1u128 << bits) - 1)
}

fn lanes(bits: u32, f: impl Fn(u32) -> u128) -> u128 {
    let mask = (1u128 << bits) - 1;
    (0..128 / bits).fold(0, |out, i| out | ((f(i) & mask) << (i * bits)))
}

fn signed(x: u128, bits: u32) -> i64 {
    ((x as i64) << (64 - bits)) >> (64 - bits)
}

fn shuffle(x: u128, bits: u32, order: [u32; 4]) -> u128 {
    lanes(bits, |i| lane(x, bits, (i & !3) + order[(i % 4) as usize]))
}

fn interleave(a: u128, b: u128, bits: u32, upper: bool) -> u128 {
    let start = if upper { 64 / bits } else { 0 };
    lanes(bits, |i| {
        lane(if i % 2 == 0 { b } else { a }, bits, start + i / 2)
    })
}

fn pack_even(a: u128, b: u128, bits: u32) -> u128 {
    let half = 64 / bits;
    lanes(bits, |i| {
        lane(if i < half { b } else { a }, bits, (i % half) * 2)
    })
}

impl R5900PackedOp {
    /// All operands are pre-instruction values in assembly order. Immediate
    /// shifts keep all five encoded bits. A halfword uses the low four.
    pub(crate) fn evaluate(self, args: &[u128]) -> Option<u128> {
        use R5900PackedOp::*;
        if args.len() != self.operand_bits().len() {
            return None;
        }
        let a = args[0];
        let b = args.get(1).copied().unwrap_or_default();
        let arithmetic = |bits: u32| {
            let top = (1i64 << (bits - 1)) - 1;
            let bottom = -top - 1;
            let max = (1u128 << bits) - 1;
            lanes(bits, |i| {
                let x = lane(a, bits, i);
                let y = lane(b, bits, i);
                let sx = signed(x, bits);
                let sy = signed(y, bits);
                match self {
                    Paddb | Paddh | Paddw => x + y,
                    Psubb | Psubh | Psubw => x.wrapping_sub(y),
                    Padsbh if i < 4 => x.wrapping_sub(y),
                    Padsbh => x + y,
                    Paddub | Padduh | Padduw => (x + y).min(max),
                    Psubub | Psubuh | Psubuw => x.saturating_sub(y),
                    Paddsb | Paddsh | Paddsw => (sx + sy).clamp(bottom, top) as u128,
                    Psubsb | Psubsh | Psubsw => (sx - sy).clamp(bottom, top) as u128,
                    Pminh | Pminw => sx.min(sy) as u128,
                    Pmaxh | Pmaxw => sx.max(sy) as u128,
                    Pabsh | Pabsw => sx.abs().min(top) as u128,
                    Pceqb | Pceqh | Pceqw => {
                        if x == y {
                            max
                        } else {
                            0
                        }
                    }
                    Pcgtb | Pcgth | Pcgtw => {
                        if sx > sy {
                            max
                        } else {
                            0
                        }
                    }
                    _ => unreachable!("non-arithmetic operation"),
                }
            })
        };
        let shifted = |bits: u32| {
            let count = b as u32 & (bits - 1);
            lanes(bits, |i| {
                let x = lane(a, bits, i);
                match self {
                    Psllh | Psllw => x << count,
                    Psrlh | Psrlw => x >> count,
                    _ => (signed(x, bits) >> count) as u128,
                }
            })
        };
        Some(match self {
            Paddb | Psubb | Paddub | Psubub | Paddsb | Psubsb | Pceqb | Pcgtb => arithmetic(8),
            Paddh | Psubh | Padduh | Psubuh | Paddsh | Psubsh | Pceqh | Pcgth | Pmaxh | Pminh
            | Pabsh | Padsbh => arithmetic(16),
            Paddw | Psubw | Padduw | Psubuw | Paddsw | Psubsw | Pceqw | Pcgtw | Pmaxw | Pminw
            | Pabsw => arithmetic(32),
            Pextlb | Pextub => interleave(a, b, 8, self == Pextub),
            Pextlh | Pextuh => interleave(a, b, 16, self == Pextuh),
            Pextlw | Pextuw => interleave(a, b, 32, self == Pextuw),
            Ppacb => pack_even(a, b, 8),
            Ppach => pack_even(a, b, 16),
            Ppacw => pack_even(a, b, 32),
            Pcpyld => a << 64 | (b as u64) as u128,
            // PCPYUD swaps the order of rs and rt relative to PCPYLD.
            Pcpyud => b & (u128::MAX << 64) | a >> 64,
            Pcpyh => lanes(16, |i| lane(a, 16, i & 4)),
            Pinteh => lanes(16, |i| lane(if i % 2 == 0 { b } else { a }, 16, i & !1)),
            Pinth => lanes(16, |i| {
                if i % 2 == 0 {
                    lane(b, 16, i / 2)
                } else {
                    lane(a, 16, i / 2 + 4)
                }
            }),
            Pexeh => shuffle(a, 16, [2, 1, 0, 3]),
            Pexew => shuffle(a, 32, [2, 1, 0, 3]),
            Pexch => shuffle(a, 16, [0, 2, 1, 3]),
            Pexcw => shuffle(a, 32, [0, 2, 1, 3]),
            Prevh => shuffle(a, 16, [3, 2, 1, 0]),
            Prot3w => shuffle(a, 32, [1, 2, 0, 3]),
            Pext5 => lanes(32, |i| {
                let v = lane(a, 32, i);
                ((v & 0x1f) << 3) | ((v & 0x3e0) << 6) | ((v & 0x7c00) << 9) | ((v & 0x8000) << 16)
            }),
            Ppac5 => lanes(32, |i| {
                let v = lane(a, 32, i);
                ((v >> 3) & 0x1f) | ((v >> 6) & 0x3e0) | ((v >> 9) & 0x7c00) | ((v >> 16) & 0x8000)
            }),
            Plzcw => {
                let count = |x: u32| u128::from(x.leading_zeros().max(x.leading_ones()) - 1);
                count(a as u32) | (count((a >> 32) as u32) << 32)
            }
            Psllh | Psrlh | Psrah => shifted(16),
            Psllw | Psrlw | Psraw => shifted(32),
            Psllvw | Psrlvw | Psravw => lanes(64, |i| {
                // Each path consumes only the even word. All three
                // forms sign extend the resulting word to 64 bits.
                let x = lane(a, 64, i) as u32;
                let n = lane(b, 64, i) as u32 & 31;
                let word = match self {
                    Psllvw => x << n,
                    Psrlvw => x >> n,
                    _ => ((x as i32) >> n) as u32,
                };
                word as i32 as i64 as u128
            }),
            Qfsrv => match args[2] {
                0 => b,
                n @ 1..=127 if n % 8 == 0 => (a << (128 - n)) | (b >> n),
                _ => return None,
            },
        })
    }
}
