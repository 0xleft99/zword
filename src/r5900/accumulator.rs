//! The packed multiply/divide paths share their state with the scalar
//! HI/LO and HI1/LO1 instructions. Model each 64-bit bank independently.
//! See the EE Core Instruction Set Manual, pp. 192–197 and 209–251.

use super::{Decoded, Word, effect, gpr, gpr_effect};
use crate::ir::{Location, Value};
use crate::mips::register_mask;
use crate::ssa::Variable;
use std::collections::BTreeSet;

/// In each bank LO comes first. A read can require only a subset.
pub(crate) const ROOTS: [&str; 4] = ["r5900_lo", "r5900_hi", "r5900_lo1", "r5900_hi1"];
const ALL: &[usize] = &[0, 1, 2, 3];
const HIGH: &[usize] = &[1, 3];
const LOW: &[usize] = &[0, 2];

#[derive(Clone, Copy)]
pub(crate) enum Form {
    From,
    To,
    Product,
    Divide,
}

ee_ops! { R5900AccumulatorOp, form, Form;
    0x209 Pmfhi "pmfhi" From
    0x249 Pmflo "pmflo" From
    0x030 PmfhlLw "pmfhl.lw" From
    0x070 PmfhlUw "pmfhl.uw" From
    0x0b0 PmfhlSlw "pmfhl.slw" From
    0x0f0 PmfhlLh "pmfhl.lh" From
    0x130 PmfhlSh "pmfhl.sh" From
    0x229 Pmthi "pmthi" To
    0x269 Pmtlo "pmtlo" To
    0x031 PmthlLw "pmthl.lw" To
    0x009 Pmaddw "pmaddw" Product
    0x109 Pmsubw "pmsubw" Product
    0x309 Pmultw "pmultw" Product
    0x029 Pmadduw "pmadduw" Product
    0x329 Pmultuw "pmultuw" Product
    0x409 Pmaddh "pmaddh" Product
    0x449 Phmadh "phmadh" Product
    0x509 Pmsubh "pmsubh" Product
    0x549 Phmsbh "phmsbh" Product
    0x709 Pmulth "pmulth" Product
    0x349 Pdivw "pdivw" Divide
    0x369 Pdivuw "pdivuw" Divide
    0x749 Pdivbw "pdivbw" Divide
}

use R5900AccumulatorOp::*;

impl R5900AccumulatorOp {
    pub(crate) fn decode(raw: u32) -> Option<Self> {
        let w = Word(raw);
        if w.opcode() != 0x1c {
            return None;
        }
        let op = Self::from_code(raw & 0x7ff)?;
        match op.form() {
            Form::From if w.rs() != 0 || w.rt() != 0 => None,
            Form::To if w.rd() != 0 || w.rt() != 0 => None,
            Form::Divide if w.rd() != 0 => None,
            _ => Some(op),
        }
    }

    pub(super) fn disassemble(self, w: Word) -> Decoded {
        let name = self.mnemonic();
        let (rs, rt, rd) = (w.rs(), w.rt(), w.rd());
        let (args, reads, writes) = match self.form() {
            Form::Product => return gpr_effect(name, rd, rs, rt),
            Form::From => (gpr(rd).to_owned(), 0, register_mask(rd)),
            Form::To => (gpr(rs).to_owned(), register_mask(rs), 0),
            Form::Divide => (
                format!("{}, {}", gpr(rs), gpr(rt)),
                register_mask(rs) | register_mask(rt),
                0,
            ),
        };
        effect(format!("{name} {args}"), reads, writes)
    }

    pub(crate) fn restricted(self) -> bool {
        matches!(
            self,
            Pmultw
                | Pmultuw
                | Pmaddw
                | Pmadduw
                | Pmsubw
                | Phmadh
                | Phmsbh
                | Pdivw
                | Pdivuw
                | Pdivbw
        )
    }

    pub(crate) fn reads(self) -> &'static [usize] {
        match self {
            Pmflo => LOW,
            Pmfhi => HIGH,
            PmfhlLw | PmfhlUw | PmfhlSlw | PmfhlLh | PmfhlSh | PmthlLw | Pmaddw | Pmsubw
            | Pmadduw | Pmaddh | Pmsubh => ALL,
            _ => &[],
        }
    }

    pub(crate) fn writes(self) -> &'static [usize] {
        match self {
            Pmtlo => LOW,
            Pmthi => HIGH,
            _ if matches!(self.form(), Form::From) => &[],
            _ => ALL,
        }
    }

    pub(crate) fn access(
        self,
        operands: &[Value],
        rd: Option<u8>,
        reads: &mut BTreeSet<Variable>,
    ) -> Option<Vec<Variable>> {
        let count = match self.form() {
            Form::From if rd.is_some() => 0,
            Form::To if rd.is_none() => 1,
            Form::Divide if rd.is_none() => 2,
            Form::Product => 2,
            _ => return None,
        };
        if operands.len() != count || rd.is_some_and(|r| !(1..32).contains(&r)) {
            return None;
        }
        let register = |name: &str| Variable::Register {
            root: name.to_owned(),
        };
        for v in operands {
            match v {
                Value::Constant {
                    value: 0,
                    bits: 128,
                } => {}
                Value::Read { location } => {
                    let Location::Register { slice } = location.as_ref() else {
                        return None;
                    };
                    if slice.bits != 128
                        || slice.low_bit != 0
                        || !matches!(
                            crate::ir::r5900_register_index(&slice.root, "r5900_r"),
                            Some(1..=31)
                        )
                    {
                        return None;
                    }
                    reads.insert(register(&slice.root));
                }
                _ => return None,
            }
        }
        reads.extend(self.reads().iter().map(|&i| register(ROOTS[i])));
        let mut writes: Vec<_> = rd
            .into_iter()
            .map(|r| register(&format!("r5900_r{r}")))
            .collect();
        writes.extend(self.writes().iter().map(|&i| register(ROOTS[i])));
        Some(writes)
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct ResultWords {
    pub(crate) rd: Option<u128>,
    pub(crate) acc: [Option<u64>; 4],
}

fn join(low: u64, high: u64) -> u128 {
    u128::from(low) | (u128::from(high) << 64)
}
fn words(low: u32, high: u32) -> u64 {
    u64::from(low) | (u64::from(high) << 32)
}
fn sx(w: u32) -> u64 {
    w as i32 as i64 as u64
}
fn pair(x: u128) -> [u64; 2] {
    [x as u64, (x >> 64) as u64]
}

impl R5900AccumulatorOp {
    fn read_pair(self, lo: Option<u64>, hi: Option<u64>) -> Option<u64> {
        if self == Pmfhi {
            return hi;
        }
        if self == Pmflo {
            return lo;
        }
        let (lo, hi) = (lo?, hi?);
        let x = words(lo as u32, hi as u32);
        Some(match self {
            PmfhlLw => x,
            PmfhlUw => words((lo >> 32) as u32, (hi >> 32) as u32),
            PmfhlSlw => (x as i64).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as u64,
            PmfhlLh | PmfhlSh => {
                let half = |value: u64| {
                    let x = value as i32;
                    let n = if self == PmfhlSh {
                        x.clamp(i32::from(i16::MIN), i32::from(i16::MAX))
                    } else {
                        x
                    };
                    u64::from(n as u16)
                };
                half(lo) | (half(lo >> 32) << 16) | (half(hi) << 32) | (half(hi >> 32) << 48)
            }
            _ => return None,
        })
    }

    fn divide_pair(self, x: u64, y: u64) -> Option<[Option<u64>; 2]> {
        if self == Pdivbw {
            let d = i32::from(y as i16);
            let (low, high) = (x as i32, (x >> 32) as i32);
            let q = words(low.checked_div(d)? as u32, high.checked_div(d)? as u32);
            let (r0, r1) = (low % d, high % d);
            // The prose on p.192 says zero extension, but the bit
            // diagram replicates the sign. Keep only agreed results.
            let r = (r0 >= 0 && r1 >= 0).then(|| words(r0 as u32, r1 as u32));
            return Some([Some(q), r]);
        }
        if x != sx(x as u32) || y != sx(y as u32) {
            return None;
        }
        let (q, r) = if self == Pdivuw {
            let (x, y) = (x as u32, y as u32);
            (sx(x.checked_div(y)?), sx(x % y))
        } else {
            let (x, y) = (x as i32, y as i32);
            (x.checked_div(y)? as i64 as u64, (x % y) as i64 as u64)
        };
        Some([Some(q), Some(r)])
    }

    fn word_product(self, a: u64, b: u64, [lo, hi]: [Option<u64>; 2]) -> Option<u64> {
        // The inputs must be words even for unsigned multiply.
        if a != sx(a as u32) || b != sx(b as u32) {
            return None;
        }
        let product = if matches!(self, Pmultuw | Pmadduw) {
            u64::from(a as u32) * u64::from(b as u32)
        } else {
            a.wrapping_mul(b)
        };
        if matches!(self, Pmultw | Pmultuw) {
            return Some(product);
        }
        let acc = words(lo? as u32, hi? as u32);
        Some(if self == Pmsubw {
            acc.wrapping_sub(product)
        } else {
            acc.wrapping_add(product)
        })
    }

    /// Four signed 16x16 products per path. Rd receives the even
    /// result words or horizontal pair sums.
    fn half_products(
        self,
        a: u64,
        b: u64,
        prior: [Option<u64>; 2],
        target: &mut [Option<u64>],
    ) -> Option<u64> {
        let product = |i: usize| {
            let s = i * 16;
            (i32::from((a >> s) as i16) * i32::from((b >> s) as i16)) as u32
        };
        let mut selected = [None; 2];
        for j in 0..2 {
            let (even, odd) = (product(2 * j), product(2 * j + 1));
            if matches!(self, Phmadh | Phmsbh) {
                selected[j] = Some(if self == Phmadh {
                    odd.wrapping_add(even)
                } else {
                    odd.wrapping_sub(even)
                });
                // The upper accumulator word is undefined.
                // A 64-bit read cannot use this partial value.
                continue;
            }
            let p = match self {
                Pmulth => Some(words(even, odd)),
                _ => prior[j].map(|v| {
                    let apply = |x: u32, y| {
                        if self == Pmsubh {
                            x.wrapping_sub(y)
                        } else {
                            x.wrapping_add(y)
                        }
                    };
                    words(apply(v as u32, even), apply((v >> 32) as u32, odd))
                }),
            };
            target[j] = p;
            selected[j] = p.map(|x| x as u32);
        }
        Some(words(selected[0]?, selected[1]?))
    }

    /// Compute the two independent paths. A missing input or a result
    /// outside the documented domain is undetermined, never a zero.
    pub(crate) fn calculate(self, src: [Option<u128>; 2], prior: [Option<u64>; 4]) -> ResultWords {
        let mut out = ResultWords::default();
        let mut rd = [None; 2];
        for (path, dest) in rd.iter_mut().enumerate() {
            let pos = 2 * path;
            let (lo, hi) = (prior[pos], prior[pos + 1]);
            let a = src[0].map(|x| pair(x)[path]);
            let b = src[1].map(|x| pair(x)[if self == Pdivbw { 0 } else { path }]);
            let target = &mut out.acc[pos..pos + 2];
            match self.form() {
                Form::From => *dest = self.read_pair(lo, hi),
                Form::To => match self {
                    Pmtlo => target[0] = a,
                    Pmthi => target[1] = a,
                    PmthlLw => {
                        target[0] = lo.zip(a).map(|(l, x)| words(x as u32, (l >> 32) as u32));
                        target[1] = hi
                            .zip(a)
                            .map(|(h, x)| words((x >> 32) as u32, (h >> 32) as u32));
                    }
                    _ => unreachable!(),
                },
                Form::Divide => {
                    if let Some(results) = a.zip(b).and_then(|(x, y)| self.divide_pair(x, y)) {
                        target.copy_from_slice(&results);
                    }
                }
                Form::Product => {
                    let Some((a, b)) = a.zip(b) else {
                        continue;
                    };
                    if matches!(self, Pmultw | Pmultuw | Pmaddw | Pmadduw | Pmsubw) {
                        *dest = self.word_product(a, b, [lo, hi]);
                        target[0] = dest.map(|v| sx(v as u32));
                        target[1] = dest.map(|v| sx((v >> 32) as u32));
                    } else {
                        *dest = self.half_products(a, b, [lo, hi], target);
                    }
                }
            }
        }
        out.rd = rd[0].zip(rd[1]).map(|(l, h)| join(l, h));
        out
    }
}
