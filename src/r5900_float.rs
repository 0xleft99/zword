//! Normal-path COP1 effects for the Emotion Engine. See the EE Core
//! Instruction Set Manual, chapter 6. MFC1/CFC1 sign extend a word into
//! the low doubleword. SQRT.S reads ft. Accumulating instructions carry
//! an internal ACC value, whose overflow state can affect later results.

use super::{
    BinaryOp, Effect, Location, MipsPredicate, RegisterSlice, Value, binary, constant, extend, put,
    read, reg, scratch, write,
};
use crate::ir::R5900FloatOp as Op;
use crate::ssa::Variable;
use std::collections::BTreeSet;

pub(crate) const STATUS: &str = "r5900_fcr31";
pub(crate) const ACC: &str = "r5900_acc";

/// EE instruction manual pp. 345–348. FCR31.C is bit 23. BC1T/F
/// sample it *before* their delay slot. BC1TL/FL enter the detached
/// slot only if the test succeeds. No COP0 or VU condition uses FCR31.
fn test(word: u32, target: u64, left: Value) -> Effect {
    let predicate = if word & (1 << 16) == 0 {
        MipsPredicate::Eq
    } else {
        MipsPredicate::Ne
    };
    Effect::MipsBranch {
        target,
        predicate: if word & (2 << 16) != 0 {
            predicate.inverse()
        } else {
            predicate
        },
        left,
        right: Box::new(constant(0, 32)),
    }
}

const LATCH: &str = "r5900_fcr31_latched";

pub(super) fn branch(word: u32, pc: u64) -> Option<Effect> {
    if word & 0xfffc_0000 != 0x4500_0000 || pc & 3 != 0 || pc > u64::from(u32::MAX - 4) {
        return None;
    }
    let flag = binary(
        BinaryOp::And,
        read(scratch(STATUS, 32)),
        constant(1 << 23, 32),
        32,
    );
    Some(if word & (2 << 16) == 0 {
        write(scratch(LATCH, 32), flag)
    } else {
        // Fall through into the slot. Branch around it on a failed test.
        test(word, u64::from((pc as u32).wrapping_add(8)), flag)
    })
}

pub(super) fn after_delay(word: u32, target: u64) -> Effect {
    test(word, target, read(scratch(LATCH, 32)))
}

fn fpr(index: u8) -> RegisterSlice {
    RegisterSlice {
        root: format!("r5900_f{index}").into(),
        low_bit: 0,
        bits: 32,
    }
}

fn accumulator() -> RegisterSlice {
    RegisterSlice {
        root: ACC.into(),
        low_bit: 0,
        bits: 64,
    }
}

impl Op {
    pub(crate) fn mnemonic(self) -> &'static str {
        use Op::*;
        match self {
            AddS => "add_s",
            SubS => "sub_s",
            MulS => "mul_s",
            DivS => "div_s",
            SqrtS => "sqrt_s",
            AbsS => "abs_s",
            NegS => "neg_s",
            RsqrtS => "rsqrt_s",
            AddaS => "adda_s",
            SubaS => "suba_s",
            MulaS => "mula_s",
            MaddS => "madd_s",
            MsubS => "msub_s",
            MaddaS => "madda_s",
            MsubaS => "msuba_s",
            CvtWS => "cvt_w_s",
            CvtSW => "cvt_s_w",
            MaxS => "max_s",
            MinS => "min_s",
            CFS => "c_f_s",
            CEqS => "c_eq_s",
            CLtS => "c_lt_s",
            CLeS => "c_le_s",
        }
    }

    fn reads_acc(self) -> bool {
        matches!(
            self,
            Self::MaddS | Self::MsubS | Self::MaddaS | Self::MsubaS
        )
    }

    fn writes_acc(self) -> bool {
        matches!(
            self,
            Self::AddaS | Self::SubaS | Self::MulaS | Self::MaddaS | Self::MsubaS
        )
    }

    fn comparison(self) -> bool {
        matches!(self, Self::CFS | Self::CEqS | Self::CLtS | Self::CLeS)
    }

    fn unary(self) -> bool {
        matches!(
            self,
            Self::AbsS | Self::SqrtS | Self::NegS | Self::CvtSW | Self::CvtWS
        )
    }

    /// Validate the operand shape even for IR supplied independently of
    /// the decoder. Both SSA builders use precisely this access list.
    pub(crate) fn access(
        self,
        inputs: &[RegisterSlice],
        dest: Option<&RegisterSlice>,
        reads: &mut BTreeSet<Variable>,
    ) -> Option<Vec<Variable>> {
        fn valid(s: &RegisterSlice) -> bool {
            s.bits == 32
                && s.low_bit == 0
                && s.root
                    .strip_prefix("r5900_f")
                    .and_then(|n| n.parse::<u8>().ok())
                    .is_some_and(|n| n < 32 && &fpr(n) == s)
        }
        let sources = if self.reads_acc() {
            let (first, rest) = inputs.split_first()?;
            if *first != accumulator() {
                return None;
            }
            rest
        } else {
            inputs
        };
        if sources.len() != (if self.unary() { 1 } else { 2 }) || !sources.iter().all(valid) {
            return None;
        }
        let register = |root: &str| Variable::Register {
            root: root.to_owned(),
        };
        let mut writes = match dest {
            None if self.comparison() => Vec::new(),
            Some(s) if self.writes_acc() && *s == accumulator() => vec![register(ACC)],
            Some(s) if !self.writes_acc() && !self.comparison() && valid(s) => {
                vec![register(&s.root)]
            }
            _ => return None,
        };
        reads.extend(inputs.iter().map(|s| register(&s.root)));
        // The operation carries the condition bit and cumulative flags
        // even when some or all of them are unchanged.
        reads.insert(register(STATUS));
        writes.push(register(STATUS));
        Some(writes)
    }
}

/// Called after the architectural decoder has checked reserved fields.
pub(super) fn lift(word: u32) -> Option<Effect> {
    let fmt = (word >> 21) & 31;
    let ft = ((word >> 16) & 31) as u8;
    let fs = ((word >> 11) & 31) as u8;
    let fd = ((word >> 6) & 31) as u8;
    let fp = |i| Location::Register { slice: fpr(i) };
    let op = match (fmt, word & 63) {
        (0, 0) => return Some(put(ft, extend(read(fp(fs)), 64, true))),
        (2, 0) if matches!(fs, 0 | 31) => {
            let control = if fs == 0 { "r5900_fcr0" } else { STATUS };
            return Some(put(ft, extend(read(scratch(control, 32)), 64, true)));
        }
        (4, 0) => return Some(write(fp(fs), reg(ft, 32))),
        (0x10, 6) => return Some(write(fp(fd), read(fp(fs)))),
        (0x14, 0x20) => Op::CvtSW,
        (0x10, code) => match code {
            0x00 => Op::AddS,
            0x01 => Op::SubS,
            0x02 => Op::MulS,
            0x03 => Op::DivS,
            0x04 => Op::SqrtS,
            0x05 => Op::AbsS,
            0x07 => Op::NegS,
            0x16 => Op::RsqrtS,
            0x18 => Op::AddaS,
            0x19 => Op::SubaS,
            0x1a => Op::MulaS,
            0x1c => Op::MaddS,
            0x1d => Op::MsubS,
            0x1e => Op::MaddaS,
            0x1f => Op::MsubaS,
            0x24 => Op::CvtWS,
            0x28 => Op::MaxS,
            0x29 => Op::MinS,
            0x30 => Op::CFS,
            0x32 => Op::CEqS,
            0x34 => Op::CLtS,
            0x36 => Op::CLeS,
            _ => return None,
        },
        _ => return None,
    };
    let operands = if op.reads_acc() {
        vec![accumulator(), fpr(fs), fpr(ft)]
    } else if op == Op::SqrtS {
        vec![fpr(ft)]
    } else if op.unary() {
        vec![fpr(fs)]
    } else {
        vec![fpr(fs), fpr(ft)]
    };
    let destination = if op.writes_acc() {
        Some(accumulator())
    } else if op.comparison() {
        None
    } else {
        Some(fpr(fd))
    };
    Some(Effect::R5900Float {
        op,
        operands,
        destination,
    })
}
