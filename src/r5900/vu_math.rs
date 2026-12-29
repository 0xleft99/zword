//! VU0 macro FMAC, comparisons and conversions. Keep the arithmetic
//! symbolic. Host IEEE-754 arithmetic would lose EE-specific clamping,
//! zero handling, intermediate state and status bits. See VU User's
//! Manual 3.1 sections 3.3, 4.2 and 6.2.
use super::vu::{self, vector};
use super::{Effect, Location, RegisterSlice, Value, read, scratch};
use crate::ssa::Variable;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(super) const ACC: &str = "r5900_vacc";
pub(super) const STATUS: &str = "r5900_vstatus";
pub(super) const MAC: &str = "r5900_vmac";
pub(super) const I: &str = "r5900_vi_float";
pub(super) const Q: &str = "r5900_vq";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Math {
    Add,
    Sub,
    Mul,
    Madd,
    Msub,
    Max,
    Mini,
    Adda,
    Suba,
    Mula,
    Madda,
    Msuba,
    Opmula,
    Opmsub,
    Itof,
    Ftoi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Vector,
    X,
    Y,
    Z,
    W,
    I,
    Q,
    Scale0,
    Scale4,
    Scale12,
    Scale15,
}

impl Math {
    fn accumulator(self) -> bool {
        matches!(
            self,
            Self::Adda | Self::Suba | Self::Mula | Self::Madda | Self::Msuba | Self::Opmula
        )
    }

    fn reads_acc(self) -> bool {
        matches!(
            self,
            Self::Madd | Self::Msub | Self::Madda | Self::Msuba | Self::Opmsub
        )
    }

    fn flags(self) -> bool {
        !matches!(self, Self::Max | Self::Mini | Self::Itof | Self::Ftoi)
    }

    fn convert(self) -> bool {
        matches!(self, Self::Itof | Self::Ftoi)
    }

    fn mnemonic(self) -> &'static str {
        use Math::*;
        match self {
            Add => "vadd",
            Sub => "vsub",
            Mul => "vmul",
            Madd => "vmadd",
            Msub => "vmsub",
            Max => "vmax",
            Mini => "vmini",
            Adda => "vadda",
            Suba => "vsuba",
            Mula => "vmula",
            Madda => "vmadda",
            Msuba => "vmsuba",
            Opmula => "vopmula",
            Opmsub => "vopmsub",
            Itof => "vitof",
            Ftoi => "vftoi",
        }
    }
}

/// Inputs are kept in instruction order. ACC, when consumed, comes first.
/// The pre-instruction destination comes last for a masked write. An
/// operation writing VF00 has no data destination but can still set flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R5900VuMath {
    op: Math,
    mode: Mode,
    mask: u8,
    pub(crate) destination: Option<RegisterSlice>,
    pub(crate) operands: Vec<Value>,
}

fn root(value: &Value) -> Option<&str> {
    let Value::Read { location } = value else {
        return None;
    };
    let Location::Register { slice } = &**location else {
        return None;
    };
    (slice.low_bit == 0 && vu::bits(&slice.root) == Some(slice.bits)).then_some(&slice.root)
}

fn source(value: &Value) -> bool {
    matches!(value, Value::R5900Vector { op: vu::R5900VectorOp::Vf00, operands } if operands.is_empty())
        || root(value).is_some_and(|r| r.starts_with("r5900_vf"))
}

impl R5900VuMath {
    pub(crate) fn mnemonic(&self) -> String {
        let mode = match self.mode {
            Mode::Vector => "",
            Mode::X => "x",
            Mode::Y => "y",
            Mode::Z => "z",
            Mode::W => "w",
            Mode::I => "i",
            Mode::Q => "q",
            Mode::Scale0 => "0",
            Mode::Scale4 => "4",
            Mode::Scale12 => "12",
            Mode::Scale15 => "15",
        };
        format!(
            "{}{mode}_{}",
            self.op.mnemonic(),
            crate::r5900::vector_channels(self.mask)
        )
    }

    fn previous(&self) -> bool {
        self.mask != 15
            && self.destination.is_some()
            && !(self.op.accumulator() && self.op.reads_acc())
    }

    pub(crate) fn roles(&self) -> impl Iterator<Item = (&'static str, &Value)> {
        self.op
            .reads_acc()
            .then_some("acc")
            .into_iter()
            .chain(["src1"])
            .chain((!self.op.convert()).then_some("src2"))
            .chain(self.previous().then_some("previous"))
            .zip(&self.operands)
    }

    /// Check the full shape here too. Both SSA readers can receive a
    /// document independently of the original instruction decoder.
    fn valid(&self) -> bool {
        if !(1..=15).contains(&self.mask) {
            return false;
        }
        let scale = matches!(
            self.mode,
            Mode::Scale0 | Mode::Scale4 | Mode::Scale12 | Mode::Scale15
        );
        if self.op.convert() != scale
            || (matches!(self.op, Math::Opmula | Math::Opmsub)
                && (self.mode != Mode::Vector || self.mask != 14))
            || (matches!(self.op, Math::Max | Math::Mini) && self.mode == Mode::Q)
        {
            return false;
        }
        let dest = match &self.destination {
            Some(s)
                if s.bits == 128
                    && s.low_bit == 0
                    && (if self.op.accumulator() {
                        s.root == ACC
                    } else {
                        matches!(
                            crate::ir::r5900_register_index(&s.root, "r5900_vf"),
                            Some(1..=31)
                        )
                    }) =>
            {
                Some(s.root.as_str())
            }
            None if !self.op.accumulator() && self.op.flags() => None,
            _ => return false,
        };
        let mut args = self.operands.iter();
        if self.op.reads_acc() && args.next().and_then(root) != Some(ACC) {
            return false;
        }
        if !args.next().is_some_and(source) {
            return false;
        }
        if !scale {
            let Some(second) = args.next() else {
                return false;
            };
            let valid = match self.mode {
                Mode::I => root(second) == Some(I),
                Mode::Q => root(second) == Some(Q),
                _ => source(second),
            };
            if !valid {
                return false;
            }
        }
        if self.previous() && args.next().and_then(root) != dest {
            return false;
        }
        args.next().is_none()
    }

    pub(crate) fn access(&self, reads: &mut BTreeSet<Variable>) -> Option<Vec<Variable>> {
        if !self.valid() {
            return None;
        }
        let reg = |root: &str| Variable::Register {
            root: root.to_owned(),
        };
        reads.extend(self.operands.iter().filter_map(root).map(reg));
        let mut writes = Vec::new();
        if let Some(s) = &self.destination {
            writes.push(reg(&s.root));
        }
        if self.op.flags() {
            // Inactive MAC lanes clear. Only the status register carries
            // sticky bits and the independent division flags forward.
            reads.insert(reg(STATUS));
            writes.extend([reg(MAC), reg(STATUS)]);
        }
        Some(writes)
    }
}

fn operation(word: u32, t: u8) -> Option<(Math, Mode)> {
    use Math::*;
    let bc = [Mode::X, Mode::Y, Mode::Z, Mode::W][(word & 3) as usize];
    let scale = [Mode::Scale0, Mode::Scale4, Mode::Scale12, Mode::Scale15][(word & 3) as usize];
    let f = word & 63;
    Some(match f {
        0..=0x1b => (
            [Add, Sub, Madd, Msub, Max, Mini, Mul][(f >> 2) as usize],
            bc,
        ),
        0x1c..=0x27 if t == 0 => {
            let op = [
                Mul, Max, Mul, Mini, Add, Madd, Add, Madd, Sub, Msub, Sub, Msub,
            ][(f - 0x1c) as usize];
            (
                op,
                if matches!(f, 0x1c | 0x20 | 0x21 | 0x24 | 0x25) {
                    Mode::Q
                } else {
                    Mode::I
                },
            )
        }
        0x28..=0x2f => (
            [Add, Madd, Mul, Max, Sub, Msub, Opmsub, Mini][(f - 0x28) as usize],
            Mode::Vector,
        ),
        0x3c..=0x3f => match word & 0x7ff {
            0x03c..=0x03f => (Adda, bc),
            0x07c..=0x07f => (Suba, bc),
            0x0bc..=0x0bf => (Madda, bc),
            0x0fc..=0x0ff => (Msuba, bc),
            0x13c..=0x13f => (Itof, scale),
            0x17c..=0x17f => (Ftoi, scale),
            0x1bc..=0x1bf => (Mula, bc),
            0x1fc if t == 0 => (Mula, Mode::Q),
            0x1fe if t == 0 => (Mula, Mode::I),
            0x23c..=0x23f | 0x27c..=0x27f if t == 0 => {
                let op = [Adda, Madda, Suba, Msuba][(((word >> 5) & 2) | (word & 1)) as usize];
                (op, if word & 2 == 0 { Mode::Q } else { Mode::I })
            }
            0x2bc => (Adda, Mode::Vector),
            0x2bd => (Madda, Mode::Vector),
            0x2be => (Mula, Mode::Vector),
            0x2fc => (Suba, Mode::Vector),
            0x2fd => (Msuba, Mode::Vector),
            0x2fe => (Opmula, Mode::Vector),
            _ => return None,
        },
        _ => return None,
    })
}

pub(super) fn lift(word: u32) -> Option<Effect> {
    if word >> 25 != 0x25 {
        return None;
    }
    let mask = ((word >> 21) & 15) as u8;
    let t = ((word >> 16) & 31) as u8;
    let s = ((word >> 11) & 31) as u8;
    let d = ((word >> 6) & 31) as u8;
    let (op, mode) = operation(word, t)?;
    if mask == 0 || (matches!(op, Math::Opmula | Math::Opmsub) && mask != 14) {
        return None;
    }
    let target = if op.convert() { t } else { d };
    let destination = if op.accumulator() {
        Some(scratch(ACC, 128))
    } else if target != 0 {
        Some(vu::vf(target))
    } else if op.flags() {
        None
    } else {
        return Some(Effect::Nop);
    };
    let destination = destination.map(|reg| {
        let Location::Register { slice } = reg else {
            unreachable!()
        };
        slice
    });
    let mut math = R5900VuMath {
        op,
        mode,
        mask,
        destination,
        operands: Vec::new(),
    };
    if op.reads_acc() {
        math.operands.push(read(scratch(ACC, 128)));
    }
    math.operands.push(vector(s));
    if !op.convert() {
        math.operands.push(match mode {
            Mode::I => read(scratch(I, 32)),
            Mode::Q => read(scratch(Q, 32)),
            _ => vector(t),
        });
    }
    if math.previous() {
        math.operands.push(if op.accumulator() {
            read(scratch(ACC, 128))
        } else {
            vector(target)
        });
    }
    debug_assert!(math.valid());
    Some(Effect::R5900VuMath {
        math: Box::new(math),
    })
}
