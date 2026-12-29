//! Integer AdvSIMD shifts. A signed low byte selects the direction of
//! a variable shift. Round at full precision before narrowing or saturating.
use super::{Clamp, element, get, put, saturation_bounds};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "form", rename_all = "snake_case")]
pub enum LaneShift {
    /// 'bits' is the destination width, 'lane' the destination element size.
    /// For the high form, preserve Dd and insert into the upper 64 bits.
    Narrow {
        bits: u8,
        lane: u8,
        amount: u8,
        round: bool,
        conversion: Option<Clamp>,
    },
    High {
        upper: bool,
        lane: u8,
        round: bool,
        subtract: bool,
    },
    RoundRight {
        bits: u8,
        lane: u8,
        signed: bool,
        amount: u8,
        accumulate: bool,
    },
    SaturatingLeft {
        bits: u8,
        lane: u8,
        amount: u8,
        conversion: Clamp,
    },
    Variable {
        bits: u8,
        lane: u8,
        signed: bool,
        round: bool,
        saturate: bool,
    },
}

impl LaneShift {
    pub(crate) fn decode(word: u32) -> Option<Self> {
        let scalar = word & (1 << 28) != 0;
        let q = word & (1 << 30) != 0;
        if scalar && !q {
            return None;
        }
        let u = word & (1 << 29) != 0;
        let size = 8u8 << (word >> 22 & 3);
        let width = |lane| {
            if scalar {
                lane
            } else if q {
                128
            } else {
                64
            }
        };
        let opcode = word >> 11 & 31;
        let op = if word & 0x8f80_0400 == 0x0f00_0400 {
            let imm = (word >> 16 & 127) as u8;
            if imm < 8 {
                return None;
            }
            let lane = 1u8 << imm.ilog2();
            let bits = width(lane);
            let right = lane * 2 - imm;
            match opcode {
                16..=19 if lane < 64 => {
                    let conversion = match (opcode, u) {
                        (16, false) => return None, // SHRN belongs to the earlier layer.
                        (17, false) if !scalar => None,
                        (17, false) => return None,
                        (16 | 17, true) => Some(Clamp::SignedToUnsigned),
                        (_, false) => Some(Clamp::Signed),
                        (_, true) => Some(Clamp::Unsigned),
                    };
                    Self::Narrow {
                        bits,
                        lane,
                        amount: right,
                        round: opcode & 1 != 0,
                        conversion,
                    }
                }
                _ if !scalar && !q && lane == 64 => return None,
                4 | 6 if !scalar || lane == 64 => Self::RoundRight {
                    bits,
                    lane,
                    signed: !u,
                    amount: right,
                    accumulate: opcode == 6,
                },
                12 | 14 if u || opcode == 14 => Self::SaturatingLeft {
                    bits,
                    lane,
                    amount: imm - lane,
                    conversion: if !u {
                        Clamp::Signed
                    } else if opcode == 12 {
                        Clamp::SignedToUnsigned
                    } else {
                        Clamp::Unsigned
                    },
                },
                _ => return None,
            }
        } else if word & 0x8f20_0400 == 0x0e20_0400 && (9..=11).contains(&opcode) {
            if (!scalar && !q && size == 64) || (scalar && opcode == 10 && size != 64) {
                return None;
            }
            Self::Variable {
                bits: width(size),
                lane: size,
                signed: !u,
                round: opcode & 2 != 0,
                saturate: opcode & 1 != 0,
            }
        } else if word & 0x9f20_0c00 == 0x0e20_0000 && matches!(opcode, 8 | 12) && size < 64 {
            Self::High {
                upper: q,
                lane: size,
                round: u,
                subtract: opcode == 12,
            }
        } else {
            return None;
        };
        debug_assert!(op.valid());
        Some(op)
    }

    pub(super) fn valid(self) -> bool {
        let legal = |bits: u8, lane: u8| {
            matches!(lane, 8 | 16 | 32 | 64) && (bits == lane || matches!(bits, 64 | 128))
        };
        match self {
            Self::Narrow {
                lane,
                bits,
                amount,
                round,
                conversion,
            } => {
                legal(bits, lane)
                    && lane < 64
                    && (1..=lane).contains(&amount)
                    && (conversion.is_some() || round && bits >= 64)
            }
            Self::High { lane, .. } => matches!(lane, 8 | 16 | 32),
            Self::RoundRight {
                lane, bits, amount, ..
            } => legal(bits, lane) && bits >= 64 && (1..=lane).contains(&amount),
            Self::SaturatingLeft {
                lane, bits, amount, ..
            } => legal(bits, lane) && amount < lane,
            Self::Variable {
                lane,
                bits,
                round,
                saturate,
                ..
            } => legal(bits, lane) && (saturate || round && bits >= 64),
        }
    }

    pub(crate) fn updates_qc(self) -> bool {
        matches!(
            self,
            Self::Narrow {
                conversion: Some(_),
                ..
            } | Self::SaturatingLeft { .. }
                | Self::Variable { saturate: true, .. }
        )
    }

    /// Register widths for Rn, Rm and the previous Rd respectively.
    pub(crate) fn inputs(self, status: bool) -> [u8; 3] {
        match self {
            Self::High { upper, .. } => [128, 128, if upper { 64 } else { 0 }],
            Self::Narrow { bits, .. } => [
                bits.min(64) * 2,
                0,
                if bits == 128 && !status { 64 } else { 0 },
            ],
            Self::RoundRight {
                bits, accumulate, ..
            } => [bits, 0, if accumulate { bits } else { 0 }],
            Self::SaturatingLeft { bits, .. } => [bits, 0, 0],
            Self::Variable { bits, .. } => [bits, bits, 0],
        }
    }

    pub(super) fn name(self, status: bool) -> String {
        let parts = |bits: u8, lane: u8| {
            let letter = match lane {
                8 => "b",
                16 => "h",
                32 => "s",
                _ => "d",
            };
            let count = if lane == bits {
                String::new()
            } else {
                (bits / lane.max(1)).to_string()
            };
            format!("{count}{letter}")
        };
        let high = |upper| if upper { "2" } else { "" };
        let flag = if status { "_qc" } else { "" };
        let kind = |signed| if signed { "s" } else { "u" };
        let r = |round| if round { "r" } else { "" };
        match self {
            Self::Narrow {
                bits,
                lane,
                amount,
                round,
                conversion,
            } => {
                let (prefix, suffix) = match conversion {
                    Some(Clamp::Signed) => ("sq", "n"),
                    Some(Clamp::Unsigned) => ("uq", "n"),
                    Some(Clamp::SignedToUnsigned) => ("sq", "un"),
                    None => ("", "n"),
                };
                format!(
                    "{prefix}{}shr{suffix}{}{flag}_{}_by{amount}",
                    r(round),
                    high(bits == 128),
                    parts(bits, lane)
                )
            }
            Self::High {
                upper,
                lane,
                round,
                subtract,
            } => format!(
                "{}{}hn{}_{}",
                r(round),
                if subtract { "sub" } else { "add" },
                high(upper),
                parts(if upper { 128 } else { 64 }, lane)
            ),
            Self::RoundRight {
                bits,
                lane,
                signed,
                amount,
                accumulate,
            } => format!(
                "{}{}_{app}_by{amount}",
                kind(signed),
                if accumulate { "rsra" } else { "rshr" },
                app = parts(bits, lane)
            ),
            Self::SaturatingLeft {
                bits,
                lane,
                amount,
                conversion,
            } => {
                let op = match conversion {
                    Clamp::Signed => "sqshl",
                    Clamp::Unsigned => "uqshl",
                    Clamp::SignedToUnsigned => "sqshlu",
                };
                format!("{op}{flag}_{}_by{amount}", parts(bits, lane))
            }
            Self::Variable {
                bits,
                lane,
                signed,
                round,
                saturate,
            } => format!(
                "{}{}{}shl{flag}_{}",
                kind(signed),
                if saturate { "q" } else { "" },
                r(round),
                parts(bits, lane)
            ),
        }
    }

    pub(super) fn evaluate(self, status: bool, args: &[u128]) -> u128 {
        let (bits, lane) = match self {
            Self::Narrow { bits, lane, .. } => (bits.min(64), lane),
            Self::High { lane, .. } => (64, lane),
            Self::RoundRight { bits, lane, .. }
            | Self::SaturatingLeft { bits, lane, .. }
            | Self::Variable { bits, lane, .. } => (bits, lane),
        };
        let lane = u32::from(lane);
        let mut result = 0;
        let mut saturated = false;
        for i in 0..u32::from(bits) / lane {
            let a = |width, signed| element(args[0], i, width, signed);
            let (value, limit) = match self {
                Self::High {
                    round, subtract, ..
                } => {
                    let left = a(2 * lane, false);
                    let right = element(args[1], i, 2 * lane, false);
                    let sum = if subtract { left - right } else { left + right };
                    (shift_right(sum, lane, round), None)
                }
                Self::Narrow {
                    amount,
                    round,
                    conversion,
                    ..
                } => {
                    let signed =
                        matches!(conversion, Some(Clamp::Signed | Clamp::SignedToUnsigned));
                    (
                        shift_right(a(2 * lane, signed), amount.into(), round),
                        conversion,
                    )
                }
                Self::RoundRight {
                    signed,
                    amount,
                    accumulate,
                    ..
                } => {
                    let prior = if accumulate {
                        element(args[1], i, lane, false)
                    } else {
                        0
                    };
                    (
                        prior + shift_right(a(lane, signed), amount.into(), true),
                        None,
                    )
                }
                Self::SaturatingLeft {
                    amount, conversion, ..
                } => (
                    a(lane, conversion != Clamp::Unsigned) << amount,
                    Some(conversion),
                ),
                Self::Variable {
                    signed,
                    round,
                    saturate,
                    ..
                } => {
                    let x = a(lane, signed);
                    let count = i32::from(get(args[1], i, lane) as u8 as i8);
                    let y = if count < 0 {
                        shift_right(x, count.unsigned_abs(), round)
                    } else if count as u32 >= lane {
                        // Overshifts wrap to zero. With saturation, a signed
                        // sentinel beyond either bound also fits for u64.
                        if saturate { x.signum() << lane } else { 0 }
                    } else {
                        x << count
                    };
                    (
                        y,
                        saturate.then_some(if signed {
                            Clamp::Signed
                        } else {
                            Clamp::Unsigned
                        }),
                    )
                }
            };
            let clipped = if let Some(conversion) = limit {
                let (lo, hi) = saturation_bounds(lane, conversion == Clamp::Signed);
                value.clamp(lo, hi)
            } else {
                value
            };
            saturated |= value != clipped;
            result |= put(clipped as u128, i, lane);
        }
        if status {
            return args[args.len() - 1] | (u128::from(saturated) << 27);
        }
        match self {
            Self::High { upper: true, .. } | Self::Narrow { bits: 128, .. } => {
                result << 64 | args[args.len() - 1]
            }
            _ => result,
        }
    }
}

fn shift_right(x: i128, amount: u32, round: bool) -> i128 {
    // Every input fits in at most 65 bits. Counts in a variable shift can
    // reach 128, including -128 in the signed low byte of a 64-bit lane.
    if amount > 64 {
        return if !round && x < 0 { -1 } else { 0 };
    }
    let bias = if round { 1i128 << (amount - 1) } else { 0 };
    (x + bias) >> amount
}
