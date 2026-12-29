//! Integer arithmetic for vectorized loops. Extend before computing, truncate
//! at the destination. Even a 32x32 product plus a 64-bit accumulator fits i128.
use super::{get, mask, put, sign_extend};
use serde::{Deserialize, Serialize};

#[path = "aarch64_lane_shifts.rs"]
mod shifts;
pub use shifts::LaneShift;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LaneOp {
    Min,
    Max,
    MinPairs,
    MaxPairs,
    HalvingAdd,
    RoundingHalvingAdd,
    HalvingSubtract,
    AbsoluteDifference,
    AccumulateAbsoluteDifference,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WidenOp {
    Add,
    Subtract,
    AddWide,
    SubtractWide,
    AbsoluteDifference,
    AccumulateAbsoluteDifference,
    Multiply,
    MultiplyAdd,
    MultiplySubtract,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Product {
    Multiply,
    Add,
    Subtract,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SaturatingOp {
    SignedAdd,
    UnsignedAdd,
    SignedSubtract,
    UnsignedSubtract,
    DoubleHigh,
    RoundDoubleHigh,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Clamp {
    Signed,
    Unsigned,
    SignedToUnsigned,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IntegerLanes {
    Shift {
        function: LaneShift,
        status: bool,
    },
    /// Operands n, m and, for ABA, the previous destination.
    Same {
        function: LaneOp,
        signed: bool,
        bits: u8,
        lane: u8,
    },
    /// By element, the right operand supplies one factor for every
    /// product. With no index the two inputs have matching lanes.
    Product {
        function: Product,
        bits: u8,
        lane: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        index: Option<u8>,
    },
    /// The data and status nodes read the same unmodified operands. The
    /// latter also reads FPSR and accumulates any saturation into QC.
    Saturating {
        function: SaturatingOp,
        bits: u8,
        lane: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        index: Option<u8>,
        status: bool,
    },
    /// Groups of four bytes accumulate into the matching 32-bit word.
    /// A selected group of the right input can be shared by all outputs.
    Dot {
        signed: bool,
        bits: u8,
        index: Option<u8>,
    },
    /// Lane is the narrow input width. Upper selects bits 127..64 of
    /// narrow inputs only. Wide inputs always use the full register.
    Widen {
        function: WidenOp,
        signed: bool,
        upper: bool,
        lane: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        index: Option<u8>,
    },
    /// Lane is the output width. The high form preserves the low half
    /// of the destination, supplied as the second operand.
    Narrow {
        conversion: Clamp,
        upper: bool,
        lane: u8,
    },
    /// Source vector and previous FPSR. Saturation sets sticky QC (bit 27).
    NarrowStatus {
        conversion: Clamp,
        lane: u8,
    },
}

impl WidenOp {
    pub(crate) fn wide_left(self) -> bool {
        matches!(self, Self::AddWide | Self::SubtractWide)
    }
    pub(crate) fn accumulating(self) -> bool {
        matches!(
            self,
            Self::AccumulateAbsoluteDifference | Self::MultiplyAdd | Self::MultiplySubtract
        )
    }
}

impl IntegerLanes {
    pub(super) fn valid(self) -> bool {
        match self {
            Self::Shift { function, status } => {
                function.valid() && (!status || function.updates_qc())
            }
            Self::Same { bits, lane, .. } => {
                matches!(bits, 64 | 128) && matches!(lane, 8 | 16 | 32)
            }
            Self::Product {
                bits, lane, index, ..
            } => {
                matches!(bits, 64 | 128)
                    && match index {
                        Some(i) => matches!(lane, 16 | 32) && i < 128 / lane,
                        None => matches!(lane, 8 | 16 | 32),
                    }
            }
            Self::Saturating {
                function,
                bits,
                lane,
                index,
                ..
            } => {
                (bits == lane || matches!(bits, 64 | 128))
                    && match function {
                        SaturatingOp::DoubleHigh | SaturatingOp::RoundDoubleHigh => {
                            matches!(lane, 16 | 32) && index.is_none_or(|i| i < 128 / lane)
                        }
                        _ => matches!(lane, 8 | 16 | 32 | 64) && index.is_none(),
                    }
            }
            Self::Dot { bits, index, .. } => {
                matches!(bits, 64 | 128) && index.is_none_or(|i| i < 4)
            }
            Self::Widen {
                function,
                lane,
                index: Some(index),
                ..
            } => {
                matches!(lane, 16 | 32)
                    && index < 128 / lane
                    && matches!(
                        function,
                        WidenOp::Multiply | WidenOp::MultiplyAdd | WidenOp::MultiplySubtract
                    )
            }
            Self::Widen {
                lane, index: None, ..
            }
            | Self::Narrow { lane, .. }
            | Self::NarrowStatus { lane, .. } => matches!(lane, 8 | 16 | 32),
        }
    }
    /// Number of packed result bits before zero-extension to Qd.
    /// Scalar lane forms and FPSR updates do not write a packed result.
    pub(crate) fn packed_width(self) -> Option<u8> {
        let (bits, lane) = match self {
            Self::Shift {
                function,
                status: false,
            } => match function {
                LaneShift::High { upper, .. } => return Some(if upper { 128 } else { 64 }),
                LaneShift::Narrow { bits, lane, .. }
                | LaneShift::SaturatingLeft { bits, lane, .. }
                | LaneShift::RoundRight { bits, lane, .. }
                | LaneShift::Variable { bits, lane, .. } => (bits, lane),
            },
            Self::Narrow { upper, .. } => return Some(if upper { 128 } else { 64 }),
            Self::Same { bits, lane, .. }
            | Self::Product { bits, lane, .. }
            | Self::Saturating {
                bits,
                lane,
                status: false,
                ..
            } => (bits, lane),
            Self::Dot { bits, .. } => (bits, 32),
            Self::Widen { .. } => return Some(128),
            _ => return None,
        };
        (bits > lane && matches!(bits, 64 | 128)).then_some(bits)
    }

    pub(super) fn result_bits(self) -> u16 {
        if matches!(
            self,
            Self::NarrowStatus { .. }
                | Self::Saturating { status: true, .. }
                | Self::Shift { status: true, .. }
        ) {
            64
        } else {
            128
        }
    }
    pub(super) fn operand_bits(self) -> Vec<u16> {
        match self {
            Self::Shift { function, status } => function
                .inputs(status)
                .into_iter()
                .filter(|&bits| bits != 0)
                .map(u16::from)
                .chain(status.then_some(64))
                .collect(),
            Self::Same { function, bits, .. } => vec![
                u16::from(bits);
                if function == LaneOp::AccumulateAbsoluteDifference {
                    3
                } else {
                    2
                }
            ],
            Self::Widen {
                function,
                upper,
                lane,
                index,
                ..
            } => {
                let input = if upper { 128 } else { 64 };
                let mut widths = vec![
                    if function.wide_left() { 128 } else { input },
                    index.map_or(input, |i| indexed_bits(i, lane)),
                ];
                if function.accumulating() {
                    widths.push(128);
                }
                widths
            }
            Self::Product {
                function,
                bits,
                lane,
                index,
            } => {
                let mut args = vec![
                    bits.into(),
                    index.map_or(bits.into(), |i| indexed_bits(i, lane)),
                ];
                if function != Product::Multiply {
                    args.push(bits.into());
                }
                args
            }
            Self::Dot { bits, index, .. } => vec![
                bits.into(),
                index.map_or(bits.into(), |i| indexed_bits(i, 32)),
                bits.into(),
            ],
            Self::Saturating {
                bits,
                lane,
                index,
                status,
                ..
            } => {
                let mut args = vec![
                    bits.into(),
                    index.map_or(bits.into(), |i| indexed_bits(i, lane)),
                ];
                if status {
                    args.push(64);
                }
                args
            }
            Self::Narrow { upper: false, .. } => vec![128],
            Self::Narrow { upper: true, .. } | Self::NarrowStatus { .. } => vec![128, 64],
        }
    }
    pub(super) fn name(self) -> String {
        let kind = |signed| if signed { "s" } else { "u" };
        let selected = |index: Option<u8>| index.map_or(String::new(), |i| format!("_lane{i}"));
        let suffix = |upper| if upper { "2" } else { "" };
        let arrangement = |bits: u8, lane: u8| {
            format!(
                "{}{}",
                bits / lane.max(1),
                match lane {
                    8 => 'b',
                    16 => 'h',
                    32 => 's',
                    _ => 'd',
                }
            )
        };
        match self {
            Self::Same {
                function,
                signed,
                bits,
                lane,
            } => {
                let op = match function {
                    LaneOp::Min => "min",
                    LaneOp::Max => "max",
                    LaneOp::MinPairs => "minp",
                    LaneOp::MaxPairs => "maxp",
                    LaneOp::HalvingAdd => "hadd",
                    LaneOp::RoundingHalvingAdd => "rhadd",
                    LaneOp::HalvingSubtract => "hsub",
                    LaneOp::AbsoluteDifference => "abd",
                    LaneOp::AccumulateAbsoluteDifference => "aba",
                };
                format!("{}{op}_{}", kind(signed), arrangement(bits, lane))
            }
            Self::Widen {
                function,
                signed,
                upper,
                lane,
                index,
            } => {
                let op = match function {
                    WidenOp::Add => "addl",
                    WidenOp::Subtract => "subl",
                    WidenOp::AddWide => "addw",
                    WidenOp::SubtractWide => "subw",
                    WidenOp::AbsoluteDifference => "abdl",
                    WidenOp::AccumulateAbsoluteDifference => "abal",
                    WidenOp::Multiply => "mull",
                    WidenOp::MultiplyAdd => "mlal",
                    WidenOp::MultiplySubtract => "mlsl",
                };
                format!(
                    "{}{op}{}_{}{}",
                    kind(signed),
                    suffix(upper),
                    arrangement(128, lane.saturating_mul(2)),
                    selected(index)
                )
            }
            Self::Product {
                function,
                bits,
                lane,
                index,
            } => {
                let op = match function {
                    Product::Multiply => "mul",
                    Product::Add => "mla",
                    Product::Subtract => "mls",
                };
                format!("{op}_{}{}", arrangement(bits, lane), selected(index))
            }
            Self::Saturating {
                function,
                bits,
                lane,
                index,
                status,
            } => {
                let op = match function {
                    SaturatingOp::SignedAdd => "sqadd",
                    SaturatingOp::UnsignedAdd => "uqadd",
                    SaturatingOp::SignedSubtract => "sqsub",
                    SaturatingOp::UnsignedSubtract => "uqsub",
                    SaturatingOp::DoubleHigh => "sqdmulh",
                    SaturatingOp::RoundDoubleHigh => "sqrdmulh",
                };
                let flag = if status { "_qc" } else { "" };
                format!("{op}{flag}_{}{}", arrangement(bits, lane), selected(index))
            }
            Self::Dot {
                signed,
                bits,
                index,
            } => format!(
                "{}dot_{}{}",
                kind(signed),
                arrangement(bits, 32),
                selected(index)
            ),
            Self::Narrow {
                conversion,
                upper,
                lane,
            } => format!(
                "{}{}_{}",
                conversion.name(),
                suffix(upper),
                arrangement(if upper { 128 } else { 64 }, lane)
            ),
            Self::Shift { function, status } => function.name(status),
            Self::NarrowStatus { conversion, lane } => {
                format!("{}_qc_{}", conversion.name(), arrangement(64, lane))
            }
        }
    }

    pub(super) fn evaluate(self, args: &[u128]) -> u128 {
        let left = args[0];
        match self {
            Self::Shift { function, status } => function.evaluate(status, args),
            Self::Same {
                function,
                signed,
                bits,
                lane,
            } => {
                let lane = u32::from(lane);
                let count = u32::from(bits) / lane;
                let right = args[1];
                let mut result = 0;
                for i in 0..count {
                    let (a, b) = if matches!(function, LaneOp::MinPairs | LaneOp::MaxPairs) {
                        let input = if i < count / 2 { left } else { right };
                        let j = (i * 2) % count;
                        (
                            element(input, j, lane, signed),
                            element(input, j + 1, lane, signed),
                        )
                    } else {
                        (
                            element(left, i, lane, signed),
                            element(right, i, lane, signed),
                        )
                    };
                    let value = match function {
                        LaneOp::Min | LaneOp::MinPairs => a.min(b),
                        LaneOp::Max | LaneOp::MaxPairs => a.max(b),
                        LaneOp::HalvingAdd => (a + b) >> 1,
                        LaneOp::RoundingHalvingAdd => (a + b + 1) >> 1,
                        LaneOp::HalvingSubtract => (a - b) >> 1,
                        LaneOp::AbsoluteDifference => (a - b).abs(),
                        LaneOp::AccumulateAbsoluteDifference => {
                            get(args[2], i, lane) as i128 + (a - b).abs()
                        }
                    };
                    result |= put(value as u128, i, lane);
                }
                result
            }
            Self::Widen {
                function,
                signed,
                upper,
                lane,
                index,
            } => {
                let lane = u32::from(lane);
                let wide = lane * 2;
                let base = if upper { 64 / lane } else { 0 };
                let mut result = 0;
                for i in 0..64 / lane {
                    let a = if function.wide_left() {
                        element(left, i, wide, signed)
                    } else {
                        element(left, i + base, lane, signed)
                    };
                    let b = element(args[1], index.map_or(i + base, u32::from), lane, signed);
                    let old = || get(args[2], i, wide) as i128;
                    let value = match function {
                        WidenOp::Add | WidenOp::AddWide => a + b,
                        WidenOp::Subtract | WidenOp::SubtractWide => a - b,
                        WidenOp::AbsoluteDifference => (a - b).abs(),
                        WidenOp::AccumulateAbsoluteDifference => old() + (a - b).abs(),
                        WidenOp::Multiply => a * b,
                        WidenOp::MultiplyAdd => old() + a * b,
                        WidenOp::MultiplySubtract => old() - a * b,
                    };
                    result |= put(value as u128, i, wide);
                }
                result
            }
            Self::Product {
                function,
                bits,
                lane,
                index,
            } => {
                let lane = u32::from(lane);
                let mut result = 0;
                for i in 0..u32::from(bits) / lane {
                    let factor = get(args[1], index.map_or(i, u32::from), lane);
                    let product = get(left, i, lane) * factor;
                    let old = || get(args[2], i, lane);
                    let value = match function {
                        Product::Multiply => product,
                        Product::Add => old() + product,
                        Product::Subtract => old().wrapping_sub(product),
                    };
                    result |= put(value, i, lane);
                }
                result
            }
            Self::Dot {
                signed,
                bits,
                index,
            } => {
                let mut result = 0;
                for i in 0..u32::from(bits) / 32 {
                    let group = index.map_or(i, u32::from);
                    let mut value = get(args[2], i, 32) as i128;
                    for j in 0..4 {
                        value += element(left, 4 * i + j, 8, signed)
                            * element(args[1], 4 * group + j, 8, signed);
                    }
                    result |= put(value as u128, i, 32);
                }
                result
            }
            Self::Narrow {
                conversion,
                upper,
                lane,
            } => {
                let data = conversion.narrow(left, u32::from(lane)).0;
                if upper {
                    (args[1] & mask(64)) | (data << 64)
                } else {
                    data
                }
            }
            Self::Saturating {
                function,
                bits,
                lane,
                index,
                status,
            } => {
                let lane = u32::from(lane);
                let signed = !matches!(
                    function,
                    SaturatingOp::UnsignedAdd | SaturatingOp::UnsignedSubtract
                );
                let (lo, hi) = saturation_bounds(lane, signed);
                let mut data = 0;
                let mut saturated = false;
                for i in 0..u32::from(bits) / lane {
                    let a = element(left, i, lane, signed);
                    let b = element(args[1], index.map_or(i, u32::from), lane, signed);
                    let exact = match function {
                        SaturatingOp::SignedAdd | SaturatingOp::UnsignedAdd => a + b,
                        SaturatingOp::SignedSubtract | SaturatingOp::UnsignedSubtract => a - b,
                        SaturatingOp::DoubleHigh => (2 * a * b) >> lane,
                        SaturatingOp::RoundDoubleHigh => {
                            (2 * a * b + (1i128 << (lane - 1))) >> lane
                        }
                    };
                    let value = exact.clamp(lo, hi);
                    saturated |= value != exact;
                    data |= put(value as u128, i, lane);
                }
                if status {
                    (args[2] & mask(64)) | (u128::from(saturated) << 27)
                } else {
                    data
                }
            }
            Self::NarrowStatus { conversion, lane } => {
                let saturated = conversion.narrow(left, u32::from(lane)).1;
                (args[1] & mask(64)) | (u128::from(saturated) << 27)
            }
        }
    }
}

// The high index bit selects a 128-bit read independently of Q.
fn indexed_bits(index: u8, lane: u8) -> u16 {
    if u16::from(index) * u16::from(lane) >= 64 {
        128
    } else {
        64
    }
}

fn element(value: u128, index: u32, lane: u32, signed: bool) -> i128 {
    let bits = get(value, index, lane);
    if signed {
        sign_extend(bits, lane)
    } else {
        bits as i128
    }
}
fn saturation_bounds(lane: u32, signed: bool) -> (i128, i128) {
    if signed {
        let sign = 1i128 << (lane - 1);
        (-sign, sign - 1)
    } else {
        (0, mask(lane) as i128)
    }
}

impl Clamp {
    fn name(self) -> &'static str {
        match self {
            Self::Signed => "sqxtn",
            Self::Unsigned => "uqxtn",
            Self::SignedToUnsigned => "sqxtun",
        }
    }
    fn narrow(self, value: u128, lane: u32) -> (u128, bool) {
        let (lo, hi) = saturation_bounds(lane, self == Self::Signed);
        let mut data = 0;
        let mut saturated = false;
        for i in 0..64 / lane {
            let original = element(value, i, lane * 2, self != Self::Unsigned);
            let narrowed = original.clamp(lo, hi);
            data |= put(narrowed as u128, i, lane);
            saturated |= narrowed != original;
        }
        (data, saturated)
    }
}
