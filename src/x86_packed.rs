//! Additional legacy XMM operations for the x86-64 decompiler. Only the
//! 128-bit forms are represented here. Decoding a VEX instruction this way
//! would lose its write to the high half of the destination.

use super::{XMM_BITS, operand, write};
use crate::ir::{Effect, PackedBinaryOp, Value, read};
use iced_x86::{EncodingKind, Instruction, Mnemonic, OpKind};
use serde::{Deserialize, Serialize};

/// Two packed operands, read before writing the destination. For narrowing
/// operations the lane width is the input width. The low half of a packed
/// result comes from the first operand.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum X86PackedOp {
    GreaterSigned,
    /// Low DWORD contains the match index and the next DWORD the flags.
    StringIndex {
        control: u8,
    },
    /// CMPSS/CMPSD. Return a full low-lane mask and preserve the
    /// remaining bits of the first XMM input. AVX admits all 32
    /// predicates. Signaling changes floating-point exceptions, which
    /// this default-MXCSR value model does not expose.
    ScalarCompare {
        predicate: u8,
    },
    MinimumSigned,
    MaximumSigned,
    MinimumUnsigned,
    MaximumUnsigned,
    PackSigned,
    PackUnsigned,
    ShuffleBytes,
    /// A selector per output dword, from the low eight control bits.
    ShuffleDwords,
    /// Interleave the low or high half of two 128-bit lanes.
    Interleave {
        high: bool,
    },
    /// Concatenate the destination above the source and shift right.
    AlignRight {
        bytes: u8,
    },
    /// A set bit takes the corresponding word from the source.
    BlendWords {
        mask: u8,
    },
    /// Sum absolute byte differences in each half, as two u64 values.
    SumAbsDiff,
    MultiplyEvenUnsigned,
    MultiplyAddWords,
    /// Unsigned bytes from the destination, signed bytes from the source.
    MultiplyAddBytes,
    /// The count is the low 64 bits of the source, without a modulo.
    ShiftLeft,
    ShiftRight,
    ShiftSigned,
    SaturatingAddSigned,
    SaturatingAddUnsigned,
    SaturatingSubtractSigned,
    SaturatingSubtractUnsigned,
    /// The immediate permutes the selected four 16-bit words within
    /// each lane. The other four words come from that same input.
    ShuffleWords {
        high: bool,
    },
    /// Bit i is the top bit of lane i in the concatenation right:left.
    /// The right operand is zero for an XMM-only projection.
    SignMask,
    /// Bit 0 witnesses (left & right) != 0, bit 1 witnesses
    /// (!left & right) != 0, over the whole 128-bit piece.
    TestBits,
    /// Widen successive elements of the left operand, starting at
    /// the source element selected by the right operand.
    Widen {
        from: u16,
        signed: bool,
    },
    /// Replace exactly one lane with the low bits of the right operand.
    InsertLane {
        index: u8,
    },
    /// Select source dwords by the immediate bits of one 128-bit half.
    BlendDwords {
        mask: u8,
    },
    /// Each dword of the left operand indexes the full source vector.
    /// This part contributes a value only for indices in its own half.
    PermutePart {
        high: bool,
    },
}

impl X86PackedOp {
    pub(crate) const fn accepts(self, bits: u16, lane: u16) -> bool {
        use X86PackedOp::*;
        bits == 128
            && match self {
                GreaterSigned | Interleave { .. } => matches!(lane, 8 | 16 | 32 | 64),
                ShuffleDwords => lane == 32,
                ShuffleWords { .. } => lane == 16,
                Widen { from, .. } => {
                    matches!(from, 8 | 16 | 32) && matches!(lane, 16 | 32 | 64) && from < lane
                }
                InsertLane { index } => {
                    matches!(lane, 8 | 16 | 32 | 64) && (index as u16) < 128 / lane
                }
                BlendDwords { .. } | PermutePart { .. } => lane == 32,
                TestBits => lane == 8,
                SignMask => matches!(lane, 8 | 32 | 64),
                SaturatingAddSigned
                | SaturatingAddUnsigned
                | SaturatingSubtractSigned
                | SaturatingSubtractUnsigned => matches!(lane, 8 | 16),
                StringIndex { control } => {
                    control < 128 && lane == if control & 1 == 0 { 8 } else { 16 }
                }
                ScalarCompare { predicate } => predicate < 32 && matches!(lane, 32 | 64),
                MinimumSigned | MaximumSigned | MinimumUnsigned | MaximumUnsigned => {
                    matches!(lane, 8 | 16 | 32 | 64)
                }
                PackSigned | PackUnsigned => matches!(lane, 16 | 32),
                ShuffleBytes | AlignRight { .. } | SumAbsDiff | MultiplyAddBytes => lane == 8,
                BlendWords { .. } | MultiplyAddWords => lane == 16,
                MultiplyEvenUnsigned => lane == 32,
                ShiftLeft | ShiftRight => matches!(lane, 16 | 32 | 64),
                ShiftSigned => matches!(lane, 16 | 32),
            }
    }

    pub(crate) fn name(self, lane: u16) -> String {
        use X86PackedOp::*;
        match self {
            GreaterSigned => format!("cmpgt_i{lane}"),
            StringIndex { control } => format!("pcmpistri_0x{control:02x}"),
            ScalarCompare { predicate } => {
                let condition = [
                    "eq_oq", "lt_os", "le_os", "unord_q", "neq_uq", "nlt_us", "nle_us", "ord_q",
                    "eq_uq", "nge_us", "ngt_us", "false_oq", "neq_oq", "ge_os", "gt_os", "true_uq",
                    "eq_os", "lt_oq", "le_oq", "unord_s", "neq_us", "nlt_uq", "nle_uq", "ord_s",
                    "eq_us", "nge_uq", "ngt_uq", "false_os", "neq_os", "ge_oq", "gt_oq", "true_us",
                ]
                .get(predicate as usize)
                .copied()
                .unwrap_or("invalid");
                format!("scalar_mask_{condition}_f{lane}")
            }
            MinimumSigned => format!("min_i{lane}"),
            MaximumSigned => format!("max_i{lane}"),
            MinimumUnsigned => format!("min_u{lane}"),
            MaximumUnsigned => format!("max_u{lane}"),
            PackSigned => format!("pack_sat_i{lane}_i{}", lane / 2),
            PackUnsigned => format!("pack_sat_i{lane}_u{}", lane / 2),
            ShuffleBytes => "shuffle_bytes".to_owned(),
            ShuffleDwords => "shuffle_u32".to_owned(),
            Widen { from, signed } => {
                let ty = if signed { "i" } else { "u" };
                format!("widen_{ty}{from}_{ty}{lane}")
            }
            InsertLane { index } => format!("insert_u{lane}_at_{index}"),
            BlendDwords { mask } => format!("blend_dwords_0x{mask:02x}"),
            PermutePart { high } => format!("permute_{}_u32", if high { "high" } else { "low" }),
            TestBits => "ptest_bits".to_owned(),
            SignMask => format!("sign_mask_u{lane}"),
            ShuffleWords { high } => format!("shuffle_{}_u16", if high { "high" } else { "low" }),
            SaturatingAddSigned => format!("add_sat_i{lane}"),
            SaturatingAddUnsigned => format!("add_sat_u{lane}"),
            SaturatingSubtractSigned => format!("sub_sat_i{lane}"),
            SaturatingSubtractUnsigned => format!("sub_sat_u{lane}"),
            Interleave { high } => format!("unpack_{}_u{lane}", if high { "high" } else { "low" }),
            AlignRight { bytes } => format!("align_right_{bytes}_bytes"),
            BlendWords { mask } => format!("blend_words_0x{mask:02x}"),
            SumAbsDiff => "sum_abs_diff_u8".to_owned(),
            MultiplyEvenUnsigned => "mul_even_u32".to_owned(),
            MultiplyAddWords => "madd_i16".to_owned(),
            MultiplyAddBytes => "madd_sat_u8_i8".to_owned(),
            ShiftLeft => format!("shl_u{lane}"),
            ShiftRight => format!("shr_u{lane}"),
            ShiftSigned => format!("shr_i{lane}"),
        }
    }

    pub(crate) fn evaluate(self, left: u128, right: u128, lane: u16) -> Option<u128> {
        use X86PackedOp::*;
        if !self.accepts(128, lane) {
            return None;
        }
        let mask = (1u128 << lane) - 1;
        let get = |x: u128, i: u16| (x >> (lane * i)) & mask;
        let signed = |x: u128| ((x << (128 - lane)) as i128) >> (128 - lane);
        let mut result = 0u128;
        match self {
            StringIndex { control } => {
                return Some(super::implicit::evaluate(left, right, control));
            }
            ScalarCompare { predicate } => {
                use std::cmp::Ordering::*;
                let order = if lane == 32 {
                    f32::from_bits(left as u32).partial_cmp(&f32::from_bits(right as u32))
                } else {
                    f64::from_bits(left as u64).partial_cmp(&f64::from_bits(right as u64))
                };
                // The third bit inverts the mask. The fifth bit changes
                // signaling behavior without changing the result mask.
                let positive = match predicate & 0xb {
                    0 => order == Some(Equal),
                    1 => order == Some(Less),
                    2 => matches!(order, Some(Less | Equal)),
                    3 => order.is_none(),
                    8 => matches!(order, None | Some(Equal)),
                    9 => matches!(order, None | Some(Less)),
                    10 => order != Some(Greater),
                    _ => false,
                };
                result = (left & !mask)
                    | if positive != (predicate & 4 != 0) {
                        mask
                    } else {
                        0
                    };
            }
            Interleave { high } => {
                let half = 64 / lane;
                let base = if high { half } else { 0 };
                for i in 0..half {
                    result |= get(left, base + i) << (lane * 2 * i);
                    result |= get(right, base + i) << (lane * (2 * i + 1));
                }
            }
            Widen { from, signed } => {
                let start = u16::try_from(right).ok()?;
                let count = 128 / lane;
                if start > 128 / from - count {
                    return None;
                }
                for i in 0..count {
                    let value = left >> ((start + i) * from);
                    let x = if signed {
                        (((value << (128 - from)) as i128) >> (128 - from)) as u128
                    } else {
                        value & ((1_u128 << from) - 1)
                    };
                    result |= (x & mask) << (i * lane);
                }
            }
            InsertLane { index } => {
                let shift = lane * u16::from(index);
                result = (left & !(mask << shift)) | ((right & mask) << shift);
            }
            PermutePart { high } => {
                for i in 0..4 {
                    let index = get(left, i) as u16 & 7;
                    if (index >= 4) == high {
                        result |= get(right, index & 3) << (i * lane);
                    }
                }
            }
            TestBits => {
                result = u128::from(left & right != 0) | (u128::from(!left & right != 0) << 1);
            }
            SignMask => {
                let count = 128 / lane;
                for i in 0..count {
                    let bit = (i + 1) * lane - 1;
                    result |= ((left >> bit) & 1) << i;
                    result |= ((right >> bit) & 1) << (count + i);
                }
            }
            ShuffleWords { high } => {
                let base = if high { 4 } else { 0 };
                result = if high {
                    left & u128::from(u64::MAX)
                } else {
                    left & (u128::MAX << 64)
                };
                for i in 0..4 {
                    let selector = ((right >> (2 * i)) & 3) as u16;
                    result |= get(left, base + selector) << ((base + i) * lane);
                }
            }
            ShuffleDwords => {
                for i in 0..4 {
                    result |= get(left, ((right >> (i * 2)) & 3) as u16) << (i * lane);
                }
            }
            AlignRight { bytes } => {
                result = match bytes {
                    0 => right,
                    1..=15 => (right >> (bytes * 8)) | (left << (128 - bytes * 8)),
                    16..=31 => left >> ((bytes - 16) * 8),
                    _ => 0,
                };
            }
            PackSigned | PackUnsigned => {
                let half = lane / 2;
                let narrowed = (1u128 << half) - 1;
                let (lo, hi) = if self == PackSigned {
                    let sign = 1i128 << (half - 1);
                    (-sign, sign - 1)
                } else {
                    (0, narrowed as i128)
                };
                for i in 0..128 / lane {
                    for (v, start) in [(left, 0), (right, 64)] {
                        let value = signed(get(v, i)).clamp(lo, hi) as u128 & narrowed;
                        result |= value << (start + i * half);
                    }
                }
            }
            SumAbsDiff => {
                for i in 0..16 {
                    result += get(left, i).abs_diff(get(right, i)) << (64 * (i / 8));
                }
            }
            MultiplyEvenUnsigned => {
                for i in [0, 2] {
                    result |= (get(left, i) * get(right, i)) << (lane * i);
                }
            }
            MultiplyAddWords | MultiplyAddBytes => {
                let product = |i| {
                    let a = get(left, i);
                    let a = if lane == 8 { a as i128 } else { signed(a) };
                    a * signed(get(right, i))
                };
                for i in 0..64 / lane {
                    let sum = product(2 * i) + product(2 * i + 1);
                    let value = if lane == 8 {
                        sum.clamp(-32768, 32767) as u16 as u128
                    } else {
                        sum as u32 as u128
                    };
                    result |= value << (2 * i * lane);
                }
            }
            _ => {
                let count = right as u64;
                for i in 0..128 / lane {
                    let a = get(left, i);
                    let b = get(right, i);
                    let value = match self {
                        GreaterSigned => {
                            if signed(a) > signed(b) {
                                mask
                            } else {
                                0
                            }
                        }
                        MinimumSigned => signed(a).min(signed(b)) as u128,
                        MaximumSigned => signed(a).max(signed(b)) as u128,
                        MinimumUnsigned => a.min(b),
                        MaximumUnsigned => a.max(b),
                        SaturatingAddUnsigned => (a + b).min(mask),
                        SaturatingSubtractUnsigned => a.saturating_sub(b),
                        SaturatingAddSigned | SaturatingSubtractSigned => {
                            let limit = 1i128 << (lane - 1);
                            let raw = if self == SaturatingAddSigned {
                                signed(a) + signed(b)
                            } else {
                                signed(a) - signed(b)
                            };
                            raw.clamp(-limit, limit - 1) as u128
                        }
                        ShuffleBytes => {
                            if b & 0x80 != 0 {
                                0
                            } else {
                                get(left, (b & 15) as u16)
                            }
                        }
                        BlendWords { mask } | BlendDwords { mask } => {
                            if mask & (1 << i) == 0 {
                                a
                            } else {
                                b
                            }
                        }
                        ShiftLeft | ShiftRight if count >= u64::from(lane) => 0,
                        ShiftLeft => a << count,
                        ShiftRight => a >> count,
                        ShiftSigned => (signed(a) >> count.min(u64::from(lane - 1))) as u128,
                        _ => return None,
                    };
                    result |= (value & mask) << (i * lane);
                }
            }
        }
        Some(result)
    }
}

pub(super) fn operation(instruction: &Instruction) -> Option<(PackedBinaryOp, u16)> {
    use Mnemonic::*;
    use X86PackedOp::*;
    let eq = PackedBinaryOp::CompareEqual;
    let x = PackedBinaryOp::X86;
    Some(match instruction.mnemonic() {
        Paddsb | Vpaddsb => (x(SaturatingAddSigned), 8),
        Paddsw | Vpaddsw => (x(SaturatingAddSigned), 16),
        Paddusb | Vpaddusb => (x(SaturatingAddUnsigned), 8),
        Paddusw | Vpaddusw => (x(SaturatingAddUnsigned), 16),
        Psubsb | Vpsubsb => (x(SaturatingSubtractSigned), 8),
        Psubsw | Vpsubsw => (x(SaturatingSubtractSigned), 16),
        Psubusb | Vpsubusb => (x(SaturatingSubtractUnsigned), 8),
        Psubusw | Vpsubusw => (x(SaturatingSubtractUnsigned), 16),
        Pcmpeqb | Vpcmpeqb => (eq, 8),
        Pcmpeqw | Vpcmpeqw => (eq, 16),
        Pcmpeqd | Vpcmpeqd => (eq, 32),
        Pcmpeqq | Vpcmpeqq => (eq, 64),
        Pcmpgtb | Vpcmpgtb => (x(GreaterSigned), 8),
        Pcmpgtw | Vpcmpgtw => (x(GreaterSigned), 16),
        Pcmpgtd | Vpcmpgtd => (x(GreaterSigned), 32),
        Pcmpgtq | Vpcmpgtq => (x(GreaterSigned), 64),
        Pminub | Vpminub => (x(MinimumUnsigned), 8),
        Pminuw | Vpminuw => (x(MinimumUnsigned), 16),
        Pminud | Vpminud => (x(MinimumUnsigned), 32),
        Pmaxub | Vpmaxub => (x(MaximumUnsigned), 8),
        Pmaxuw | Vpmaxuw => (x(MaximumUnsigned), 16),
        Pmaxud | Vpmaxud => (x(MaximumUnsigned), 32),
        Pminsb | Vpminsb => (x(MinimumSigned), 8),
        Pminsw | Vpminsw => (x(MinimumSigned), 16),
        Pminsd | Vpminsd => (x(MinimumSigned), 32),
        Pmaxsb | Vpmaxsb => (x(MaximumSigned), 8),
        Pmaxsw | Vpmaxsw => (x(MaximumSigned), 16),
        Pmaxsd | Vpmaxsd => (x(MaximumSigned), 32),
        Packsswb | Vpacksswb => (x(PackSigned), 16),
        Packssdw | Vpackssdw => (x(PackSigned), 32),
        Packuswb | Vpackuswb => (x(PackUnsigned), 16),
        Packusdw | Vpackusdw => (x(PackUnsigned), 32),
        Pshufb | Vpshufb => (x(ShuffleBytes), 8),
        Palignr | Vpalignr => (
            x(AlignRight {
                bytes: instruction.immediate8(),
            }),
            8,
        ),
        Pblendw | Vpblendw => (
            x(BlendWords {
                mask: instruction.immediate8(),
            }),
            16,
        ),
        Psadbw | Vpsadbw => (x(SumAbsDiff), 8),
        Pmuludq | Vpmuludq => (x(MultiplyEvenUnsigned), 32),
        Pmaddwd | Vpmaddwd => (x(MultiplyAddWords), 16),
        Pmaddubsw | Vpmaddubsw => (x(MultiplyAddBytes), 8),
        Psllw | Vpsllw => (x(ShiftLeft), 16),
        Pslld | Vpslld => (x(ShiftLeft), 32),
        Psllq | Vpsllq => (x(ShiftLeft), 64),
        Psrlw | Vpsrlw => (x(ShiftRight), 16),
        Psrld | Vpsrld => (x(ShiftRight), 32),
        Psrlq | Vpsrlq => (x(ShiftRight), 64),
        Psraw | Vpsraw => (x(ShiftSigned), 16),
        Psrad | Vpsrad => (x(ShiftSigned), 32),
        _ => return None,
    })
}

fn float_op(op: Mnemonic) -> Option<(crate::ir::X86FloatOp, u16)> {
    use crate::ir::X86FloatOp::*;
    use Mnemonic::*;
    Some(match op {
        Addps => (PackedAdd, 32),
        Addpd => (PackedAdd, 64),
        Subps => (PackedSubtract, 32),
        Subpd => (PackedSubtract, 64),
        Mulps => (PackedMultiply, 32),
        Mulpd => (PackedMultiply, 64),
        Divps => (PackedDivide, 32),
        Divpd => (PackedDivide, 64),
        Minps => (PackedMinimum, 32),
        Minpd => (PackedMinimum, 64),
        Maxps => (PackedMaximum, 32),
        Maxpd => (PackedMaximum, 64),
        Sqrtps => (PackedSquareRoot, 32),
        Sqrtpd => (PackedSquareRoot, 64),
        _ => return None,
    })
}

// PMOVSX/ZX read only the elements needed to fill the destination.
// In the memory form each half reads disjoint bytes of the source.
// For a register, keep the full XMM and select a source lane within it.
pub(super) fn widen(i: &Instruction, full: bool, high: bool) -> Option<Value> {
    use crate::ir::Location;
    use Mnemonic::*;
    let (from, to, signed): (u16, u16, bool) = match i.mnemonic() {
        Pmovsxbw | Vpmovsxbw => (8, 16, true),
        Pmovsxbd | Vpmovsxbd => (8, 32, true),
        Pmovsxbq | Vpmovsxbq => (8, 64, true),
        Pmovsxwd | Vpmovsxwd => (16, 32, true),
        Pmovsxwq | Vpmovsxwq => (16, 64, true),
        Pmovsxdq | Vpmovsxdq => (32, 64, true),
        Pmovzxbw | Vpmovzxbw => (8, 16, false),
        Pmovzxbd | Vpmovzxbd => (8, 32, false),
        Pmovzxbq | Vpmovzxbq => (8, 64, false),
        Pmovzxwd | Vpmovzxwd => (16, 32, false),
        Pmovzxwq | Vpmovzxwq => (16, 64, false),
        Pmovzxdq | Vpmovzxdq => (32, 64, false),
        _ => return None,
    };
    if i.op_count() != 2 || (high && !full) {
        return None;
    }
    let count = 128 / to;
    let width = count * from;
    let (source, start) = match i.op1_kind() {
        OpKind::Register if i.op1_register().is_xmm() => {
            (read(operand(i, 1, XMM_BITS)?), if high { count } else { 0 })
        }
        OpKind::Memory
            if i.memory_size().size() * 8 == usize::from(width) * (if full { 2 } else { 1 }) =>
        {
            let Location::Memory { mut address, bits } = operand(i, 1, width as u8)? else {
                return None;
            };
            if high {
                if address.address_bits != 64 || address.segment.is_some() {
                    return None;
                }
                let bytes = width / 8;
                if let Some(addr) = address.absolute {
                    address.absolute = Some(addr.checked_add(u64::from(bytes))?);
                } else {
                    address.displacement = address.displacement.wrapping_add(bytes.into());
                }
            }
            let source = read(Location::Memory { address, bits });
            (
                Value::Extend {
                    value: Box::new(source),
                    bits: 128,
                    signed: false,
                },
                0,
            )
        }
        _ => return None,
    };
    Some(Value::PackedBinary {
        op: PackedBinaryOp::X86(X86PackedOp::Widen { from, signed }),
        lane_bits: to,
        bits: 128,
        left: Box::new(source),
        right: Box::new(Value::Constant {
            value: u64::from(start),
            bits: 128,
        }),
    })
}

/// Scalar comparisons have a 128-bit merge input but read only one
/// element of the second operand, including at an allocation boundary.
pub(super) fn scalar_mask(i: &Instruction, a: u32, b: u32) -> Option<Value> {
    let lane = match i.mnemonic() {
        Mnemonic::Cmpss | Mnemonic::Vcmpss => 32,
        Mnemonic::Cmpsd | Mnemonic::Vcmpsd => 64,
        _ => return None,
    };
    if i.op_count() != b + 2
        || i.op_kind(b + 1) != OpKind::Immediate8
        || i.immediate8()
            >= (if i.encoding() == EncodingKind::VEX {
                32
            } else {
                8
            })
        || i.op_kind(a) != OpKind::Register
        || !i.op_register(a).is_xmm()
        || i.op_register(a).number() >= 16
        || match i.op_kind(b) {
            OpKind::Memory => i.memory_size().size() * 8 != lane as usize,
            OpKind::Register => !i.op_register(b).is_xmm() || i.op_register(b).number() >= 16,
            _ => true,
        }
    {
        return None;
    }
    Some(Value::PackedBinary {
        op: PackedBinaryOp::X86(X86PackedOp::ScalarCompare {
            predicate: i.immediate8(),
        }),
        lane_bits: u16::from(lane),
        bits: 128,
        left: Box::new(read(operand(i, a, XMM_BITS)?)),
        right: Box::new(Value::Extend {
            value: Box::new(read(operand(i, b, lane)?)),
            bits: 128,
            signed: false,
        }),
    })
}

pub(in crate::ir) fn lift(instruction: &Instruction) -> Option<Effect> {
    use Mnemonic::*;
    if instruction.encoding() != EncodingKind::Legacy
        || instruction.has_lock_prefix()
        || instruction.op0_kind() != OpKind::Register
        || !instruction.op0_register().is_xmm()
        || instruction.op0_register().number() >= 16
    {
        return None;
    }
    if matches!(
        instruction.code(),
        iced_x86::Code::Cmpsd_xmm_xmmm64_imm8 | iced_x86::Code::Cmpss_xmm_xmmm32_imm8
    ) {
        let to = operand(instruction, 0, XMM_BITS)?;
        let value = scalar_mask(instruction, 0, 1)?;
        return Some(write(to, value, false));
    }
    if instruction.mnemonic() == Ptest {
        return super::avx::ptest(instruction);
    }
    if let Some(value) = widen(instruction, false, false) {
        return Some(write(operand(instruction, 0, XMM_BITS)?, value, false));
    }
    let mnemonic = instruction.mnemonic();
    let immediate = matches!(mnemonic, Palignr | Pblendw);
    if instruction.op_count() != if immediate { 3 } else { 2 }
        || (immediate && instruction.op2_kind() != OpKind::Immediate8)
    {
        return None;
    }
    let source_bits = if mnemonic == Movddup { 64 } else { XMM_BITS };
    match instruction.op1_kind() {
        OpKind::Register
            if instruction.op1_register().is_xmm()
                && instruction.op1_register().number() < 16
                && mnemonic != Lddqu => {}
        OpKind::Memory if instruction.memory_size().size() * 8 == usize::from(source_bits) => {}
        _ => return None,
    }
    if let Some((op, bits)) = float_op(mnemonic) {
        return Some(Effect::X86Float {
            op,
            bits,
            integer_bits: None,
            register: super::xmm(instruction.op0_register(), XMM_BITS),
            source: read(operand(instruction, 1, XMM_BITS)?),
        });
    }
    let destination = operand(instruction, 0, XMM_BITS)?;
    let rhs = read(operand(instruction, 1, source_bits)?);
    let same = instruction.op1_kind() == OpKind::Register
        && instruction.op0_register() == instruction.op1_register();
    let value = match mnemonic {
        Lddqu => rhs,
        Movddup => Value::RepeatLane {
            value: Box::new(rhs),
            bits: 128,
            lane_bits: 64,
        },
        Pcmpeqb | Pcmpeqw | Pcmpeqd | Pcmpeqq if same => Value::Extend {
            value: Box::new(Value::Constant {
                value: u64::MAX,
                bits: 64,
            }),
            bits: 128,
            signed: true,
        },
        Pcmpgtb | Pcmpgtw | Pcmpgtd | Pcmpgtq | Psubsb | Psubsw | Psubusb | Psubusw if same => {
            Value::Constant {
                value: 0,
                bits: 128,
            }
        }
        _ => {
            let (op, lane_bits) = operation(instruction)?;
            Value::PackedBinary {
                op,
                lane_bits,
                bits: 128,
                left: Box::new(read(destination.clone())),
                right: Box::new(rhs),
            }
        }
    };
    Some(write(destination, value, false))
}

#[cfg(test)]
mod tests {
    use super::{X86PackedOp::*, lift};

    #[test]
    fn packed_arithmetic_keeps_the_signed_limits_and_input_order() {
        // Saturating narrows read signed words even for unsigned output.
        let a = 0xffff_0001_0000_0080_007f_0100_8000_7fffu128;
        let b = 0x00ff_ff80_ff7f_0000_0001_00fe_0002_ffffu128;
        assert_eq!(
            PackUnsigned.evaluate(a, b, 16),
            Some(0xff00_0000_01fe_0200_0001_0080_7fff_00ff)
        );
        assert_eq!(
            PackSigned.evaluate(a, b, 16),
            Some(0x7f80_8000_017f_02ff_ff01_007f_7f7f_807f)
        );
        // pmaddwd wraps its only overflowing pair at i32::MIN. The mixed
        // byte products in pmaddubsw instead saturate to signed words.
        assert_eq!(
            MultiplyAddWords.evaluate(0x80008000, 0x80008000, 16),
            Some(0x80000000)
        );
        assert_eq!(
            MultiplyAddBytes.evaluate(0xffffffff, 0x80807f7f, 8),
            Some(0x80007fff)
        );
        assert_eq!(
            MultiplyEvenUnsigned.evaluate((3 << 64) | (1 << 32) | 9, u128::MAX, 32),
            Some((3u128 * u32::MAX as u128) << 64 | (9u128 * u32::MAX as u128))
        );
        assert_eq!(
            SumAbsDiff.evaluate(0xff << 64, 0x0102, 8),
            Some((255 << 64) | 3)
        );
        assert_eq!(
            GreaterSigned.evaluate(0x7fff_ffff_0000_0000, 0x8000_0000_0000_0000, 32),
            Some(0xffff_ffff_0000_0000)
        );
        assert_eq!(ShiftSigned.evaluate(0x7fff8000, 0x10000, 16), Some(0xffff));
        assert_eq!(ShiftRight.evaluate(u128::MAX, 64, 64), Some(0));
        assert_eq!(ShiftLeft.evaluate(1, u128::MAX << 64 | 4, 16), Some(16));
        assert_eq!(PackSigned.evaluate(a, b, 8), None);
        assert!(!ShiftSigned.accepts(128, 64));
        assert!(!GreaterSigned.accepts(256, 8));
    }

    #[test]
    fn packed_saturation_does_not_wrap_or_carry_between_lanes() {
        let bytes = |v: u8| u128::from_le_bytes([v; 16]);
        for a in 0u8..=255 {
            for b in 0u8..=255 {
                for (op, expected) in [
                    (SaturatingAddSigned, (a as i8).saturating_add(b as i8) as u8),
                    (
                        SaturatingSubtractSigned,
                        (a as i8).saturating_sub(b as i8) as u8,
                    ),
                    (SaturatingAddUnsigned, a.saturating_add(b)),
                    (SaturatingSubtractUnsigned, a.saturating_sub(b)),
                ] {
                    assert_eq!(op.evaluate(bytes(a), bytes(b), 8), Some(bytes(expected)));
                }
            }
        }
        let edge = [0_u16, 1, 2, 32767, 32768, 32769, 65534, 65535];
        let words = |v: u16| u128::from(v) * (u128::MAX / u128::from(u16::MAX));
        for a in edge {
            for b in edge {
                for (op, expected) in [
                    (
                        SaturatingAddSigned,
                        (a as i16).saturating_add(b as i16) as u16,
                    ),
                    (
                        SaturatingSubtractSigned,
                        (a as i16).saturating_sub(b as i16) as u16,
                    ),
                    (SaturatingAddUnsigned, a.saturating_add(b)),
                    (SaturatingSubtractUnsigned, a.saturating_sub(b)),
                ] {
                    assert_eq!(op.evaluate(words(a), words(b), 16), Some(words(expected)));
                    assert_eq!(op.evaluate(words(a), words(b), 32), None);
                }
            }
        }
    }

    #[test]
    fn packed_shuffle_handles_alignment_beyond_both_inputs() {
        let a = 0x0f0e0d0c0b0a09080706050403020100;
        let b = 0x1f1e1d1c1b1a19181716151413121110;
        assert_eq!(
            ShuffleWords { high: true }.evaluate(a, 0x1b, 16),
            Some(0x09080b0a0d0c0f0e0706050403020100)
        );
        assert_eq!(
            ShuffleWords { high: false }.evaluate(a, 0x1b, 16),
            Some(0x0f0e0d0c0b0a09080100030205040706)
        );
        let align = |bytes| AlignRight { bytes }.evaluate(a, b, 8);
        assert_eq!(align(0), Some(b));
        assert_eq!(align(15), Some(0x0e0d0c0b0a090807060504030201001f));
        assert_eq!(align(16), Some(a));
        assert_eq!(align(31), Some(0x0f));
        assert_eq!(align(32), Some(0));
        assert_eq!(align(255), Some(0));
        assert_eq!(ShuffleBytes.evaluate(a, 0xff_7f_80_15, 8), Some(0x000f0005));
        assert_eq!(
            BlendWords { mask: 0x81 }.evaluate(a, b, 16),
            Some(0x1f1e0d0c0b0a09080706050403021110)
        );
    }

    #[test]
    fn packed_lift_does_not_alias_mmx_upper_lanes_or_other_encodings() {
        let decode = |b: &[u8]| crate::analysis::decode_x86(64, b, 0x1000);
        for bytes in [
            &[0x0f, 0x74, 0xc1][..],               // pcmpeqb mm0, mm1
            &[0xc5, 0xf9, 0x74, 0xc1],             // vpcmpeqb xmm0, xmm0, xmm1
            &[0xc5, 0xfd, 0x74, 0xc1],             // vpcmpeqb ymm0, ymm0, ymm1
            &[0x62, 0xf1, 0x7d, 0x48, 0x74, 0xc1], // vpcmpeqb k0, zmm0, zmm1
            &[0x66, 0x0f, 0xef, 0xc1],             // pxor belongs to the existing lift
        ] {
            let insn = decode(bytes);
            assert!(!insn.is_invalid(), "{bytes:x?}");
            assert!(lift(&insn).is_none(), "{bytes:x?}");
        }
        assert!(lift(&decode(&[0x66, 0x0f, 0x74, 0xc1])).is_some());
        assert!(lift(&decode(&[0x66, 0x0f, 0x74])).is_none());
        assert!(lift(&decode(&[0xf0, 0x66, 0x0f, 0x74, 0xc1])).is_none());
    }
}
