//! Additional AdvSIMD operations for optimized loops. This layer is selected
//! by output revision 2 and only replaces opaque records. The decoder checks
//! the complete class, size and opcode before interpreting any operand.
use super::{
    Aarch64Clamp as Clamp, Aarch64FloatOp, Aarch64IntegerLanes as IntegerLanes, Aarch64IntrinsicOp,
    Aarch64LaneOp as LaneOp, Aarch64LaneShift as LaneShift, Aarch64Product as Product,
    Aarch64SaturatingOp as SaturatingOp, Aarch64VectorFloatOp as VectorOp,
    Aarch64WidenOp as WidenOp, BinaryOp, Effect, Location, RegisterSlice, Value,
};

enum Shape {
    Integer(IntegerLanes),
    AddPair,
    FloatPair(u8),
    Vector {
        op: VectorOp,
        bits: u8,
        lane: u8,
    },
    Scalar {
        op: Aarch64FloatOp,
        lane: u8,
    },
    Immediate {
        bits: u8,
        lane: u8,
    },
    LogicalImmediate {
        bits: u8,
        lane: u8,
        shift: u8,
        clear: bool,
    },
}

pub(super) fn candidate(word: u32, macho: bool) -> bool {
    // Mach-O already selects the two conversion/compare layers separately.
    decode(word).is_some()
        || super::aarch64_ir::writes_packed_v0(word)
        || (!macho && other_simd(word).is_some())
}

fn other_simd(word: u32) -> Option<Vec<Effect>> {
    if word >> 25 & 7 != 7 {
        return None;
    }
    super::aarch64_ir::lift_simd_conversion(word)
        .or_else(|| super::aarch64_ir::lift_conditional_compare(word))
        .map(|(_, effects)| effects)
}

fn decode(word: u32) -> Option<Shape> {
    if word & 0xffff_fc00 == 0x5ef1_b800 {
        return Some(Shape::AddPair);
    }
    if word & 0xffbf_fc00 == 0x7e30_d800 {
        return Some(Shape::FloatPair(32 << ((word >> 22) & 1)));
    }
    let signed = word & (1 << 29) == 0;
    let upper = word & (1 << 30) != 0;
    let bits = if upper { 128 } else { 64 };
    // ORR/BIC (vector, immediate). The odd cmode values below 12
    // select the byte to set or clear in each word or halfword.
    let cmode = ((word >> 12) & 15) as u8;
    if word & 0x9ff8_1c00 == 0x0f00_1400 && cmode < 12 {
        return Some(Shape::LogicalImmediate {
            bits,
            lane: if cmode < 8 { 32 } else { 16 },
            shift: (cmode >> 1 & 3) * 8,
            clear: !signed,
        });
    }
    if let Some(function) = LaneShift::decode(word) {
        return Some(Shape::Integer(IntegerLanes::Shift {
            function,
            status: false,
        }));
    }
    if let Some(shape) = half(word, bits).or_else(|| floating(word, bits)) {
        return Some(shape);
    }
    if word & 0x9fe0_fc00 == 0x0e80_9400 {
        return Some(Shape::Integer(IntegerLanes::Dot {
            signed,
            bits,
            index: None,
        }));
    }
    let lane = 8u8 << ((word >> 22) & 3);
    if let Some(shape) = saturating(word, bits, lane) {
        return Some(shape);
    }
    if word & 0x9f00_0400 == 0x0f00_0000 && matches!(lane, 16 | 32) {
        let index = element_index(word, lane)?;
        let op = (word >> 12) & 15;
        return Some(Shape::Integer(match (signed, op) {
            (_, 14) if lane == 32 => IntegerLanes::Dot {
                signed,
                bits,
                index: Some(index),
            },
            (true, 8) | (false, 0 | 4) => {
                let function = match op {
                    8 => Product::Multiply,
                    0 => Product::Add,
                    _ => Product::Subtract,
                };
                IntegerLanes::Product {
                    function,
                    bits,
                    lane,
                    index: Some(index),
                }
            }
            (_, 2 | 6 | 10) => {
                let function = match op {
                    2 => WidenOp::MultiplyAdd,
                    6 => WidenOp::MultiplySubtract,
                    _ => WidenOp::Multiply,
                };
                IntegerLanes::Widen {
                    function,
                    signed,
                    upper,
                    lane,
                    index: Some(index),
                }
            }
            _ => return None,
        }));
    }
    if lane == 64 {
        return None;
    }
    if word & 0x9f20_0400 == 0x0e20_0400 {
        let function = match (word >> 11) & 31 {
            0 => LaneOp::HalvingAdd,
            2 => LaneOp::RoundingHalvingAdd,
            4 => LaneOp::HalvingSubtract,
            12 => LaneOp::Max,
            13 => LaneOp::Min,
            14 => LaneOp::AbsoluteDifference,
            15 => LaneOp::AccumulateAbsoluteDifference,
            18 => {
                return Some(Shape::Integer(IntegerLanes::Product {
                    function: if signed {
                        Product::Add
                    } else {
                        Product::Subtract
                    },
                    bits,
                    lane,
                    index: None,
                }));
            }
            20 => LaneOp::MaxPairs,
            21 => LaneOp::MinPairs,
            _ => return None,
        };
        let bits = if upper { 128 } else { 64 };
        return Some(Shape::Integer(IntegerLanes::Same {
            function,
            signed,
            bits,
            lane,
        }));
    }
    if word & 0x9f20_0c00 == 0x0e20_0000 {
        let function = match (word >> 12) & 15 {
            0 => WidenOp::Add,
            1 => WidenOp::AddWide,
            2 => WidenOp::Subtract,
            3 => WidenOp::SubtractWide,
            5 => WidenOp::AccumulateAbsoluteDifference,
            7 => WidenOp::AbsoluteDifference,
            8 => WidenOp::MultiplyAdd,
            10 => WidenOp::MultiplySubtract,
            12 => WidenOp::Multiply,
            _ => return None,
        };
        return Some(Shape::Integer(IntegerLanes::Widen {
            function,
            signed,
            upper,
            lane,
            index: None,
        }));
    }
    let conversion = match word & 0xbf3f_fc00 {
        0x0e21_4800 => Clamp::Signed,
        0x2e21_4800 => Clamp::Unsigned,
        0x2e21_2800 => Clamp::SignedToUnsigned,
        _ => return None,
    };
    Some(Shape::Integer(IntegerLanes::Narrow {
        conversion,
        upper,
        lane,
    }))
}

/// The scalar variants use the low element only. Size 11 in the vector
/// add/subtract group is reserved when Q is clear.
fn saturating(word: u32, bits: u8, lane: u8) -> Option<Shape> {
    let scalar = word & (1 << 28) != 0;
    let width = if scalar { lane } else { bits };
    let u = word & (1 << 29) != 0;
    let (function, index) =
        if word & 0x9f20_0400 == 0x0e20_0400 || word & 0xdf20_0400 == 0x5e20_0400 {
            if !scalar && lane == 64 && bits == 64 {
                return None;
            }
            let operation = match ((word >> 11) & 31, u) {
                (1, false) => SaturatingOp::SignedAdd,
                (1, true) => SaturatingOp::UnsignedAdd,
                (5, false) => SaturatingOp::SignedSubtract,
                (5, true) => SaturatingOp::UnsignedSubtract,
                (22, false) if matches!(lane, 16 | 32) => SaturatingOp::DoubleHigh,
                (22, true) if matches!(lane, 16 | 32) => SaturatingOp::RoundDoubleHigh,
                _ => return None,
            };
            (operation, None)
        } else if matches!(lane, 16 | 32)
            && (word & 0xbf00_e400 == 0x0f00_c000 || word & 0xff00_e400 == 0x5f00_c000)
        {
            let op = if word & (1 << 12) == 0 {
                SaturatingOp::DoubleHigh
            } else {
                SaturatingOp::RoundDoubleHigh
            };
            (op, Some(element_index(word, lane)?))
        } else {
            return None;
        };
    Some(Shape::Integer(IntegerLanes::Saturating {
        function,
        bits: width,
        lane,
        index,
        status: false,
    }))
}

// FEAT_FP16 uses different opcode groups for arithmetic and unary
// operations. For a by-element source, H:L:M selects a lane in V0..V15.
fn half(word: u32, bits: u8) -> Option<Shape> {
    use VectorOp::*;
    let op = match word & 0xbfe0_fc00 {
        0x0e40_1400 => Add,
        0x0ec0_1400 => Subtract,
        0x2e40_1c00 => Multiply,
        0x2e40_3c00 => Divide,
        0x0e40_0c00 => FusedMultiplyAdd,
        0x0ec0_0c00 => FusedMultiplySubtract,
        0x0e40_3400 => Maximum,
        0x0ec0_3400 => Minimum,
        0x0e40_0400 => MaximumNumber,
        0x0ec0_0400 => MinimumNumber,
        0x2e40_1400 => PairAdd,
        0x2e40_3400 => PairMaximum,
        0x2ec0_3400 => PairMinimum,
        0x2e40_0400 => PairMaximumNumber,
        0x2ec0_0400 => PairMinimumNumber,
        0x0e40_2400 => Equal,
        0x2ec0_2400 => Greater,
        0x2e40_2400 => GreaterEqual,
        0x2ec0_2c00 => AbsoluteGreater,
        0x2e40_2c00 => AbsoluteGreaterEqual,
        0x2ec0_1400 => AbsoluteDifference,
        _ => match word & 0xbfff_fc00 {
            0x0ef8_f800 => Abs,
            0x2ef8_f800 => Negate,
            0x2ef9_f800 => SquareRoot,
            0x0ef8_d800 => EqualZero,
            0x0ef8_c800 => GreaterZero,
            0x2ef8_c800 => GreaterEqualZero,
            0x2ef8_d800 => LessEqualZero,
            0x0ef8_e800 => LessZero,
            0x0e21_6800 => NarrowConvert { upper: bits == 128 },
            0x0e21_7800 => {
                return Some(Shape::Vector {
                    op: WidenConvert { upper: bits == 128 },
                    bits: 128,
                    lane: 32,
                });
            }
            _ => match word & 0xbfc0_f400 {
                0x0f00_9000 => MultiplyElement,
                0x0f00_1000 => FusedMultiplyAddElement,
                0x0f00_5000 => FusedMultiplySubtractElement,
                _ => return None,
            },
        },
    };
    Some(Shape::Vector { op, bits, lane: 16 })
}

fn floating(word: u32, bits: u8) -> Option<Shape> {
    use super::Aarch64RoundingMode as Mode;
    use VectorOp::*;
    let lane = 32 << ((word >> 22) & 1);
    if word & 0xffa0_fc00 == 0x1e20_8800 {
        return Some(Shape::Scalar {
            op: Aarch64FloatOp::NegatedMultiply,
            lane,
        });
    }
    if word & 0x9ff8_fc00 == 0x0f00_f400 {
        let lane = if word & (1 << 29) == 0 { 32 } else { 64 };
        return (lane < bits).then_some(Shape::Immediate { bits, lane });
    }
    if word & 0xff80_0400 == 0x5f80_0000 {
        element_index(word, lane)?;
        let op = match word >> 12 & 15 {
            1 => Aarch64FloatOp::FusedMultiplyAddElement,
            5 => Aarch64FloatOp::FusedMultiplySubtractElement,
            9 => Aarch64FloatOp::MultiplyElement,
            _ => return None,
        };
        return Some(Shape::Scalar { op, lane });
    }
    if word & 0xbfff_fc00 == 0x0e61_7800 {
        return Some(Shape::Vector {
            op: WidenConvert { upper: bits == 128 },
            bits: 128,
            lane: 64,
        });
    }
    if lane >= bits {
        return None;
    }
    let op = match word & 0xbfa0_fc00 {
        0x2e20_d400 => PairAdd,
        0x0ea0_d400 => Subtract,
        0x2e20_fc00 => Divide,
        0x0e20_f400 => Maximum,
        0x0ea0_f400 => Minimum,
        0x0e20_c400 => MaximumNumber,
        0x0ea0_c400 => MinimumNumber,
        0x2e20_f400 => PairMaximum,
        0x2ea0_f400 => PairMinimum,
        0x2e20_c400 => PairMaximumNumber,
        0x2ea0_c400 => PairMinimumNumber,
        0x0e20_e400 => Equal,
        0x2ea0_e400 => Greater,
        0x2e20_e400 => GreaterEqual,
        0x2ea0_ec00 => AbsoluteGreater,
        0x2e20_ec00 => AbsoluteGreaterEqual,
        0x0ea0_cc00 => FusedMultiplySubtract,
        _ if word & 0xbf80_0400 == 0x0f80_0000 => {
            element_index(word, lane)?;
            match word >> 12 & 15 {
                1 => FusedMultiplyAddElement,
                5 => FusedMultiplySubtractElement,
                9 => MultiplyElement,
                _ => return None,
            }
        }
        _ => match word & 0xbfbf_fc00 {
            0x0ea0_d800 => EqualZero,
            0x0ea0_c800 => GreaterZero,
            0x2ea0_c800 => GreaterEqualZero,
            0x0ea0_e800 => LessZero,
            0x2ea0_d800 => LessEqualZero,
            0x0ea0_f800 => Abs,
            0x2ea1_f800 => SquareRoot,
            0x0e21_c800 => ConvertToSignedNearestAway,
            0x2e21_c800 => ConvertToUnsignedNearestAway,
            0x2e21_a800 => ConvertToUnsignedNearestEven,
            0x0ea1_a800 => ConvertToSignedCeiling,
            0x2ea1_a800 => ConvertToUnsignedCeiling,
            0x0e21_b800 => ConvertToSignedFloor,
            0x2e21_b800 => ConvertToUnsignedFloor,
            0x0e21_8800 => RoundToIntegral {
                round: Mode::NearestEven,
                exact: false,
            },
            0x2e21_8800 => RoundToIntegral {
                round: Mode::NearestAway,
                exact: false,
            },
            0x0ea1_8800 => RoundToIntegral {
                round: Mode::PositiveInfinity,
                exact: false,
            },
            0x0e21_9800 => RoundToIntegral {
                round: Mode::NegativeInfinity,
                exact: false,
            },
            0x0ea1_9800 => RoundToIntegral {
                round: Mode::TowardZero,
                exact: false,
            },
            0x2ea1_9800 => RoundToIntegral {
                round: Mode::Fpcr,
                exact: false,
            },
            0x2e21_9800 => RoundToIntegral {
                round: Mode::Fpcr,
                exact: true,
            },
            _ => return None,
        },
    };
    Some(Shape::Vector { op, bits, lane })
}

// For halfwords, M extends the element index, not the register number.
fn element_index(word: u32, lane: u8) -> Option<u8> {
    let h = ((word >> 11) & 1) as u8;
    let l = ((word >> 21) & 1) as u8;
    let m = ((word >> 20) & 1) as u8;
    match lane {
        16 => Some(h << 2 | l << 1 | m),
        32 => Some(h << 1 | l),
        64 if l == 0 => Some(h),
        _ => None,
    }
}

fn vector(reg: u32, low_bit: u8, bits: u8) -> RegisterSlice {
    RegisterSlice {
        root: super::aarch64_v(reg),
        low_bit,
        bits,
    }
}
fn zero_upper(value: Value, bits: u8) -> Value {
    if bits == 128 {
        value
    } else {
        Value::Extend {
            value: Box::new(value),
            bits: 128,
            signed: false,
        }
    }
}

fn read(slice: RegisterSlice) -> Value {
    Value::Read {
        location: Box::new(Location::Register { slice }),
    }
}
fn write(slice: RegisterSlice, value: Value) -> Effect {
    Effect::Write {
        destination: Location::Register { slice },
        value,
        zero_extend_upper: false,
    }
}
fn intrinsic(operation: IntegerLanes, operands: Vec<Value>) -> Value {
    let op = Aarch64IntrinsicOp::IntegerLanes { operation };
    debug_assert!(op.valid() && op.operand_bits().len() == operands.len());
    Value::Aarch64Intrinsic { op, operands }
}

pub(super) fn lift(word: u32) -> Option<Vec<Effect>> {
    let Some(shape) = decode(word) else {
        return other_simd(word);
    };
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;
    let dest = vector(rd, 0, 128);
    let operation = match shape {
        Shape::AddPair => {
            let sum = Value::Binary {
                op: BinaryOp::Add,
                left: Box::new(read(vector(rn, 0, 64))),
                right: Box::new(read(vector(rn, 64, 64))),
                bits: 64,
            };
            return Some(vec![write(
                dest,
                Value::Extend {
                    value: Box::new(sum),
                    bits: 128,
                    signed: false,
                },
            )]);
        }
        Shape::Vector { op, bits, lane } => {
            let mut operands = Vec::with_capacity(op.operand_count());
            if op.operand_count() == 3 {
                operands.push(vector(rd, 0, bits));
            }
            operands.push(vector(rn, 0, op.first_operand_bits(bits.into()) as u8));
            if op.indexed() {
                let source = if lane == 16 { rm & 15 } else { rm };
                operands.push(vector(source, element_index(word, lane)? * lane, lane));
            } else if op.operand_count() > 1 {
                operands.push(vector(rm, 0, bits));
            }
            debug_assert!(op.valid_operands(bits.into(), lane.into(), &operands, &dest));
            return Some(vec![Effect::Aarch64VectorFloat {
                op,
                bits: bits.into(),
                lane_bits: lane.into(),
                operands,
                destination: dest,
            }]);
        }
        Shape::Scalar { op, lane } => {
            let shift = if op.indexed() {
                element_index(word, lane)? * lane
            } else {
                0
            };
            let mut operands = vec![read(vector(rn, 0, lane)), read(vector(rm, shift, lane))];
            let merge = if op.operand_count() == 3 {
                operands.push(read(vector(rd, 0, lane)));
                rd
            } else {
                rn
            };
            return Some(vec![Effect::Aarch64Float {
                op,
                bits: lane.into(),
                operands,
                destination: Some(dest),
                merge_from: Some(vector(merge, 0, 128)),
            }]);
        }
        Shape::LogicalImmediate {
            bits,
            lane,
            shift,
            clear,
        } => {
            let imm = (((word >> 16) & 7) << 5 | ((word >> 5) & 31)) << shift;
            let expanded = if clear { !imm } else { imm } & (u32::MAX >> (32 - lane));
            let rhs = Value::RepeatLane {
                value: Box::new(Value::Constant {
                    value: expanded.into(),
                    bits: lane.into(),
                }),
                bits: bits.into(),
                lane_bits: lane.into(),
            };
            let value = Value::Binary {
                op: if clear { BinaryOp::And } else { BinaryOp::Or },
                left: Box::new(read(vector(rd, 0, bits))),
                right: Box::new(rhs),
                bits: bits.into(),
            };
            return Some(vec![write(dest, zero_upper(value, bits))]);
        }
        Shape::Immediate { bits, lane } => {
            let imm = ((word >> 16) & 7) << 5 | ((word >> 5) & 31);
            let data = Value::RepeatLane {
                value: Box::new(Value::Constant {
                    value: super::aarch64_ir::expand_immediate(imm.into(), lane),
                    bits: lane.into(),
                }),
                bits: bits.into(),
                lane_bits: lane.into(),
            };
            return Some(vec![write(dest, zero_upper(data, bits))]);
        }
        Shape::FloatPair(bits) => {
            return Some(vec![Effect::Aarch64Float {
                op: Aarch64FloatOp::PairAdd,
                bits: u16::from(bits),
                operands: vec![read(vector(rn, 0, 2 * bits))],
                destination: Some(dest),
                merge_from: None,
            }]);
        }
        Shape::Integer(operation) => operation,
    };
    if let IntegerLanes::Shift { function, .. } = operation {
        let args = |status| {
            [rn, rm, rd]
                .into_iter()
                .zip(function.inputs(status))
                .filter(|&(_, bits)| bits != 0)
                .map(|(reg, bits)| read(vector(reg, 0, bits)))
                .collect::<Vec<_>>()
        };
        let value = write(dest, intrinsic(operation, args(false)));
        if !function.updates_qc() {
            return Some(vec![value]);
        }
        let fpsr = RegisterSlice {
            root: "fpsr".into(),
            low_bit: 0,
            bits: 64,
        };
        let mut inputs = args(true);
        inputs.push(read(fpsr.clone()));
        let status = intrinsic(
            IntegerLanes::Shift {
                function,
                status: true,
            },
            inputs,
        );
        // Both writes observe the old input even if Rd aliases Rn or Rm.
        return Some(vec![write(fpsr, status), value]);
    }
    if let IntegerLanes::Narrow {
        conversion,
        lane,
        upper,
    } = operation
    {
        let fpsr = RegisterSlice {
            root: "fpsr".into(),
            low_bit: 0,
            bits: 64,
        };
        let input = read(vector(rn, 0, 128));
        let status = intrinsic(
            IntegerLanes::NarrowStatus { conversion, lane },
            vec![input.clone(), read(fpsr.clone())],
        );
        let mut args = vec![input];
        if upper {
            args.push(read(vector(rd, 0, 64)));
        }
        return Some(vec![
            write(fpsr, status),
            write(dest, intrinsic(operation, args)),
        ]);
    }
    let rm = match operation {
        IntegerLanes::Product {
            lane: 16,
            index: Some(_),
            ..
        }
        | IntegerLanes::Saturating {
            lane: 16,
            index: Some(_),
            ..
        }
        | IntegerLanes::Widen {
            lane: 16,
            index: Some(_),
            ..
        } => rm & 15,
        _ => rm,
    };
    let widths = Aarch64IntrinsicOp::IntegerLanes { operation }.operand_bits();
    let operands: Vec<_> = [rn, rm, rd]
        .into_iter()
        .zip(widths)
        .map(|(reg, bits)| read(vector(reg, 0, bits as u8)))
        .collect();
    if let IntegerLanes::Saturating {
        function,
        bits,
        lane,
        index,
        ..
    } = operation
    {
        let fpsr = RegisterSlice {
            root: "fpsr".into(),
            low_bit: 0,
            bits: 64,
        };
        let mut status_args = operands.clone();
        status_args.push(read(fpsr.clone()));
        let status = intrinsic(
            IntegerLanes::Saturating {
                function,
                bits,
                lane,
                index,
                status: true,
            },
            status_args,
        );
        return Some(vec![
            write(fpsr, status),
            write(dest, intrinsic(operation, operands)),
        ]);
    }
    Some(vec![write(dest, intrinsic(operation, operands))])
}
