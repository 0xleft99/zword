//! Binary16 uses integer rounding. Packed f32/f64 use the same host
//! arithmetic assumptions as scalar A64. The IR keeps explicit FPCR and
//! FPSR dependencies even when concrete evaluation cannot model exceptions.
use super::{Exec, Float, RegisterSlice, Stop, fused, mask, round_f64};
use crate::ir::Aarch64RoundingMode as Mode;
use crate::ir::Aarch64VectorFloatOp as Op;

impl Exec<'_, '_, '_> {
    pub(super) fn aarch64_vector(
        &mut self,
        op: Op,
        bits: u16,
        lane: u16,
        operands: &[RegisterSlice],
        dest: &RegisterSlice,
    ) -> Result<(), Stop> {
        self.notes.float = true;
        if !op.valid_operands(bits, lane, operands, dest) {
            return Err(Stop::Unmodeled("malformed AArch64 vector operation".into()));
        }
        if self.machine.register("fpcr") & 0x03c0_9f03 != 0 {
            return Err(Stop::Unmodeled(
                "AArch64 vector arithmetic under a non-default FPCR".into(),
            ));
        }
        let mut input = [0; 3];
        for (value, slice) in input.iter_mut().zip(operands) {
            *value = self.machine.read_slice(slice);
        }
        if lane == 16 || (lane == 32 && matches!(op, Op::WidenConvert { .. })) {
            if self.machine.register("fpcr") != 0 {
                return Err(Stop::Unmodeled("binary16 requires the default FPCR".into()));
            }
            let prior = self.machine.read_slice(dest);
            let (value, flags) = super::aarch64_half::evaluate(op, bits, input, prior)
                .ok_or_else(|| Stop::Unmodeled("unsupported AArch64 binary16 operation".into()))?;
            self.write_root(&dest.root, value);
            if flags != 0 {
                self.write_root("fpsr", self.machine.register("fpsr") | flags)
            }
            return Ok(());
        }
        if let Op::NarrowConvert { upper } = op {
            let mut data = 0;
            for i in 0..2 {
                let x = f64::from_bits((input[0] >> (i * 64)) as u64);
                data |= u128::from((x as f32).to_bits()) << (i * 32);
            }
            if upper {
                data = (data << 64) | (self.machine.read_slice(dest) & mask(64));
            }
            self.write_root(&dest.root, data);
            return Ok(());
        }
        let mut raised = 0;
        if let Op::WidenConvert { upper } = op {
            let mut data = 0;
            for i in 0..2 {
                let source = Float::new(input[0] >> (u16::from(upper) * 64 + i * 32), 32);
                if signaling_nan(source) {
                    raised |= INVALID;
                }
                let wide = if source.value().is_nan() {
                    // Carry sign and payload and quiet a signaling input.
                    ((source.bits & (1 << 31)) << 32)
                        | 0x7ff8_0000_0000_0000
                        | ((source.bits & 0x7f_ffff) << 29)
                } else {
                    u128::from(source.value().to_bits())
                };
                data |= wide << (i * 64);
            }
            self.write_root(&dest.root, data);
            if raised != 0 {
                self.write_root("fpsr", self.machine.register("fpsr") | raised);
            }
            return Ok(());
        }
        let count = bits / lane;
        let packed = |value: u128, i: u16| Float::new(value >> (i * lane), lane);
        let paired = matches!(
            op,
            Op::PairAdd
                | Op::PairMinimum
                | Op::PairMaximum
                | Op::PairMaximumNumber
                | Op::PairMinimumNumber
        );
        let accumulating = op.operand_count() == 3;
        let offset = usize::from(accumulating);
        let mut result = 0u128;
        for i in 0..count {
            let (a, b) = if paired {
                let source = input[usize::from(i >= count / 2)];
                let n = (2 * i) % count;
                (packed(source, n), packed(source, n + 1))
            } else {
                (
                    packed(input[offset], i),
                    packed(input[offset + 1], if op.indexed() { 0 } else { i }),
                )
            };
            let acc = if accumulating {
                packed(input[0], i).value()
            } else {
                0.0
            };
            let part = lane_result(op, a, b, acc, &mut raised)?;
            result |= (part & mask(lane)) << (i * lane);
        }
        if raised != 0 {
            self.write_root("fpsr", self.machine.register("fpsr") | raised);
        }
        self.write_root(&dest.root, result);
        Ok(())
    }
}

// The numeric extrema variants ignore a single quiet NaN. Signed zero
// must be selected independently of argument order and host min/max rules.
fn extremum(a: Float, b: Float, maximum: bool, number: bool) -> u128 {
    let quiet = 1u128 << if a.width == 32 { 22 } else { 51 };
    let (x, y) = (a.value(), b.value());
    if x.is_nan() || y.is_nan() {
        for f in [a, b] {
            if f.value().is_nan() && f.bits & quiet == 0 {
                return f.bits | quiet;
            }
        }
        if number && x.is_nan() != y.is_nan() {
            return if x.is_nan() { b.bits } else { a.bits };
        }
        return if x.is_nan() { a.bits } else { b.bits };
    }
    if x == y {
        return if maximum {
            a.bits & b.bits
        } else {
            a.bits | b.bits
        };
    }
    if (x > y) == maximum { a.bits } else { b.bits }
}

const INVALID: u128 = 1;
const INEXACT: u128 = 1 << 4;

fn signaling_nan(value: Float) -> bool {
    let quiet = if value.width == 32 { 22 } else { 51 };
    value.value().is_nan() && value.bits & (1 << quiet) == 0
}

// Compare with an exclusive, exactly representable power-of-two endpoint.
// Casting i64::MAX to f64 before comparing would round up by one.
fn to_integer(value: Float, signed: bool, round: Mode, raised: &mut u128) -> Result<u128, Stop> {
    let width = value.width;
    let x = value.value();
    let rounded = round_f64(x, round)?;
    let limit = (1u128 << (width - u16::from(signed))) as f64;
    let min = if signed { -limit } else { 0.0 };
    if !rounded.is_finite() || rounded < min || rounded >= limit {
        *raised |= INVALID;
    } else if rounded != x {
        *raised |= INEXACT;
    }
    // Rust float-to-integer casts saturate and convert NaN to zero.
    Ok(match (width, signed) {
        (32, true) => rounded as i32 as u32 as u128,
        (32, false) => rounded as u32 as u128,
        (_, true) => rounded as i64 as u64 as u128,
        (_, false) => rounded as u64 as u128,
    })
}

fn lane_result(op: Op, a: Float, b: Float, acc: f64, raised: &mut u128) -> Result<u128, Stop> {
    use Op::*;
    let width = a.width;
    let (x, y) = (a.value(), b.value());
    let truth = |yes| if yes { mask(width) } else { 0 };
    let sign = 1u128 << (width - 1);
    Ok(match op {
        Add | PairAdd => a.op(b, |x, y| x + y),
        Subtract => a.op(b, |x, y| x - y),
        Multiply | MultiplyElement => a.op(b, |x, y| x * y),
        Divide => a.op(b, |x, y| x / y),
        FusedMultiplyAdd | FusedMultiplyAddElement => Float::encode(fused(width, acc, x, y), width),
        FusedMultiplySubtract | FusedMultiplySubtractElement => {
            Float::encode(fused(width, acc, -x, y), width)
        }
        Negate => a.bits ^ sign,
        Abs => a.bits & !sign,
        AbsoluteDifference => a.op(b, |x, y| x - y) & !sign,
        SquareRoot if width == 32 => u128::from(f32::from_bits(a.bits as u32).sqrt().to_bits()),
        SquareRoot => u128::from(x.sqrt().to_bits()),
        Minimum | PairMinimum => extremum(a, b, false, false),
        Maximum | PairMaximum => extremum(a, b, true, false),
        MinimumNumber | PairMinimumNumber => extremum(a, b, false, true),
        MaximumNumber | PairMaximumNumber => extremum(a, b, true, true),
        Equal => truth(x == y),
        Greater => truth(x > y),
        GreaterEqual => truth(x >= y),
        AbsoluteGreater => truth(x.abs() > y.abs()),
        AbsoluteGreaterEqual => truth(x.abs() >= y.abs()),
        EqualZero => truth(x == 0.0),
        GreaterZero => truth(x > 0.0),
        GreaterEqualZero => truth(x >= 0.0),
        LessZero => truth(x < 0.0),
        LessEqualZero => truth(x <= 0.0),
        ConvertFromSigned if width == 32 => u128::from((a.bits as i32 as f32).to_bits()),
        ConvertFromSigned => u128::from((a.bits as i64 as f64).to_bits()),
        ConvertFromUnsigned if width == 32 => u128::from((a.bits as u32 as f32).to_bits()),
        ConvertFromUnsigned => u128::from((a.bits as u64 as f64).to_bits()),
        RoundToIntegral { round, exact } => {
            if x.is_nan() {
                if signaling_nan(a) {
                    *raised |= INVALID;
                }
                a.bits | (1 << if width == 32 { 22 } else { 51 })
            } else {
                let value = round_f64(x, round)?;
                if exact && value != x {
                    *raised |= INEXACT;
                }
                Float::encode(value, width)
            }
        }
        ConvertToSignedNearestEven => to_integer(a, true, Mode::NearestEven, raised)?,
        ConvertToUnsignedNearestEven => to_integer(a, false, Mode::NearestEven, raised)?,
        ConvertToSignedNearestAway => to_integer(a, true, Mode::NearestAway, raised)?,
        ConvertToUnsignedNearestAway => to_integer(a, false, Mode::NearestAway, raised)?,
        ConvertToSignedCeiling => to_integer(a, true, Mode::PositiveInfinity, raised)?,
        ConvertToUnsignedCeiling => to_integer(a, false, Mode::PositiveInfinity, raised)?,
        ConvertToSignedFloor => to_integer(a, true, Mode::NegativeInfinity, raised)?,
        ConvertToUnsignedFloor => to_integer(a, false, Mode::NegativeInfinity, raised)?,
        ConvertToSignedTowardZero => to_integer(a, true, Mode::TowardZero, raised)?,
        ConvertToUnsignedTowardZero => to_integer(a, false, Mode::TowardZero, raised)?,
        WidenConvert { .. } | NarrowConvert { .. } => {
            return Err(Stop::Unmodeled("invalid lane conversion".into()));
        }
    })
}
