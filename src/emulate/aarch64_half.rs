//! A64 binary16 evaluation for the default FPCR. Finite H lanes are
//! signed multiples of 2^-24. A magnitude needs 40 bits and a product
//! needs 80. An exact multiply-add therefore fits in i128, including
//! cancellation, and rounds once. Keep signed zeros and NaN payloads
//! separately. The low five bits of FPSR accumulate across all lanes.
use crate::ir::Aarch64VectorFloatOp as Op;

const SIGN: u16 = 0x8000;
const INF: u16 = 0x7c00;
const QUIET: u16 = 0x0200;
const DEFAULT_NAN: u16 = INF | QUIET;
const INVALID: u128 = 1;
const DIVIDE_BY_ZERO: u128 = 2;
const OVERFLOW: u128 = 4;
const UNDERFLOW: u128 = 8;
const INEXACT: u128 = 16;

fn nan(x: u16) -> bool {
    x & !SIGN > INF
}
fn snan(x: u16) -> bool {
    nan(x) && x & QUIET == 0
}
fn infinite(x: u16) -> bool {
    x & !SIGN == INF
}
fn zero(x: u16) -> bool {
    x & !SIGN == 0
}
fn invalid(flags: &mut u128) -> u16 {
    *flags |= INVALID;
    DEFAULT_NAN
}
fn propagate(inputs: &[u16], flags: &mut u128) -> Option<u16> {
    if let Some(v) = inputs.iter().copied().find(|x| snan(*x)) {
        *flags |= INVALID;
        return Some(v | QUIET);
    }
    inputs.iter().copied().find(|x| nan(*x))
}

// For ordering, this maps infinity one step beyond the largest finite
// magnitude. Arithmetic handles infinities before calling it.
fn units(x: u16) -> i128 {
    let exp = (x >> 10) & 31;
    let fraction = i128::from(x & 1023);
    let v = if exp == 0 {
        fraction
    } else {
        (fraction | 1024) << (exp - 1)
    };
    if x & SIGN != 0 { -v } else { v }
}

// Round magnitude * 2^-fraction to nearest, ties to even. All callers
// provide at least 24 fractional bits. The hidden bit of the rounded
// significand contributes one to the encoded exponent on normalization,
// and two on carry. Detect tininess before rounding for the default FPCR.
fn round(sign: u16, magnitude: u128, fraction: u32, flags: &mut u128) -> u16 {
    debug_assert!((24..=64).contains(&fraction));
    if magnitude == 0 {
        return sign;
    }
    let top = 127 - magnitude.leading_zeros();
    let shift = (fraction - 24).max(top.saturating_sub(10));
    let mut sig = magnitude >> shift;
    let lost = magnitude - (sig << shift);
    if lost != 0 {
        *flags |= INEXACT;
        if top + 14 < fraction {
            *flags |= UNDERFLOW
        }
        let mid = 1u128 << (shift - 1);
        if lost > mid || (lost == mid && sig & 1 != 0) {
            sig += 1
        }
    }
    let encoded = (u128::from(shift - (fraction - 24)) << 10) + sig;
    if encoded >= u128::from(INF) {
        *flags |= OVERFLOW | INEXACT;
        sign | INF
    } else {
        sign | encoded as u16
    }
}

fn narrow(raw: u32, flags: &mut u128) -> u16 {
    let sign = ((raw >> 16) as u16) & SIGN;
    let exponent = (raw >> 23) & 255;
    let fraction = raw & 0x007f_ffff;
    match exponent {
        255 if fraction == 0 => sign | INF,
        255 => {
            if fraction & 0x0040_0000 == 0 {
                *flags |= INVALID
            }
            sign | DEFAULT_NAN | (fraction >> 13) as u16
        }
        143.. => {
            *flags |= OVERFLOW | INEXACT;
            sign | INF
        }
        102.. => round(
            sign,
            u128::from(fraction | 0x0080_0000) << (exponent - 102),
            48,
            flags,
        ),
        _ => {
            if raw & 0x7fff_ffff != 0 {
                *flags |= UNDERFLOW | INEXACT
            }
            sign
        }
    }
}

fn widen(raw: u16, flags: &mut u128) -> u32 {
    let sign = u32::from(raw & SIGN) << 16;
    if nan(raw) {
        if snan(raw) {
            *flags |= INVALID
        }
        return sign | 0x7fc0_0000 | (u32::from(raw & 1023) << 13);
    }
    if infinite(raw) {
        return sign | 0x7f80_0000;
    }
    if zero(raw) {
        return sign;
    }
    let mag = units(raw).unsigned_abs();
    let top = 127 - mag.leading_zeros();
    let fraction = if top >= 23 {
        mag >> (top - 23)
    } else {
        mag << (23 - top)
    };
    sign | ((top + 103) << 23) | ((fraction as u32) & 0x007f_ffff)
}

fn product(a: u16, b: u16, acc: Option<u16>, flags: &mut u128) -> u16 {
    let c = acc.unwrap_or(0);
    let bad = (infinite(a) && zero(b)) || (infinite(b) && zero(a));
    if bad && !snan(c) {
        return invalid(flags);
    }
    if let Some(value) = propagate(&[c, a, b], flags) {
        return value;
    }
    let sign = (a ^ b) & SIGN;
    if infinite(a) || infinite(b) {
        if infinite(c) && c & SIGN != sign {
            return invalid(flags);
        }
        return sign | INF;
    }
    if infinite(c) {
        return c;
    }
    let exact = units(a) * units(b) + (units(c) << 24);
    if exact == 0 {
        return if acc.is_none() || zero(c) && c & SIGN == sign {
            sign
        } else {
            0
        };
    }
    round(
        if exact < 0 { SIGN } else { 0 },
        exact.unsigned_abs(),
        48,
        flags,
    )
}

fn divide(a: u16, b: u16, flags: &mut u128) -> u16 {
    let sign = (a ^ b) & SIGN;
    if (infinite(a) && infinite(b)) || (zero(a) && zero(b)) {
        return invalid(flags);
    }
    if infinite(a) {
        return sign | INF;
    }
    if infinite(b) {
        return sign;
    }
    if zero(b) {
        *flags |= DIVIDE_BY_ZERO;
        return sign | INF;
    }
    // The quotient has 40 extra fractional bits even for a subnormal
    // destination. Collapse its remainder into the low sticky bit.
    let num = units(a).unsigned_abs() << 64;
    let den = units(b).unsigned_abs();
    let q = num / den;
    round(sign, q | u128::from(q * den != num), 64, flags)
}

fn sqrt(x: u16, flags: &mut u128) -> u16 {
    if zero(x) {
        return x;
    }
    if x & SIGN != 0 {
        return invalid(flags);
    }
    if infinite(x) {
        return x;
    }
    let n = units(x).unsigned_abs() << 72;
    let root = n.isqrt();
    round(0, root | u128::from(root * root != n), 48, flags)
}

fn lane(op: Op, a: u16, b: u16, acc: u16, flags: &mut u128) -> Option<u16> {
    use Op::*;
    let output = match op {
        Abs => a & !SIGN,
        Negate => a ^ SIGN,
        FusedMultiplyAdd | FusedMultiplyAddElement => product(a, b, Some(acc), flags),
        FusedMultiplySubtract | FusedMultiplySubtractElement => {
            product(a ^ SIGN, b, Some(acc), flags)
        }
        Multiply | MultiplyElement => product(a, b, None, flags),
        Equal | Greater | GreaterEqual | AbsoluteGreater | AbsoluteGreaterEqual | EqualZero
        | GreaterZero | GreaterEqualZero | LessZero | LessEqualZero => {
            let rhs = if op.operand_count() == 1 { 0 } else { b };
            let yes = if nan(a) || nan(rhs) {
                if !matches!(op, Equal | EqualZero) || snan(a) || snan(rhs) {
                    *flags |= INVALID
                }
                false
            } else {
                let x = units(a);
                let y = units(rhs);
                match op {
                    Equal | EqualZero => x == y,
                    Greater | GreaterZero => x > y,
                    GreaterEqual | GreaterEqualZero => x >= y,
                    AbsoluteGreater => x.abs() > y.abs(),
                    AbsoluteGreaterEqual => x.abs() >= y.abs(),
                    LessZero => x < 0,
                    LessEqualZero => x <= 0,
                    _ => return None,
                }
            };
            if yes { u16::MAX } else { 0 }
        }
        Maximum | Minimum | MaximumNumber | MinimumNumber | PairMaximum | PairMinimum
        | PairMaximumNumber | PairMinimumNumber => {
            let number = matches!(
                op,
                MaximumNumber | MinimumNumber | PairMaximumNumber | PairMinimumNumber
            );
            let max = matches!(
                op,
                Maximum | MaximumNumber | PairMaximum | PairMaximumNumber
            );
            if number && nan(a) != nan(b) && !snan(a) && !snan(b) {
                if nan(a) { b } else { a }
            } else if let Some(value) = propagate(&[a, b], flags) {
                value
            } else if units(a) == units(b) {
                if max { a & b } else { a | b }
            } else if (units(a) > units(b)) == max {
                a
            } else {
                b
            }
        }
        Divide => propagate(&[a, b], flags).unwrap_or_else(|| divide(a, b, flags)),
        SquareRoot => propagate(&[a], flags).unwrap_or_else(|| sqrt(a, flags)),
        Add | PairAdd | Subtract | AbsoluteDifference => {
            let value = if let Some(value) = propagate(&[a, b], flags) {
                value
            } else {
                let rhs = if matches!(op, Subtract | AbsoluteDifference) {
                    b ^ SIGN
                } else {
                    b
                };
                if infinite(a) && infinite(rhs) && a != rhs {
                    invalid(flags)
                } else if infinite(a) {
                    a
                } else if infinite(rhs) {
                    rhs
                } else {
                    let sum = units(a) + units(rhs);
                    let sign = if sum == 0 {
                        a & rhs & SIGN
                    } else if sum < 0 {
                        SIGN
                    } else {
                        0
                    };
                    round(sign, sum.unsigned_abs(), 24, flags)
                }
            };
            if op == AbsoluteDifference {
                value & !SIGN
            } else {
                value
            }
        }
        _ => return None,
    };
    Some(output)
}

pub(super) fn evaluate(
    op: Op,
    bits: u16,
    inputs: [u128; 3],
    previous: u128,
) -> Option<(u128, u128)> {
    use Op::*;
    let mut flags = 0;
    let mut output = 0;
    let part = |index: usize, i: u16| (inputs[index] >> (16 * i)) as u16;
    match op {
        NarrowConvert { upper } => {
            for i in 0..4 {
                let raw = (inputs[0] >> (i * 32)) as u32;
                output |= u128::from(narrow(raw, &mut flags)) << (i * 16);
            }
            if upper {
                output = (output << 64) | u128::from(previous as u64)
            }
        }
        WidenConvert { upper } => {
            for i in 0..4 {
                let raw = part(0, i + u16::from(upper) * 4);
                output |= u128::from(widen(raw, &mut flags)) << (i * 32)
            }
        }
        _ => {
            let count = bits / 16;
            let paired = matches!(
                op,
                PairAdd | PairMinimum | PairMaximum | PairMinimumNumber | PairMaximumNumber
            );
            let offset = usize::from(op.operand_count() == 3);
            for i in 0..count {
                let (a, b) = if paired {
                    let index = usize::from(i >= count / 2);
                    let lo = (2 * i) % count;
                    (part(index, lo), part(index, lo + 1))
                } else {
                    (
                        part(offset, i),
                        part(offset + 1, if op.indexed() { 0 } else { i }),
                    )
                };
                output |= u128::from(lane(op, a, b, part(0, i), &mut flags)?) << (16 * i);
            }
        }
    }
    Some((output, flags))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_binary16_value_widens_exactly_and_round_trips() {
        for raw in 0..=u16::MAX {
            let mut flags = 0;
            let encoded = widen(raw, &mut flags);
            assert_eq!(flags, u128::from(snan(raw)));
            let actual = narrow(encoded, &mut flags);
            assert_eq!(
                actual,
                if nan(raw) { raw | QUIET } else { raw },
                "{raw:04x}"
            );
            assert_eq!(flags, u128::from(snan(raw)));
            if !nan(raw) && !infinite(raw) {
                let expected = if zero(raw) {
                    u32::from(raw & SIGN) << 16
                } else {
                    ((units(raw) as f32) * (1.0 / 16_777_216.0)).to_bits()
                };
                assert_eq!(encoded, expected, "{raw:04x}");
            }
        }
    }

    #[test]
    fn every_finite_narrowing_midpoint_checks_neighbors_and_ties() {
        for lo in 0..0x7bffu16 {
            let mut ignored = 0;
            let a = f32::from_bits(widen(lo, &mut ignored));
            let b = f32::from_bits(widen(lo + 1, &mut ignored));
            let mid = ((a + b) * 0.5).to_bits();
            for (bits, expected) in [(mid - 1, lo), (mid, lo + (lo & 1)), (mid + 1, lo + 1)] {
                for sign in [0, SIGN] {
                    let mut flags = 0;
                    assert_eq!(
                        narrow(bits | (u32::from(sign) << 16), &mut flags),
                        expected | sign,
                        "{bits:08x}"
                    );
                    assert_eq!(flags, INEXACT | if lo < 0x0400 { UNDERFLOW } else { 0 });
                }
            }
        }
    }

    #[test]
    fn fused_lane_uses_one_rounding_and_preserves_sticky_exceptions() {
        // (1 + 2^-10)(1 - 2^-10) - 1 equals -2^-20. Rounding
        // the product first would turn the final answer into zero.
        let mut flags = OVERFLOW;
        assert_eq!(product(0x3c01, 0x3bfe, Some(0xbc00), &mut flags), 0x8010);
        assert_eq!(flags, OVERFLOW);
        assert_eq!(product(INF, 0, Some(0x7e01), &mut flags), DEFAULT_NAN);
        assert_eq!(flags, OVERFLOW | INVALID);
        assert_eq!(divide(0xbc00, 0, &mut flags), SIGN | INF);
        assert_eq!(flags, OVERFLOW | INVALID | DIVIDE_BY_ZERO);
    }
}
