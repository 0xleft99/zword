//! SSE and SSE2 data results shared by the native validator and emulator.
//! Round to nearest-even, masked exceptions, gradual underflow. Floating
//! exception status is independent of these results and is not computed.

use super::X86FloatOp;
use X86FloatOp::*;

/// The destination is already merged for scalar operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Output {
    Data(u128),
    Flags { cf: bool, pf: bool, zf: bool },
}

fn low_mask(bits: u16) -> u128 {
    (1u128 << bits) - 1
}

fn float(value: u128, bits: u16) -> f64 {
    if bits == 32 {
        f64::from(f32::from_bits(value as u32))
    } else {
        f64::from_bits(value as u64)
    }
}

/// Use exactly the lane's precision. Handle invalid results and payload
/// selection explicitly to avoid relying on the host's choice of NaN.
fn lane(op: X86FloatOp, bits: u16, a: u128, b: u128) -> Option<u128> {
    let (x, y) = (float(a, bits), float(b, bits));
    let (a, b) = (a & low_mask(bits), b & low_mask(bits));
    // Equal zeros and unordered pairs select the unmodified source.
    match op {
        Minimum => return Some(if x < y { a } else { b }),
        Maximum => return Some(if x > y { a } else { b }),
        _ => {}
    }
    let quiet = if bits == 32 { 1 << 22 } else { 1 << 51 };
    if op != SquareRoot && x.is_nan() {
        return Some(a | quiet);
    }
    if y.is_nan() {
        return Some(b | quiet);
    }
    macro_rules! compute {
        ($x:expr,$y:expr,$invalid:expr) => {{
            let (x, y) = ($x, $y);
            let v = match op {
                Add => x + y,
                Subtract => x - y,
                Multiply => x * y,
                Divide => x / y,
                SquareRoot => y.sqrt(),
                _ => return None,
            };
            if v.is_nan() {
                $invalid
            } else {
                u128::from(v.to_bits())
            }
        }};
    }
    Some(if bits == 32 {
        compute!(
            f32::from_bits(a as u32),
            f32::from_bits(b as u32),
            0xffc0_0000
        )
    } else {
        compute!(x, y, 0xfff8_0000_0000_0000)
    })
}

pub(crate) fn evaluate(
    op: X86FloatOp,
    bits: u16,
    integer_bits: Option<u16>,
    left: u128,
    source: u128,
) -> Option<Output> {
    if !matches!(bits, 32 | 64) {
        return None;
    }
    let conversion = op == FromSigned || op.to_integer() || op.is_packed_integer();
    if conversion != integer_bits.is_some()
        || integer_bits.is_some_and(|n| !matches!(n, 32 | 64) || op.is_packed() && n != 32)
        || matches!(op, Widen | PackedWiden) && bits != 64
        || matches!(op, Narrow | PackedNarrow) && bits != 32
    {
        return None;
    }
    if let Some(operation) = op.packed_arithmetic() {
        let mut result = 0;
        for i in 0..128 / bits {
            let start = i * bits;
            result |= lane(operation, bits, left >> start, source >> start)? << start;
        }
        return Some(Output::Data(result));
    }
    if op.is_packed() {
        return Some(Output::Data(x86_packed_convert(op, bits, source)));
    }
    let low = match op {
        CompareOrdered | CompareUnordered => {
            let (a, b) = (float(left, bits), float(source, bits));
            let unordered = a.is_nan() || b.is_nan();
            return Some(Output::Flags {
                cf: unordered || a < b,
                pf: unordered,
                zf: unordered || a == b,
            });
        }
        FromSigned => {
            let signed = if integer_bits? == 32 {
                i64::from(source as i32)
            } else {
                source as i64
            };
            if bits == 32 {
                u128::from((signed as f32).to_bits())
            } else {
                u128::from((signed as f64).to_bits())
            }
        }
        ToSigned | ToSignedTruncate => {
            let width = integer_bits?;
            let a = float(source, bits);
            let rounded = if op == ToSigned {
                a.round_ties_even()
            } else {
                a.trunc()
            };
            let indefinite = 1u128 << (width - 1);
            let limit = indefinite as f64;
            let value = if rounded >= -limit && rounded < limit {
                (rounded as i128) as u128 & low_mask(width)
            } else {
                indefinite
            };
            return Some(Output::Data(value));
        }
        Widen => x86_packed_convert(PackedWiden, 64, source),
        Narrow => x86_packed_convert(PackedNarrow, 32, source),
        other => lane(other, bits, left, source)?,
    };
    Some(Output::Data(
        (left & !low_mask(bits)) | (low & low_mask(bits)),
    ))
}

/// The 128-bit result of an SSE2 packed conversion
/// ([`X86FloatOp::is_packed`]) of `source` under the default MXCSR: round
/// to nearest even, exceptions masked. Lanes are numbered from the least
/// significant bit; `bits` is the floating-point lane width. Any other
/// operation gives zero.
fn x86_packed_convert(op: X86FloatOp, bits: u16, source: u128) -> u128 {
    let dword = |lane: u32| (source >> (32 * lane)) as u32;
    let qword = |lane: u32| (source >> (64 * lane)) as u64;
    // A single-precision lane as a double: exact, and a NaN keeps its sign
    // and the high payload bits and becomes quiet.
    let widen = |lane: u32| -> u64 {
        let single = dword(lane);
        if f32::from_bits(single).is_nan() {
            (u64::from(single >> 31) << 63)
                | (0x7ff << 52)
                | (1 << 51)
                | (u64::from(single & 0x007f_ffff) << 29)
        } else {
            f64::from(f32::from_bits(single)).to_bits()
        }
    };
    let narrow = |lane: u32| -> u32 {
        let double = qword(lane);
        if f64::from_bits(double).is_nan() {
            (((double >> 63) as u32) << 31)
                | (0xff << 23)
                | (1 << 22)
                | ((double >> 29) as u32 & 0x007f_ffff)
        } else {
            // Rounds to nearest even; overflows to infinity.
            (f64::from_bits(double) as f32).to_bits()
        }
    };
    // A signed doubleword, or the integer indefinite value when the
    // rounded value does not fit or the lane is a NaN.
    let to_signed = |value: f64| -> u32 {
        let rounded = if op == X86FloatOp::PackedToSigned {
            value.round_ties_even()
        } else {
            value.trunc()
        };
        if rounded.is_nan() || rounded >= 2_147_483_648.0 || rounded < -2_147_483_648.0 {
            0x8000_0000
        } else {
            rounded as i32 as u32
        }
    };
    let lanes32 = |lane: &dyn Fn(u32) -> u32, count: u32| -> u128 {
        (0..count).fold(0, |result, index| {
            result | (u128::from(lane(index)) << (32 * index))
        })
    };
    let lanes64 =
        |lane: &dyn Fn(u32) -> u64| -> u128 { u128::from(lane(0)) | (u128::from(lane(1)) << 64) };
    match (op, bits) {
        (X86FloatOp::PackedFromSigned, 64) => {
            lanes64(&|index| f64::from(dword(index) as i32).to_bits())
        }
        (X86FloatOp::PackedFromSigned, 32) => {
            lanes32(&|index| (dword(index) as i32 as f32).to_bits(), 4)
        }
        (X86FloatOp::PackedWiden, 64) => lanes64(&widen),
        (X86FloatOp::PackedNarrow, 32) => lanes32(&narrow, 2),
        (X86FloatOp::PackedToSigned | X86FloatOp::PackedToSignedTruncate, 32) => lanes32(
            &|index| to_signed(f64::from(f32::from_bits(dword(index)))),
            4,
        ),
        (X86FloatOp::PackedToSigned | X86FloatOp::PackedToSignedTruncate, 64) => {
            lanes32(&|index| to_signed(f64::from_bits(qword(index))), 2)
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::{Output, X86FloatOp::*, evaluate};
    #[test]
    fn lanes_minimum_nan_order_and_signed_zero() {
        let a = 0x7ff0_0000_0000_0042_8000_0000_0000_0000;
        let b = 0x4000_0000_0000_0000_0000_0000_0000_0000;
        for op in [PackedMinimum, PackedMaximum] {
            assert_eq!(evaluate(op, 64, None, a, b), Some(Output::Data(b)));
            assert_eq!(evaluate(op, 64, None, b, a), Some(Output::Data(a)));
        }
        assert_eq!(
            evaluate(PackedAdd, 64, None, a, b),
            Some(Output::Data(0x7ff8_0000_0000_0042_0000_0000_0000_0000))
        );
        assert_eq!(
            evaluate(
                PackedSquareRoot,
                32,
                None,
                0,
                0x4080_0000_c080_0000_8000_0000_0000_0000
            ),
            Some(Output::Data(0x4000_0000_ffc0_0000_8000_0000_0000_0000))
        );
        assert_eq!(
            evaluate(PackedDivide, 32, None, 0, 0),
            Some(Output::Data(0xffc0_0000_ffc0_0000_ffc0_0000_ffc0_0000))
        );
    }

    #[test]
    fn signed_rounding_invalid_results_and_preserved_lanes() {
        let cvt = |op, f: f64| evaluate(op, 64, Some(32), 0, f.to_bits().into());
        assert_eq!(cvt(ToSigned, 2.5), Some(Output::Data(2)));
        assert_eq!(cvt(ToSigned, 3.5), Some(Output::Data(4)));
        assert_eq!(
            cvt(ToSignedTruncate, -3.99),
            Some(Output::Data(0xffff_fffd))
        );
        for x in [f64::NAN, f64::INFINITY, -2147483649.0, 2147483648.0] {
            assert_eq!(cvt(ToSigned, x), Some(Output::Data(0x8000_0000)));
        }
        let upper = 0xabcd_0011_2233_4455_6677_8899_0000_0000;
        assert_eq!(
            evaluate(FromSigned, 32, Some(32), upper, 0xffff_ffff),
            Some(Output::Data(upper | 0xbf80_0000))
        );
        assert!(evaluate(PackedAdd, 16, None, 0, 0).is_none());
        assert!(evaluate(PackedSubtract, 64, Some(32), 0, 0).is_none());
        assert!(evaluate(PackedWiden, 32, None, 0, 0).is_none());
    }
}
