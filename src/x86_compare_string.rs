//! SSE4.2 implicit-length string index comparisons. One packed result
//! feeds the ECX write (low dword) and the arithmetic flags (high dword).
//! See Intel SDM volume 2B, section 4.1 and PCMPISTRI.
use super::{operand, write};
use crate::ir::{
    BinaryOp, Effect, FlagRule, Location, PackedBinaryOp, Value, X86PackedOp, read, register_slice,
};
use iced_x86::{Code, Instruction, OpKind, Register};

pub(in crate::ir) fn lift(i: &Instruction) -> Option<Vec<Effect>> {
    if !matches!(
        i.code(),
        Code::Pcmpistri_xmm_xmmm128_imm8 | Code::VEX_Vpcmpistri_xmm_xmmm128_imm8
    ) || i.is_invalid()
        || i.has_lock_prefix()
        || i.op_count() != 3
        || i.op2_kind() != OpKind::Immediate8
        || i.immediate8() >= 128
        || !i.op0_register().is_xmm()
        || i.op0_register().number() >= 16
        || match i.op1_kind() {
            OpKind::Register => !i.op1_register().is_xmm() || i.op1_register().number() >= 16,
            OpKind::Memory => i.memory_size().size() != 16,
            _ => true,
        }
    {
        return None;
    }
    let control = i.immediate8();
    let value = Value::PackedBinary {
        op: PackedBinaryOp::X86(X86PackedOp::StringIndex { control }),
        lane_bits: if control & 1 == 0 { 8 } else { 16 },
        bits: 128,
        left: Box::new(read(operand(i, 0, 128)?)),
        right: Box::new(read(operand(i, 1, 128)?)),
    };
    let dst = Location::Register {
        slice: register_slice(Register::ECX)?,
    };
    Some(vec![
        write(dst, value.clone(), true),
        Effect::Flags {
            op: BinaryOp::Or,
            rule: FlagRule::X86StringIndex,
            bits: 64,
            left: value,
            right: Value::Constant { value: 0, bits: 64 },
        },
    ])
}

/// Check the complete shape before coalescing the two references to
/// the same read. Do not accept unrelated or partially edited effects.
pub(crate) fn shared(effects: &[Effect]) -> Option<(&Location, &Value)> {
    let [
        Effect::Write {
            destination: dst @ Location::Register { slice },
            value,
            zero_extend_upper: true,
        },
        Effect::Flags {
            op: BinaryOp::Or,
            rule: FlagRule::X86StringIndex,
            bits: 64,
            left,
            right: Value::Constant { value: 0, bits: 64 },
        },
    ] = effects
    else {
        return None;
    };
    let Value::PackedBinary {
        op: PackedBinaryOp::X86(op @ X86PackedOp::StringIndex { .. }),
        bits: 128,
        lane_bits,
        left: a,
        right: b,
    } = value
    else {
        return None;
    };
    // Only compare bounded leaves. ComputedByte can contain arbitrary
    // recursively nested input and is never a SIMD operand.
    for slot in [a, b] {
        let Value::Read { location } = slot.as_ref() else {
            return None;
        };
        if !matches!(location.as_ref(),Location::Register{slice} if slice.bits==128 && slice.low_bit==0)
            && !matches!(location.as_ref(), Location::Memory { bits: 128, .. })
        {
            return None;
        }
    }
    (slice.bits == 32
        && slice.low_bit == 0
        && slice.root.as_str() == "rcx"
        && op.accepts(128, *lane_bits)
        && value == left)
        .then_some((dst, value))
}

pub(super) fn evaluate(a: u128, b: u128, control: u8) -> u128 {
    let bits = if control & 1 == 0 { 8 } else { 16 };
    let count = 128 / bits;
    let signed = control & 2 != 0;
    let lane = |x: u128, j: u32| {
        let raw = ((x >> (bits * j)) & ((1 << bits) - 1)) as i32;
        if signed {
            (raw << (32 - bits)) >> (32 - bits)
        } else {
            raw
        }
    };
    let len = |x| (0..count).find(|&i| lane(x, i) == 0).unwrap_or(count);
    let m = len(a);
    let n = len(b);
    let mut hits = 0u32;
    for j in 0..count {
        let y = lane(b, j);
        let matches = match control >> 2 & 3 {
            0 => j < n && (0..m).any(|i| lane(a, i) == y),
            1 => j < n && (0..m / 2).any(|k| lane(a, k * 2) <= y && y <= lane(a, k * 2 + 1)),
            2 => (j >= m && j >= n) || (j < m && j < n && lane(a, j) == y),
            // Only comparisons that fit in this 128-bit window
            // participate. An invalid needle element always matches.
            _ => (0..m.min(count - j)).all(|i| j + i < n && lane(a, i) == lane(b, j + i)),
        };
        let invert = match (control >> 4) & 3 {
            1 => true,
            3 => j < n,
            _ => false,
        };
        if matches != invert {
            hits |= 1 << j;
        }
    }
    let index = if hits == 0 {
        count
    } else if control & 64 == 0 {
        hits.trailing_zeros()
    } else {
        31 - hits.leading_zeros()
    };
    let flags = u128::from(hits != 0)
        | (u128::from(n < count) << 6)
        | (u128::from(m < count) << 7)
        | (u128::from(hits & 1) << 11);
    u128::from(index) | (flags << 32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{decode_x86, test_x64_graph};
    use crate::decompile::eval;
    #[test]
    fn string_index_zero_termination_ranges_and_partial_matches() {
        let word = |s: &[u8]| {
            let mut bytes = [0u8; 16];
            bytes[..s.len()].copy_from_slice(s);
            u128::from_le_bytes(bytes)
        };
        let check = |a: &[u8], b: &[u8], control, index: u32, expected: [bool; 4]| {
            let v = evaluate(word(a), word(b), control);
            let f = eval::flags(
                FlagRule::X86StringIndex,
                BinaryOp::Or,
                Some(v),
                Some(0),
                64,
                None,
            )
            .unwrap();
            assert_eq!(v as u32, index);
            assert_eq!([f.cf, f.zf, f.sf, f.of], expected.map(Some));
            assert_eq!((f.pf, f.af), (Some(false), Some(false)));
        };
        check(b"ae\0x", b"xefea", 0, 1, [true, true, true, false]);
        check(b"ae\0x", b"xefea", 64, 4, [true, true, true, false]);
        check(b"azx", b"9b\0z", 4, 1, [true, true, true, false]);
        check(&[0xff, 0x7f], &[4, 0xff], 6, 0, [true, true, true, true]);
        check(&[0xff, 0x7f], &[4, 0xff], 4, 16, [false, true, true, false]);
        check(b"ad", b"ab", 0x18, 1, [true, true, true, false]);
        check(b"ad", b"ab", 0x38, 1, [true, true, true, false]);
        check(
            b"abcd",
            b"12345678901234ab",
            12,
            14,
            [true, false, true, false],
        );
        check(b"abcd", b"12ab", 12, 16, [false, true, true, false]);
        check(&[1, 0], &[0, 1, 1, 0], 1, 1, [true, true, true, false]);
        check(
            &[1, 0],
            &[0, 1, 0, 0, 1, 0],
            1,
            8,
            [false, true, true, false],
        );
    }
    #[test]
    fn string_index_validates_both_outputs_and_reads_memory_once() {
        let mut bytes = [0x66, 0x0f, 0x3a, 0x63, 0x01, 0];
        for control in 0..=255 {
            bytes[5] = control;
            let insn = decode_x86(64, &bytes, 0);
            let mut effects = lift(&insn);
            let expected = control < 128;
            assert_eq!(effects.is_some(), expected);
            assert_eq!(
                crate::ir::graph_has_x86_packed_lanes(&test_x64_graph(&bytes, 0x1000, 0x1000)),
                expected
            );
            if let Some(ref mut effects) = effects {
                assert!(shared(effects).is_some());
                if let Effect::Flags { right, .. } = &mut effects[1] {
                    *right = Value::Constant { bits: 64, value: 1 };
                }
                assert!(shared(effects).is_none());
            }
        }
        assert!(
            eval::flags(
                FlagRule::X86StringIndex,
                BinaryOp::Or,
                Some(0),
                Some(0),
                32,
                None
            )
            .is_err()
        );
        let f = eval::flags(
            FlagRule::X86StringIndex,
            BinaryOp::Or,
            None,
            Some(0),
            64,
            None,
        )
        .unwrap();
        assert_eq!([f.cf, f.zf, f.sf, f.of], [None; 4]);
        assert_eq!((f.pf, f.af), (Some(false), Some(false)));
    }

    #[test]
    fn string_index_uses_the_input_rcx_once_when_both_results_are_live() {
        use crate::decompile::{
            hir::Op,
            pipeline::{self, Context},
            structure_check::{self, TextCheck},
        };
        for prefix in [[0x66, 0x0f, 0x3a], [0xc4, 0xe3, 0x79]] {
            let mut code = vec![0xf3, 0x0f, 0x6f, 0x02]; // movdqu xmm0,[rdx]
            code.extend_from_slice(&prefix);
            code.extend_from_slice(&[
                0x63, 0x01, 0x0c, // (v)pcmpistri xmm0,[rcx],equal ordered
                0x0f, 0x92, 0xc0, // setb al
                0x0f, 0xb6, 0xc0, // movzx eax,al
                0x01, 0xc8, 0xc3, // add eax,ecx ; ret
            ]);
            let graph = test_x64_graph(&code, 0x1000, 0x1000);
            let p = pipeline::run(&graph, &Context::current());
            let text = p.decompilation.text();
            assert_eq!(p.ir.opaque_count + p.ir.partial_count, 0, "{text}");
            assert_eq!(
                p.ssa
                    .hir()
                    .unwrap()
                    .values
                    .iter()
                    .filter(|v| matches!(v.op, Op::Load { .. }))
                    .count(),
                2,
                "{text}"
            );
            assert_eq!(text.matches("pcmpistri_0x0c").count(), 1, "{text}");
            assert_eq!(
                structure_check::check(&p.ir, &p, 0..64),
                TextCheck::Passed { compared: 64 },
                "{text}"
            );
            let m = eval::Machine::new(5);
            let a = m.register("rdx").unwrap() as u64;
            let b = m.register("rcx").unwrap() as u64;
            let mut image = vec![];
            for (address, bytes) in [(a, b"abc\0".as_slice()), (b, b"123abc\0".as_slice())] {
                for i in 0..16 {
                    image.push((
                        address.wrapping_add(i as u64),
                        bytes.get(i).copied().unwrap_or(0),
                    ));
                }
            }
            let out = eval::run_ir_with_image(&p.ir, 5, 10, &image)
                .unwrap()
                .machine;
            assert_eq!(out.register("rcx"), Some(3));
            assert_eq!(out.register("rax"), Some(4));
        }
    }
}
