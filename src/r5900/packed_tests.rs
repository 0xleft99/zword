//! Independent lane and instruction tests for output revision 1 (issue #137).
use super::tests::record;
use super::*;
use crate::decompile::eval::Machine;
use R5900PackedOp::*;

const SCHEMA: u32 = R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;

#[test]
fn r5900_packed_decode_lift_and_access_agree() {
    assert_eq!(R5900PackedOp::CASES.len(), 64);
    for &(code, op) in R5900PackedOp::CASES {
        let (rs, rt, sa) = match op.inputs() {
            Inputs::Rs => (4, 0, 0),
            Inputs::Rt => (0, 5, 0),
            Inputs::Shift => (0, 5, 31),
            _ => (4, 5, 0),
        };
        let word = 0x70001000 | rs << 21 | rt << 16 | sa << 6 | code;
        let rec = record(word);
        let (_, decoded) = decode(&rec).unwrap();
        assert_eq!(decoded.text.split_whitespace().next(), Some(op.mnemonic()));
        assert_eq!(decoded.reads, (1 << rs | 1 << rt) & !1);
        assert_eq!(decoded.writes, 4);
        assert_eq!(extended(&rec, SCHEMA, false).status, LiftStatus::Opaque);
        let row = extended(&rec, SCHEMA, true);
        if op == Qfsrv {
            assert!(defined_domain_partial(&row));
        } else {
            assert_eq!(row.status, LiftStatus::Exact);
        }
        let [
            Effect::Write {
                destination: Location::Register { slice },
                value,
                ..
            },
        ] = row.effects.as_slice()
        else {
            panic!("{row:?}")
        };
        assert_eq!(slice.root, "r5900_r2");
        assert_eq!(slice.bits, if op == Plzcw { 64 } else { 128 });
        let Value::R5900Packed {
            op: actual,
            operands,
        } = value
        else {
            panic!("{value:?}")
        };
        assert_eq!(*actual, op);
        assert!(op.valid_operands(operands));
        assert!(!op.valid_operands(&operands[1..]));
        assert!(!op.valid_operands(&[constant(1, 128)]));
        let encoded = serde_json::to_vec(value).unwrap();
        assert_eq!(&serde_json::from_slice::<Value>(&encoded).unwrap(), value);
        let m = Machine::new(42);
        let x = m.register("r5900_r4").unwrap();
        let y = m.register("r5900_r5").unwrap();
        let args = match op.inputs() {
            Inputs::Rs => vec![x as u64 as u128],
            Inputs::Rt => vec![y],
            Inputs::RtRs => vec![y, x],
            Inputs::Shift => vec![y, 31],
            Inputs::Pair => vec![x, y],
            Inputs::Funnel => vec![x, y, m.register(SHIFT_AMOUNT).unwrap()],
        };
        assert_eq!(m.value(value).unwrap(), op.evaluate(&args), "{op:?}");
        let discard = extended(&record(word & !(31 << 11)), SCHEMA, true);
        assert_eq!(discard.effects.as_slice(), [Effect::Nop]);
        if rs == 0 || rt == 0 {
            let invalid = word | 1 << if rs == 0 { 21 } else { 16 };
            assert!(decode(&record(invalid)).is_none());
            assert_eq!(
                extended(&record(invalid), SCHEMA, true).status,
                LiftStatus::Opaque
            );
        }
    }
}

#[test]
fn r5900_packed_arithmetic_matches_native_widths() {
    // Exercise lane overflow with Rust's fixed-width primitives. The
    // implementation instead computes signed intermediates at 64 bits.
    macro_rules! check {
        ($ty:ty,$st:ty,$a:expr,$b:expr,$($op:ident => $f:expr),+ $(,)?)=>{
            $(
                let mut expected=0u128;
                for n in (0..128).step_by(<$ty>::BITS as usize) {
                    let x=($a>>n)as $ty;
                    let y=($b>>n)as $ty;
                    let f:fn($ty,$ty,$st,$st)->$ty=$f;
                    expected|=u128::from(f(x,y,x as $st,y as $st))<<n;
                }
                let args=[$a,$b];
                assert_eq!($op.evaluate(&args[..$op.operand_bits().len()]),Some(expected),"{:?}",$op);
            )+
        }
    }
    for seed in 0..32 {
        let m = Machine::new(seed);
        let a = if seed == 0 {
            0x800000008000800080ff7f0101020304u128
        } else {
            m.register("r5900_r4").unwrap()
        };
        let b = if seed == 0 {
            0xffffffff7fff8000ff0180ff01020304u128
        } else {
            m.register("r5900_r5").unwrap()
        };
        check!(u8,i8,a,b,
            Paddb=>|x,y,_,_|x.wrapping_add(y),
            Psubb=>|x,y,_,_|x.wrapping_sub(y),
            Paddub=>|x,y,_,_|x.saturating_add(y),
            Psubub=>|x,y,_,_|x.saturating_sub(y),
            Paddsb=>|_,_,x,y|x.saturating_add(y) as u8,
            Psubsb=>|_,_,x,y|x.saturating_sub(y) as u8,
            Pceqb=>|x,y,_,_|if x==y{u8::MAX}else{0},
            Pcgtb=>|_,_,x,y|if x>y{u8::MAX}else{0},
        );
        check!(u16,i16,a,b,
            Paddh=>|x,y,_,_|x.wrapping_add(y),
            Psubh=>|x,y,_,_|x.wrapping_sub(y),
            Padduh=>|x,y,_,_|x.saturating_add(y),
            Psubuh=>|x,y,_,_|x.saturating_sub(y),
            Paddsh=>|_,_,x,y|x.saturating_add(y) as u16,
            Psubsh=>|_,_,x,y|x.saturating_sub(y) as u16,
            Pceqh=>|x,y,_,_|if x==y{u16::MAX}else{0},
            Pcgth=>|_,_,x,y|if x>y{u16::MAX}else{0},
            Pabsh=>|_,_,x,_|x.saturating_abs() as u16,
            Pminh=>|_,_,x,y|x.min(y) as u16,
            Pmaxh=>|_,_,x,y|x.max(y) as u16,
        );
        check!(u32,i32,a,b,
            Paddw=>|x,y,_,_|x.wrapping_add(y),
            Psubw=>|x,y,_,_|x.wrapping_sub(y),
            Padduw=>|x,y,_,_|x.saturating_add(y),
            Psubuw=>|x,y,_,_|x.saturating_sub(y),
            Paddsw=>|_,_,x,y|x.saturating_add(y) as u32,
            Psubsw=>|_,_,x,y|x.saturating_sub(y) as u32,
            Pceqw=>|x,y,_,_|if x==y{u32::MAX}else{0},
            Pcgtw=>|_,_,x,y|if x>y{u32::MAX}else{0},
            Pabsw=>|_,_,x,_|x.saturating_abs() as u32,
            Pminw=>|_,_,x,y|x.min(y) as u32,
            Pmaxw=>|_,_,x,y|x.max(y) as u32,
        );
    }
    assert_eq!(
        Padsbh.evaluate(&[0, 0x0001_0001_0001_0001_0001_0001_0001_0001]),
        Some(0x0001_0001_0001_0001_ffff_ffff_ffff_ffff)
    );
}

#[test]
fn r5900_packed_permutations_preserve_lane_order() {
    let a = u128::from_le_bytes(core::array::from_fn(|i| (i + 16) as u8));
    let b = u128::from_le_bytes(core::array::from_fn(|i| i as u8));
    let pair = |op: R5900PackedOp| op.evaluate(&[a, b]).unwrap().to_le_bytes();
    let single = |op: R5900PackedOp| op.evaluate(&[b]).unwrap().to_le_bytes();
    assert_eq!(
        pair(Pcpyld),
        [0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23]
    );
    assert_eq!(
        pair(Pcpyud),
        [24, 25, 26, 27, 28, 29, 30, 31, 8, 9, 10, 11, 12, 13, 14, 15]
    );
    assert_eq!(
        pair(Pextlb),
        [0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23]
    );
    assert_eq!(
        pair(Pextub),
        [8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31]
    );
    assert_eq!(
        pair(Pextlh),
        [0, 1, 16, 17, 2, 3, 18, 19, 4, 5, 20, 21, 6, 7, 22, 23]
    );
    assert_eq!(
        pair(Pextuh),
        [8, 9, 24, 25, 10, 11, 26, 27, 12, 13, 28, 29, 14, 15, 30, 31]
    );
    assert_eq!(
        pair(Pextlw),
        [0, 1, 2, 3, 16, 17, 18, 19, 4, 5, 6, 7, 20, 21, 22, 23]
    );
    assert_eq!(
        pair(Pextuw),
        [8, 9, 10, 11, 24, 25, 26, 27, 12, 13, 14, 15, 28, 29, 30, 31]
    );
    assert_eq!(
        pair(Ppacb),
        [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30]
    );
    assert_eq!(
        pair(Ppach),
        [0, 1, 4, 5, 8, 9, 12, 13, 16, 17, 20, 21, 24, 25, 28, 29]
    );
    assert_eq!(
        pair(Ppacw),
        [0, 1, 2, 3, 8, 9, 10, 11, 16, 17, 18, 19, 24, 25, 26, 27]
    );
    assert_eq!(
        pair(Pinth),
        [0, 1, 24, 25, 2, 3, 26, 27, 4, 5, 28, 29, 6, 7, 30, 31]
    );
    assert_eq!(
        pair(Pinteh),
        [0, 1, 16, 17, 4, 5, 20, 21, 8, 9, 24, 25, 12, 13, 28, 29]
    );
    assert_eq!(
        single(Pcpyh),
        [0, 1, 0, 1, 0, 1, 0, 1, 8, 9, 8, 9, 8, 9, 8, 9]
    );
    assert_eq!(
        single(Pexeh),
        [4, 5, 2, 3, 0, 1, 6, 7, 12, 13, 10, 11, 8, 9, 14, 15]
    );
    assert_eq!(
        single(Pexew),
        [8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15]
    );
    assert_eq!(
        single(Pexch),
        [0, 1, 4, 5, 2, 3, 6, 7, 8, 9, 12, 13, 10, 11, 14, 15]
    );
    assert_eq!(
        single(Pexcw),
        [0, 1, 2, 3, 8, 9, 10, 11, 4, 5, 6, 7, 12, 13, 14, 15]
    );
    assert_eq!(
        single(Prevh),
        [6, 7, 4, 5, 2, 3, 0, 1, 14, 15, 12, 13, 10, 11, 8, 9]
    );
    assert_eq!(
        single(Prot3w),
        [4, 5, 6, 7, 8, 9, 10, 11, 0, 1, 2, 3, 12, 13, 14, 15]
    );
    let pixels = 0x00008000_00007c00_000003e0_0000001f;
    let expanded = 0x80000000_00f80000_0000f800_000000f8;
    assert_eq!(Pext5.evaluate(&[pixels]), Some(expanded));
    assert_eq!(Ppac5.evaluate(&[expanded]), Some(pixels));
    assert_eq!(Plzcw.evaluate(&[0x80000000_ffffffff]), Some(31));
    assert_eq!(Plzcw.evaluate(&[0x00000001_00000000]), Some(30 << 32 | 31));
    for bytes in 0..16usize {
        let got = Qfsrv
            .evaluate(&[a, b, bytes as u128 * 8])
            .unwrap()
            .to_le_bytes();
        assert_eq!(got, core::array::from_fn(|i| (i + bytes) as u8));
    }
    for invalid in [1, 7, 127, 128, 256, u128::MAX] {
        assert_eq!(Qfsrv.evaluate(&[a, b, invalid]), None);
    }
}

#[test]
fn r5900_packed_shifts_have_word_local_counts_and_signs() {
    let x = 0x12345678_80018001_deadbeef_7fffffff;
    for n in 0..32u32 {
        let args = [x, u128::from(n)];
        for (op, width) in [
            (Psllw, 32u32),
            (Psrlw, 32),
            (Psraw, 32),
            (Psllh, 16),
            (Psrlh, 16),
            (Psrah, 16),
        ] {
            let got = op.evaluate(&args).unwrap();
            for offset in (0..128).step_by(width as usize) {
                let w = (x >> offset) as u32;
                let expected = match op {
                    Psllw => w << n,
                    Psrlw => w >> n,
                    Psraw => ((w as i32) >> n) as u32,
                    Psllh => u32::from((w as u16).wrapping_shl(n)),
                    Psrlh => u32::from((w as u16).wrapping_shr(n)),
                    Psrah => u32::from((w as i16).wrapping_shr(n) as u16),
                    _ => unreachable!(),
                };
                assert_eq!((got >> offset) & ((1 << width) - 1), u128::from(expected));
            }
        }
        let shifts = u128::from(31 - n) << 64 | u128::from(n + 32);
        for op in [Psllvw, Psrlvw, Psravw] {
            let got = op.evaluate(&[x, shifts]).unwrap();
            for (offset, s) in [(0, n), (64, 31 - n)] {
                let v = (x >> offset) as u32;
                let expected = match op {
                    Psllvw => (v << s) as i32,
                    Psrlvw => (v >> s) as i32,
                    _ => (v as i32) >> s,
                };
                assert_eq!((got >> offset) as i64, i64::from(expected));
            }
        }
    }
    for (rt, step) in [(24, 8u128), (25, 16)] {
        for n in 0..32 {
            let row = extended(&record(1 << 26 | 4 << 21 | rt << 16 | n), SCHEMA, true);
            assert!(defined_domain_partial(&row));
            let [Effect::Write { value, .. }] = row.effects.as_slice() else {
                panic!()
            };
            let m = Machine::new(u64::from(n));
            let x = m.register("r5900_r4").unwrap();
            let expected = ((x ^ u128::from(n)) % (128 / step)) * step;
            assert_eq!(m.value(value).unwrap(), Some(expected));
        }
    }
}
