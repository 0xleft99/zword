//! #137. The scalar and packed instructions must observe the same four
//! state words, even when the destination aliases an input or is zero.
use super::tests::record;
use super::*;
use crate::decompile::eval::run_ir;
use crate::decompile::ssa_build::tests::function;
use crate::ir::IrBlock;
use crate::r5900::accumulator::{ROOTS, ResultWords};
use crate::ssa::Variable;
use R5900AccumulatorOp::*;

const SCHEMA: u32 = R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;
fn lift(word: u32) -> InstructionIr {
    extended(&record(word), SCHEMA, true)
}
fn inputs(a: u128, b: u128) -> [Option<u128>; 2] {
    [Some(a), Some(b)]
}
fn pair(low: u64, high: u64) -> u128 {
    u128::from(low) | (u128::from(high) << 64)
}
fn sign(w: u32) -> u64 {
    w as i32 as i64 as u64
}

#[test]
fn r5900_accumulator_catalog_validates_arity_reserved_fields_and_zero() {
    let var = |root: &str| Variable::Register { root: root.into() };
    assert_eq!(R5900AccumulatorOp::CASES.len(), 23);
    for &(code, op) in R5900AccumulatorOp::CASES {
        let args = match op.form() {
            Form::From => 2 << 11,
            Form::To => 4 << 21,
            Form::Product => 4 << 21 | 5 << 16 | 2 << 11,
            Form::Divide => 4 << 21 | 5 << 16,
        };
        let word = 0x70000000 | args | code;
        assert_eq!(R5900AccumulatorOp::decode(word), Some(op));
        let (_, decoded) = decode(&record(word)).unwrap();
        assert_eq!(decoded.text.split_whitespace().next(), Some(op.mnemonic()));
        assert_eq!(
            extended(&record(word), SCHEMA, false).status,
            LiftStatus::Opaque
        );
        let row = lift(word);
        let [
            Effect::R5900Accumulator {
                op: actual,
                operands,
                destination,
            },
        ] = row.effects.as_slice()
        else {
            panic!("{row:?}")
        };
        assert_eq!(op, *actual);
        let mut reads = Default::default();
        let writes = op.access(operands, *destination, &mut reads).unwrap();
        for (i, root) in ROOTS.iter().enumerate() {
            assert_eq!(reads.contains(&var(root)), op.reads().contains(&i));
            assert_eq!(writes.contains(&var(root)), op.writes().contains(&i));
        }
        for r in 1..=31 {
            let v = var(&format!("r5900_r{r}"));
            assert_eq!(reads.contains(&v), decoded.reads & (1 << r) != 0);
            assert_eq!(writes.contains(&v), decoded.writes & (1 << r) != 0);
        }
        assert!(op.access(operands, Some(32), &mut reads).is_none());
        assert!(op.access(&[reg(4, 64)], *destination, &mut reads).is_none());
        if op.restricted() {
            assert!(defined_domain_partial(&row));
            let mut changed = row.clone();
            changed.effects.push(Effect::Nop);
            assert!(!defined_domain_partial(&changed));
        } else {
            assert_eq!(row.status, LiftStatus::Exact);
        }
        match op.form() {
            Form::From => {
                assert_eq!(lift(word & !(31 << 11)).effects, [Effect::Nop]);
                assert!(decode(&record(word | 1 << 16)).is_none());
            }
            Form::To | Form::Divide => assert!(decode(&record(word | 1 << 11)).is_none()),
            Form::Product => {
                let discard = lift(word & !(31 << 11));
                let [
                    Effect::R5900Accumulator {
                        destination: None, ..
                    },
                ] = discard.effects.as_slice()
                else {
                    panic!()
                };
                assert_eq!(op.access(operands, None, &mut reads).unwrap(), writes[1..]);
            }
        }
    }
}

#[test]
fn r5900_packed_accumulator_from_and_to_halves() {
    let a = 0x12345678_76543210_badc0ffe_00ff0001;
    let b = 0xabcd0002_543210ff_ffffaabb_00030fff;
    let regs = [
        Some(a as u64),
        Some(b as u64),
        Some((a >> 64) as u64),
        Some((b >> 64) as u64),
    ];
    for (op, expected) in [
        (Pmflo, a),
        (Pmfhi, b),
        (PmfhlLw, 0x543210ff_76543210_00030fff_00ff0001),
        (PmfhlUw, 0xabcd0002_12345678_ffffaabb_badc0ffe),
        (PmfhlLh, 0x0002_10ff_5678_3210_aabb_0fff_0ffe_0001),
        (PmfhlSh, 0x8000_7fff_7fff_7fff_aabb_7fff_8000_7fff),
        (PmfhlSlw, 0x000000007fffffff_000000007fffffff),
    ] {
        assert_eq!(op.calculate([None; 2], regs).rd, Some(expected), "{op:?}");
    }
    let v = 0xfedcba98_76543210_11112222_33334444;
    let changed = PmthlLw.calculate(inputs(v, 0), regs);
    assert_eq!(
        changed.acc,
        [
            Some(0xbadc0ffe33334444),
            Some(0xffffaabb11112222),
            Some(0x1234567876543210),
            Some(0xabcd0002fedcba98)
        ]
    );
    assert_eq!(PmfhlLw.calculate([None; 2], changed.acc).rd, Some(v));
    assert_eq!(
        PmfhlUw.calculate([None; 2], changed.acc).rd,
        PmfhlUw.calculate([None; 2], regs).rd
    );
    let clamp = [Some(0), Some(u64::MAX), Some(0xffffffff), Some(u64::MAX)];
    assert_eq!(
        PmfhlSlw.calculate([None; 2], clamp).rd,
        Some(pair(0xffff_ffff_8000_0000, u64::MAX))
    );
    for (to, from) in [(Pmthi, Pmfhi), (Pmtlo, Pmflo)] {
        let state = to.calculate([Some(v), None], [None; 4]).acc;
        assert_eq!(from.calculate([None; 2], state).rd, Some(v));
    }
}
#[test]
fn r5900_parallel_word_products_retain_both_signs_and_old_accumulators() {
    let prior = [
        Some(0x1ffffffff),
        Some(0xaaaaaaaa_76543210),
        Some(2),
        Some(0xaabbccdd_10000000),
    ];
    let values = [0, 1, 2, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff];
    for x in values {
        for y in values {
            for op in [Pmultw, Pmultuw, Pmaddw, Pmadduw, Pmsubw] {
                let a = pair(sign(x), sign(x ^ u32::MAX));
                let b = pair(sign(y), sign(y.rotate_left(1)));
                let got = op.calculate(inputs(a, b), prior);
                let mut expected = ResultWords::default();
                let mut rd = 0;
                for path in 0..2 {
                    let offset = 64 * path;
                    let integer = |t: u128| {
                        let v = (t >> offset) as u32;
                        if matches!(op, Pmultuw | Pmadduw) {
                            i128::from(v)
                        } else {
                            i128::from(v as i32)
                        }
                    };
                    let product = integer(a) * integer(b);
                    let old = if path == 0 {
                        0x76543210_ffffffffi128
                    } else {
                        0x10000000_00000002
                    };
                    let result = match op {
                        Pmultw | Pmultuw => product,
                        Pmsubw => old - product,
                        _ => old + product,
                    } as u64;
                    rd |= u128::from(result) << offset;
                    expected.acc[2 * path] = Some(sign(result as u32));
                    expected.acc[2 * path + 1] = Some(sign((result >> 32) as u32));
                }
                expected.rd = Some(rd);
                assert_eq!(got, expected, "{op:?} {x} {y}");
            }
        }
    }
    let bad = Pmultuw.calculate(inputs(0x00000000ffffffff, 0), prior);
    assert_eq!(bad.rd, None);
    assert_eq!(bad.acc, [None, None, Some(0), Some(0)]);
}

#[test]
fn r5900_parallel_halfword_products_select_pairs_and_horizontal_order() {
    let a = 0x0008_0007_0006_0005_0004_0003_0002_ffff;
    let b = 0x0001_ffff_0004_ffff_0002_0001_0003_0002;
    let prior = [Some(0x00000001_00000001); 4];
    for (op, delta, scale) in [(Pmulth, 0, 1), (Pmaddh, 1, 1), (Pmsubh, 1, -1)] {
        let got = op.calculate(inputs(a, b), prior);
        let mut combined = 0;
        for (i, (lo, hi)) in [(-2, 6), (3, 8), (-5, 24), (-7, 8)].into_iter().enumerate() {
            let low = (delta + scale * lo) as u32;
            let high = (delta + scale * hi) as u32;
            combined |= u128::from(low) << (i * 32);
            assert_eq!(got.acc[i], Some(u64::from(high) << 32 | u64::from(low)));
        }
        assert_eq!(got.rd, Some(combined));
    }
    for (op, expected) in [
        (Phmadh, 0x00000001_00000013_0000000b_00000004),
        (Phmsbh, 0x0000000f_0000001d_00000005_00000008),
    ] {
        let got = op.calculate(inputs(a, b), prior);
        assert_eq!(got.rd, Some(expected));
        assert_eq!(got.acc, [None; 4]);
    }
}

#[test]
fn r5900_parallel_division_keeps_good_path_and_rejects_undefined_outputs() {
    let div = |op: R5900AccumulatorOp, a, b| op.calculate(inputs(a, b), [None; 4]).acc;
    let a = pair((-7i64) as u64, 0x7fff_ffff);
    let b = pair(3, (-2i64) as u64);
    assert_eq!(
        div(Pdivw, a, b),
        [
            Some((-2i64) as u64),
            Some(u64::MAX),
            Some((-1073741823i64) as u64),
            Some(1)
        ]
    );
    assert_eq!(
        div(Pdivuw, pair(u64::MAX, 0), 1),
        [Some(u64::MAX), Some(0), None, None]
    );
    assert_eq!(
        div(Pdivw, pair(sign(0x80000000), 8), pair(u64::MAX, 3)),
        [None, None, Some(2), Some(2)]
    );
    assert_eq!(
        div(Pdivbw, 0x00000004_00000009_00000007_00000008, 0x10003),
        [
            Some(0x00000002_00000002),
            Some(0x00000001_00000002),
            Some(0x00000001_00000003),
            Some(0x00000001_00000000)
        ]
    );
    let negative = div(Pdivbw, 0xfffffff9, 3);
    assert_eq!(negative[0], Some(0xfffffffe));
    assert!(negative[1].is_none());
    assert_eq!(div(Pdivbw, 99, 0), [None; 4]);
}

fn simulate(words: &[u32]) -> crate::decompile::eval::Machine {
    let entry = record(0).address;
    let mut ir = function(vec![IrBlock {
        start: entry,
        successors: vec![entry + 4 * words.len() as u64],
        instructions: words
            .iter()
            .enumerate()
            .map(|(i, &w)| {
                let mut row = lift(w);
                row.address = entry + i as u64 * 4;
                row
            })
            .collect(),
    }]);
    ir.schema_version = SCHEMA;
    ir.entry = entry;
    run_ir(&ir, 37, 3).unwrap().machine
}

#[test]
fn r5900_packed_and_scalar_instructions_share_one_register_state() {
    let start = crate::decompile::eval::Machine::new(37);
    let a = start.register("r5900_r4").unwrap();
    let b = start.register("r5900_r5").unwrap();
    let product = Pmulth.calculate(inputs(a, b), [None; 4]);
    // pmulth a0,a0,a1 overwrites the left input. MFHI1 reads the
    // high bank after that write, never a recomputed product.
    let machine = simulate(&[0x70852709, 0x70001010]);
    assert_eq!(machine.register("r5900_r4"), product.rd);
    assert_eq!(
        machine.register("r5900_r2").unwrap() as u64,
        product.acc[3].unwrap()
    );
    for (root, expected) in ROOTS.iter().zip(product.acc) {
        assert_eq!(machine.register(root), expected.map(u128::from));
    }
    let discard = simulate(&[0x70850709, 0x70001030]);
    assert_eq!(discard.register("r5900_r2"), product.rd);
    let copy = simulate(&[0x70800229, 0x70a00269, 0x70001209]);
    assert_eq!(copy.register("r5900_r2"), Some(a));
    assert_eq!(copy.register("r5900_lo"), Some(b & u128::from(u64::MAX)));
    assert_eq!(copy.register("r5900_lo1"), Some(b >> 64));
    // PLZCW writes only the low doubleword. POR must see the original
    // upper half and the two new counts, including an aliased source.
    let counts = simulate(&[0x70802004, 0x708014a9]);
    let low = R5900PackedOp::Plzcw.evaluate(&[a]).unwrap();
    assert_eq!(
        counts.register("r5900_r2"),
        Some((a & (u128::MAX << 64)) | low)
    );
}
