//! #137. Check the actual macro encodings, both SSA paths, and complete
//! 128-bit results rather than only the low doubleword used by scalar code.
use super::tests::record;
use super::*;
use crate::decompile::{
    eval::{Machine, check_refines, run_hir, run_ir},
    ssa_build::{self, BuildOptions, tests::function},
};
use crate::ir::{FunctionIr, IrBlock, R5900VectorOp as V};
use crate::ssa::build_ssa;

const SCHEMA: u32 = R5900_QUADWORD_MEMORY_IR_SCHEMA_VERSION;
const LOAD: u32 = 0xd801_0100; // lqc2 vf1,0x100(zero)
const STORE: u32 = 0xf802_0110; // sqc2 vf2,0x110(zero)

#[test]
fn r5900_vu_math_matches_the_instruction_table_and_validates_operands() {
    use crate::ssa::Variable;
    use std::collections::BTreeSet;
    let mut forms = BTreeSet::new();
    let mut checked = 0usize;
    for mask in [0u32, 1, 4, 9, 14, 15] {
        for t in [0u32, 3] {
            for instruction in 0..2048 {
                let word = 0x4a00_0800 | mask << 21 | t << 16 | instruction;
                let Some(effect) = vu_math::lift(word) else {
                    continue;
                };
                let rec = record(word);
                let (_, d) = decode(&rec).expect("the same selector must disassemble");
                assert_ne!(mask, 0);
                let Effect::R5900VuMath { math } = &effect else {
                    assert_eq!(effect, Effect::Nop);
                    continue;
                };
                let name = d.text.split_whitespace().next().unwrap();
                assert_eq!(math.mnemonic(), name.replace('.', "_"), "{word:08x}");
                forms.insert(name.split('.').next().unwrap().to_owned());
                let mut reads = BTreeSet::new();
                let writes = math.access(&mut reads).unwrap();
                let status = Variable::Register {
                    root: vu_math::STATUS.into(),
                };
                let mac = Variable::Register {
                    root: vu_math::MAC.into(),
                };
                assert!(!reads.contains(&mac));
                let flags = !name.starts_with("vmax")
                    && !name.starts_with("vmini")
                    && !name.starts_with("vftoi")
                    && !name.starts_with("vitof");
                assert_eq!(writes.contains(&status), flags);
                assert_eq!(writes.contains(&mac), flags);
                assert_eq!(reads.contains(&status), flags);
                let mut bad = math.clone();
                bad.operands.pop();
                assert!(bad.access(&mut reads).is_none());
                let mut bad = math.clone();
                bad.operands[0] = reg(5, 128);
                assert!(bad.access(&mut reads).is_none());
                if checked.is_multiple_of(257) {
                    let text = serde_json::to_vec(&effect).unwrap();
                    assert_eq!(serde_json::from_slice::<Effect>(&text).unwrap(), effect);
                    assert!(defined_domain_partial(&extended(&rec, SCHEMA, true)));
                }
                checked += 1usize;
            }
        }
    }
    assert!(checked > 8000, "{checked}");
    assert_eq!(forms.len(), 92, "{forms:?}");
}

#[test]
fn r5900_vu_math_preserves_operand_roles_accumulators_and_status_dependencies() {
    let ir = program(&[
        0x4bc6_2118, // vmulx.xyz vf4,vf4,vf6x
        0x4bc4_32fe, // vopmula.xyz ACC,vf6,vf4
        0x4bc6_20ae, // vopmsub.xyz vf2,vf4,vf6
        0x4be2_0028, // vadd.xyzw vf0,vf0,vf2
        0x4842_8000, // cfc2 r2,status
        0x4843_8801, // cfc2.i r3,mac
    ]);
    let roles = |i: usize| {
        let Effect::R5900VuMath { math } = &ir.blocks[0].instructions[i].effects[0] else {
            panic!()
        };
        math.roles().map(|(key, _)| key).collect::<Vec<_>>()
    };
    assert_eq!(roles(0), ["src1", "src2", "previous"]);
    assert_eq!(roles(1), ["src1", "src2", "previous"]);
    assert_eq!(roles(2), ["acc", "src1", "src2", "previous"]);
    assert_eq!(roles(3), ["src1", "src2"]);
    let ssa = build_ssa(&ir);
    let rows = &ssa.blocks[0].instructions;
    let effect = |i: usize| &rows[i].effects[0];
    let writes = |i: usize, n: &str| {
        *effect(i).writes.iter().find(|&&id|
        matches!(&ssa.definitions[id as usize].variable,crate::ssa::Variable::Register {root} if root==n)
    ).unwrap()
    };
    assert!(effect(2).reads.contains(&writes(1, vu_math::ACC)));
    assert!(effect(2).reads.contains(&writes(0, "r5900_vf4")));
    assert!(effect(3).reads.contains(&writes(2, "r5900_vf2")));
    assert_eq!(effect(3).writes.len(), 2);
    assert!(effect(4).reads.contains(&writes(3, vu_math::STATUS)));
    assert!(effect(5).reads.contains(&writes(3, vu_math::MAC)));
    assert!(effect(3).reads.contains(&writes(2, vu_math::STATUS)));
    assert!(!effect(3).reads.contains(&writes(2, vu_math::MAC)));
}

fn program(words: &[u32]) -> FunctionIr {
    let entry = record(0).address;
    let mut ir = function(vec![IrBlock {
        start: entry,
        successors: vec![entry + 4 * words.len() as u64],
        instructions: words
            .iter()
            .enumerate()
            .map(|(i, &word)| {
                let mut rec = record(word);
                rec.address += i as u64 * 4;
                assert_eq!(extended(&rec, SCHEMA, false).status, LiftStatus::Opaque);
                let row = extended(&rec, SCHEMA, true);
                assert!(defined_domain_partial(&row), "{word:08x} {row:?}");
                row
            })
            .collect(),
    }]);
    ir.schema_version = SCHEMA;
    ir.entry = entry;
    ir
}

fn check(ir: &FunctionIr, seed: u64) -> Machine {
    let source = run_ir(ir, seed, 32).unwrap();
    let options = BuildOptions {
        r5900_outputs: true,
        ..BuildOptions::default()
    };
    let result = ssa_build::build(ir, &options).unwrap();
    let rebuilt = run_hir(&result.function, seed, 32).unwrap();
    check_refines(&source, &rebuilt).unwrap();
    source.machine
}

#[test]
fn r5900_vu_transfer_and_memory_round_trip_all_bits() {
    for lock in 0..=1 {
        let mut ir = program(&[
            LOAD,
            0x4826_0800 | lock, // qmfc2 r6,vf1
            0x48a6_1000 | lock, // qmtc2 r6,vf2
            STORE,
        ]);
        let encoded = serde_json::to_vec(&ir).unwrap();
        let copy = serde_json::from_slice::<FunctionIr>(&encoded).unwrap();
        for seed in [0, 1, 42, u64::MAX] {
            let before = Machine::new(seed).load(0x100, 128).unwrap();
            assert_ne!(before >> 64, 0);
            let machine = check(&copy, seed);
            for register in ["r5900_r6", "r5900_vf1", "r5900_vf2"] {
                assert_eq!(machine.register(register), Some(before));
            }
            assert_eq!(machine.load(0x110, 128), Some(before));
        }
        let ssa = build_ssa(&copy);
        let rows = &ssa.blocks[0].instructions;
        for pair in rows.windows(2) {
            assert!(
                pair[1].effects[0]
                    .reads
                    .contains(&pair[0].effects[0].writes[0])
            );
        }
        let row = &mut ir.blocks[0].instructions[1];
        row.effects = vec![Effect::Nop];
        assert!(!defined_domain_partial(row));
    }
    let ir = program(&[0x48a4_0000, 0x4822_0000, 0xf800_0110, 0xd800_0100]);
    assert!(matches!(
        ir.blocks[0].instructions[3].effects[0],
        Effect::DiscardLoad { bits: 128, .. }
    ));
    let machine = check(&ir, 5);
    assert_eq!(machine.register("r5900_r2"), Some(0x3f80_0000u128 << 96));
    assert_eq!(machine.load(0x110, 128), Some(0x3f80_0000u128 << 96));
}

#[test]
fn r5900_vu_lane_masks_read_the_old_source_even_in_place() {
    let seed = 23;
    let bytes = Machine::new(seed).load(0x100, 128).unwrap().to_le_bytes();
    for selector in [0x33c, 0x33d, 0x1fd] {
        for mask in 0..16 {
            let mut expected = bytes;
            for (i, field) in expected.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                if mask & (8 >> i) == 0 {
                    continue;
                }
                let src = if selector == 0x33d { (i + 1) % 4 } else { i };
                field.copy_from_slice(&bytes[src * 4..src * 4 + 4]);
                if selector == 0x1fd {
                    field[3] &= 127;
                }
            }
            let ir = program(&[LOAD, 0x4a01_0800 | mask << 21 | selector, 0xf801_0110]);
            assert_eq!(
                check(&ir, seed).load(0x110, 128),
                Some(u128::from_le_bytes(expected))
            );
        }
    }
    assert_eq!(V::Rotate { mask: 15 }.evaluate(&[1]), Some(1u128 << 96));
    assert_eq!(
        V::Rotate { mask: 9 }.evaluate(&[1, u128::MAX]),
        Some((2u128 << 96) - (1 << 32))
    );
}

#[test]
fn r5900_vu_integer_fields_and_extension_keep_their_own_widths() {
    let seed = 27;
    let x = Machine::new(seed).register("r5900_r4").unwrap() as u16;
    let y = Machine::new(seed).register("r5900_r5").unwrap() as u16;
    for (op, expected) in [
        (0x30, x.wrapping_add(y)),
        (0x31, x.wrapping_sub(y)),
        (0x34, x & y),
        (0x35, x | y),
    ] {
        let machine = check(
            &program(&[
                0x48c4_0801,      // ctc2.i r4,vi1
                0x48c5_1000,      // ctc2 r5,vi2
                0x4a02_08c0 | op, // vi3 = vi1 op vi2
                0x4842_1801,      // cfc2.i r2,vi3
            ]),
            seed,
        );
        assert_eq!(machine.register("r5900_vi3"), Some(u128::from(expected)));
        assert_eq!(
            machine.register("r5900_r2").unwrap() as u64,
            u64::from(expected)
        );
        assert_eq!(
            machine.register("r5900_r2").unwrap() >> 64,
            Machine::new(seed).register("r5900_r2").unwrap() >> 64
        );
    }
    for imm in 0..32u32 {
        let ir = program(&[
            0x4a01_0032 | imm << 6, // viaddi vi1,vi0,imm5
            0x4be2_0bfd,            // vmfir.xyzw vf2,vi1
            STORE,
        ]);
        let signed = (imm as i32) << 27 >> 27;
        let word = u128::from(signed as u32);
        assert_eq!(
            check(&ir, seed).load(0x110, 128),
            Some(word | word << 32 | word << 64 | word << 96)
        );
    }
    for field in 0..4 {
        let ir = program(&[LOAD, 0x4a02_0bfc | field << 21, 0x4842_1000]);
        let source = Machine::new(seed).load(0x100, 128).unwrap();
        assert_eq!(
            check(&ir, seed).register("r5900_r2").unwrap() as u64,
            (source >> (field * 32)) as u16 as u64
        );
    }
    let zero = check(&program(&[0x48c4_0000, 0x4842_0001]), 1);
    assert_eq!(zero.register("r5900_r2").unwrap() as u64, 0);
}

#[test]
fn r5900_vu_rejects_reserved_fields_unknown_controls_and_faulting_addresses() {
    for word in [
        LOAD | 1,
        STORE | 8,
        0x4822_0802,
        0x48a2_0802,
        0x4842_9800,
        0x48c2_f801,
        0x4a00_0038,
        0x4a01_0430,
        0x4a00_83fd,
    ] {
        let row = extended(&record(word), SCHEMA, true);
        assert_eq!(row.status, LiftStatus::Opaque, "{word:08x}");
        assert!(!defined_domain_partial(&row));
    }
    let good = read(scratch("r5900_vf2", 128));
    assert!(!V::Move { mask: 0 }.valid_operands(&[]));
    assert!(!V::Move { mask: 16 }.valid_operands(std::slice::from_ref(&good)));
    assert!(!V::Move { mask: 1 }.valid_operands(std::slice::from_ref(&good)));
    assert!(!V::ToInt { field: 4 }.valid_operands(&[good]));
    assert!(!V::FromInt { mask: 15 }.valid_operands(&[reg(1, 16)]));
    assert!(!V::Vf00.valid_operands(&[constant(0, 128)]));
    for name in [
        "r5900_vf0",
        "r5900_vf32",
        "r5900_vf01",
        "r5900_vi16",
        "r5900_vi0",
    ] {
        assert_eq!(vu::bits(name), None);
    }
}
