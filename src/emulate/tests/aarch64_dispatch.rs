//! Exercise analysis and execution against the same small ELF fixture.
use super::*;
use crate::analysis::{self, AnalysisProfile, FunctionGraph, Limits};

const NOP: u32 = 0xd503_201f;
fn sample(first: [u32; 2], back: u32, index: u32, read_only: bool, rows: [u8; 2]) -> Fixture {
    let words = [
        first[0],
        first[1],
        0x1400_0003, // initialize X11 outside the loop, B guard
        0x1100_0400,
        back, // case 0: ++W0, then back through the guard
        index,
        0x7100_043f,
        0x5400_00c8, // W1 = W0 & 3; CMP W1,#1; B.HI default
        0x10ff_ff63,
        0x3861_6964, // ADR X3,case0; LDRB W4,[X11,X1]
        0x8b04_0863,
        0xd61f_0060, // ADD X3,X3,X4,LSL #2; BR X3
        0xd65f_03c0, // case 1: RET
        0x5280_0540,
        0xd65f_03c0, // default: return 42
    ];
    let code: Vec<_> = words.into_iter().flat_map(u32::to_le_bytes).collect();
    let mut data = elf(183, &code, &rows);
    if read_only {
        le32(&mut data, 64 + 56 + 4, 4);
    }
    open("a64-hoisted", &data)
}

fn analyze(f: &Fixture, profile: AnalysisProfile) -> FunctionGraph {
    analysis::analyze_function_with_profile(
        &f.image,
        CODE,
        Limits {
            max_instructions: 100,
            max_blocks: 30,
        },
        profile,
        None,
    )
    .unwrap()
}
fn has_table(graph: &FunctionGraph) -> bool {
    graph
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .any(|r| r.jump_table.is_some())
}

const ADR: [u32; 2] = [0x1007_800b, NOP]; // ADR X11,0x10000
const PAGE: [u32; 2] = [0xf000_006b, 0x9100_016b]; // ADRP X11,0x10000; ADD X11,X11,#0
const INDEX: u32 = 0x1200_0401;

#[test]
fn loop_base_survives_every_case_and_old_profiles_stay_open() {
    for first in [ADR, PAGE] {
        let f = sample(first, NOP, INDEX, true, [0, 9]);
        let g = analyze(&f, AnalysisProfile::Current);
        let evidence = g
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .find_map(|r| r.jump_table.as_ref())
            .unwrap_or_else(|| panic!("{first:x?} {:?}", g.warnings));
        assert_eq!(evidence.table_address, DATA);
        assert_eq!(evidence.default_address, Some(CODE + 0x34));
        assert_eq!(
            evidence
                .entries
                .iter()
                .map(|e| e.target_address)
                .collect::<Vec<_>>(),
            [CODE + 12, CODE + 0x30]
        );
        assert!(!has_table(&analyze(&f, AnalysisProfile::PreOutputs026)));
        assert!(!has_table(&analyze(&f, AnalysisProfile::SelectedTables)));
        for (input, expected) in [("0", 1), ("1", 1), ("2", 42)] {
            let (status, body) = go(&f, &request(CODE, &[input]));
            assert_eq!(status, "complete", "{body:?}");
            assert_eq!(
                body["return"]["x0"]
                    .as_str()
                    .unwrap()
                    .trim_start_matches("0x")
                    .trim_start_matches('0'),
                format!("{expected:x}")
            );
        }
    }
}

#[test]
fn no_table_when_a_new_case_kills_the_base_or_bypasses_the_guard() {
    for back in [
        0x5280_000b, // MOV W11,#0 (zeroes the whole X11)
        0x9100_056b, // ADD X11,X11,#1
        0xf800_8560, // STR X0,[X11],#8 (writeback)
        0x1400_0005,
    ] {
        // jump from inside a case directly to the load
        let f = sample(ADR, back, INDEX, true, [0, 9]);
        assert!(
            !has_table(&analyze(&f, AnalysisProfile::Current)),
            "{back:08x}"
        );
    }
    for f in [
        sample(ADR, NOP, INDEX, false, [0, 9]),      // writable table
        sample(ADR, NOP, 0x9240_1c01, true, [0, 9]), // no zero-extension proof for X1
        sample(ADR, NOP, INDEX, true, [0, 6]),       // a row jumps into the dispatch
        sample([NOP, NOP], NOP, INDEX, true, [0, 9]),
    ] {
        assert!(!has_table(&analyze(&f, AnalysisProfile::Current)));
    }
}
