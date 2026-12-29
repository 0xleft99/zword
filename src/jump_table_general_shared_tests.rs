//! The second guard only becomes reachable after recovering the first
//! table. The loop can share the dispatch after a multi-byte NOP.
use crate::analysis::{self, AnalysisProfile, FunctionGraph, Limits};
use crate::decompile::{
    pipeline::{self, Context},
    structure_check::{self, TextCheck},
};
use crate::strings::fixtures;

const ENTRY: u64 = 0x1_4000_1000;

fn code(padding: bool) -> Vec<u8> {
    let mut bytes = vec![0xcc; 0x40];
    bytes[0..7].copy_from_slice(&[0x48, 0x8d, 0x15, 0xf9, 0xef, 0xff, 0xff]); // lea rdx, [rip+image_base]
    if padding {
        bytes[7..16].copy_from_slice(&[0x83, 0xf9, 3, 0x77, 0x23, 0x0f, 0x1f, 0x40, 0]);
    } else {
        bytes[7..16].copy_from_slice(&[0x0f, 0x1f, 0x40, 0, 0x83, 0xf9, 3, 0x77, 0x1f]);
    }
    bytes[0x10..0x27].copy_from_slice(&[
        0x48, 0x63, 0xc1, // movsxd rax, ecx
        0x0f, 0xb6, 0x84, 0x02, 0x50, 0x20, 0, 0, // movzx eax, byte [rdx+rax+0x2050]
        0x8b, 0x84, 0x82, 0x40, 0x20, 0, 0, // mov eax, dword [rdx+rax*4+0x2040]
        0x48, 0x01, 0xd0, 0xff, 0xe0, // add rax,rdx; jmp rax
    ]);
    bytes[0x28..0x2f].copy_from_slice(&[
        0xff, 0xc1, // inc ecx
        0x83, 0xf9, 3, 0x76, 0xe1, // cmp ecx,3; jbe shared
    ]);
    for (at, value) in [(0x2f, 42), (0x35, 13), (0x3a, 17)] {
        bytes[at..at + 4].copy_from_slice(&[0x6a, value, 0x58, 0xc3]);
    }
    bytes
}

fn analyze(code: &[u8], profile: AnalysisProfile) -> anyhow::Result<FunctionGraph> {
    let mut data = vec![0u8; 0x200];
    data[0] = 1;
    for (offset, v) in [(0x10, 0x1000u32), (0x14, 0x103e), (0x18, 0x2000)] {
        data[offset..offset + 4].copy_from_slice(&v.to_le_bytes());
    }
    for (offset, rva) in [(0x40, 0x1028_i32), (0x44, 0x1035), (0x48, 0x103a)] {
        data[offset..offset + 4].copy_from_slice(&rva.to_le_bytes());
    }
    data[0x50..0x54].copy_from_slice(&[0, 1, 2, 1]);
    let mut bytes = fixtures::pe64_sections(code, &data);
    let directory = 0x98 + 112 + 24;
    bytes[directory..directory + 4].copy_from_slice(&0x2010u32.to_le_bytes());
    bytes[directory + 4..directory + 8].copy_from_slice(&12u32.to_le_bytes());
    let scratch = fixtures::Scratch::new("pe-shared-remap");
    let image = crate::image::Image::open(&fixtures::write(&scratch.0, &bytes))?;
    analysis::analyze_function_with_profile(
        &image,
        ENTRY,
        Limits {
            max_instructions: 128,
            max_blocks: 32,
        },
        profile,
        None,
    )
}

fn table(g: &FunctionGraph) -> Option<&super::super::JumpTableEvidence> {
    g.blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .find_map(|i| i.jump_table.as_deref())
}

#[test]
fn a_second_unsigned_guard_checks_the_same_remap_in_a_loop() -> anyhow::Result<()> {
    for pad in [false, true] {
        let bytes = code(pad);
        assert!(table(&analyze(&bytes, AnalysisProfile::PreSelectedX64)?).is_none());
        let mut g = analyze(&bytes, AnalysisProfile::Current)?;
        let t = table(&g).unwrap_or_else(|| panic!("pad {pad} {:?}", g.warnings));
        assert_eq!(t.alternate_guard_address, Some(ENTRY + 0x2d), "{t:?}");
        assert_eq!(t.entries.len(), 4);
        assert!(t.index_remap.is_some());
        let render = |g: &FunctionGraph| pipeline::run(g, &Context::current());
        let result = render(&g);
        let text = result.decompilation.text();
        assert!(
            text.contains("switch (")
                && text.contains("case 3:")
                && !text.contains("__jump_indirect("),
            "{text}"
        );
        let check = structure_check::check(&result.ir, &result, 0..256);
        assert!(
            matches!(check, TextCheck::Passed { compared: 256 }),
            "{check:?} {text}"
        );
        let evidence = g
            .blocks
            .iter_mut()
            .flat_map(|b| &mut b.instructions)
            .find_map(|i| i.jump_table.as_deref_mut())
            .unwrap();
        evidence.alternate_guard_address = Some(ENTRY + 0x2e);
        assert!(!render(&g).decompilation.text().contains("switch ("));
    }
    Ok(())
}

#[test]
fn an_unguarded_or_changed_loop_cannot_certify_a_remap() -> anyhow::Result<()> {
    for (at, patch) in [
        (0x2c, &[4][..]),                      // different bound
        (0x2d, &[0xeb][..]),                   // unconditional bypass
        (0x2d, &[0x7e][..]),                   // signed test
        (0x28, &[0x89, 0xca][..]),             // mov edx, ecx
        (0x0c, &[0xff, 0xc0, 0x90, 0x90][..]), // effect in the gap
        (0x2e, &[0xe4][..]),                   // jump past the extension
        (0x0b, &[0x29][..]),                   // different default
    ] {
        let mut bytes = code(true);
        bytes[at..at + patch.len()].copy_from_slice(patch);
        let g = analyze(&bytes, AnalysisProfile::Current)?;
        assert!(table(&g).is_none(), "{at:x} {patch:?}");
    }
    Ok(())
}

#[test]
fn byte_remap_accepts_a_commuted_unit_scale_and_a_verified_prologue() -> anyhow::Result<()> {
    for mode in 0..3 {
        let mut bytes = code(true);
        if mode != 0 {
            // The SIB byte for [rax+rdx] instead of [rdx+rax].
            bytes[0x16] = 0x10;
        }
        if mode != 1 {
            bytes[..16].copy_from_slice(&[
                0x83, 0xf9, 3, 0x77, 0x2a, // cmp ecx,3; ja default
                0x8b, 0x44, 0x24, 8, // mov eax,[rsp+8]
                0x48, 0x8d, 0x15, 0xf0, 0xef, 0xff, 0xff, // lea rdx,[image_base]
            ]);
        }
        assert!(table(&analyze(&bytes, AnalysisProfile::PreSelectedX64)?).is_none());
        let g = analyze(&bytes, AnalysisProfile::Current)?;
        let t = table(&g).unwrap_or_else(|| panic!("mode={mode} {:?}", g.warnings));
        assert_eq!(t.index_remap.as_ref().unwrap().address, ENTRY + 0x1050);
        assert_eq!(t.alternate_guard_address, Some(ENTRY + 0x2d));
        let result = pipeline::run(&g, &Context::current());
        let text = result.decompilation.text();
        assert!(
            text.contains("switch (") && !text.contains("__jump_indirect("),
            "{text}"
        );
        let check = structure_check::check(&result.ir, &result, 0..128);
        assert!(
            matches!(check, TextCheck::Passed { compared: 128 }),
            "{check:?} {text}"
        );
        bytes[0x16] |= 0x40; // non-unit scale
        assert!(table(&analyze(&bytes, AnalysisProfile::Current)?).is_none());
    }
    for patch in [
        [0x8b, 0x4c, 0x24, 8],
        [0x8b, 0x54, 0x24, 8],
        [0x89, 0x44, 0x24, 8],
    ] {
        let mut bytes = code(true);
        bytes[12..16].copy_from_slice(&patch);
        assert!(
            table(&analyze(&bytes, AnalysisProfile::Current)?).is_none(),
            "{patch:x?}"
        );
    }
    Ok(())
}
