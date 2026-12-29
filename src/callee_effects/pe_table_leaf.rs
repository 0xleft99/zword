//! A small PE x64 leaf can use a guarded dispatch and still demonstrably
//! return a volatile register unchanged. A table with a residual edge,
//! missing code, an exceptional exit or an ABI assumption is not closed.
//! Reuse the existing guarded reader and the SSA return summary. The
//! older reader has no dependence on this proof, including on recursion.

use super::{Summary, candidates, summarize_ir_with};
use crate::{
    analysis::{AnalysisProfile, AnalysisStatus, FunctionGraph, Limits},
    image::Image,
};

const LIMITS: Limits = Limits {
    max_instructions: 192,
    max_blocks: 32,
};

fn candidate(graph: &FunctionGraph) -> bool {
    graph.instruction_count <= LIMITS.max_instructions
        && graph.blocks.len() <= LIMITS.max_blocks
        && graph.call_targets.is_empty()
        && graph.blocks.iter().any(|b| {
            b.instructions
                .last()
                .is_some_and(|r| r.flow == "indirect_branch")
        })
        && !graph
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .any(|r| matches!(r.flow.as_str(), "call" | "indirect_call"))
}

pub(crate) fn prove(image: &Image, target: u64) -> Option<Summary> {
    if image.info.format != "pe"
        || image.info.architecture != "x86_64"
        || !image.is_executable_address(target)
    {
        return None;
    }
    let _scope = crate::analysis::callee_keeps::summarizing();
    let code = crate::analysis::analyze_callee_code(
        image,
        target,
        LIMITS,
        AnalysisProfile::PreSelectedX64,
    )
    .ok()?;
    let g = code.to_lift();
    if g.status != AnalysisStatus::Complete
        || !g.warnings.is_empty()
        || g.exception_cleanup.is_some()
        || !candidate(g)
    {
        return None;
    }
    let mut returns = 0;
    for block in &g.blocks {
        let last = block.instructions.last()?;
        match last.flow.as_str() {
            "return" if last.successors.is_empty() => returns += 1,
            "indirect_branch" => {
                let table = last.jump_table.as_ref()?;
                if !table.assumptions.is_empty()
                    || table.entries.is_empty()
                    || table.default_address.is_none()
                    || table.alternate_guard_address.is_some()
                    || !table.reentry_guards.is_empty()
                    || table.selector_proof.is_some()
                    || !matches!(
                        table.encoding.as_str(),
                        "x86_64_rip_relative_i32" | "x86_64_base_relative_u32"
                    )
                    || table
                        .entries
                        .iter()
                        .any(|row| !last.successors.contains(&row.target_address))
                    || last
                        .successors
                        .iter()
                        .any(|addr| !table.entries.iter().any(|r| r.target_address == *addr))
                {
                    return None;
                }
            }
            "next" | "branch" | "conditional_branch" if !last.successors.is_empty() => {}
            _ => return None,
        }
        if last.successors != block.successors
            || block
                .successors
                .iter()
                .any(|address| g.blocks.binary_search_by_key(address, |b| b.start).is_err())
        {
            return None;
        }
    }
    if returns == 0 {
        return None;
    }
    let ir = crate::ir::lift_function_for_schema_x1(
        g,
        crate::decompile::profile::native().ir_schema,
        false,
    );
    let summary = summarize_ir_with(&ir, candidates("x86_64", "pe"), false, &[], true, None);
    (!summary.kept.is_empty() || !summary.written.is_empty()).then_some(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::{
        pipeline::{self, Context},
        structure_check::{self, TextCheck},
    };
    use crate::strings::fixtures;
    const START: u64 = 0x1_4000_1000;

    fn data(middle: &[u8]) -> Vec<u8> {
        let mut text = vec![0xcc; 0xc0];
        let caller = [
            0x4c, 0x8d, 0x0d, 0xf9, 0xef, 0xff, 0xff, // LEA r9,image
            0xe8, 0x74, 0, 0, 0, // CALL local switch
            0x83, 0xf8, 3, 0x77, 0x2b, 0x48, 0x98, // CMP eax,3; JA default; CDQE
            0x41, 0x0f, 0xb6, 0x84, 0x01, 0x50, 0x20, 0, 0, 0x41, 0x8b, 0x8c, 0x81, 0x40, 0x20, 0,
            0, 0x4c, 0x01, 0xc9, 0xff, 0xe1,
        ];
        text[..caller.len()].copy_from_slice(&caller);
        let leaf = [
            0x83, 0xf9, 2, 0x77, 0x2b, // CMP ecx,2; JA default
            0x89, 0xc9, 0x48, 0x8d, 0x15, 0x12, 0x10, 0, 0, 0x48, 0x63, 0x04, 0x8a, 0x48, 0x01,
            0xd0, 0xff, 0xe0,
        ];
        text[0x80..0x80 + leaf.len()].copy_from_slice(&leaf);
        for (at, value) in [(0x30, 7), (0x36, 8), (0x3c, 9), (0xa0, 1), (0xb0, 3)] {
            text[at..at + 6].copy_from_slice(&[0xb8, value, 0, 0, 0, 0xc3]);
        }
        text[0xa8..0xa8 + middle.len()].copy_from_slice(middle);
        let mut data = vec![0; 512];
        data[0] = 1;
        for (at, rva) in [
            (0x10, 0x1000u32),
            (0x14, 0x1042),
            (0x18, 0x2000),
            (0x40, 0x1030),
            (0x44, 0x1036),
            (0x48, 0x103c),
        ] {
            data[at..at + 4].copy_from_slice(&rva.to_le_bytes());
        }
        data[0x50..0x54].copy_from_slice(&[0, 1, 2, 1]);
        for i in 0..3 {
            data[0xa0 + 4 * i..0xa4 + 4 * i]
                .copy_from_slice(&(0x10a0i32 + i as i32 * 8 - 0x20a0).to_le_bytes());
        }
        let mut bytes = fixtures::pe64_sections(&text, &data);
        let directory = 0x98 + 112 + 24;
        bytes[directory..directory + 4].copy_from_slice(&0x2010u32.to_le_bytes());
        bytes[directory + 4..directory + 8].copy_from_slice(&12u32.to_le_bytes());
        bytes
    }

    #[test]
    fn guarded_leaf_must_keep_the_volatile_base_on_every_return() -> anyhow::Result<()> {
        for (middle, valid) in [
            (&[0xb8, 2, 0, 0, 0, 0xc3][..], true),
            (&[0x45, 0x31, 0xc9, 0x31, 0xc0, 0xc3][..], false), // one path replaces R9
            (&[0x41, 0xff, 0xe1][..], false),                   // incomplete tail
            (&[0xe8, 0x03, 0, 0, 0, 0xc3][..], false),          // nested call
        ] {
            let temp = fixtures::Scratch::new("guarded-volatile");
            let image = Image::open(&fixtures::write(&temp.0, &data(middle)))?;
            let proof = prove(&image, START + 0x80);
            assert_eq!(
                proof.as_ref().is_some_and(|s| s.kept.contains(&"r9")),
                valid,
                "{proof:?} {middle:x?}"
            );
            for profile in [AnalysisProfile::PreSelectedX64, AnalysisProfile::Current] {
                let graph = crate::analysis::analyze_function_with_profile(
                    &image, START, LIMITS, profile, None,
                )?;
                let enabled = profile == AnalysisProfile::Current && valid;
                let table = graph
                    .blocks
                    .iter()
                    .flat_map(|b| &b.instructions)
                    .find_map(|r| r.jump_table.as_deref());
                assert_eq!(
                    table.is_some(),
                    enabled,
                    "expected {enabled} {middle:x?} {:?}",
                    graph.warnings
                );
                let bases = crate::jump_table::remap_call_bases(&image, &graph);
                if enabled {
                    assert_eq!(
                        bases.get(&(START + 0x80)).map(Vec::as_slice),
                        Some(["r9"].as_slice())
                    );
                    let out = pipeline::run(&graph, &Context::current());
                    let text = out.decompilation.text();
                    assert!(
                        text.contains("switch (") && !text.contains("__jump_indirect("),
                        "{text}"
                    );
                    assert_eq!(
                        structure_check::check(&out.ir, &out, 0..64),
                        TextCheck::Passed { compared: 64 },
                        "{text}"
                    );
                    // The very same leaf, called without an actual remap,
                    // must not change unrelated argument recovery.
                    let mut ordinary = graph.clone();
                    for b in &mut ordinary.blocks {
                        for i in &mut b.instructions {
                            i.jump_table = None;
                        }
                    }
                    assert!(crate::jump_table::remap_call_bases(&image, &ordinary).is_empty());
                    let key = crate::callee_effects::image_key(&image);
                    let plain =
                        crate::callee_effects::summarize_pe_outputs(&image, key, START + 0x80);
                    assert!(!plain.kept.contains(&"r9"), "{plain:?}");
                } else {
                    assert!(bases.is_empty());
                }
            }
        }
        Ok(())
    }
}
