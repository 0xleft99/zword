//! PE32+ relative jump tables without a proved upper bound.
//!
//! A run of valid local destinations is evidence for those physical rows
//! only. It says nothing about the index domain. Keep the unresolved edge,
//! including in the printed switch, even when the next word looks like
//! padding or a row of another table.

use super::{
    Block, Dispatch, Facts, FunctionGraph, Image, InstructionInfoFactory, InstructionRecord,
    JumpTableEntry, JumpTableEvidence, MAX_EXTENT, decode_setup, inside_instruction,
};
use crate::image::PeUnwindRule;

pub(crate) const ENCODING: &str = "x86_64_rip_relative_i32_prefix";
pub(crate) const OPEN: &str = "the selector may reach rows outside the verified table prefix";
const KEPT: &str = "the table base relies on preserved registers across a Microsoft x64 call";
const MIN: usize = 3;
const UNFENCED: usize = super::super::MAX_ENTRIES as usize;
pub(crate) const MAX: usize = 256;

struct Setup {
    base: u64,
    start: u64,
    jump: u64,
    end: u64,
    index: String,
    kept: bool,
}

impl Setup {
    fn assumptions(&self) -> &'static [&'static str] {
        if self.kept { &[OPEN, KEPT] } else { &[OPEN] }
    }
}

fn local(graph: &FunctionGraph, block: &Block, bases: &mut Option<Facts>) -> Option<Setup> {
    let setup = decode_setup(block, &mut InstructionInfoFactory::new(), true)?;
    let instructions = &block.instructions;
    // A call may overwrite the loaded offset or the destination even if
    // the decoder's register summary for CALL only mentions the stack.
    if instructions
        .get(setup.load_at..instructions.len().checked_sub(1)?)?
        .iter()
        .any(|r| r.flow != "next")
    {
        return None;
    }
    let local = setup.lea_at.filter(|&lea| {
        instructions[lea..setup.load_at]
            .iter()
            .all(|r| r.flow == "next")
    });
    let (base, kept) = if local.is_some() {
        (setup.table?, false)
    } else {
        bases
            .get_or_insert_with(|| Facts::pe_table_bases(graph))
            .address_at("pe", block, setup.load_at, setup.base)?
    };
    // With a hoisted base the load begins the local indivisible sequence.
    // All reaching definitions at this point are checked again on replay.
    let start = instructions.get(local.unwrap_or(setup.load_at))?.address;
    if !base.is_multiple_of(4) {
        return None;
    }
    Some(Setup {
        base,
        start,
        jump: setup.jump.ip(),
        end: setup.jump.next_ip(),
        index: format!("{:?}", setup.selector).to_ascii_lowercase(),
        kept,
    })
}

// Two adjacent tables may belong to the same function or to neighbours.
// A displacement from the next one, added to the wrong base, can still
// land on an instruction. Each possible RIP-relative LEA into the array
// limits the prefix. Scan the bounded extent once per graph pass, even
// for unreachable code, and include one page on either side when mapped.
// False matches only shorten a prefix. They cannot prove a row or remove
// the unresolved edge.
#[derive(Default)]
pub(in crate::jump_table) struct Probe {
    bases: Option<Facts>,
    fences: std::cell::OnceCell<Option<Vec<u64>>>,
}

impl Probe {
    pub(in crate::jump_table) fn copied_bases(&mut self, graph: &FunctionGraph) -> &Facts {
        self.bases
            .get_or_insert_with(|| Facts::pe_table_bases(graph))
    }
}

// A compiler can fold every case to the instruction immediately behind
// the jump. A repeated word elsewhere is weak evidence. Require a longer
// run and that exact continuation, and retain the unresolved default.
fn destinations(entries: &[JumpTableEntry], end: u64) -> bool {
    let Some(first) = entries.first() else {
        return false;
    };
    entries
        .iter()
        .any(|row| row.target_address != first.target_address)
        || (entries.len() >= 4 && first.target_address == end)
}

fn references(targets: &mut Vec<u64>, at: u64, code: &[u8]) {
    for (offset, bytes) in code.windows(7).enumerate() {
        if bytes[1] != 0x8d || bytes[0] & 0xf8 != 0x48 || bytes[2] & 0xc7 != 5 {
            continue;
        }
        let displacement = i32::from_le_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]);
        if let Some(next) = at.checked_add(offset as u64 + 7)
            && let Some(target) = next.checked_add_signed(i64::from(displacement))
        {
            targets.push(target);
        }
    }
}

fn fences(image: &Image, owner: &std::ops::Range<u64>) -> Option<Vec<u64>> {
    let mut targets = Vec::new();
    let mut at = owner.start;
    while owner.end.checked_sub(at)? >= 7 {
        let want = (owner.end - at).min(65536) as usize;
        let code = image.read_code(at, want).ok()?;
        if code.len() != want {
            return None;
        }
        references(&mut targets, at, &code);
        at = at.checked_add(code.len() as u64 - 6)?;
    }
    const EXTRA: usize = 4096;
    if let Some(start) = owner.start.checked_sub(EXTRA as u64)
        && let Ok(code) = image.read_code(start, EXTRA)
    {
        references(&mut targets, start, &code);
    }
    if let Ok(code) = image.read_code(owner.end, EXTRA) {
        references(&mut targets, owner.end, &code);
    }
    targets.sort_unstable();
    targets.dedup();
    Some(targets)
}

pub(in crate::jump_table) fn infer(
    image: &Image,
    graph: &FunctionGraph,
    block: &Block,
    rule: PeUnwindRule,
    probe: &mut Probe,
) -> Option<Dispatch> {
    let setup = local(graph, block, &mut probe.bases)?;
    let owner = image.pe_x64_unwind_owner_extent_under(graph.entry, rule)?;
    if !owner.contains(&setup.start)
        || setup.end > owner.end
        || owner.end.checked_sub(owner.start)? > MAX_EXTENT
    {
        return None;
    }
    let refs = probe
        .fences
        .get_or_init(|| fences(image, &owner))
        .as_ref()?;
    // Allow a larger run only up to a *separate* RIP-relative reference
    // exactly following it. A misaligned reference may truncate the run,
    // but cannot justify extending the read budget. Neither proves a bound
    // on the selector, so even 256 matching rows keep a dynamic miss.
    let distance = refs
        .get(refs.partition_point(|&target| target <= setup.base))
        .map(|&next| next - setup.base);
    let max = match distance {
        Some(n) if n.is_multiple_of(4) && n / 4 <= MAX as u64 => MAX,
        _ => UNFENCED,
    };
    let limit = distance.map_or(max + 1, |n| (n / 4).min((max + 1) as u64) as usize);
    let mut entries = Vec::new();
    let mut file_start = None;
    // The image reader rejects loader writes, writable sections and unmapped
    // tails. A refused large read may still have a shorter readable prefix.
    'scan: while entries.len() < limit {
        let at = setup.base.checked_add(4 * entries.len() as u64)?;
        let (file, bytes) = [32usize, 8, 1].into_iter().find_map(|rows| {
            image
                .read_static_dispatch_table(at, 4 * rows.min(limit - entries.len()))
                .ok()
        })?;
        let first = *file_start.get_or_insert(file);
        if bytes.len() < 4 || first.checked_add(4 * entries.len() as u64)? != file {
            return None;
        }
        for word in bytes.as_chunks::<4>().0 {
            let delta = i64::from(i32::from_le_bytes(*word));
            let Some(dest) = setup.base.checked_add_signed(delta) else {
                break 'scan;
            };
            if !owner.contains(&dest) {
                break 'scan;
            }
            if entries.len() == max
                || dest == graph.entry
                || (setup.start..setup.end).contains(&dest)
                || inside_instruction(graph, dest)
            {
                return None;
            }
            let index = entries.len() as u32;
            let offset = 4 * u64::from(index);
            entries.push(JumpTableEntry {
                index,
                entry_address: setup.base.checked_add(offset)?,
                file_offset: first.checked_add(offset)?,
                bytes: crate::analysis::hex(word),
                target_address: dest,
            });
        }
    }
    if entries.len() < MIN
        || (entries.len() > UNFENCED && distance != Some(4 * entries.len() as u64))
        || !destinations(&entries, setup.end)
        || (setup.base < owner.end
            && setup.base.checked_add(entries.len() as u64 * 4)? > owner.start)
    {
        return None;
    }
    let assumptions = setup
        .assumptions()
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    Some(Dispatch {
        jump_address: setup.jump,
        protected_start: setup.start.checked_add(1)?,
        compare_address: setup.start,
        evidence: JumpTableEvidence {
            encoding: ENCODING.to_owned(),
            selector: setup.index,
            guard_address: setup.start,
            alternate_guard_address: None,
            reentry_guards: vec![],
            default_address: None,
            table_address: setup.base,
            table_file_offset: file_start?,
            target_base: None,
            index_remap: None,
            selector_proof: None,
            entries,
            assumptions,
        },
    })
}

/// A new case can split the block between the LEA and the load, or
/// introduce a back edge across a call. Recompute the reaching base on
/// *every* path. Only the setup boundary and its assumptions may change.
/// The normal verifier still checks the new protected range, and the
/// settling pass reads the image again before publishing the graph.
pub(crate) fn refreshed(graph: &FunctionGraph, old: &Dispatch) -> Option<Dispatch> {
    if old.evidence.encoding != ENCODING {
        return None;
    }
    let block = graph.blocks.iter().find(|b| {
        b.instructions
            .last()
            .is_some_and(|r| r.address == old.jump_address)
    })?;
    let setup = local(graph, block, &mut None)?;
    if setup.jump != old.jump_address
        || setup.index != old.evidence.selector
        || setup.base != old.evidence.table_address
        || (setup.start == old.evidence.guard_address
            && old.evidence.assumptions == setup.assumptions())
    {
        return None;
    }
    let mut result = old.clone();
    result.compare_address = setup.start;
    result.protected_start = setup.start.checked_add(1)?;
    result.evidence.guard_address = setup.start;
    result.evidence.assumptions = setup
        .assumptions()
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    Some(result)
}

// Recheck graph-local facts on replay. In particular no earlier reader may
// turn a prefix of length 2^k into an exhaustive masked switch.
pub(crate) fn check(
    graph: &FunctionGraph,
    block: &Block,
    jump: &InstructionRecord,
    table: &JumpTableEvidence,
) -> bool {
    check_with_bases(graph, block, jump, table, &mut None)
}

pub(in crate::jump_table) fn check_with_bases(
    graph: &FunctionGraph,
    block: &Block,
    jump: &InstructionRecord,
    table: &JumpTableEvidence,
    bases: &mut Option<Facts>,
) -> bool {
    // The walker fills in the file format after verification. On replay
    // check_selections verifies both the machine and the file format.
    if graph.architecture != "x86_64"
        || table.default_address.is_some()
        || table.alternate_guard_address.is_some()
        || !table.reentry_guards.is_empty()
        || table.target_base.is_some()
        || table.index_remap.is_some()
        || table.selector_proof.is_some()
        || !(MIN..=MAX).contains(&table.entries.len())
    {
        return false;
    }
    let Some(setup) = local(graph, block, bases) else {
        return false;
    };
    if setup.jump != jump.address
        || table.assumptions != setup.assumptions()
        || setup.start != table.guard_address
        || setup.index != table.selector
        || setup.base != table.table_address
        || graph
            .call_targets
            .iter()
            .any(|&target| setup.start < target && target < setup.end)
        || graph.blocks.iter().any(|other| {
            other
                .successors
                .iter()
                .any(|&target| setup.start < target && target < setup.end)
        })
    {
        return false;
    }
    let mut targets = Vec::new();
    for (i, row) in table.entries.iter().enumerate() {
        let offset = 4 * i as u64;
        let Ok(delta) = i32::try_from(i128::from(row.target_address) - i128::from(setup.base))
        else {
            return false;
        };
        if row.index as usize != i
            || setup.base.checked_add(offset) != Some(row.entry_address)
            || table.table_file_offset.checked_add(offset) != Some(row.file_offset)
            || row.bytes != crate::analysis::hex(&delta.to_le_bytes())
            || row.target_address == graph.entry
            || (setup.start..setup.end).contains(&row.target_address)
            || graph
                .blocks
                .binary_search_by_key(&row.target_address, |b| b.start)
                .is_err()
            || inside_instruction(graph, row.target_address)
        {
            return false;
        }
        targets.push(row.target_address);
    }
    targets.sort_unstable();
    targets.dedup();
    destinations(&table.entries, setup.end)
        && jump.successors.as_slice() == targets
        && block.successors == jump.successors
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{self, AnalysisProfile, AnalysisStatus, Limits};
    use crate::decompile::{
        DecompilationStatus,
        pipeline::{self, Context},
        profile,
        structure_check::{self, TextCheck},
    };
    use crate::strings::fixtures;

    const ENTRY: u64 = 0x1_4000_1000;
    fn fixture(rows: &[i32]) -> Vec<u8> {
        let mut code = vec![0xcc; 0x40];
        let setup = [
            0x0f, 0xb6, 0xc9, // movzx ecx,cl
            0x48, 0x8d, 0x15, 0x36, 0x10, 0, 0, // lea rdx,[rip + table]
            0x48, 0x63, 0x04, 0x8a, // movsxd rax,[rdx+rcx*4]
            0x48, 0x01, 0xd0, // add rax,rdx
            0xff, 0xe0, // jmp rax
        ];
        code[..setup.len()].copy_from_slice(&setup);
        for (offset, n) in [(0x20, 7), (0x28, 11), (0x30, 13)] {
            code[offset..offset + 6].copy_from_slice(&[0xb8, n, 0, 0, 0, 0xc3]);
        }
        let mut data = vec![0u8; (0x40 + 4 * rows.len() + 4).max(0x200)];
        data[0] = 1;
        data[0x10..0x14].copy_from_slice(&0x1000u32.to_le_bytes());
        data[0x14..0x18].copy_from_slice(&0x1036u32.to_le_bytes());
        data[0x18..0x1c].copy_from_slice(&0x2000u32.to_le_bytes());
        for (i, row) in rows.iter().enumerate() {
            data[0x40 + i * 4..0x44 + i * 4].copy_from_slice(&(row - 0x2040).to_le_bytes());
        }
        let mut bytes = fixtures::pe64_sections(&code, &data);
        let directory = 0x98 + 112 + 3 * 8;
        bytes[directory..directory + 4].copy_from_slice(&0x2010u32.to_le_bytes());
        bytes[directory + 4..directory + 8].copy_from_slice(&12u32.to_le_bytes());
        bytes
    }
    fn graph(bytes: &[u8], profile: AnalysisProfile) -> anyhow::Result<FunctionGraph> {
        let scratch = fixtures::Scratch::new("x64-prefix");
        let image = Image::open(&fixtures::write(&scratch.0, bytes))?;
        analysis::analyze_function_with_profile(
            &image,
            ENTRY,
            Limits {
                max_instructions: 256,
                max_blocks: 64,
            },
            profile,
            None,
        )
    }

    fn guarded_fixture(cmp: &[u8], gap: &[u8], branch: u8, near: bool) -> Vec<u8> {
        // A fifth word after the four admitted rows is also an executable
        // address. JAE must not silently become JA when the table ends.
        let mut bytes = fixture(&[0x1020, 0x1028, 0x1020, 0x1028, 0x1030]);
        let start = bytes
            .windows(6)
            .position(|p| p == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
            .unwrap();
        let mut code = cmp.to_vec();
        code.extend_from_slice(gap);
        if near {
            code.extend([0x0f, branch + 0x10]);
            code.extend((0x30 - code.len() as i32 - 4).to_le_bytes());
        } else {
            code.extend([branch, 0x30 - code.len() as u8 - 2]);
        }
        code.extend([0x48, 0x8d, 0x15]);
        code.extend((0x1040 - code.len() as i32 - 4).to_le_bytes());
        code.extend([0x48, 0x63, 0x04, 0x8a, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
        assert!(code.len() <= 0x20);
        bytes[start..start + code.len()].copy_from_slice(&code);
        bytes
    }

    fn found_guard(g: &FunctionGraph) -> Option<&JumpTableEvidence> {
        g.blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .filter_map(|r| r.jump_table.as_deref())
            .find(|t| t.default_address.is_some())
    }

    #[test]
    fn unsigned_pe_guards_keep_scheduled_moves_and_the_exact_exclusive_limit() -> anyhow::Result<()>
    {
        let cases: &[(u8, u8, &[u8], bool)] = &[
            (4, 0x73, &[], false), // cmp rcx,4; jae
            (4, 0x73, &[], true),
            (3, 0x77, &[0x4c, 0x8b, 0x4d, 0xf8], false), // mov r9,[rbp-8]
            (3, 0x77, &[0x48, 0x89, 0x55, 0xf0], true),  // mov [rbp-16],rdx
            (4, 0x73, &[0x48, 0x89, 0xd0, 0x48, 0x89, 0x45, 0xf8], false),
        ];
        for &(limit, branch, gap, near) in cases {
            let bytes = guarded_fixture(&[0x48, 0x83, 0xf9, limit], gap, branch, near);
            assert!(found_guard(&graph(&bytes, AnalysisProfile::PreSelectedX64)?).is_none());
            let g = graph(&bytes, AnalysisProfile::Current)?;
            let t = found_guard(&g).unwrap_or_else(|| panic!("{gap:x?}: {:?}", g.warnings));
            assert_eq!(t.entries.len(), 4);
            assert_eq!(t.guard_address, ENTRY + 4 + gap.len() as u64);
            assert_eq!(t.default_address, Some(ENTRY + 0x30));
            let output = pipeline::run(&g, &Context::current());
            let text = output.decompilation.text();
            assert!(
                text.contains("switch (") && !text.contains("__jump_indirect("),
                "{text}"
            );
            for selector in [0, 1, 2, 3, 4, 5, u64::MAX as u128] {
                assert_eq!(
                    structure_check::check_with_registers(
                        &output.ir,
                        &output,
                        0..4,
                        &[("rcx", selector)]
                    ),
                    TextCheck::Passed { compared: 4 },
                    "{gap:x?} {selector}: {text}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn translated_keys_keep_raw_index_and_guard_under_wraparound() -> anyhow::Result<()> {
        use crate::decompile::provenance::{SwitchDefault, SwitchSource};
        use crate::{Engine, Page};
        for (adjust, first, bits) in [
            (&[0x48, 0x83, 0xe9, 37, 0x48, 0x83, 0xf9, 3][..], 37_u64, 64), // sub rcx,37
            (
                &[0x48, 0x83, 0xc1, 2, 0x48, 0x83, 0xf9, 3][..],
                u64::MAX - 1,
                64,
            ), // add rcx,2
            (&[0x83, 0xc1, 2, 0x83, 0xf9, 3][..], 0xffff_fffe_u64, 32),     // add ecx,2
        ] {
            let bytes = guarded_fixture(adjust, &[], 0x77, false);
            let g = graph(&bytes, AnalysisProfile::Current)?;
            let output = pipeline::run(&g, &Context::current());
            let text = output.decompilation.text();
            assert!(
                text.contains("switch (") && !text.contains("__jump_indirect"),
                "{text}"
            );
            let scratch = fixtures::Scratch::new("pe-offset-dispatch");
            let input = fixtures::write(&scratch.0, &bytes);
            let root = scratch.0.join("store");
            let engine = Engine::new(&root)?;
            let pin = engine.open(&input)?.decompile(ENTRY)?.pin();
            let rows = engine.read_switches(&pin, Page::new(0, 32))?;
            let [item] = rows.uses.as_slice() else {
                panic!("{text}");
            };
            let info = item.details.as_ref().unwrap();
            assert_eq!(info.source, SwitchSource::JumpTable);
            assert_eq!(info.default, SwitchDefault::Body, "{text}");
            assert_eq!(info.bits, bits, "{text}");
            let offset = info.offset.unwrap_or_else(|| panic!("{text}"));
            assert_ne!(offset.index, info.selector);
            assert_eq!(offset.first, first);
            let mask = u64::MAX >> (64 - bits);
            for index in [u64::MAX - 1, u64::MAX, 0, 1, 2, 3, 4, 5, 17, 0x8000_0000] {
                let key = first.wrapping_add(index) & mask;
                assert_eq!(
                    info.dispatch_index(key),
                    (index < 4).then_some(index),
                    "{text}"
                );
                if index < 4 {
                    let target = if index % 2 == 0 {
                        ENTRY + 0x20
                    } else {
                        ENTRY + 0x28
                    };
                    assert_eq!(
                        info.case(key).and_then(|arm| arm.target),
                        Some(target),
                        "{text}"
                    );
                    if bits == 32 {
                        assert_eq!(info.dispatch_index(key | 1 << 32), None);
                    }
                }
                for value in [key, key | !mask] {
                    assert_eq!(
                        structure_check::check_with_registers(
                            &output.ir,
                            &output,
                            0..4,
                            &[("rcx", value.into())]
                        ),
                        TextCheck::Passed { compared: 4 },
                        "{value:x}: {text}"
                    );
                }
            }
            let reopened = Engine::new(&root)?.read_switches(&pin, Page::new(item.line, 1))?;
            assert_eq!(reopened.uses, rows.uses);
            if first == 37 {
                let old = pipeline::run(&g, &Context::for_profile(profile::revision_2()));
                assert!(
                    old.decompilation.text().contains("case 0:"),
                    "{}",
                    old.decompilation.text()
                );
                assert!(
                    !text.contains("case 0:") && !text.contains(" - 0x25"),
                    "{text}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn scheduled_pe_guards_do_not_bound_a_different_register_or_predicate() -> anyhow::Result<()> {
        let cases: &[(&[u8], &[u8], u8)] = &[
            (&[0x48, 0x83, 0xf9, 4], &[0x89, 0xd1], 0x77), // mov ecx,edx
            (&[0x48, 0x83, 0xf9, 4], &[0x88, 0xd5], 0x73), // mov ch,dl
            (&[0x48, 0x83, 0xf9, 4], &[0x85, 0xc0], 0x77), // test eax,eax
            (&[0x48, 0x83, 0xf9, 4], &[0x48, 0xff, 0xc0], 0x77), // inc rax changes ZF
            (&[0x48, 0x83, 0xf9, 4], &[0x65, 0x48, 0x8b, 0x02], 0x73), // gs override
            (&[0x48, 0x83, 0xf9, 4], &[0x48, 0x89, 0x11], 0x77), // arbitrary store
            (&[0x48, 0x83, 0xf9, 4], &[], 0x7d),           // jge
            (&[0x48, 0x83, 0xf9, 0], &[], 0x73),           // jae 0
            (&[0x48, 0x83, 0xf9, 0xff], &[], 0x73),        // sign-extended -1
            (&[0x83, 0xf9, 4], &[], 0x73),                 // high bits of rcx unguarded
            (&[0x48, 0x83, 0x39, 4], &[], 0x73),           // memory compared, not rcx
        ];
        for &(cmp, gap, branch) in cases {
            let g = graph(
                &guarded_fixture(cmp, gap, branch, false),
                AnalysisProfile::Current,
            )?;
            assert!(found_guard(&g).is_none(), "{cmp:x?} {gap:x?} {branch:x}");
        }
        Ok(())
    }

    #[test]
    fn pinned_switch_keeps_shared_destinations_and_a_dynamic_default() -> anyhow::Result<()> {
        use crate::decompile::provenance::{SwitchDefault, SwitchSource};
        use crate::{Engine, Page};
        let scratch = fixtures::Scratch::new("pe-switch-sites");
        let input = fixtures::write(&scratch.0, &fixture(&[0x1020, 0x1028, 0x1030, 0x1028]));
        let root = scratch.0.join("store");
        let engine = Engine::new(&root)?;
        let first = engine.open(&input)?.decompile(ENTRY)?;
        let pin = first.pin();
        let rows = engine.read_switches(&pin, Page::new(0, 32))?;
        assert_eq!(rows.uses.len(), 1, "{}", first.text());
        let item = &rows.uses[0];
        assert_eq!(item.instruction, Some(ENTRY + 0x11));
        let info = item.details.as_ref().unwrap();
        assert_eq!(info.source, SwitchSource::JumpTable);
        assert_eq!(info.default, SwitchDefault::Indirect);
        assert_eq!(info.cases.len(), 3);
        assert_eq!(info.case(1), info.case(3));
        assert_eq!(info.case(1).unwrap().target, Some(ENTRY + 0x28));
        assert_eq!(info.case(2).unwrap().target, Some(ENTRY + 0x30));
        assert!(info.case(4).is_none());
        let reopened = Engine::new(&root)?.read_switches(&pin, Page::new(item.line, 1))?;
        assert_eq!(reopened.uses, rows.uses);
        assert!(reopened.next_offset.is_some());
        assert!(engine.read_switches(&pin, Page::new(0, 0)).is_err());
        let docs = engine.read_native_annotations(&pin, Page::new(item.line, 1))?;
        assert_eq!(docs.switches, rows.uses);
        assert_eq!(docs.next_offset, reopened.next_offset);
        assert!(docs.strings.is_empty());
        assert!(
            engine
                .read_native_annotations(&pin, Page::new(usize::MAX, 1))
                .is_err()
        );
        let mut wrong = pin.clone();
        wrong.artifact_id = "0".repeat(64);
        let mut seen = Vec::new();
        let mut text = Vec::new();
        for page in engine.annotated_native_pages(&pin, Page::new(0, 1)) {
            let page = page?;
            let notes = page.annotations;
            assert_eq!(notes.offset, text.len());
            assert_eq!(notes.lines_read, 1);
            assert_eq!(page.lines.len(), 1);
            let single = engine.read_native_annotations(&pin, Page::new(notes.offset, 1))?;
            assert_eq!(serde_json::to_value(&notes)?, serde_json::to_value(single)?);
            seen.extend(notes.switches);
            text.push(page.lines[0].text.clone());
        }
        assert_eq!(seen, rows.uses);
        let mut bytes = Vec::new();
        engine.write_code(&pin, &mut bytes)?;
        assert_eq!(text.join("\n").as_bytes(), bytes.as_slice());
        let mut tail = engine.annotated_native_pages(&pin, Page::new(item.line, 2));
        assert_eq!(tail.next().unwrap()?.annotations.switches, rows.uses);
        let end = engine
            .annotated_native_pages(&pin, Page::new(text.len(), 1))
            .collect::<anyhow::Result<Vec<_>>>()?;
        assert_eq!(end.len(), 1);
        assert!(end[0].lines.is_empty());
        assert!(end[0].annotations.next_offset.is_none());
        for (p, start) in [
            (&wrong, Page::new(0, 1)),
            (&pin, Page::new(usize::MAX, 1)),
            (&pin, Page::new(0, 0)),
            (&pin, Page::new(text.len() + 1, 1)),
            (&pin, Page::new(0, usize::MAX)),
        ] {
            let mut invalid = engine.annotated_native_pages(p, start);
            assert!(invalid.next().unwrap().is_err());
            assert!(invalid.next().is_none());
            assert!(invalid.next().is_none());
        }
        assert!(
            engine
                .read_native_annotations(&wrong, Page::default())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn open_switch_keeps_a_dynamic_miss_and_an_earlier_graph_stays_unresolved() -> anyhow::Result<()>
    {
        let bytes = fixture(&[0x1020, 0x1028, 0x1030, 0x1028, 0x1040, 0x1030]);
        let old = graph(&bytes, AnalysisProfile::PreSelectedX64)?;
        assert_eq!(old.blocks.len(), 1);
        let mut g = graph(&bytes, AnalysisProfile::Current)?;
        assert_eq!(g.status, AnalysisStatus::Partial);
        assert_eq!(g.blocks.len(), 4, "{:?}", g.warnings);
        let table = g.blocks[0]
            .instructions
            .last()
            .unwrap()
            .jump_table
            .as_deref()
            .unwrap();
        assert_eq!(table.entries.len(), 4);
        assert_eq!(table.encoding, ENCODING);
        let previous = pipeline::run(&g, &Context::for_profile(profile::revision_2()));
        assert!(!previous.decompilation.text().contains("switch ("));
        let new = pipeline::run(&g, &Context::current());
        let text = new.decompilation.text();
        assert!(new.fallback.is_none(), "{text}");
        assert_eq!(
            new.decompilation.status,
            DecompilationStatus::Partial,
            "{text}"
        );
        for required in [
            "switch (",
            "case 0:",
            "case 1: case 3:",
            "case 2:",
            "default:",
            "__jump_indirect(",
        ] {
            assert!(text.contains(required), "{text}");
        }
        assert!(!text.contains("case 4:"), "{text}");
        assert_eq!(
            structure_check::check(&new.ir, &new, 0..512),
            TextCheck::Passed { compared: 512 },
            "{text}"
        );
        g.blocks[0]
            .instructions
            .last_mut()
            .unwrap()
            .jump_table
            .as_mut()
            .unwrap()
            .entries[1]
            .bytes = "00000000".into();
        let forged = pipeline::run(&g, &Context::current()).decompilation.text();
        assert!(!forged.contains("switch ("), "{forged}");
        Ok(())
    }

    // Either of two independent guards may reach the same index load.
    // The alternatives use different inputs and different default returns.
    fn dual_guard(alt: &[u8], limit: u8, between: &[u8], conditional: u8) -> Vec<u8> {
        let mut code = vec![0x45, 0x85, 0xc0, 0x74, 0]; // test r8d,r8d; jz primary
        code.extend(alt);
        code.extend([0x83, 0xf9, limit]); // cmp ecx,limit
        code.extend(between);
        code.extend([conditional, 0]); // jbe setup
        let skip = code.len() - 1;
        code.extend([0xb8, 41, 0, 0, 0, 0xc3]);
        code[4] = (code.len() - 5) as u8;
        code.extend([0x0f, 0xb6, 0xc9, 0x83, 0xf9, 2, 0x77, 0]); // movzx ecx,cl; cmp ecx,2; ja default
        let primary = code.len() - 1;
        code[primary] = (0x68 - code.len()) as u8;
        code[skip] = (code.len() - skip - 1) as u8;
        code.extend([0x48, 0x8d, 0x15]); // lea rdx,table
        code.extend((0x1040 - code.len() as i32 - 4).to_le_bytes());
        code.extend([0x48, 0x63, 0x04, 0x8a, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
        code.resize(0x70, 0xcc);
        for (at, result) in [(0x50, 13), (0x58, 17), (0x60, 23), (0x68, 29)] {
            code[at..at + 6].copy_from_slice(&[0xb8, result, 0, 0, 0, 0xc3]);
        }
        let mut data = vec![0u8; 0x200];
        data[0] = 1;
        data[0x10..0x14].copy_from_slice(&0x1000u32.to_le_bytes());
        data[0x14..0x18].copy_from_slice(&0x106eu32.to_le_bytes());
        data[0x18..0x1c].copy_from_slice(&0x2000u32.to_le_bytes());
        for (i, dest) in [0x1050i32, 0x1058, 0x1060].iter().enumerate() {
            data[0x40 + i * 4..0x44 + i * 4].copy_from_slice(&(dest - 0x2040).to_le_bytes());
        }
        let mut bytes = fixtures::pe64_sections(&code, &data);
        let directory = 0x98 + 112 + 3 * 8;
        bytes[directory..directory + 4].copy_from_slice(&0x2010u32.to_le_bytes());
        bytes[directory + 4..directory + 8].copy_from_slice(&12u32.to_le_bytes());
        bytes
    }

    #[test]
    fn dual_unsigned_guards_allow_distinct_defaults_and_meet_both_inputs() -> anyhow::Result<()> {
        let other = &[0x0f, 0xb6, 0xca]; // movzx ecx,dl
        let bytes = dual_guard(other, 2, &[], 0x76);
        let g = graph(&bytes, AnalysisProfile::Current)?;
        let t = found_guard(&g).unwrap_or_else(|| panic!("{:?}", g.warnings));
        assert_eq!(t.entries.len(), 3);
        assert_eq!(t.alternate_guard_address, Some(ENTRY + 11));
        assert_eq!(t.default_address, Some(ENTRY + 0x68));
        assert!(t.assumptions.is_empty());
        let result = pipeline::run(&g, &Context::current());
        let text = result.decompilation.text();
        assert!(
            text.contains("switch (") && !text.contains("__jump_indirect("),
            "{text}"
        );
        assert!(text.contains("0x29") && text.contains("0x1d"), "{text}");
        assert_eq!(
            structure_check::check(&result.ir, &result, 0..256),
            TextCheck::Passed { compared: 256 },
            "{text}"
        );
        let old = graph(&bytes, AnalysisProfile::PreSelectedX64)?;
        assert!(found_guard(&old).is_none());

        for variant in [
            dual_guard(other, 3, &[], 0x76),
            dual_guard(other, 2, &[0x89, 0xd1], 0x76), // overwrite after compare
            dual_guard(other, 2, &[], 0x77),           // above instead of below-or-equal
            dual_guard(&[0x88, 0xd1], 2, &[], 0x76),   // partial write leaves high bits open
        ] {
            let bad = graph(&variant, AnalysisProfile::Current)?;
            assert!(!bad.blocks.iter().flat_map(|b| &b.instructions).any(|r| {
                r.jump_table
                    .as_ref()
                    .is_some_and(|t| t.alternate_guard_address.is_some())
            }));
        }
        Ok(())
    }

    #[test]
    fn a_constant_slot_uses_one_edge_only_if_the_original_word_matches() -> anyhow::Result<()> {
        use crate::Engine;
        for (index, va) in [(0u8, 0x20), (1, 0x28), (2, 0x30), (3, 0x28), (4, 0)] {
            let mut bytes = fixture(&[0x1020, 0x1028, 0x1030, 0x1028]);
            let start = bytes
                .windows(6)
                .position(|p| p == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
                .unwrap();
            bytes.copy_within(start + 3..start + 19, start + 5);
            bytes[start..start + 5].copy_from_slice(&[0xb9, index, 0, 0, 0]); // mov ecx,index
            bytes[start + 8] -= 2; // table address is unchanged
            let mut g = graph(&bytes, AnalysisProfile::Current)?;
            let old = pipeline::run(&g, &Context::for_profile(profile::revision_2()));
            assert!(old.decompilation.text().contains("__jump_indirect("));
            let new = pipeline::run(&g, &Context::current());
            let text = new.decompilation.text();
            let sites = &new.provenance.as_ref().unwrap().fixed_table_jumps;
            if index == 4 {
                assert!(
                    sites.is_empty() && text.contains("__jump_indirect("),
                    "{text}"
                );
                continue;
            }
            assert!(
                !text.contains("__jump_indirect(") && !text.contains("switch ("),
                "{text}"
            );
            assert_eq!(sites.len(), 1, "{text}");
            let site = sites[0];
            assert_eq!(site.instruction, ENTRY + 19);
            assert_eq!(site.target, ENTRY + va);
            assert_eq!(site.index, u32::from(index));
            assert_eq!(site.slot, ENTRY + 0x1040 + 4 * u64::from(index));
            assert_eq!(site.table, ENTRY + 0x1040);
            assert_eq!(
                structure_check::check(&new.ir, &new, 0..32),
                TextCheck::Passed { compared: 32 },
                "{text}"
            );
            if index == 1 {
                let scratch = fixtures::Scratch::new("pe-fixed-table");
                let root = scratch.0.join("store");
                let engine = Engine::new(&root)?;
                let pin = engine
                    .open(fixtures::write(&scratch.0, &bytes))?
                    .decompile(ENTRY)?
                    .pin();
                let saved = Engine::new(&root)?.read_fixed_table_jumps(&pin)?.unwrap();
                assert_eq!(saved.as_slice(), sites);
            }
            g.blocks[0]
                .instructions
                .last_mut()
                .unwrap()
                .jump_table
                .as_mut()
                .unwrap()
                .entries[index as usize]
                .bytes = "00000000".into();
            let bad = pipeline::run(&g, &Context::current());
            assert!(
                bad.provenance
                    .as_ref()
                    .unwrap()
                    .fixed_table_jumps
                    .is_empty()
            );
            assert!(bad.decompilation.text().contains("__jump_indirect("));
        }
        Ok(())
    }

    #[test]
    fn a_clobbered_selector_still_executes_the_indirect_exit() -> anyhow::Result<()> {
        let mut bytes = fixture(&[0x1020, 0x1028, 0x1030]);
        let start = bytes
            .windows(6)
            .position(|part| part == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
            .unwrap();
        bytes.copy_within(start..start + 19, start + 5);
        bytes[start..start + 5].copy_from_slice(&[0xe8, 0x3b, 0, 0, 0]); // call before using cl
        bytes[start + 11] -= 5; // RIP relative offset of the table
        let g = graph(&bytes, AnalysisProfile::Current)?;
        let new = pipeline::run(&g, &Context::current());
        let text = new.decompilation.text();
        assert!(
            text.contains("switch (") && text.contains("__jump_indirect("),
            "{text}"
        );
        assert_eq!(
            structure_check::check(&new.ir, &new, 0..32),
            TextCheck::Passed { compared: 32 },
            "{text}"
        );
        Ok(())
    }

    #[test]
    fn known_returns_do_not_narrow_a_result_with_an_unknown_continuation() -> anyhow::Result<()> {
        let mut bytes = fixture(&[0x1020, 0x1028, 0x1030]);
        let start = bytes
            .windows(6)
            .position(|part| part == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
            .unwrap();
        for slot in [0x20, 0x28, 0x30] {
            // mov [rcx],edx / mov rax,rcx / mov al,1 / ret
            bytes[start + slot..start + slot + 8]
                .copy_from_slice(&[0x89, 0x11, 0x48, 0x89, 0xc8, 0xb0, 1, 0xc3]);
        }
        // Last return is two bytes beyond the shorter fixture's extent.
        let end = bytes
            .windows(12)
            .rposition(|x| x == [0, 0x10, 0, 0, 0x36, 0x10, 0, 0, 0, 0x20, 0, 0])
            .unwrap();
        bytes[end + 4] = 0x38;
        let g = graph(&bytes, AnalysisProfile::Current)?;
        let new = pipeline::run(&g, &Context::current());
        let text = new.decompilation.text();
        assert!(
            text.contains("switch (") && text.contains("__jump_indirect("),
            "{text}"
        );
        assert!(new.ssa.hir().unwrap().narrow_result.is_none(), "{text}");
        assert!(!text.contains("the result is al"), "{text}");
        Ok(())
    }

    fn mask_and_shared_tail(declared: bool) -> Vec<u8> {
        let mut bytes = fixture(&[0x1020, 0x1028, 0x1020, 0x1028]);
        let start = bytes
            .windows(6)
            .position(|p| p == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
            .unwrap();
        let code = &mut bytes[start..start + 0x40];
        code.copy_within(10..19, 14);
        code[..14].copy_from_slice(&[
            0x85, 0xd2, 0x74, 0x30, // test edx,edx; jz tail
            0x83, 0xe1, 3, // and ecx,3
            0x48, 0x8d, 0x15, 0x32, 0x10, 0, 0,
        ]);
        code[0x20..0x26].copy_from_slice(&[0xe8, 0x13, 0, 0, 0, 0xc3]); // new case calls the tail callee
        code[0x34..0x36].copy_from_slice(&[0xeb, 2]);
        code[0x38..0x3a].copy_from_slice(&[0xff, 0xe0]); // unknown JMP belongs to the callee
        if declared {
            let directory = 0x98 + 112 + 24;
            bytes[directory + 4..directory + 8].copy_from_slice(&24u32.to_le_bytes());
            let offset = bytes
                .windows(12)
                .position(|p| p == [0, 16, 0, 0, 0x36, 16, 0, 0, 0, 32, 0, 0])
                .unwrap()
                + 12;
            bytes[offset..offset + 12]
                .copy_from_slice(&[0x38, 16, 0, 0, 0x3a, 16, 0, 0, 0, 32, 0, 0]);
        }
        bytes
    }

    #[test]
    fn a_tail_callee_with_an_unknown_jump_cannot_erase_a_local_mask() -> anyhow::Result<()> {
        for declared in [true, false] {
            let bytes = mask_and_shared_tail(declared);
            let g = graph(&bytes, AnalysisProfile::Current)?;
            let mask = g
                .blocks
                .iter()
                .flat_map(|b| &b.instructions)
                .filter_map(|r| r.jump_table.as_ref())
                .any(|table| {
                    table.encoding == "x86_64_rip_relative_i32" && table.entries.len() == 4
                });
            assert_eq!(mask, declared, "{:?}", g.warnings);
            if declared {
                assert!(!g.blocks.iter().any(|b| b.start == ENTRY + 0x38));
                assert!(
                    pipeline::run(&g, &Context::current())
                        .decompilation
                        .text()
                        .contains("switch (")
                );
            }
        }
        Ok(())
    }

    #[test]
    fn repeated_continuation_is_still_an_open_dispatch() -> anyhow::Result<()> {
        for (dest, count, valid) in [(0x1013, 5, true), (0x1020, 5, false), (0x1013, 3, false)] {
            let mut bytes = fixture(&vec![dest; count]);
            let start = bytes
                .windows(6)
                .position(|p| p == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
                .unwrap();
            bytes[start + 19..start + 25].copy_from_slice(&[0xb8, 12, 0, 0, 0, 0xc3]);
            let g = graph(&bytes, AnalysisProfile::Current)?;
            let jump = g
                .blocks
                .iter()
                .flat_map(|b| &b.instructions)
                .find(|r| r.flow == "indirect_branch")
                .unwrap();
            assert_eq!(
                jump.jump_table.is_some(),
                valid,
                "{dest:x} {count} {:?}",
                g.warnings
            );
            assert_eq!(g.status, AnalysisStatus::Partial);
            let out = pipeline::run(&g, &Context::current());
            let text = out.decompilation.text();
            assert_eq!(text.contains("switch ("), valid, "{text}");
            assert!(text.contains("__jump_indirect("), "{text}");
            if valid {
                let scratch = fixtures::Scratch::new("pe-repeated-continuation");
                let engine = crate::Engine::new(&scratch.0.join("store"))?;
                let pin = engine
                    .open(&fixtures::write(&scratch.0, &bytes))?
                    .decompile(ENTRY)?
                    .pin();
                let uses = engine.read_switches(&pin, crate::Page::new(0, 32))?;
                let site = uses.uses[0].details.as_ref().unwrap();
                assert_eq!(
                    site.default,
                    crate::decompile::provenance::SwitchDefault::Indirect
                );
                assert!((0..5).all(|index| site.case(index).unwrap().target == Some(ENTRY + 19)));
                assert!(site.case(5).is_none());
                assert_eq!(
                    structure_check::check(&out.ir, &out, 0..128),
                    TextCheck::Passed { compared: 128 },
                    "{text}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn restored_base_carries_the_original_guard_through_a_loop() -> anyhow::Result<()> {
        for valid in [false, true] {
            let mut bytes = fixture(&[0x1020, 0x1030, 0x1030]);
            let start = bytes
                .windows(6)
                .position(|p| p == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
                .unwrap();
            let code = &mut bytes[start..start + 0x40];
            code.copy_within(10..19, 16);
            code[10..16].copy_from_slice(&[0x48, 0x83, 0xf9, 2, 0x77, 0x20]); // cmp rcx,2; ja default
            code[0x20..0x2f].copy_from_slice(&[
                0x48,
                0x89,
                0xd3, // mov rbx,rdx
                0x31,
                0xd2, // xor edx,edx
                0x48,
                0x89,
                if valid { 0xda } else { 0xca }, // restore rdx from rbx (or unrelated rcx)
                0x48,
                0xff,
                0xc1, // inc rcx
                0xeb,
                0xdd, // jmp cmp
                0x90,
                0x90,
            ]);
            let g = graph(&bytes, AnalysisProfile::Current)?;
            assert_eq!(found_guard(&g).is_some(), valid, "{:?}", g.warnings);
        }
        Ok(())
    }

    #[test]
    fn a_hoisted_base_must_agree_on_all_paths_to_the_load() -> anyhow::Result<()> {
        for (middle, valid) in [
            (&[0x45, 0x85, 0xc0, 0x75, 0x01, 0x90][..], true), // test r8d,r8d / jnz load / nop
            (&[0x45, 0x85, 0xc0, 0x75, 0x02, 0x31, 0xd2][..], false), // one path zeroes edx
            (&[0xe8, 0x31, 0, 0, 0][..], false),               // volatile rdx across call
        ] {
            let mut bytes = fixture(&[0x1020, 0x1028, 0x1030]);
            let start = bytes
                .windows(6)
                .position(|p| p == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
                .unwrap();
            bytes.copy_within(start + 10..start + 19, start + 10 + middle.len());
            bytes[start + 10..start + 10 + middle.len()].copy_from_slice(middle);
            let g = graph(&bytes, AnalysisProfile::Current)?;
            let jump = g
                .blocks
                .iter()
                .flat_map(|b| &b.instructions)
                .find(|r| r.flow == "indirect_branch")
                .unwrap();
            assert_eq!(
                jump.jump_table.is_some(),
                valid,
                "{middle:x?} {:?}",
                g.warnings
            );
            let output = pipeline::run(&g, &Context::current());
            let text = output.decompilation.text();
            assert_eq!(text.contains("switch ("), valid, "{text}");
            assert!(text.contains("__jump_indirect("), "{text}");
            if valid {
                assert_eq!(
                    structure_check::check(&output.ir, &output, 0..64),
                    TextCheck::Passed { compared: 64 },
                    "{text}"
                );
                let mut modified = g.clone();
                let record = &mut modified.blocks[0].instructions[1];
                // The earlier RIP-relative reference no longer names the cited table.
                record.bytes =
                    crate::analysis::RecordBytes::new(&[0x48, 0x8d, 0x15, 0x3a, 0x10, 0, 0]);
                assert!(
                    !pipeline::run(&modified, &Context::current())
                        .decompilation
                        .text()
                        .contains("switch (")
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_case_back_edge_must_reestablish_the_same_base() -> anyhow::Result<()> {
        for (nonvolatile, clobber) in [(true, false), (false, false), (true, true)] {
            let mut bytes = fixture(&[0x1020, 0x1028, 0x1030]);
            let start = bytes
                .windows(6)
                .position(|p| p == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
                .unwrap();
            if nonvolatile {
                bytes[start + 5] = 0x1d; // lea rbx
                bytes[start + 13] = 0x8b; // [rbx+rcx*4]
                bytes[start + 16] = 0xd8; // add rax,rbx
            }
            bytes[start + 0x38] = 0xc3;
            bytes[start + 0x20..start + 0x27].copy_from_slice(&[
                0xe8, 0x13, 0, 0, 0, // call a returning function
                0xeb, 0xe3, // jump to the load, skipping the LEA
            ]);
            if clobber {
                bytes[start + 0x20..start + 0x22].copy_from_slice(&[0x31, 0xdb]); // xor ebx,ebx
                bytes[start + 0x22..start + 0x25].fill(0x90);
            }
            let g = graph(&bytes, AnalysisProfile::Current)?;
            let table = g
                .blocks
                .iter()
                .flat_map(|b| &b.instructions)
                .find_map(|r| r.jump_table.as_deref());
            assert_eq!(
                table.is_some(),
                nonvolatile && !clobber,
                "{nonvolatile} {clobber} {:?}",
                g.warnings
            );
            if let Some(t) = table {
                assert_eq!(t.assumptions, [OPEN, KEPT]);
                assert_eq!(t.guard_address, ENTRY + 10);
                assert_eq!(t.entries.len(), 3);
                let mut stale = g.clone();
                let proof = stale
                    .blocks
                    .iter_mut()
                    .flat_map(|b| &mut b.instructions)
                    .find_map(|r| r.jump_table.as_deref_mut())
                    .unwrap();
                proof.guard_address = ENTRY + 3;
                proof.assumptions.pop();
                assert!(
                    !pipeline::run(&stale, &Context::current())
                        .decompilation
                        .text()
                        .contains("switch (")
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_call_before_the_row_can_only_keep_a_nonvolatile_base() -> anyhow::Result<()> {
        let mut bytes = fixture(&[0x1020, 0x1028, 0x1030]);
        let start = bytes
            .windows(6)
            .position(|p| p == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
            .unwrap();
        bytes[start + 5] = 0x1d; // lea rbx
        bytes[start + 10..start + 24].copy_from_slice(&[
            0xe8, 0x31, 0, 0, 0, // call
            0x48, 0x63, 0x04, 0x8b, // movsxd rax,[rbx+rcx*4]
            0x48, 0x01, 0xd8, 0xff, 0xe0, // add rax,rbx / jmp rax
        ]);
        let g = graph(&bytes, AnalysisProfile::Current)?;
        let table = g
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .find_map(|r| r.jump_table.as_deref())
            .unwrap();
        assert_eq!(table.assumptions, [OPEN, KEPT]);
        let mut forged = g.clone();
        let proof = forged
            .blocks
            .iter_mut()
            .flat_map(|b| &mut b.instructions)
            .find_map(|r| r.jump_table.as_deref_mut())
            .unwrap();
        proof.assumptions.pop();
        assert!(
            !pipeline::run(&forged, &Context::current())
                .decompilation
                .text()
                .contains("switch (")
        );
        Ok(())
    }

    #[test]
    fn discovery_reaches_calls_without_turning_cases_into_functions() -> anyhow::Result<()> {
        use crate::discovery::{self, CandidateEvidence, DiscoveryLimits, DiscoveryPolicy};
        let mut bytes = fixture(&[0x1020, 0x1028, 0x1030]);
        let start = bytes
            .windows(6)
            .position(|p| p == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
            .unwrap();
        // Only case 0 calls the leaf outside the declared function.
        bytes[start + 0x20..start + 0x26].copy_from_slice(&[0xe8, 0x13, 0, 0, 0, 0xc3]);
        bytes[start + 0x38] = 0xc3;
        let scratch = fixtures::Scratch::new("table-discovery");
        let image = Image::open(&fixtures::write(&scratch.0, &bytes))?;
        let limits = DiscoveryLimits {
            max_scan_bytes: 0,
            ..DiscoveryLimits::default()
        };
        let old = discovery::discover_with_policy(
            &image,
            limits,
            DiscoveryPolicy {
                pe_x64_table_cases: false,
                ..DiscoveryPolicy::CURRENT
            },
        );
        assert!(!old.candidates.iter().any(|c| c.address == ENTRY + 0x38));
        let current = discovery::discover(&image, limits);
        let leaf = current
            .candidates
            .iter()
            .find(|c| c.address == ENTRY + 0x38)
            .expect("unreached leaf");
        assert!(
            leaf.evidence
                .iter()
                .any(|e| matches!(e,CandidateEvidence::DirectCall{source} if *source==ENTRY+0x20))
        );
        assert!(current.decoded_instructions > old.decoded_instructions);
        for off in [0x20, 0x28, 0x30] {
            assert!(!current.candidates.iter().any(|c| c.address == ENTRY + off));
        }
        let limited = discovery::discover(
            &image,
            DiscoveryLimits {
                max_instructions: 3,
                ..limits
            },
        );
        assert!(limited.decoded_instructions <= 3);
        assert!(!limited.candidates.iter().any(|c| c.address == ENTRY + 0x38));
        Ok(())
    }

    #[test]
    fn a_reference_to_a_second_array_stops_even_valid_looking_rows() -> anyhow::Result<()> {
        // An undiscovered block refers to the next table. Its first delta
        // would have landed on a valid case under the previous table base.
        let mut bytes = fixture(&[0x1020, 0x1028, 0x1030, 0x1020, 0x1030]);
        let start = bytes
            .windows(6)
            .position(|part| part == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
            .unwrap();
        bytes[start + 0x14..start + 0x1b].copy_from_slice(&[0x4c, 0x8d, 0x15, 0x31, 0x10, 0, 0]);
        let g = graph(&bytes, AnalysisProfile::Current)?;
        let table = g.blocks[0]
            .instructions
            .last()
            .unwrap()
            .jump_table
            .as_ref()
            .unwrap();
        assert_eq!(table.entries.len(), 3);
        let text = pipeline::run(&g, &Context::current()).decompilation.text();
        assert!(
            text.contains("case 2:")
                && !text.contains("case 3:")
                && text.contains("__jump_indirect("),
            "{text}"
        );
        Ok(())
    }

    #[test]
    fn a_neighbouring_function_can_fence_the_final_case() -> anyhow::Result<()> {
        // This LEA is just outside the unwind owner (0x1000..0x1036).
        // Without it, row three would split a previously decoded MOV.
        let mut bytes = fixture(&[0x1020, 0x1028, 0x1030, 0x1021]);
        let start = bytes
            .windows(6)
            .position(|p| p == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
            .unwrap();
        bytes[start + 0x38..start + 0x40]
            .copy_from_slice(&[0x48, 0x8d, 0x15, 0x0d, 0x10, 0, 0, 0xc3]);
        let g = graph(&bytes, AnalysisProfile::Current)?;
        let t = g.blocks[0]
            .instructions
            .last()
            .unwrap()
            .jump_table
            .as_ref()
            .unwrap();
        assert_eq!(t.entries.len(), 3);
        let o = pipeline::run(&g, &Context::current());
        let text = o.decompilation.text();
        assert!(
            text.contains("case 2:")
                && text.contains("__jump_indirect(")
                && !text.contains("case 3:"),
            "{text}"
        );
        assert!(matches!(
            structure_check::check(&o.ir, &o, 0..128),
            TextCheck::Passed { compared: 128 }
        ));
        Ok(())
    }

    #[test]
    fn a_long_open_prefix_requires_an_exact_independent_fence() -> anyhow::Result<()> {
        for (rows, extra, valid) in [
            (145, None, false),
            (145, Some(0), true),
            (145, Some(1), false),
            (145, Some(4), false),
            (256, Some(0), true),
            (257, Some(0), false),
        ] {
            let values: Vec<_> = [0x1020, 0x1028, 0x1030]
                .into_iter()
                .cycle()
                .take(rows)
                .collect();
            let mut bytes = fixture(&values);
            if let Some(bias) = extra {
                let start = bytes
                    .windows(6)
                    .position(|p| p == [0x0f, 0xb6, 0xc9, 0x48, 0x8d, 0x15])
                    .unwrap();
                bytes[start + 0x14..start + 0x17].copy_from_slice(&[0x4c, 0x8d, 0x15]);
                let displacement = (0x2040 + 4 * rows + bias - 0x101b) as i32;
                bytes[start + 0x17..start + 0x1b].copy_from_slice(&displacement.to_le_bytes());
            }
            let g = graph(&bytes, AnalysisProfile::Current)?;
            let table = g.blocks[0]
                .instructions
                .last()
                .unwrap()
                .jump_table
                .as_deref();
            assert_eq!(
                table.map(|t| t.entries.len()),
                valid.then_some(rows),
                "{rows} {extra:?} {:?}",
                g.warnings
            );
            if valid {
                let o = pipeline::run(&g, &Context::current());
                let text = o.decompilation.text();
                assert!(
                    text.contains(&format!("case {:#x}:", rows - 1))
                        && text.matches("case ").count() == rows
                        && text.contains("__jump_indirect("),
                    "{text}"
                );
                assert_eq!(
                    structure_check::check(&o.ir, &o, 0..256),
                    TextCheck::Passed { compared: 256 }
                );
            }
        }
        Ok(())
    }

    #[test]
    fn an_executable_target_alone_does_not_certify_a_table() -> anyhow::Result<()> {
        for rows in [
            &[0x1020, 0x1028][..],
            &[0x1020, 0x1020, 0x1020],
            &[0x1020, 0x100a, 0x1028],
            &[0x1020, 0x1021, 0x1028], // interior of a newly decoded case
            &[0x1020, 0x1040, 0x1030],
        ] {
            assert_eq!(
                graph(&fixture(rows), AnalysisProfile::Current)?
                    .blocks
                    .len(),
                1
            );
        }
        let mut bytes = fixture(&[0x1020, 0x1028, 0x1030]);
        bytes[0x188 + 40 + 39] |= 0x80; // writable table section
        assert_eq!(graph(&bytes, AnalysisProfile::Current)?.blocks.len(), 1);
        Ok(())
    }
}
