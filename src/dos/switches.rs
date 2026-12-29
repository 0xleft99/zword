//! Checked real-mode switch tables. A near jump reads a word offset through
//! CS; the table and every destination stay in the jump's own window.
//! Re-run on the expanded graph, including checks for code in the table
//! through an alias segment. The caller verifies every edge into the guard.

use crate::{
    analysis::{Block, FunctionGraph, InstructionRecord},
    image::Image,
    jump_table::{Dispatch, JumpTableEntry, JumpTableEvidence},
};

pub(crate) const ENCODING: &str = "dos_cs_near_u16";
const MAX_ROWS: u16 = 128;

fn linear(address: u64) -> u64 {
    (address >> 16) * 16 + (address & 0xffff)
}

fn end(i: &InstructionRecord) -> Option<u64> {
    i.address.checked_add(u64::from(i.size))
}

pub(crate) fn infer_all(image: &Image, graph: &FunctionGraph) -> Vec<Dispatch> {
    if !graph.blocks.iter().any(|b| {
        b.instructions.last().is_some_and(|i| {
            i.flow == "indirect_branch" && i.bytes.as_slice().starts_with(&[0x2e, 0xff])
        })
    }) {
        return Vec::new();
    }
    // An x86 instruction is at most fifteen bytes. Check the small range
    // of possible starts even if two instructions themselves overlap.
    let mut code: Vec<_> = graph
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .map(|r| (linear(r.address), u64::from(r.size)))
        .collect();
    code.sort_unstable();
    graph
        .blocks
        .iter()
        .filter_map(|b| infer(image, graph, &code, b))
        .take(64)
        .collect()
}

fn infer(
    image: &Image,
    graph: &FunctionGraph,
    code: &[(u64, u64)],
    block: &Block,
) -> Option<Dispatch> {
    let [.., cmp, guard] = block.instructions.as_slice() else {
        return None;
    };
    if end(cmp)? != guard.address || guard.successors.len() != 2 {
        return None;
    }
    let (modrm, limit) = match cmp.bytes.as_slice() {
        [0x83, r, n] if *n < 128 => (*r, u16::from(*n)),
        [0x81, r, lo, hi] => (*r, u16::from_le_bytes([*lo, *hi])),
        _ => return None,
    };
    let count = match guard.bytes.as_slice() {
        [0x77, _] | [0x0f, 0x87, _, _] => limit.checked_add(1)?, // ja default
        [0x73, _] | [0x0f, 0x83, _, _] => limit,                 // jae default
        _ => return None,
    };
    if !(2..=MAX_ROWS).contains(&count) {
        return None;
    }
    // The same word register must be bounded, doubled and used as the
    // entire index. No implicit DS, prefixes or intervening instructions.
    let (selector, shift, double, index) = match modrm {
        0xfb => ("BX", 0xe3, 0xdb, 7),
        0xfe => ("SI", 0xe6, 0xf6, 4),
        0xff => ("DI", 0xe7, 0xff, 5),
        _ => return None,
    };
    let fall = end(guard)?;
    if !guard.successors.contains(&fall) {
        return None;
    }
    let default = *guard.successors.iter().find(|&&s| s != fall)?;
    let at = graph.blocks.binary_search_by_key(&fall, |b| b.start).ok()?;
    let [scale, jump] = graph.blocks[at].instructions.as_slice() else {
        return None;
    };
    if scale.address != fall || end(scale)? != jump.address || jump.flow != "indirect_branch" {
        return None;
    }
    match scale.bytes.as_slice() {
        [0xd1, m] | [0xc1, m, 1] if *m == shift => {}
        [0x01 | 0x03, m] if *m == double => {}
        _ => return None,
    }
    let disp = match jump.bytes.as_slice() {
        [0x2e, 0xff, m, lo, hi] if *m == 0xa0 + index => u16::from_le_bytes([*lo, *hi]),
        [0x2e, 0xff, m, d] if *m == 0x60 + index => *d as i8 as i16 as u16,
        [0x2e, 0xff, m] if *m == 0x20 + index => 0,
        _ => return None,
    };
    let base = jump.address & !0xffff;
    let table = base | u64::from(disp);
    let length = usize::from(count) * 2;
    let after = end(jump)?;
    let setup = cmp.address..after;
    if cmp.address < base
        || after > base + 0x10000
        || table + length as u64 > base + 0x10000
        || (guard.address..after).contains(&graph.entry)
        || setup.contains(&default)
        || !image.is_executable_address(default)
        || image.dos_relocation_overlaps(cmp.address, (after - cmp.address) as usize)
        || image.dos_relocation_overlaps(table, length)
    {
        return None;
    }
    let start = linear(table);
    let stop = start + length as u64;
    let first = code.partition_point(|&(pc, _)| pc < start.saturating_sub(14));
    if code[first..]
        .iter()
        .take_while(|&&(pc, _)| pc < stop)
        .any(|&(pc, len)| pc + len > start)
    {
        return None;
    }
    let raw = image.read_mapped_bytes(table, length).ok()?;
    if raw.bytes.len() != length {
        return None;
    }
    let entries = raw
        .bytes
        .as_chunks::<2>()
        .0
        .iter()
        .enumerate()
        .map(|(i, word)| {
            let dest = base | u64::from(u16::from_le_bytes(*word));
            if setup.contains(&dest)
                || (table..table + length as u64).contains(&dest)
                || !image.is_executable_address(dest)
            {
                return None;
            }
            let pos = (2 * i) as u64;
            Some(JumpTableEntry {
                index: i as u32,
                entry_address: table + pos,
                file_offset: raw.file_offset.checked_add(pos)?,
                bytes: format!("{:02x}{:02x}", word[0], word[1]),
                target_address: dest,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Dispatch{
        compare_address:cmp.address,
        protected_start:guard.address,
        jump_address:jump.address,
        evidence:JumpTableEvidence{
            encoding:ENCODING.into(), selector:selector.into(),
            guard_address:guard.address, default_address:Some(default),
            alternate_guard_address:None, reentry_guards:Vec::new(),
            table_address:table, table_file_offset:raw.file_offset,
            target_base:Some(base), index_remap:None,selector_proof:None,entries,
            assumptions:vec!["The CS-relative jump table still contains the file's words when the jump executes; DOS code memory is writable.".into()],
        }
    })
}
