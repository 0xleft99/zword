//! Relative dispatches whose selector is a choice of small constants.
//!
//! The choice may be made before a conditional branch with a table on
//! each arm. Prove a finite set of indices, not an interval. A hole may
//! point to a trap. The graph verifier repeats this proof after visiting
//! the proposed successors, when a second predecessor can become visible.

use super::{
    Dispatch, GeneralRow, NOP, Setup, decode_setup, is_plain_store, register, row_load,
    single_destination, word,
};
use crate::{
    analysis::{Block, FunctionGraph, InstructionRecord},
    image::Image,
    jump_table::{JumpTableEvidence, SelectorProof},
};
use std::collections::{HashMap, HashSet};

// One bit for each observed constant and definition. Zero values in
// the bit mask mean no proof. Values above 63 are never truncated.
const WINDOW: usize = 64;
const SETUP: usize = 6;

#[derive(Default, Debug, Clone, Copy)]
struct Choice {
    values: u64,
    definitions: u64,
}

impl Choice {
    fn combine(self, other: Self, increment: bool) -> Self {
        if self.values == 0 || other.values == 0 || (increment && other.values >> 63 != 0) {
            return Self::default();
        }
        Self {
            values: self.values | (other.values << u32::from(increment)),
            definitions: self.definitions | other.definitions,
        }
    }
}

#[derive(Default)]
struct Choices {
    registers: [Choice; 31],
    addresses: Vec<u64>,
}

impl Choices {
    fn source(&self, bits: u32) -> Choice {
        // Register number 31 is the zero register for the instructions
        // admitted here. ADD/SUB, which can mean SP, never propagate.
        register(bits).map_or(
            Choice {
                values: 1,
                definitions: 0,
            },
            |r| self.registers[r],
        )
    }

    fn visit(&mut self, record: &InstructionRecord) -> Option<()> {
        let op = word(record, record.address)?;
        if op == NOP || is_plain_store(op) {
            return Some(());
        }
        if single_destination(op).is_none() {
            // Never carry a fact across a call, writeback, load pair,
            // unclassified instruction or a change of control.
            self.registers.fill(Choice::default());
            return Some(());
        }
        let Some(rd) = register(op) else {
            return Some(());
        };
        let mut value = if op & 0x7fe0_0000 == 0x5280_0000 {
            // MOVZ Wd|Xd,#imm16 with no shift.
            Choice {
                values: 1u64.checked_shl((op >> 5) & 0xffff).unwrap_or(0),
                definitions: 0,
            }
        } else if op & 0x7fe0_ffe0 == 0x2a00_03e0 {
            // MOV Wd,Wm or MOV Xd,Xm. Every tracked value fits both.
            self.source(op >> 16)
        } else if op & 0x7fe0_0800 == 0x1a80_0000 && (op >> 12) & 15 < 14 {
            // CSEL / CSINC. Retain both arms regardless of the flags.
            self.source(op >> 5)
                .combine(self.source(op >> 16), op & 0x400 != 0)
        } else {
            Choice::default()
        };
        if value.values != 0 {
            value.definitions |= 1_u64.checked_shl(self.addresses.len() as u32)?;
            self.addresses.push(record.address);
        }
        self.registers[rd] = value;
        Some(())
    }
}

fn straight(records: &[InstructionRecord], end: u64) -> Option<()> {
    let mut address = end.checked_sub(records.len() as u64 * 4)?;
    for record in records {
        if record.address != address {
            return None;
        }
        address = address.checked_add(4)?;
    }
    Some(())
}

struct Inputs<'a> {
    // One pass over the graph, even when it holds many indirect jumps.
    incoming: HashMap<u64, Option<&'a Block>>,
    calls: HashSet<u64>,
}

impl<'a> Inputs<'a> {
    fn new(graph: &'a FunctionGraph) -> Self {
        let mut incoming = HashMap::new();
        for block in &graph.blocks {
            for &address in &block.successors {
                incoming
                    .entry(address)
                    .and_modify(|source| *source = None)
                    .or_insert(Some(block));
            }
        }
        incoming.remove(&graph.entry);
        Self {
            incoming,
            calls: graph.call_targets.iter().copied().collect(),
        }
    }

    fn prior(&self, start: u64) -> Option<&'a [InstructionRecord]> {
        let block = self.incoming.get(&start).copied()??;
        let (last, records) = block.instructions.split_last()?;
        let op = word(last, last.address)?;
        // Direct conditional and unconditional branches preserve the
        // registers. None of the call forms may supply this edge.
        if !(op & 0xff00_0010 == 0x5400_0000
            || op & 0x7e00_0000 == 0x3400_0000
            || op & 0x7e00_0000 == 0x3600_0000
            || op & 0xfc00_0000 == 0x1400_0000)
            || !last.successors.contains(&start)
            || self.calls.contains(&last.address)
        {
            return None;
        }
        let records = &records[records.len().saturating_sub(WINDOW)..];
        straight(records, last.address)?;
        Some(records)
    }

    fn selection(&self, block: &Block, index: usize, start: u64) -> Option<(Vec<u32>, Vec<u64>)> {
        let prefix = &block.instructions[..block.instructions.len().checked_sub(SETUP)?];
        let local = &prefix[prefix.len().saturating_sub(WINDOW)..];
        straight(local, start)?;
        let prior = if local.len() < WINDOW && !self.calls.contains(&block.start) {
            self.prior(block.start).unwrap_or_default()
        } else {
            &[]
        };
        let prior = &prior[prior.len().saturating_sub(WINDOW - local.len())..];
        let mut choices = Choices::default();
        for record in prior.iter().chain(local) {
            if self.calls.contains(&record.address) {
                choices.registers.fill(Choice::default());
            }
            choices.visit(record)?;
        }
        let choice = choices.registers[index];
        if choice.values.count_ones() < 2 || self.calls.contains(&start) {
            return None;
        }
        let values = (0..64)
            .filter(|bit| choice.values & (1 << bit) != 0)
            .collect();
        let definitions = choices
            .addresses
            .iter()
            .enumerate()
            .filter_map(|(i, &address)| (choice.definitions & (1 << i) != 0).then_some(address))
            .collect();
        Some((values, definitions))
    }
}

fn suffix(format: &str, block: &Block) -> Option<(u64, usize, Setup)> {
    let records = block.instructions.as_slice();
    let setup = &records[records.len().checked_sub(SETUP)?..];
    let last = &setup[5];
    if word(last, last.address)? & 0xffff_fc1f != 0xd61f_0000 {
        return None;
    }
    // ADRP+ADD or the relaxed ADR+NOP / NOP+ADR pair, then ADR and
    // the load in either order, an address ADD and the indirect jump.
    let load = setup[2..4].iter().find_map(|r| {
        let w = word(r, r.address)?;
        let (row, _) = row_load(w)?;
        (!matches!(row, GeneralRow::Absolute)).then_some(w)
    })?;
    let selector = register(load >> 16)?;
    let start = setup[0].address;
    let decoded = decode_setup(format, setup, start, selector, true, None)?;
    Some((start, selector, decoded))
}

fn infer_one(
    image: &Image,
    block: &Block,
    start: u64,
    selector: usize,
    setup: Setup,
    inputs: &Inputs<'_>,
) -> Option<Dispatch> {
    let (values, definition_addresses) = inputs.selection(block, selector, start)?;
    let guard_address = *definition_addresses.last()?;
    let base = setup.target_base?;
    if base % 4 != 0 || setup.table_address % setup.width as u64 != 0 {
        return None;
    }
    let size = (*values.last()? as usize + 1) * setup.width;
    let (table_file_offset, bytes) = image
        .read_static_dispatch_table(setup.table_address, size)
        .ok()?;
    let end = setup.jump_address.checked_add(4)?;
    let mut entries = Vec::with_capacity(values.len());
    for &index in &values {
        let offset = index as usize * setup.width;
        let entry = setup.entry(
            table_file_offset,
            index as usize,
            bytes.get(offset..offset + setup.width)?,
        )?;
        if entry.target_address % 4 != 0
            || (start..end).contains(&entry.target_address)
            || !image.is_executable_address(entry.target_address)
        {
            return None;
        }
        entries.push(entry);
    }
    Some(Dispatch {
        jump_address: setup.jump_address,
        // If a new edge reaches the setup's start it becomes a block
        // boundary. Re-inference then needs a single proved predecessor.
        compare_address: start,
        protected_start: start.checked_add(4)?,
        evidence: JumpTableEvidence {
            encoding: setup.encoding_name.to_owned(),
            selector: format!("x{selector}"),
            guard_address,
            alternate_guard_address: None,
            reentry_guards: Vec::new(),
            default_address: None,
            table_address: setup.table_address,
            table_file_offset,
            target_base: Some(base),
            index_remap: None,
            selector_proof: Some(SelectorProof::ConditionalSelection {
                values,
                definition_addresses,
            }),
            entries,
            assumptions: Vec::new(),
        },
    })
}

/// The Rust API can also receive a graph directly, without an image or
/// authenticated pin. Check that its cited definitions and setup are
/// present in the supplied instructions. The HIR independently evaluates
/// the selector and the reads of the table bytes before emitting a switch.
pub(crate) fn check_selections(
    graph: &FunctionGraph,
) -> impl FnMut(&Block, &InstructionRecord, &JumpTableEvidence) -> bool {
    let mut inputs = None;
    move |block, jump, evidence| {
        let Some(SelectorProof::ConditionalSelection {
            values,
            definition_addresses,
        }) = &evidence.selector_proof
        else {
            return true;
        };
        let Some((start, selector, setup)) = suffix(&graph.format, block) else {
            return false;
        };
        if jump.address != setup.jump_address
            || evidence.selector != format!("x{selector}")
            || evidence.encoding != setup.encoding_name
            || evidence.table_address != setup.table_address
            || evidence.target_base != setup.target_base
            || definition_addresses.last() != Some(&evidence.guard_address)
        {
            return false;
        }
        let inputs = inputs.get_or_insert_with(|| Inputs::new(graph));
        let Some((actual, definitions)) = inputs.selection(block, selector, start) else {
            return false;
        };
        values == &actual && definition_addresses == &definitions
    }
}

/// Keep the existing guarded interpretations first. Bound both the
/// number of distinct table reads and the size of the proposal list.
/// An indirect branch beyond the budget stays unresolved in the graph.
pub(crate) fn infer_selected(
    image: &Image,
    graph: &FunctionGraph,
    tables: &mut Vec<Dispatch>,
    budget: usize,
) {
    let mut inputs = None;
    let mut known = None;
    let mut remaining = budget;
    for block in &graph.blocks {
        if remaining == 0 {
            break;
        }
        let Some((start, selector, setup)) = suffix(&image.info.format, block) else {
            continue;
        };
        let known = known.get_or_insert_with(|| {
            tables
                .iter()
                .map(|t| t.jump_address)
                .collect::<HashSet<_>>()
        });
        if !known.insert(setup.jump_address) {
            continue;
        }
        remaining -= 1;
        let inputs = inputs.get_or_insert_with(|| Inputs::new(graph));
        if let Some(dispatch) = infer_one(image, block, start, selector, setup, inputs) {
            tables.push(dispatch);
        }
    }
}
