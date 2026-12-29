//! PE exception continuations are independent roots. Decode guarded tables
//! from the detached code alone, then verify the full expansion again.
//! No fact from the ordinary path is an input to the bounds proof. Edges
//! back to already decoded instructions are exits from this traversal.
use super::{
    AnalysisProfile, CodeSource, ExceptionSource, FunctionGraph, InstructionSet, Limits,
    PeUnwindRule, analyze_seeded,
};
use crate::analysis::{ends_without_ground, same_dispatch, verified_dispatch_with_joins};
use crate::jump_table::{self, Dispatch, DispatchForms, PeSwitchProfile};
use std::collections::BTreeMap;

// A second traversal must still fit the owner's remaining instruction
// and block budget. Bound the number of unsuccessful traversals too.
const MAX_ATTEMPTS: usize = 32;
const MAX_TABLES: usize = 16;

fn infer(source: &ExceptionSource<'_>, graph: &FunctionGraph, rule: PeUnwindRule) -> Vec<Dispatch> {
    let forms = DispatchForms {
        unoptimized: true,
        shifted: true,
        pe_x64_current: true,
        ..DispatchForms::default()
    };
    let mut proposals = jump_table::infer_all(
        source.image,
        graph,
        false,
        PeSwitchProfile::Bounds,
        rule,
        forms,
    );
    proposals.retain(|d| {
        let e = &d.evidence;
        // Only bounded switches whose out-of-range edge and rows all
        // stay inside the owner. A prefix is not an exhaustive table.
        e.default_address
            .is_some_and(|ip| source.owner.contains(&ip))
            && e.alternate_guard_address.is_none()
            && e.reentry_guards.is_empty()
            && !e.entries.is_empty()
            && e.entries
                .iter()
                .all(|row| source.is_executable_address(row.target_address))
    });
    proposals
}

/// Refuse code and data overlapping at any byte, including an instruction
/// that starts before a table or a secondary remap.
fn disjoint(source: &ExceptionSource<'_>, graph: &FunctionGraph, d: &Dispatch) -> bool {
    let free = |start: u64, size: usize| {
        let Some(end) = start.checked_add(size as u64) else {
            return false;
        };
        if size == 0 {
            return false;
        }
        if end <= source.owner.start || source.owner.end <= start {
            return true;
        }
        let before = source.ordinary.range(..end).next_back();
        if before.is_some_and(|(_, after)| *after > start) {
            return false;
        }
        graph.blocks.iter().all(|b| {
            b.instructions
                .iter()
                .all(|r| r.address >= end || r.address.saturating_add(u64::from(r.size)) <= start)
        })
    };
    let e = &d.evidence;
    // Every physical row and optional byte map must be disjoint. Rows
    // repeated by a remap refer to the same interval.
    let mut lo = u64::MAX;
    let mut hi = 0u64;
    for r in &e.entries {
        lo = lo.min(r.entry_address);
        let Some(after) = r.entry_address.checked_add((r.bytes.len() / 2) as u64) else {
            return false;
        };
        hi = hi.max(after);
    }
    hi.checked_sub(lo)
        .and_then(|n| usize::try_from(n).ok())
        .is_some_and(|n| free(lo, n))
        && e.index_remap
            .as_ref()
            .is_none_or(|r| free(r.address, r.bytes.len() / 2))
}

pub(super) fn recover(
    source: &ExceptionSource<'_>,
    mut graph: FunctionGraph,
    budget: Limits,
    profile: AnalysisProfile,
    rule: PeUnwindRule,
    stops: &BTreeMap<u64, String>,
) -> FunctionGraph {
    if !graph.blocks.iter().any(|b| {
        b.instructions
            .last()
            .is_some_and(|r| r.flow == "indirect_branch")
    }) {
        return graph;
    }
    let mut tables = Vec::<Dispatch>::new();
    let mut attempts = 0;
    'discover: loop {
        for proposed in infer(source, &graph, rule) {
            if tables
                .iter()
                .any(|d| d.jump_address == proposed.jump_address)
            {
                continue;
            }
            if attempts == MAX_ATTEMPTS || tables.len() == MAX_TABLES {
                return graph;
            }
            attempts += 1;
            tables.push(proposed);
            if let Ok(candidate) = analyze_seeded(
                source,
                graph.entry,
                &[],
                budget,
                InstructionSet::X86,
                &tables,
                stops,
                None,
                profile,
            ) && verifies(source, &candidate, &tables, rule, stops)
            {
                graph = candidate;
                continue 'discover;
            }
            tables.pop();
        }
        return graph;
    }
}

fn verifies(
    source: &ExceptionSource<'_>,
    graph: &FunctionGraph,
    tables: &[Dispatch],
    rule: PeUnwindRule,
    stops: &BTreeMap<u64, String>,
) -> bool {
    // New case edges can bypass a reaching definition or the original
    // guard. Re-infer all accepted dispatches, including preceding ones.
    if !ends_without_ground(
        source.image,
        graph,
        InstructionSet::X86,
        stops.iter().map(|(&a, t)| (a, t.as_str())),
    )
    .is_empty()
    {
        return false;
    }
    let current = infer(source, graph, rule);
    tables.iter().all(|d| {
        current
            .iter()
            .any(|other| same_dispatch(other, d) && other.evidence == d.evidence)
            && disjoint(source, graph, d)
            && verified_dispatch_with_joins(graph, d, true, None, &|ip| source.already_decoded(ip))
                .is_some()
    })
}
