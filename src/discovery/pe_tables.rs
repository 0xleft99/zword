//! Recover code reached only through a PE x64 dispatch. Discovery reuses
//! the analyzer's checked table evidence, including its owner and file
//! mapping checks. A row is a successor, never a new function seed.

use super::{CandidateConfidence, CandidateEvidence, Traversal};
use crate::analysis::{AnalysisProfile, Limits, analyze_function};

pub(super) const MAX_JUMPS: usize = 32 * 1024;
const MAX_CASE_BLOCKS: usize = 1 << 18;
const MAX_INSNS: usize = 8192;
const MAX_PROOF_INSNS: usize = 4 * 1024 * 1024;
const MAX_OWNER_BYTES: u64 = 256 * 1024;

impl Traversal<'_> {
    pub(super) fn follow_pe_tables(&mut self) {
        let Some(mut jumps) = self.pe_register_jumps.take() else {
            return;
        };
        if jumps.is_empty() || self.attempts >= self.limits.max_instructions {
            return;
        }
        jumps.sort_unstable();
        jumps.dedup();
        // Restrict work to non-fragment unwind entries which the first
        // walk reached. Even a locally plausible table outside a verified
        // owner's extent cannot contribute a discovery edge.
        let mut budget = MAX_PROOF_INSNS.min(self.limits.max_instructions - self.attempts);
        let rule = AnalysisProfile::Current.pe_unwind_rule(self.image);
        let mut starts = std::collections::BTreeSet::new();
        'owners: for candidate in self.candidates.values() {
            let entry = candidate.address;
            let i = jumps.partition_point(|&j| j < entry);
            let Some(&jump) = jumps.get(i) else { break };
            let Some(size) = candidate.evidence.iter().find_map(|source| match *source {
                CandidateEvidence::PeExceptionDirectory {
                    declared_size: Some(bytes),
                    fragment: false,
                } => Some(bytes),
                _ => None,
            }) else {
                continue;
            };
            if size > MAX_OWNER_BYTES || jump - entry >= size || !self.decoded.is_start(entry) {
                continue;
            }
            let Some(owner) = self.image.pe_x64_unwind_owner_extent_under(entry, rule) else {
                continue;
            };
            if !owner.contains(&jump) || owner.end - entry != size {
                continue;
            }
            if budget == 0 {
                self.warnings
                    .insert("PE x64 dispatch discovery proof budget reached");
                break;
            }
            // Match the sweep's large-owner rule without exceeding the
            // remaining shared proof budget or the caller's own limit.
            let (insns, blocks) = if size > MAX_INSNS as u64 {
                (
                    crate::decompile::limits::DENSE_PE_INSTRUCTIONS,
                    crate::decompile::limits::DENSE_PE_BLOCKS,
                )
            } else {
                (MAX_INSNS, 2048)
            };
            let limit = insns.min(budget);
            let Ok(graph) = analyze_function(
                self.image,
                entry,
                Limits {
                    max_instructions: limit,
                    max_blocks: limit.min(blocks),
                },
            ) else {
                budget -= limit;
                continue;
            };
            budget = budget.saturating_sub(graph.instruction_count.max(1));
            // At least one dispatch must be the same instruction the
            // initial discovery traversal actually reached.
            if !graph
                .blocks
                .iter()
                .filter_map(|b| b.instructions.last())
                .any(|r| r.jump_table.is_some() && jumps.binary_search(&r.address).is_ok())
            {
                continue;
            }
            for record in graph.blocks.iter().filter_map(|b| b.instructions.last()) {
                let Some(table) = record.jump_table.as_deref() else {
                    continue;
                };
                if !owner.contains(&record.address)
                    || !table.entries.iter().all(|row| {
                        owner.contains(&row.target_address)
                            && self.is_code_address(row.target_address)
                            && !self.decoded.is_interior(row.target_address)
                    })
                {
                    continue;
                }
                // A second dispatch may be reachable only through the
                // first. The final function graph revalidates both.
                for &target in &record.successors {
                    if !self.decoded.is_start(target)
                        && table.entries.iter().any(|row| row.target_address == target)
                    {
                        if starts.len() == MAX_CASE_BLOCKS {
                            self.warnings
                                .insert("PE x64 dispatch discovery case limit reached");
                            break 'owners;
                        }
                        starts.insert(target);
                    }
                }
            }
        }
        for target in starts {
            self.enqueue(target, CandidateConfidence::Inferred, self.isa);
        }
        // Preserve the unresolved warning, in particular for a prefix
        // whose out-of-range selector still makes an indirect jump.
        self.traverse();
    }
}
