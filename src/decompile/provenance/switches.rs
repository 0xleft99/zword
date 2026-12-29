//! Native switch sites, directly from the structured emitter tree. The
//! spelling of a case (single label, list or range) is never parsed.

use super::{Provenance, SourceLine};
use crate::decompile::{
    emit::{Node, SwitchCase, Tree},
    hir::{BlockId, BlockKind, Function, Terminator, ValueId},
    switch::SwitchOffset,
    tokens::{Token, TokenKind},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_SITES: usize = 512;
const MAX_LABELS: usize = 16_384;

/// The instruction at which a recovered switch begins dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchSource {
    /// A decision tree. Its first comparison branch supplies the address.
    Comparisons,
    /// A jump through a table. Consult the original instruction's
    /// jump_table field for the raw entries, guard and assumptions.
    JumpTable,
    /// A direct multi-way branch in the intermediate representation.
    Explicit,
}

/// What the displayed switch does with values outside the case list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchDefault {
    /// No explicit default arm. A separate guard may constrain the index.
    Absent,
    /// A structured default body, possibly with multiple exits.
    Body,
    /// Only a prefix was recovered. The original indirect jump is live.
    Indirect,
}

/// One group of selector values with a shared entry in the emitted tree.
/// Values are the unsigned bit patterns at the selector width.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchArm {
    pub values: Vec<u64>,
    pub block: BlockId,
    /// Address of the original successor, absent for synthetic blocks.
    pub target: Option<u64>,
}

/// A switch keyed by its dispatch instruction. Block and value identifiers
/// are local to the pinned function. A guarded jump table can use a
/// different index in the original instructions and in this view.
/// Arm order need not match every printed copy of a shared dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSwitch {
    pub instruction: u64,
    pub source: SwitchSource,
    pub selector: ValueId,
    pub bits: u16,
    /// Translation from the original dispatch index, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<SwitchOffset>,
    pub cases: Vec<SwitchArm>,
    pub default: SwitchDefault,
}

impl StoredSwitch {
    /// Look up the exact bit pattern used in a case. No match gives no
    /// information about the reachability of the default.
    pub fn case(&self, value: u64) -> Option<&SwitchArm> {
        self.cases.iter().find(|arm| arm.values.contains(&value))
    }

    /// The pre-remapping index of a displayed table case. This is
    /// different from a byte position, a physical table row or a proof
    /// that the caller can reach this case. Out-of-width bit patterns,
    /// default arms and switches without a jump table return None.
    pub fn dispatch_index(&self, value: u64) -> Option<u64> {
        if self.source != SwitchSource::JumpTable || !(1..=64).contains(&self.bits) {
            return None;
        }
        let mask = u64::MAX >> (64 - self.bits);
        let first = self.offset.map_or(0, |offset| offset.first);
        if value > mask || first > mask {
            return None;
        }
        self.case(value)?;
        Some(value.wrapping_sub(first) & mask)
    }

    // A copied tail may put a local goto arm first in just one copy.
    // Compare the complete groups, including selector identity and block
    // targets. Never combine different arm partitions or defaults.
    fn same_dispatch(&self, other: &Self) -> bool {
        if self == other {
            return true;
        }
        fn ordered(arms: &[SwitchArm]) -> Vec<(&[u64], BlockId, Option<u64>)> {
            let mut groups: Vec<_> = arms
                .iter()
                .map(|a| (a.values.as_slice(), a.block, a.target))
                .collect();
            groups.sort_unstable();
            groups
        }
        self.instruction == other.instruction
            && self.source == other.source
            && self.selector == other.selector
            && self.bits == other.bits
            && self.offset == other.offset
            && self.default == other.default
            && self.cases.len() == other.cases.len()
            && ordered(&self.cases) == ordered(&other.cases)
    }

    fn of(
        f: &Function,
        block: BlockId,
        selector: ValueId,
        offset: Option<SwitchOffset>,
        cases: &[SwitchCase],
        default: Option<&[Node]>,
    ) -> Option<Self> {
        let b = f.blocks.get(block as usize)?;
        let at = b.first_insn.checked_add(b.insn_count.checked_sub(1)?)?;
        let instruction = f.insns.get(at as usize)?.address;
        let source = match &b.term {
            Terminator::Branch { .. } => SwitchSource::Comparisons,
            Terminator::IndirectJump { .. } => SwitchSource::JumpTable,
            Terminator::Switch { .. } => SwitchSource::Explicit,
            _ => return None,
        };
        let default = match default {
            None => SwitchDefault::Absent,
            Some([Node::Exit { block: from }])
                if *from == block && source == SwitchSource::JumpTable =>
            {
                SwitchDefault::Indirect
            }
            _ => SwitchDefault::Body,
        };
        let bits = f.values.get(selector as usize)?.bits;
        let cases = cases
            .iter()
            .map(|arm| {
                let b = f.blocks.get(arm.target as usize)?;
                Some(SwitchArm {
                    values: arm.values.clone(),
                    block: arm.target,
                    target: (b.kind == BlockKind::Code).then_some(b.start),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            instruction,
            source,
            selector,
            bits,
            offset,
            cases,
            default,
        })
    }
}

impl Provenance {
    /// A copied tail can print the same switch more than once. Preserve a
    /// single mapping only when every occurrence agrees.
    pub(in crate::decompile) fn record_switches(&mut self, f: &Function, tree: &Tree) {
        self.fixed_table_jumps.clone_from(&tree.fixed_table_jumps);
        if tree.stats.switches == 0 {
            return;
        }
        let mut rows = BTreeMap::<u64, Option<StoredSwitch>>::new();
        let mut remaining = MAX_LABELS;
        let mut work = vec![tree.nodes.as_slice()];
        while let Some(nodes) = work.pop() {
            for node in nodes {
                match node {
                    Node::While { body, prelude, .. } => {
                        work.push(prelude);
                        work.push(body);
                    }
                    Node::Loop { body, .. } | Node::DoWhile { body, .. } => work.push(body),
                    Node::If { then_, else_, .. } => {
                        work.push(then_);
                        work.push(else_);
                    }
                    Node::Switch {
                        block,
                        sel,
                        cases,
                        default,
                    } => {
                        if rows.len() >= MAX_SITES {
                            return;
                        }
                        for arm in cases {
                            let Some(left) = remaining.checked_sub(arm.values.len()) else {
                                return;
                            };
                            remaining = left;
                            work.push(&arm.body);
                        }
                        if let Some(body) = default {
                            work.push(body);
                        }
                        if let Some(record) = StoredSwitch::of(
                            f,
                            *block,
                            *sel,
                            tree.switch_offsets.get(block).copied(),
                            cases,
                            default.as_deref(),
                        ) {
                            rows.entry(record.instruction)
                                .and_modify(|prev| {
                                    if prev
                                        .as_ref()
                                        .is_some_and(|site| !site.same_dispatch(&record))
                                    {
                                        *prev = None;
                                    }
                                })
                                .or_insert(Some(record));
                        }
                    }
                    _ => {}
                }
            }
        }
        self.switches = rows.into_values().flatten().collect();
    }

    pub fn switch_at(&self, instruction: u64) -> Option<&StoredSwitch> {
        let index = self
            .switches
            .binary_search_by_key(&instruction, |site| site.instruction)
            .ok()?;
        self.switches.get(index)
    }
}

impl SourceLine {
    /// Native switch keywords, excluding ordinary text inside literals and comments.
    pub fn switch_tokens(&self) -> impl Iterator<Item = &Token> {
        self.tokens.iter().filter(|token| {
            let start = token.start as usize;
            token.kind == TokenKind::Keyword
                && token.len == 6
                && self.text.get(start..start.saturating_add(6)) == Some("switch")
        })
    }
}

/// One switch header on a pinned page. Multiple copies of the same
/// original instruction can occur at different output locations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwitchUse {
    /// None denotes the main function. Otherwise token and value IDs
    /// refer to the routine at the specified entry address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routine: Option<u64>,
    pub line: usize,
    pub token: Token,
    pub instruction: Option<u64>,
    pub details: Option<StoredSwitch>,
}

/// Offsets count pseudocode lines. Follow next_offset even on empty pages.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SwitchUsePage {
    pub offset: usize,
    pub lines_read: usize,
    pub next_offset: Option<usize>,
    pub uses: Vec<SwitchUse>,
}

impl SwitchUsePage {
    pub(crate) fn from_lines(
        offset: usize,
        lines: &[SourceLine],
        next_offset: Option<usize>,
        doc: Option<&Provenance>,
    ) -> Self {
        let mut uses = Vec::new();
        let mut remaining = MAX_LABELS;
        let mut take = |site: &StoredSwitch| {
            let cost = site
                .cases
                .iter()
                .try_fold(0usize, |n, arm| n.checked_add(arm.values.len().max(1)))?;
            remaining = remaining.checked_sub(cost)?;
            Some(site.clone())
        };
        for (index, source) in lines.iter().enumerate() {
            for token in source.switch_tokens() {
                let instruction = doc.and_then(|p| {
                    if token.origin_truncated {
                        return None;
                    }
                    let &[ix] = p.members(token.origin) else {
                        return None;
                    };
                    p.instructions.get(ix as usize).map(|i| i.0)
                });
                let details = instruction
                    .and_then(|a| doc?.switch_at(a))
                    .and_then(&mut take);
                uses.push(SwitchUse {
                    routine: None,
                    line: offset + index,
                    token: token.clone(),
                    instruction,
                    details,
                });
            }
        }
        if let Some(doc) = doc {
            for routine in doc.routines_on(offset, lines.len()) {
                for site in routine.switches_on(offset, lines) {
                    uses.push(SwitchUse {
                        routine: site.routine,
                        instruction: site.instruction,
                        token: site.token.clone(),
                        line: site.line,
                        details: site.details.as_ref().and_then(&mut take),
                    });
                }
            }
        }
        Self {
            offset,
            lines_read: lines.len(),
            next_offset,
            uses,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_switches_can_reorder_cases_but_cannot_change_destinations_or_selectors() {
        let a = StoredSwitch {
            instruction: 0x1010,
            selector: 1,
            bits: 32,
            offset: None,
            source: SwitchSource::Comparisons,
            cases: vec![
                SwitchArm {
                    values: vec![0, 1],
                    block: 3,
                    target: Some(0x1040),
                },
                SwitchArm {
                    values: vec![5],
                    block: 2,
                    target: Some(0x1060),
                },
            ],
            default: SwitchDefault::Body,
        };
        let mut b = a.clone();
        b.cases.reverse();
        assert!(a.same_dispatch(&b));
        assert_eq!(a.dispatch_index(1), None);
        for change in 0..7 {
            let mut c = b.clone();
            match change {
                0 => c.selector += 1,
                1 => c.cases[0].block += 1,
                2 => c.cases[1].target = None,
                3 => c.cases[0].values[0] += 1,
                4 => c.bits = 64,
                5 => c.offset = Some(SwitchOffset { index: 4, first: 1 }),
                _ => c.default = SwitchDefault::Absent,
            }
            assert!(!a.same_dispatch(&c));
        }
    }
}
