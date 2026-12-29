//! Attach handler evidence to the instruction that can transfer control.
//! No ordinary successor, thrown type, filter outcome or restored value
//! follows from membership in a protected interval.
use super::{SourceLine, StoredCall};
use crate::analysis::{
    FunctionGraph, PeCAction, PeCFilter, PeCScopeRow, PeFh3CatchExit, PeFh3Outcome, PeFh4Test,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

const MAX_CALLS: usize = 128;
pub(super) const MAX_ROWS: usize = 16;
const MAX_NOTES: usize = 32;

/// The instruction VA is the lookup key. Intervals are half-open and
/// actions are candidates, in table order. Missing evidence has no row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CallProtection {
    CScope {
        rows: Vec<PeCScopeRow>,
        truncated: bool,
    },
    Fh3 {
        interval: Range<u64>,
        state: u32,
        /// Inside out, assuming the entire frame unwinds. A catch may
        /// stop the unwind earlier.
        full_unwind: Vec<u64>,
        handlers: Vec<Fh3Candidate>,
        truncated: bool,
    },
    Fh4 {
        handlers: Vec<Fh4Candidate>,
        truncated: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatchType {
    pub decorated: String,
    pub qualified: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fh3Candidate {
    pub try_record: u64,
    /// Half-open range of protected states. Older pins lack nested order evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub try_states: Option<Range<u32>>,
    pub handler_record: u64,
    pub handler: u64,
    pub type_descriptor: Option<u64>,
    /// Catch declaration only. A match still requires runtime evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catch_type: Option<CatchType>,
    pub exit: Option<PeFh3CatchExit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fh4Candidate {
    pub protected: Range<u64>,
    pub handler_record: u64,
    pub handler: u64,
    pub continuation: u64,
    /// Present only after checking every map and matching all saved rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<PeFh4Test>,
    /// Catch declaration only. A match still requires runtime evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catch_type: Option<CatchType>,
}

impl CallProtection {
    pub(in crate::decompile) fn name_catches(
        protections: &mut BTreeMap<u64, Self>,
        source: &dyn crate::decompile::calls::CalleeSource,
    ) {
        let mut names = BTreeMap::new();
        let mut lookup = |va: u64| {
            if !va.is_multiple_of(8)
                || va == 0
                || names.len() >= MAX_CALLS && !names.contains_key(&va)
            {
                return None;
            }
            names
                .entry(va)
                .or_insert_with(|| {
                    let decorated = source.pe_catch_type(va)?;
                    let qualified = crate::decompile::pe_evidence::qualified(&decorated)?;
                    Some(CatchType {
                        decorated,
                        qualified,
                    })
                })
                .clone()
        };
        for scope in protections.values_mut() {
            match scope {
                Self::Fh3 { handlers, .. } => {
                    for row in handlers {
                        row.catch_type = row.type_descriptor.and_then(&mut lookup);
                    }
                }
                Self::Fh4 { handlers, .. } => {
                    for row in handlers {
                        row.catch_type = row
                            .search
                            .as_ref()
                            .and_then(|t| t.type_descriptor)
                            .and_then(&mut lookup);
                    }
                }
                Self::CScope { .. } => {}
            }
        }
    }

    pub(in crate::decompile) fn collect(
        graph: &FunctionGraph,
        profile: &crate::decompile::profile::SemanticProfile,
    ) -> BTreeMap<u64, Self> {
        let selection = profile.has_revision_5();
        let mut found = BTreeMap::new();
        let Some(cleanup) = graph.exception_cleanup.as_deref() else {
            return found;
        };
        let evidence = &cleanup.evidence;
        let Some(table) = &evidence.pe_scope_table else {
            return found;
        };
        let Some((_, owner)) = evidence.pe_owner() else {
            return found;
        };
        if graph.format != "pe"
            || graph.architecture != "x86_64"
            || owner.start != graph.entry
            || evidence.lsda_address.is_some()
            || evidence.lsda_file_offset.is_some()
            || evidence.go_recovery.is_some()
            || evidence.macho_lsda_type_table.is_some()
        {
            return found;
        }
        let c = evidence.pe_c_scope();
        let cpp = evidence.pe_fh3();
        let fh4 = table
            .fh4
            .as_ref()
            .filter(|_| table.kind == "fh4" && table.fh3_unresolved_catches.is_empty());
        let tests = if profile.has_revision_6() && fh4.is_some() {
            evidence.pe_fh4_tests()
        } else {
            None
        };
        let calls = graph
            .blocks
            .iter()
            .chain(&cleanup.blocks)
            .flat_map(|b| &b.instructions)
            .filter(|i| {
                matches!(i.flow.as_str(), "call" | "indirect_call") && owner.contains(&i.address)
            })
            .map(|i| i.address);
        for ip in calls.take(MAX_CALLS) {
            let scope =
                if let Some(table) = &c {
                    let mut rows: Vec<_> = table.covering(ip).take(MAX_ROWS + 1).cloned().collect();
                    if rows.is_empty() {
                        continue;
                    }
                    let truncated = rows.len() > MAX_ROWS;
                    rows.truncate(MAX_ROWS);
                    Self::CScope { rows, truncated }
                } else if let Some(fh) = &cpp {
                    let Some(scope) = fh.scope_at(ip) else {
                        continue;
                    };
                    let Some(state) = scope.state else { continue };
                    let mut full_unwind = scope.cleanup_callbacks;
                    let mut truncated = full_unwind.len() > MAX_ROWS;
                    full_unwind.truncate(MAX_ROWS);
                    let mut handlers = Vec::new();
                    'areas: for area in scope.protected_by {
                        for h in &area.handlers {
                            if handlers.len() == MAX_ROWS {
                                truncated = true;
                                break 'areas;
                            }
                            let exit = fh
                                .catch_exits
                                .iter()
                                .find(|e| e.handler_address == h.handler_address)
                                .cloned();
                            handlers.push(Fh3Candidate {
                                try_record: area.record_address,
                                try_states: selection.then(|| area.low..area.high + 1),
                                handler_record: h.record_address,
                                handler: h.handler_address,
                                type_descriptor: h.type_descriptor_address,
                                catch_type: None,
                                exit,
                            });
                        }
                    }
                    if handlers.is_empty() && full_unwind.is_empty() {
                        continue;
                    }
                    Self::Fh3 {
                        interval: scope.interval,
                        state,
                        full_unwind,
                        handlers,
                        truncated,
                    }
                } else if let Some(fh) = fh4 {
                    let mut handlers = Vec::new();
                    for (i, h) in fh.catch_continuations.iter().enumerate() {
                        if !owner.contains(&h.continuation_address) {
                            continue;
                        }
                        if let Some(range) = h.protected_ranges.iter().find(|r| {
                            r.start >= owner.start && r.end <= owner.end && r.contains(&ip)
                        }) {
                            handlers.push(Fh4Candidate {
                                protected: range.clone(),
                                handler_record: h.record.address,
                                handler: h.catch_function_address,
                                continuation: h.continuation_address,
                                search: tests.as_ref().map(|rows| rows[i].clone()),
                                catch_type: None,
                            });
                            if handlers.len() > MAX_ROWS {
                                break;
                            }
                        }
                    }
                    if handlers.is_empty() {
                        continue;
                    }
                    let truncated = handlers.len() > MAX_ROWS;
                    handlers.truncate(MAX_ROWS);
                    Self::Fh4 {
                        handlers,
                        truncated,
                    }
                } else {
                    break;
                };
            found.insert(ip, scope);
        }
        found
    }

    pub(in crate::decompile) fn attach(index: &BTreeMap<u64, Self>, calls: &mut [StoredCall]) {
        for call in calls {
            if !call.tail {
                call.protection = index.get(&call.address).cloned().map(Box::new);
            }
        }
    }

    /// The plain-text consumer also gets a link from the protected call
    /// to candidate actions. Only repeat FH4 data for verified tests.
    pub(in crate::decompile) fn notes(
        index: &BTreeMap<u64, Self>,
        lines: &[SourceLine],
        selection: bool,
    ) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut notes = Vec::new();
        for site in lines.iter().flat_map(|l| &l.call_sites) {
            let ip = site.source.address;
            let Some(scope) = index.get(&ip) else {
                continue;
            };
            if site.tail || !seen.insert(ip) {
                continue;
            }
            let (mut text, truncated) = match scope {
                Self::Fh4 {
                    handlers,
                    truncated,
                } => {
                    let Some(rows) = super::selection::fh4_rows(handlers, *truncated) else {
                        continue;
                    };
                    let Some(rows) = super::selection::ordered(&rows, None) else {
                        continue;
                    };
                    let tests = rows
                        .iter()
                        .map(|row| {
                            let test = match row.type_descriptor {
                                Some(d) => match &row.catch_type {
                                    Some(name) => format!(
                                        "type match for {} (descriptor 0x{d:x})",
                                        name.qualified
                                    ),
                                    None => format!("type match for descriptor 0x{d:x}"),
                                },
                                None => "C++ catch-all".to_owned(),
                            };
                            format!(
                                "{test} -> handler 0x{:x} (record 0x{:x})",
                                row.handler, row.handler_record
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    (
                        format!(
                            "// If call 0x{ip:x} throws a C++ exception, FH4 tests in order until first match: {tests}. Continuation depends on the handler."
                        ),
                        truncated,
                    )
                }
                Self::CScope { rows, truncated } => {
                    let actions = rows
                        .iter()
                        .map(|row| match row.action {
                            PeCAction::Finally { callback } if selection => format!("finally 0x{callback:x} on scope exit (not a filter)"),
                            PeCAction::Finally { callback } => format!("finally 0x{callback:x}"),
                            PeCAction::Except {
                                filter,
                                continuation,
                            } => match filter {
                                PeCFilter::ExecuteHandler => {
                                    format!("execute handler at 0x{continuation:x}")
                                }
                                PeCFilter::Function { address } if selection => format!(
                                    "filter 0x{address:x} may select 0x{continuation:x} (record 0x{:x}, 1 selects, 0 searches further, -1 requests resumption)", row.record_address),
                                PeCFilter::Function { address } => {
                                    format!("filter 0x{address:x} may select 0x{continuation:x}")
                                }
                            },
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    (
                        format!(
                            "// If call 0x{ip:x} raises, C scope candidates include {actions}."
                        ),
                        truncated,
                    )
                }
                Self::Fh3 {
                    state,
                    full_unwind,
                    handlers,
                    truncated,
                    ..
                } => {
                    let mut text = format!("// Call 0x{ip:x} is in FH3 state {state}.");
                    if !handlers.is_empty() {
                        let candidates = handlers
                            .iter()
                            .map(|h| {
                                let handler = h.handler;
                                let action = match h.exit.as_ref().map(|e| &e.outcome) {
                                    Some(PeFh3Outcome::ReturnsAddress { address, .. }) => {
                                        format!("0x{handler:x} (returns 0x{address:x})")
                                    }
                                    Some(PeFh3Outcome::Trap) => {
                                        format!("0x{handler:x} (trap if calls return)")
                                    }
                                    None => format!("0x{handler:x}"),
                                };
                                if !selection {
                                    return action;
                                }
                                let test = match h.type_descriptor {
                                    Some(t) => match &h.catch_type {
                                        Some(name) => format!(
                                            "runtime type match for {} (descriptor 0x{t:x})",
                                            name.qualified
                                        ),
                                        None => {
                                            format!("runtime type match for descriptor 0x{t:x}")
                                        }
                                    },
                                    None => "C++ catch-all".to_owned(),
                                };
                                format!("{action} ({test}, record 0x{:x})", h.handler_record)
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        text.push_str(&format!(" Possible catches include {candidates}."));
                        if selection {
                            text.push_str(" Search inner tries first and stop at the first match within a try.");
                        }
                    }
                    if !full_unwind.is_empty() {
                        let chain = full_unwind
                            .iter()
                            .map(|a| format!("0x{a:x}"))
                            .collect::<Vec<_>>()
                            .join(" then ");
                        text.push_str(&format!(" A full unwind would run {chain}."));
                    }
                    (text, truncated)
                }
            };
            if *truncated {
                text.push_str(" More actions omitted.");
            }
            if notes.len() == MAX_NOTES {
                notes.push("// More protected calls omitted.".to_owned());
                break;
            }
            notes.push(text);
        }
        notes
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThrowInfo {
    pub address: u64,
    /// In CatchableTypeArray order. Includes permitted conversions.
    pub catchable: Vec<ThrowType>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThrowType {
    pub descriptor: u64,
    pub name: CatchType,
}

impl super::Provenance {
    pub(in crate::decompile) fn record_throws(
        &mut self,
        f: &crate::decompile::hir::Function,
        table: &crate::decompile::calls::CallTable,
        source: &dyn crate::decompile::calls::CalleeSource,
    ) {
        use crate::decompile::{calls::ArgPlace, hir::Op};
        let mut remaining = MAX_NOTES;
        for (row, call) in self.calls.iter_mut().zip(&table.calls) {
            if remaining == 0 {
                break;
            }
            if row.tail || row.convention != Some(crate::ir::CallConvention::MicrosoftX64) {
                continue;
            }
            let bound = if let Some(import) = call.import.and_then(|i| f.imports.get(i as usize)) {
                let target = &import.target;
                target.ordinal.is_none()
                    && target.name.as_ref().is_some_and(|name| {
                        crate::decompile::pe_evidence::throw_binding(
                            &target.library.text,
                            &name.text,
                        )
                    })
            } else {
                call.name.as_deref() == Some("_CxxThrowException")
                    && call.target.is_some_and(|ip| source.pe_throw_stub(ip))
            };
            if !bound {
                continue;
            }
            let Some(arg) = call.args.get(1) else {
                continue;
            };
            if arg.unknown
                || arg.float.is_some()
                || !matches!(arg.place,ArgPlace::Register(r) if f.var_is(r,"rdx"))
            {
                continue;
            }
            let value = f.value(arg.value);
            let Op::Const(n) = value.op else { continue };
            let address = n.get() as u64;
            if value.bits != 64 || value.tainted || address == 0 || !address.is_multiple_of(4) {
                continue;
            }
            remaining -= 1;
            let Some(types) = source.pe_throw_types(address) else {
                continue;
            };
            if !(1..=MAX_ROWS).contains(&types.len()) {
                continue;
            }
            let catchable = types
                .into_iter()
                .map(|descriptor| {
                    let decorated = source.pe_catch_type(descriptor)?;
                    let qualified = crate::decompile::pe_evidence::qualified(&decorated)?;
                    Some(ThrowType {
                        descriptor,
                        name: CatchType {
                            decorated,
                            qualified,
                        },
                    })
                })
                .collect::<Option<Vec<_>>>();
            if let Some(catchable) = catchable {
                row.throw_info = Some(Box::new(ThrowInfo { address, catchable }));
            }
        }
    }
}
