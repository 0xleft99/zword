//! Replay one first-pass exception search at an already identified call.
//! The observations are external to the immutable decompilation. A decision
//! neither executes a filter nor describes the state after an unwind.
use super::{CallProtection, Fh3Candidate, Fh4Candidate, protection::MAX_ROWS};
use crate::analysis::{PeCAction, PeCFilter};
use serde::{Deserialize, Serialize};

#[cfg(test)]
mod tests;

/// Observations for this particular exception and frame. Each record VA
/// can occur once. A missing observation is unknown, never a negative.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExceptionFacts {
    Seh {
        #[serde(default)]
        filters: Vec<FilterResult>,
        continuable: Option<bool>,
    },
    /// An ordinary C++ throw. Matches are the runtime's compatibility
    /// tests, including conversions, not comparisons of descriptor VAs.
    Cpp {
        #[serde(default)]
        matches: Vec<CatchMatch>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilterResult {
    pub record: u64,
    pub result: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatchMatch {
    pub record: u64,
    pub matched: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExceptionSelection {
    /// Consulted filters and catches, excluding termination callbacks.
    pub examined: Vec<u64>,
    pub decision: ExceptionDecision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExceptionDecision {
    NeedFilter {
        record: u64,
        filter: u64,
    },
    NeedMatch {
        record: u64,
        descriptor: u64,
    },
    SelectExcept {
        record: u64,
        continuation: u64,
    },
    SelectCatch {
        record: u64,
        handler: u64,
    },
    ContinueSearch,
    /// Even for a continuable exception the saved context may have changed.
    ResumeRequested {
        record: u64,
        continuable: Option<bool>,
    },
    Noncontinuable {
        record: u64,
    },
    IncompleteTable,
    AmbiguousOrder,
    InvalidFacts,
}

// Validate all input rows before stopping at the first match. A duplicate
// or a value for a different scope must not silently affect the result.
fn valid<T>(observations: &[T], key: impl Fn(&T) -> u64, accepts: impl Fn(&T) -> bool) -> bool {
    observations.len() <= MAX_ROWS
        && observations.iter().enumerate().all(|(i, item)| {
            accepts(item) && !observations[..i].iter().any(|p| key(p) == key(item))
        })
}

// Two possible continuations of one catch require only one runtime
// compatibility test. Reuse the first-pass search fields of FH3.
pub(super) fn fh4_rows(handlers: &[Fh4Candidate], truncated: bool) -> Option<Vec<Fh3Candidate>> {
    if truncated || handlers.is_empty() || handlers.len() > MAX_ROWS {
        return None;
    }
    let mut rows = Vec::new();
    for (i, h) in handlers.iter().enumerate() {
        let test = h.search.as_ref()?;
        if test.try_states.is_empty()
            || h.protected.is_empty()
            || (test.qualifiers & 0x40 != 0) != test.type_descriptor.is_none()
        {
            return None;
        }
        if let Some(j) = handlers[..i]
            .iter()
            .position(|p| p.handler_record == h.handler_record)
        {
            let first = &handlers[j];
            if j + 1 != i
                || first.handler != h.handler
                || first.protected != h.protected
                || first.search != h.search
            {
                return None;
            }
            continue;
        }
        rows.push(Fh3Candidate {
            try_record: test.try_record,
            try_states: Some(test.try_states.clone()),
            handler_record: h.handler_record,
            handler: h.handler,
            type_descriptor: test.type_descriptor,
            catch_type: h.catch_type.clone(),
            exit: None,
        });
    }
    Some(rows)
}

fn cpp_search(
    handlers: &[Fh3Candidate],
    state: Option<u32>,
    matches: &[CatchMatch],
    seen: &mut Vec<u64>,
) -> ExceptionDecision {
    use ExceptionDecision::*;
    if !valid(
        matches,
        |m| m.record,
        |m| {
            handlers
                .iter()
                .any(|h| h.handler_record == m.record && h.type_descriptor.is_some())
        },
    ) {
        return InvalidFacts;
    }
    let Some(rows) = ordered(handlers, state) else {
        return AmbiguousOrder;
    };
    for h in rows {
        let record = h.handler_record;
        seen.push(record);
        if let Some(descriptor) = h.type_descriptor {
            let Some(m) = matches.iter().find(|m| m.record == record) else {
                return NeedMatch { record, descriptor };
            };
            if !m.matched {
                continue;
            }
        }
        return SelectCatch {
            record,
            handler: h.handler,
        };
    }
    ContinueSearch
}

pub(super) fn ordered(handlers: &[Fh3Candidate], state: Option<u32>) -> Option<Vec<&Fh3Candidate>> {
    let mut rows: Vec<_> = handlers.iter().collect();
    // One try is already in HandlerType order, including on old pins.
    if rows.windows(2).all(|p| p[0].try_record == p[1].try_record) {
        return Some(rows);
    }
    for h in handlers {
        let range = h.try_states.as_ref()?;
        if range.is_empty() || state.is_some_and(|s| !range.contains(&s)) {
            return None;
        }
    }
    // Stable sort preserves the order within a try. Reject ties between
    // distinct tries and ranges which overlap without strict containment.
    rows.sort_by_key(|h| h.try_states.as_ref().map(|r| r.end - r.start));
    for pair in rows.windows(2) {
        let (a, b) = (pair[0].try_states.as_ref()?, pair[1].try_states.as_ref()?);
        if (a == b) != (pair[0].try_record == pair[1].try_record)
            || b.start > a.start
            || b.end < a.end
        {
            return None;
        }
    }
    Some(rows)
}

impl CallProtection {
    /// Evaluate a conditional first-pass search in this frame. No facts
    /// are added to the pin. FH4 continuation evidence alone cannot prove
    /// a complete list of handlers or the matching rules.
    pub fn select(&self, facts: &ExceptionFacts) -> ExceptionSelection {
        let mut examined = Vec::new();
        let decision = self.decide(facts, &mut examined);
        ExceptionSelection { examined, decision }
    }

    fn decide(&self, facts: &ExceptionFacts, seen: &mut Vec<u64>) -> ExceptionDecision {
        use ExceptionDecision::*;
        match (self, facts) {
            (
                Self::CScope { rows, truncated },
                ExceptionFacts::Seh {
                    filters,
                    continuable,
                },
            ) => {
                if *truncated || rows.len() > MAX_ROWS {
                    return IncompleteTable;
                }
                if !valid(
                    filters,
                    |f| f.record,
                    |f| {
                        matches!(f.result, -1..=1)
                            && rows.iter().any(|r| {
                                r.record_address == f.record
                                    && matches!(
                                        r.action,
                                        PeCAction::Except {
                                            filter: PeCFilter::Function { .. },
                                            ..
                                        }
                                    )
                            })
                    },
                ) {
                    return InvalidFacts;
                }
                for row in rows {
                    let PeCAction::Except {
                        filter,
                        continuation,
                    } = row.action
                    else {
                        continue;
                    };
                    let record = row.record_address;
                    seen.push(record);
                    if let PeCFilter::Function { address } = filter {
                        let Some(f) = filters.iter().find(|f| f.record == record) else {
                            return NeedFilter {
                                record,
                                filter: address,
                            };
                        };
                        match f.result {
                            -1 if *continuable == Some(false) => return Noncontinuable { record },
                            -1 => {
                                return ResumeRequested {
                                    record,
                                    continuable: *continuable,
                                };
                            }
                            0 => continue,
                            _ => {}
                        }
                    }
                    return SelectExcept {
                        record,
                        continuation,
                    };
                }
                ContinueSearch
            }
            (
                Self::Fh3 {
                    state,
                    handlers,
                    truncated,
                    ..
                },
                ExceptionFacts::Cpp { matches },
            ) => {
                if *truncated || handlers.len() > MAX_ROWS {
                    return IncompleteTable;
                }
                cpp_search(handlers, Some(*state), matches, seen)
            }
            (
                Self::Fh4 {
                    handlers,
                    truncated,
                },
                ExceptionFacts::Cpp { matches },
            ) => {
                let Some(rows) = fh4_rows(handlers, *truncated) else {
                    return IncompleteTable;
                };
                cpp_search(&rows, None, matches, seen)
            }
            (
                Self::Fh4 {
                    handlers,
                    truncated,
                },
                _,
            ) if fh4_rows(handlers, *truncated).is_none() => IncompleteTable,
            _ => InvalidFacts,
        }
    }
}
