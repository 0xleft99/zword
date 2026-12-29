use super::{ExceptionDecision::*, *};
use crate::analysis::PeCScopeRow;

fn seh() -> CallProtection {
    let actions = [
        PeCAction::Finally { callback: 17 },
        PeCAction::Except {
            filter: PeCFilter::Function { address: 42 },
            continuation: 70,
        },
        PeCAction::Except {
            filter: PeCFilter::Function { address: 42 },
            continuation: 80,
        },
        PeCAction::Except {
            filter: PeCFilter::ExecuteHandler,
            continuation: 90,
        },
    ];
    CallProtection::CScope {
        rows: actions
            .into_iter()
            .enumerate()
            .map(|(i, action)| PeCScopeRow {
                record_address: i as u64,
                file_offset: 16 * i as u64,
                protected: 10..20,
                action,
            })
            .collect(),
        truncated: false,
    }
}

fn observations(values: &[(u64, i32)], continuable: Option<bool>) -> ExceptionFacts {
    ExceptionFacts::Seh {
        filters: values
            .iter()
            .map(|&(record, result)| FilterResult { record, result })
            .collect(),
        continuable,
    }
}

#[test]
fn row_identity_and_filter_order_matter_even_for_a_shared_filter() {
    let select = |rows: &[(u64, i32)]| seh().select(&observations(rows, None));
    let missing = select(&[(2, 1)]);
    assert_eq!(missing.examined, [1]);
    assert_eq!(
        missing.decision,
        NeedFilter {
            record: 1,
            filter: 42
        }
    );
    let first = select(&[(2, 1), (1, 1)]);
    assert_eq!(first.examined, [1]);
    assert_eq!(
        first.decision,
        SelectExcept {
            record: 1,
            continuation: 70
        }
    );
    let second = select(&[(1, 0), (2, 1)]);
    assert_eq!(second.examined, [1, 2]);
    assert_eq!(
        second.decision,
        SelectExcept {
            record: 2,
            continuation: 80
        }
    );
    let last = select(&[(1, 0), (2, 0)]);
    assert_eq!(last.examined, [1, 2, 3]);
    assert_eq!(
        last.decision,
        SelectExcept {
            record: 3,
            continuation: 90
        }
    );
}

#[test]
fn resumption_does_not_choose_a_continuation_or_a_finally() {
    for continuable in [None, Some(true), Some(false)] {
        let r = seh().select(&observations(&[(1, -1)], continuable));
        assert_eq!(r.examined, [1]);
        assert_eq!(
            r.decision,
            if continuable == Some(false) {
                Noncontinuable { record: 1 }
            } else {
                ResumeRequested {
                    record: 1,
                    continuable,
                }
            }
        );
    }
    for rows in [
        vec![(3, 1)],
        vec![(1, 1), (1, 0)],
        vec![(1, 1), (48, 0)],
        vec![(1, 2)],
        vec![(0, 0)],
    ] {
        assert_eq!(
            seh().select(&observations(&rows, None)).decision,
            InvalidFacts
        );
    }
}

fn catch(area: u64, record: u64, ty: Option<u64>, states: std::ops::Range<u32>) -> Fh3Candidate {
    Fh3Candidate {
        try_record: area,
        try_states: Some(states),
        handler_record: record,
        handler: record + 100,
        type_descriptor: ty,
        catch_type: None,
        exit: None,
    }
}

fn fh3(handlers: Vec<Fh3Candidate>) -> CallProtection {
    CallProtection::Fh3 {
        interval: 10..20,
        state: 3,
        full_unwind: vec![0x7777],
        handlers,
        truncated: false,
    }
}

#[test]
fn typed_catches_precede_an_outer_fallback_and_require_each_test() {
    let table = fh3(vec![
        catch(1, 10, None, 1..6),
        catch(2, 20, Some(5), 2..4),
        catch(2, 30, Some(5), 2..4),
    ]);
    let select = |tests: &[(u64, bool)]| {
        table.select(&ExceptionFacts::Cpp {
            matches: tests
                .iter()
                .map(|&(record, matched)| CatchMatch { record, matched })
                .collect(),
        })
    };
    let missing = select(&[(30, true)]);
    assert_eq!(missing.examined, [20]);
    assert_eq!(
        missing.decision,
        NeedMatch {
            record: 20,
            descriptor: 5
        }
    );
    assert_eq!(
        select(&[(20, false), (30, true)]).decision,
        SelectCatch {
            record: 30,
            handler: 130
        }
    );
    let fall = select(&[(20, false), (30, false)]);
    assert_eq!(fall.examined, [20, 30, 10]);
    assert_eq!(
        fall.decision,
        SelectCatch {
            record: 10,
            handler: 110
        }
    );
    assert_eq!(select(&[(20, false), (20, true)]).decision, InvalidFacts);
    assert_eq!(select(&[(10, true)]).decision, InvalidFacts);
    assert_eq!(
        table.select(&observations(&[], None)).decision,
        InvalidFacts
    );
}

#[test]
fn incomplete_metadata_cannot_prove_a_search_result() {
    let facts = ExceptionFacts::Cpp {
        matches: Vec::new(),
    };
    for outer in [1..4, 2..5] {
        let table = fh3(vec![catch(1, 10, None, 1..4), catch(2, 20, None, outer)]);
        assert_eq!(table.select(&facts).decision, AmbiguousOrder);
    }
    let fh4 = CallProtection::Fh4 {
        handlers: Vec::new(),
        truncated: false,
    };
    assert_eq!(fh4.select(&facts).decision, IncompleteTable);
    let mut table = fh3(vec![catch(1, 10, None, 1..4)]);
    if let CallProtection::Fh3 { truncated, .. } = &mut table {
        *truncated = true;
    }
    assert_eq!(table.select(&facts).decision, IncompleteTable);
    assert_eq!(fh3(Vec::new()).select(&facts).decision, ContinueSearch);
}
