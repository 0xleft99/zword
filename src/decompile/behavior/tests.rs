use super::*;
use crate::decompile::{
    calls::NoCallees,
    pipeline::{self, Context},
    tail_paths_tests::{Code, graph_of},
};

fn sample(blocks: &[(u64, &[Code<'_>])]) -> Routine {
    let g = graph_of("pe", "x86_64", blocks);
    let out = pipeline::run_with(&g, &Context::current(), &NoCallees);
    Routine::from_output(&out).unwrap()
}

fn input(reg: &str, offset: i64) -> Place {
    Place {
        root: Root::Input(reg.to_string()),
        offset,
    }
}

fn empty(entry: u64) -> Routine {
    Routine {
        entry,
        status: DecompilationStatus::Complete,
        calls: vec![],
        writes: vec![],
        lifetimes: vec![],
        requests: vec![],
        limited: false,
    }
}

fn direct(address: u64, target: u64, source: Place) -> Site {
    Site {
        address,
        block: 1,
        kind: CalleeKind::Address,
        target: Some(target),
        name: None,
        library: None,
        tail: false,
        arguments: vec![Argument {
            position: 0,
            register: Some("rcx".into()),
            source: Some(source),
            confidence: Confidence::Medium,
        }],
        guards: vec![],
    }
}

fn imported(address: u64, name: &str, source: Place) -> Site {
    Site {
        kind: CalleeKind::Import,
        target: None,
        library: Some("Qt5Core.dll".into()),
        name: Some(name.into()),
        ..direct(address, 0, source)
    }
}

#[test]
fn guard_is_on_exclusive_edge_and_not_after_join() {
    let r = sample(&[
        (
            0x1000,
            &[
                ("80790800", "next", &[]),
                ("7404", "conditional_branch", &[0x100a, 0x1006]),
            ],
        ),
        (0x1006, &[("c6410800", "next", &[])]),
        (0x100a, &[("c6410901", "next", &[]), ("c3", "return", &[])]),
    ]);
    assert_eq!(r.writes.len(), 2, "{r:?}");
    let first = &r.writes[0];
    assert_eq!(
        first.field,
        Field {
            place: input("rcx", 8),
            bits: 8
        }
    );
    assert_eq!(
        first.guards,
        vec![Guard {
            branch: 0x1004,
            subject: Subject::Field(first.field.clone()),
            equal: false,
            value: 0
        }]
    );
    assert!(r.writes[1].guards.is_empty());
}

#[test]
fn direct_arguments_cross_two_calls_but_not_a_cycle_or_an_indirect_edge() {
    let mut p = Program::default();
    let mut first = empty(1);
    first.calls.push(direct(11, 2, input("rdx", 8)));
    let mut middle = empty(2);
    middle.status = DecompilationStatus::Partial;
    middle.calls.push(direct(21, 3, input("rcx", 16)));
    let mut last = empty(3);
    last.calls
        .push(imported(31, "Panel::redraw", input("rcx", 4)));
    last.calls.push(direct(32, 1, input("rcx", 0)));
    let mut other = empty(4);
    other.calls.push(Site {
        kind: CalleeKind::Indirect,
        ..direct(41, 3, input("rcx", 0))
    });
    for r in [first, middle, last, other] {
        p.insert(r);
    }
    assert_eq!(p.trace("Panel::", 0).effects.len(), 1);
    let t = p.trace("Panel::", 8);
    assert_eq!(t.effects.len(), 3);
    assert_eq!(t.effects[2].first_argument, Some(input("rdx", 28)));
    assert!(t.effects[2].partial);
    assert_eq!(
        t.effects[2].path.iter().map(|h| h.site).collect::<Vec<_>>(),
        [11, 21, 31]
    );
    assert!(p.trace("Panel::", usize::MAX).limited);
}

#[test]
fn rewrite_needs_shared_receiver_matching_width_and_an_applicable_test() {
    let mut p = Program::default();
    let mut caller = empty(1);
    caller.calls.push(direct(11, 2, input("rcx", 0)));
    caller.calls.push(direct(12, 3, input("rcx", 0)));
    p.insert(caller.clone());
    let mut set = empty(2);
    let field = Field {
        place: input("rcx", 8),
        bits: 8,
    };
    set.writes.push(Write {
        site: 21,
        block: 21,
        field: field.clone(),
        value: 1,
        guards: vec![],
    });
    p.insert(set.clone());
    let mut reset = empty(3);
    reset.writes.push(Write {
        site: 31,
        block: 31,
        field: field.clone(),
        value: 0,
        guards: vec![Guard {
            branch: 30,
            subject: Subject::Field(field),
            equal: false,
            value: 0,
        }],
    });
    p.insert(reset.clone());
    assert_eq!(p.states().candidates.len(), 1);
    caller.calls[1].arguments[0].source = Some(input("rdx", 0));
    p.insert(caller.clone());
    assert!(p.states().candidates.is_empty());
    caller.calls[1].arguments[0].source = Some(input("rcx", 0));
    caller.calls[1].arguments[0].confidence = Confidence::Low;
    p.insert(caller.clone());
    assert!(p.states().candidates.is_empty());
    caller.calls[1].arguments[0].confidence = Confidence::Medium;
    p.insert(caller);
    set.writes[0].field.bits = 16;
    p.insert(set.clone());
    assert!(p.states().candidates.is_empty());
    set.writes[0].field.bits = 8;
    p.insert(set);
    reset.writes[0].guards[0].equal = true;
    p.insert(reset);
    assert!(p.states().candidates.is_empty());
}

fn registration(site: u64) -> Event {
    Event {
        site,
        request: Request::Connect,
        sender: None,
        context: Some(input("rcx", 0)),
        signal_word: None,
        slot_word: None,
        wrapper_word: None,
        payload_word: None,
        slot_copied: false,
        method: None,
        mode: None,
    }
}

#[test]
fn handle_reuse_and_deferred_deletion_are_separate_observations() {
    let mut r = empty(1);
    let handle = Place {
        root: Root::Stack,
        offset: 40,
    };
    for i in [1, 3] {
        r.requests.push(registration(i));
        r.calls
            .push(imported(i, "QObject::connectImpl", handle.clone()));
        r.calls.push(imported(
            i + 1,
            "QMetaObject::Connection::~Connection",
            handle.clone(),
        ));
    }
    r.calls
        .push(imported(5, "QObject::deleteLater", input("rcx", 0)));
    r.calls
        .push(imported(6, "QWidget::QWidget", input("rcx", 0)));
    r.calls
        .push(imported(7, "QWidget::~QWidget", input("rcx", 0)));
    r.calls
        .push(imported(8, "QWidget::~QWidget", input("rdx", 0)));
    let obs = qt::lifetimes(
        &r,
        [&[][..]],
        &[r.calls.len()],
        &std::cell::Cell::new(false),
    );
    let ends = obs
        .iter()
        .filter(|e| e.action == Action::HandleDestroyed)
        .map(|e| e.began_at)
        .collect::<Vec<_>>();
    assert_eq!(ends, [Some(1), Some(3)]);
    assert_eq!(obs[6].action, Action::DeleteRequested);
    assert_eq!(obs[8].began_at, Some(6));
    assert_eq!(obs[9].began_at, None);
}

#[test]
fn payload_and_member_are_not_direct_calls() {
    let mut r = empty(1);
    let word = Word {
        store: 10,
        value: Place {
            root: Root::Literal(2),
            offset: 0,
        },
        crossed_calls: false,
    };
    let mut event = registration(11);
    event.payload_word = Some(word.clone());
    event.slot_word = Some(word);
    r.requests.push(event);
    let mut p = Program::default();
    p.insert(r.clone());
    let mut member = empty(2);
    member
        .calls
        .push(imported(22, "Panel::redraw", input("rcx", 0)));
    p.insert(member);
    assert_eq!(p.bindings()[0].member, None);
    r.requests[0].slot_copied = true;
    p.insert(r);
    assert_eq!(p.bindings()[0].member, Some(2));
    assert_eq!(p.trace("Panel::", 4).effects.len(), 1);
}

#[test]
fn object_pairing_intersects_predecessors_and_resets_on_loops() {
    let mut r = empty(1);
    let p = input("rcx", 8);
    r.calls.push(imported(1, "Widget::Widget", p.clone()));
    r.calls.push(imported(2, "Widget::~Widget", p.clone()));
    let budget = std::cell::Cell::new(false);
    let preds: &[&[u32]] = &[&[], &[0], &[0], &[1, 2]];
    let facts = qt::lifetimes(&r, preds.iter().copied(), &[1, 1, 1, 2], &budget);
    assert_eq!(facts.last().unwrap().began_at, Some(1));
    let loop_edges: &[&[u32]] = &[&[], &[0, 1]];
    let facts = qt::lifetimes(&r, loop_edges.iter().copied(), &[1, 2], &budget);
    assert_eq!(facts.last().unwrap().began_at, None);
    r.calls.insert(1, imported(7, "Widget::Widget", p));
    let facts = qt::lifetimes(&r, preds.iter().copied(), &[1, 2, 2, 3], &budget);
    assert_eq!(facts.last().unwrap().began_at, None);
}

#[test]
fn registered_members_keep_effects_apart_from_the_direct_graph() {
    let mut p = Program::default();
    let mut origin = empty(1);
    origin.status = DecompilationStatus::Partial;
    let mut event = registration(11);
    let slot = Word {
        store: 5,
        value: Place {
            root: Root::Literal(2),
            offset: 0,
        },
        crossed_calls: true,
    };
    event.slot_word = Some(slot.clone());
    event.payload_word = Some(slot);
    event.slot_copied = true;
    origin.requests.push(event);
    let mut member = empty(2);
    member.calls.push(direct(21, 3, input("rcx", 0)));
    let mut work = empty(3);
    work.calls
        .push(imported(31, "Widget::update", input("rcx", 0)));
    work.calls.push(Site {
        library: Some("Other.dll".into()),
        ..imported(32, "Widget::update", input("rcx", 0))
    });
    p.insert(origin);
    p.insert(member);
    p.insert(work);
    let trace = p.trace("Widget::", 2);
    assert_eq!(trace.effects.len(), 4);
    assert_eq!(trace.member_effects.len(), 2);
    for e in &trace.member_effects {
        assert_eq!(e.registration.entry, 1);
        assert!(e.partial);
        assert!(!trace.effects[e.effect].partial);
        assert_eq!(trace.effects[e.effect].path[0], Hop { entry: 2, site: 21 });
    }
    assert!(trace.effects.iter().all(|e| e.path[0].entry != 1));
}

#[test]
fn low_byte_predicate_is_preserved_on_only_one_arm() {
    let r = sample(&[
        (
            0x1000,
            &[
                ("4883ec28", "next", &[]),
                ("e8f70f0000", "call", &[]),
                ("84c0", "next", &[]),
                ("7405", "conditional_branch", &[0x1012, 0x100d]),
            ],
        ),
        (0x100d, &[("e8ee1f0000", "call", &[])]),
        (0x1012, &[("4883c428", "next", &[]), ("c3", "return", &[])]),
    ]);
    assert_eq!(r.calls.len(), 2);
    assert!(r.calls[0].guards.is_empty());
    assert_eq!(
        r.calls[1].guards,
        vec![Guard {
            branch: 0x100b,
            subject: Subject::Result {
                site: 0x1004,
                low_bits: 8
            },
            equal: false,
            value: 0
        }]
    );
}

#[test]
fn stack_spill_cannot_survive_overlapping_byte_store() {
    let mut insns = vec![
        ("48894c2408", "next", &[][..]), // save first argument
        ("488b442408", "next", &[][..]),
        ("c6400801", "next", &[][..]),
        ("c3", "return", &[][..]),
    ];
    let ok = sample(&[(0x1000, &insns)]);
    assert!(ok.writes.iter().any(|w| w.field.place == input("rcx", 8)));
    insns.insert(1, ("c644240901", "next", &[]));
    let ambiguous = sample(&[(0x1000, &insns)]);
    assert!(
        !ambiguous
            .writes
            .iter()
            .any(|w| w.field.place == input("rcx", 8))
    );
}
