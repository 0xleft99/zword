use super::*;
use crate::decompile::{
    pipeline::{self, Context as Request, Output},
    profile,
    structure_check::{self, TextCheck},
    tail_paths_tests::{Code, graph_of},
};

fn run(code: &[Code<'_>], request: &Request) -> Output {
    let graph = graph_of("pe", "x86_64", &[(0x1000, code)]);
    pipeline::run(&graph, request)
}

fn target(output: &Output) -> &ValueFlow {
    let row = output.provenance.as_ref().unwrap().calls.last().unwrap();
    assert_eq!(row.target, None);
    row.indirect.as_deref().unwrap()
}

#[test]
fn selection_is_conditional_and_old_pins_have_no_new_fields() {
    let code: &[Code<'_>] = &[
        ("85c9", "next", &[]),
        ("b800200000", "next", &[]),
        ("ba00300000", "next", &[]),
        ("480f44c2", "next", &[]),
        ("ffd0", "indirect_call", &[0x1012]),
        ("c3", "return", &[]),
    ];
    let old = run(code, &Request::for_profile(profile::revision_4()));
    let mut current = run(code, &Request::current());
    let before = old.provenance.unwrap();
    let json = serde_json::to_value(&before).unwrap();
    assert!(json.get("memory").is_none());
    assert!(json["calls"][0].get("indirect").is_none());
    assert_eq!(before, serde_json::from_value(json).unwrap());
    let trace = target(&current);
    assert!(trace.all_constant());
    assert_eq!(trace.paths.len(), 2);
    for (path, taken, expected) in [
        (&trace.paths[0], true, 0x3000),
        (&trace.paths[1], false, 0x2000),
    ] {
        assert_eq!(path.outcome, FlowOutcome::Constant { value: expected });
        assert!(matches!(path.guards.as_slice(), [FlowGuard::Condition{taken:t,..}] if *t==taken));
    }
    let text = current.decompilation.text();
    assert!(
        text.contains("0x3000 when (low32(entry.rcx) == 0x0) is true"),
        "{text}"
    );
    assert!(!old.decompilation.text().contains("// Indirect call "));
    assert!(!matches!(
        structure_check::check(&current.ir, &current, 0..2),
        TextCheck::Failed(_)
    ));
    current
        .decompilation
        .lines
        .last_mut()
        .unwrap()
        .text
        .push_str(" changed");
    assert!(matches!(
        structure_check::check(&current.ir, &current, 0..2),
        TextCheck::Failed(_)
    ));
}

fn with_write(extra: &'static str) -> Output {
    let end = 0x1000 + 5 + 3 + extra.len() as u64 / 2 + 2;
    run(
        &[
            ("b800200000", "next", &[]),
            ("488901", "next", &[]),
            (extra, "next", &[]),
            ("ff11", "indirect_call", &[end]),
            ("c3", "return", &[]),
        ],
        &Request::current(),
    )
}

#[test]
fn disjoint_overlap_alias_and_ordered_updates_are_distinct() {
    let fresh = with_write("48895108");
    let trace = target(&fresh);
    assert!(trace.all_constant());
    let read = &trace.paths[0].reads[0];
    assert_eq!(read.disjoint_stores, [0x1008]);
    assert_eq!(read.store, Some(0x1005));
    for (code, expected) in [
        ("895104", FlowStop::Overlap),  // store 32 at +4
        ("498910", FlowStop::MayAlias), // [r8] = rdx
        ("488711", FlowStop::Ordered),  // xchg [rcx],rdx
    ] {
        let output = with_write(code);
        let trace = target(&output);
        assert!(!trace.all_constant());
        assert!(
            matches!(trace.paths[0].outcome,FlowOutcome::Open {reason,instruction:Some(0x1008)} if reason == expected),
            "{code} {trace:?}"
        );
    }
}

#[test]
fn address_from_an_earlier_load_remembers_its_full_width_store() {
    let out = run(
        &[
            ("488911", "next", &[]),
            ("4c8b11", "next", &[]),
            ("b800300000", "next", &[]),
            ("48894218", "next", &[]),
            ("41ff5218", "indirect_call", &[0x1013]),
            ("c3", "return", &[]),
        ],
        &Request::current(),
    );
    let trace = target(&out);
    assert!(trace.all_constant(), "{trace:?}");
    assert_eq!(
        trace.paths[0].outcome,
        FlowOutcome::Constant { value: 0x3000 }
    );
    assert_eq!(trace.paths[0].reads[0].store, Some(0x100b));
}

#[test]
fn choosing_the_slot_selects_the_corresponding_store() {
    let out = run(
        &[
            ("b800200000", "next", &[]),
            ("488901", "next", &[]),
            ("b800300000", "next", &[]),
            ("48894108", "next", &[]),
            ("4c8d5108", "next", &[]),
            ("85d2", "next", &[]),
            ("4c0f44d1", "next", &[]),
            ("41ff12", "indirect_call", &[0x101e]),
            ("c3", "return", &[]),
        ],
        &Request::current(),
    );
    let trace = target(&out);
    assert!(trace.all_constant(), "{trace:?}");
    assert_eq!(trace.paths.len(), 2);
    let (a, b) = (&trace.paths[0], &trace.paths[1]);
    assert_eq!(a.outcome, FlowOutcome::Constant { value: 0x2000 });
    assert_eq!(b.outcome, FlowOutcome::Constant { value: 0x3000 });
    assert_eq!(a.reads[0].disjoint_stores, [0x100d]);
    assert_eq!(b.reads[0].store, Some(0x100d));
    assert!(matches!(
        a.guards.as_slice(),
        [FlowGuard::Condition { taken: true, .. }]
    ));
    assert!(matches!(
        b.guards.as_slice(),
        [FlowGuard::Condition { taken: false, .. }]
    ));
}

#[test]
fn a_pointer_returned_by_a_factory_keeps_the_producing_call() {
    let out = run(
        &[
            ("e8fb0f0000", "call", &[]),
            ("ffd0", "indirect_call", &[0x1007]),
            ("c3", "return", &[]),
        ],
        &Request::current(),
    );
    assert_eq!(
        target(&out).paths[0].outcome,
        FlowOutcome::CallResult {
            instruction: 0x1000,
            target: Some(0x2000),
            register: "rax".to_owned(),
        }
    );
    assert!(!out.decompilation.text().contains("// Indirect call "));
}

#[test]
fn no_store_is_reused_across_an_intervening_call() {
    let out = run(
        &[
            ("b800200000", "next", &[]),
            ("488903", "next", &[]),
            ("ffd2", "indirect_call", &[0x100a]),
            ("ff13", "indirect_call", &[0x100c]),
            ("c3", "return", &[]),
        ],
        &Request::current(),
    );
    assert!(matches!(
        target(&out).paths[0].outcome,
        FlowOutcome::Open {
            reason: FlowStop::Call,
            instruction: Some(0x1008)
        }
    ));
}

#[test]
fn exhausted_walk_does_not_report_a_unique_target() {
    let mut code: Vec<Code<'_>> = vec![("b800200000", "next", &[]), ("488901", "next", &[])];
    code.extend(std::iter::repeat_n(("48895108", "next", &[][..]), 20));
    code.extend([
        ("ff11", "indirect_call", &[0x105a][..]),
        ("c3", "return", &[][..]),
    ]);
    let out = run(&code, &Request::current());
    let trace = target(&out);
    assert!(trace.truncated && !trace.all_constant(), "{trace:?}");
}

#[test]
fn table_reads_keep_the_base_and_slot_without_inventing_a_target() {
    for (slot, instruction, end, expected) in [
        (0, "ff10", 0x1005, true),
        (3, "ff5018", 0x1006, true),
        (0, "ff5003", 0x1006, false), // not an aligned slot
        (0, "ff50f8", 0x1006, false), // negative
        (0, "ff14d0", 0x1006, false), // index from RDX
    ] {
        let code: &[Code<'_>] = &[
            ("488b01", "next", &[]),
            (instruction, "indirect_call", &[end]),
            ("c3", "return", &[]),
        ];
        let old = run(code, &Request::for_profile(profile::revision_5()));
        assert!(old.provenance.unwrap().calls[0].dispatch.is_none());
        let mut out = run(code, &Request::current());
        let call = &out.provenance.as_ref().unwrap().calls[0];
        assert_eq!(call.target, None);
        assert_eq!(call.dispatch.is_some(), expected, "{call:?}");
        if let Some(d) = &call.dispatch {
            assert_eq!((d.slot, d.offset), (slot, slot * 8));
            assert_eq!(d.base_expression, "entry.rcx");
            assert_eq!((d.table_load, d.slot_load), (0x1000, 0x1003));
            assert!(!d.depends_on_unknown);
            assert!(
                out.decompilation
                    .text()
                    .contains(&format!("slot {slot} (+0x"))
            );
            assert!(!matches!(
                structure_check::check(&out.ir, &out, 0..2),
                TextCheck::Failed(_)
            ));
            out.decompilation
                .lines
                .last_mut()
                .unwrap()
                .text
                .push_str(" forged");
            assert!(matches!(
                structure_check::check(&out.ir, &out, 0..2),
                TextCheck::Failed(_)
            ));
        }
    }
}

#[test]
fn a_private_home_store_is_disjoint_but_a_published_pointer_remains_open() {
    let code: &[Code<'_>] = &[
        ("b800200000", "next", &[]),
        ("488901", "next", &[]),     // [rcx] = 0x2000
        ("4889542408", "next", &[]), // [rsp+8] = rdx
        ("ff11", "indirect_call", &[0x100f]),
        ("c3", "return", &[]),
    ];
    let old = run(code, &Request::for_profile(profile::revision_5()));
    assert!(!target(&old).all_constant());
    let out = run(code, &Request::current());
    let trace = target(&out);
    assert!(trace.all_constant(), "{trace:?}");
    assert_eq!(trace.paths[0].reads[0].private_frame_skips, [0x1008]);
    let escaped = run(
        &[
            ("488d442408", "next", &[]), // lea rax,[rsp+8]
            ("498900", "next", &[]),     // [r8] = rax
            ("4889542408", "next", &[]),
            ("ff11", "indirect_call", &[0x100f]),
            ("c3", "return", &[]),
        ],
        &Request::current(),
    );
    let path = &target(&escaped).paths[0];
    assert!(path.reads[0].private_frame_skips.is_empty());
    assert!(matches!(
        path.outcome,
        FlowOutcome::Open {
            reason: FlowStop::MayAlias,
            ..
        }
    ));
}

#[test]
fn xmm_copies_record_bits_without_inserting_an_argument() {
    for (copy, intervening, bits) in [
        ("0f28c8", "488bcb", Some(128)), // movaps xmm1,xmm0; mov rcx,rbx
        ("f20f10c8", "90", Some(64)),
        ("f30f10c8", "90", Some(32)),
        ("0f28c8", "0f57c9", None), // xorps xmm1,xmm1
        ("0f28ca", "90", None),     // copy from xmm2
        ("0f2808", "90", None),     // copy from memory
    ] {
        let end = 0x100a + ((copy.len() + intervening.len()) / 2) as u64;
        let code: &[Code<'_>] = &[
            ("e8fb0f0000", "call", &[0x2000, 0x1005]),
            (copy, "next", &[]),
            (intervening, "next", &[]),
            ("e8f01f0000", "call", &[end]),
            ("c3", "return", &[]),
        ];
        let old = run(code, &Request::for_profile(profile::revision_5()));
        let out = run(code, &Request::current());
        let before = &old.provenance.as_ref().unwrap().calls[1];
        let call = &out.provenance.as_ref().unwrap().calls[1];
        assert!(before.xmm_forward.is_none());
        assert_eq!(call.arguments, before.arguments);
        assert_eq!(call.xmm_forward.as_ref().map(|x| x.bits), bits);
        if let Some(x) = &call.xmm_forward {
            assert_eq!((x.producer, x.copy, x.destination), (0x1000, 0x1005, 1));
            assert!(
                out.decompilation
                    .text()
                    .contains("Argument use is unverified")
            );
        }
    }
}

#[test]
fn private_frame_walk_falls_back_before_it_hides_other_evidence() {
    let mut code: Vec<Code<'_>> = vec![("b800200000", "next", &[]), ("488901", "next", &[])];
    code.extend(std::iter::repeat_n(("4889542408", "next", &[][..]), 20));
    code.extend([
        ("ff11", "indirect_call", &[0x106e][..]),
        ("c3", "return", &[][..]),
    ]);
    let old = run(&code, &Request::for_profile(profile::revision_5()));
    let out = run(&code, &Request::current());
    let trace = target(&out);
    assert!(!trace.truncated);
    assert!(matches!(
        trace.paths[0].outcome,
        FlowOutcome::Open {
            reason: FlowStop::MayAlias,
            ..
        }
    ));
    assert_eq!(trace, target(&old));
}

#[test]
fn a_call_can_supply_the_table_base_without_supplying_the_callee_pointer() {
    let out = run(
        &[
            ("e8fb0f0000", "call", &[]),
            ("488b10", "next", &[]), // mov rdx,[rax]
            ("488bc8", "next", &[]), // mov rcx,rax
            ("ff5218", "indirect_call", &[0x100e]),
            ("c3", "return", &[]),
        ],
        &Request::current(),
    );
    let row = &out.provenance.as_ref().unwrap().calls[1];
    let d = row.dispatch.as_ref().unwrap();
    let source = d.base_producer.as_ref().unwrap();
    assert_eq!((source.call, source.target), (0x1000, Some(0x2000)));
    assert_eq!(source.register, "rax");
    assert_eq!(row.target, None);
    assert_eq!(d.slot, 3);
    assert!(out.decompilation.text().contains("rax after call 0x1000"));
}

#[test]
fn a_later_escape_cannot_alias_an_earlier_pointer_load() {
    let code: &[Code<'_>] = &[
        ("b800200000", "next", &[]),
        ("488901", "next", &[]),
        ("4889542408", "next", &[]), // [rsp+8]=rdx
        ("488b01", "next", &[]),     // rax=[rcx]
        ("488d542408", "next", &[]), // publish the home slot at call
        ("ffd0", "indirect_call", &[0x1017]),
        ("c3", "return", &[]),
    ];
    let old = run(code, &Request::for_profile(profile::revision_6()));
    let out = run(code, &Request::current());
    assert!(!target(&old).all_constant());
    assert_eq!(
        target(&out).paths[0].outcome,
        FlowOutcome::Constant { value: 0x2000 }
    );
    assert_eq!(target(&out).paths[0].reads[0].private_frame_skips, [0x1008]);
}

#[test]
fn a_wider_store_proves_only_the_bytes_in_range() {
    for (offset, expected) in [
        (0, Some(0x44332211)),
        (2, Some(0x66554433)),
        (4, Some(0x88776655)),
        (5, None),
    ] {
        let load = format!("8b41{offset:02x}");
        let code: &[Code<'_>] = &[
            ("48b81122334455667788", "next", &[]),
            ("488901", "next", &[]),
            (&load, "next", &[]),
            ("c3", "return", &[]),
        ];
        let out = run(code, &Request::current());
        let old = run(code, &Request::for_profile(profile::revision_6()));
        let old = &old.provenance.as_ref().unwrap().memory[0].paths[0];
        assert!(matches!(
            old.outcome,
            FlowOutcome::Open {
                reason: FlowStop::Overlap,
                ..
            }
        ));
        let row = &out.provenance.as_ref().unwrap().memory[0].paths[0];
        if let Some(value) = expected {
            assert_eq!(row.outcome, FlowOutcome::Constant { value });
            assert_eq!(row.reads[0].store_byte_offset, Some(offset));
        } else {
            assert_eq!(row, old);
        }
    }
}

#[test]
fn observed_targets_require_consistent_slot_and_branch_evidence() {
    use crate::decompile::provenance::DispatchFacts;
    let out = run(
        &[
            ("488b01", "next", &[]),
            ("ff5018", "indirect_call", &[0x1006]),
            ("c3", "return", &[]),
        ],
        &Request::current(),
    );
    let row = &out.provenance.as_ref().unwrap().calls[0];
    let query = |ip, table, slot, value| {
        row.observed_target(&DispatchFacts::Dispatch {
            table_load: 0x1000,
            table,
            slot_load: ip,
            slot_address: slot,
            slot_value: value,
            branch_target: 0x9876,
        })
    };
    assert_eq!(
        query(0x1003, 0x2000, 0x2018, 0x9876).unwrap().target,
        0x9876
    );
    assert!(query(0x1004, 0x2000, 0x2018, 0x9876).is_none());
    assert!(query(0x1003, 0x2000, 0x2020, 0x9876).is_none());
    assert!(query(0x1003, 0x2000, 0x2018, 0x9886).is_none());
    assert!(query(0x1003, u64::MAX - 7, 16, 0x9876).is_none());
    assert_eq!(row.target, None);
}
