//! Machine-code regressions run through the complete native pipeline.

use super::calls::NoCallees;
use super::pipeline::{self, Context};
use super::profile::{self, SemanticProfile};
use super::tail_paths_tests::{Code, graph_of};
use super::{Decompilation, DecompilationStatus};

fn render(blocks: &[(u64, &[Code<'_>])], request: &'static SemanticProfile) -> Decompilation {
    let graph = graph_of("elf", "x86_64", blocks);
    let result = pipeline::run_with(&graph, &Context::for_profile(request), &NoCallees);
    assert_eq!(result.profile.has_revision_1(), request.has_revision_1());
    result.decompilation
}

#[test]
fn revisions_preserve_old_rows_and_reject_unrecognized_versions() {
    let old = profile::outputs_026();
    let new = profile::current();
    let prior = profile::revision_1();
    assert_eq!(prior.id ^ old.id, 128);
    assert_eq!(profile::profile(prior.id), Some(prior));
    assert_eq!(profile::revision_2().id ^ old.id, 256);
    assert_eq!(
        profile::profile(profile::revision_2().id),
        Some(profile::revision_2())
    );
    assert_eq!(profile::revision_3().id ^ old.id, 384);
    assert_eq!(
        profile::profile(profile::revision_3().id),
        Some(profile::revision_3())
    );
    assert_eq!(profile::revision_4().id ^ old.id, 512);
    assert_eq!(
        profile::profile(profile::revision_4().id),
        Some(profile::revision_4())
    );
    assert_eq!(profile::revision_5().id ^ old.id, 640);
    assert_eq!(
        profile::profile(profile::revision_5().id),
        Some(profile::revision_5())
    );
    assert_eq!(profile::revision_6().id ^ old.id, 768);
    assert_eq!(
        profile::profile(profile::revision_6().id),
        Some(profile::revision_6())
    );
    assert_eq!(new.id ^ old.id, 896);
    assert_eq!(
        profile::base_profile_id(new.id),
        profile::base_profile_id(old.id)
    );
    assert_eq!(profile::profile(new.id), Some(new));
    assert_eq!(profile::profile(old.id), Some(old));
    for revision in 8..=31 {
        let code = revision << 7;
        let selected = profile::profile(old.id | code);
        assert_eq!(
            selected.is_some(),
            matches!(
                code,
                profile::OUTPUT_REVISION_3_PACKED
                    | profile::OUTPUT_REVISION_4_PACKED
                    | profile::OUTPUT_REVISION_5_PACKED
                    | profile::OUTPUT_REVISION_6_PACKED
                    | profile::OUTPUT_REVISION_7_PACKED
            )
        );
        if let Some(selected) = selected {
            assert_eq!(selected.output_revision(), (revision & 15) as u8);
            assert_eq!(
                selected.document_ir_schema(),
                crate::ir::X86_PACKED_IR_SCHEMA_VERSION
            );
        }
    }
    assert_eq!(new.document_ir_schema(), new.ir_schema);
    assert!(profile::profile(128 | profile::NATIVE_HIR_PROFILE).is_none());
    assert!(profile::profile(new.id | (1 << 88)).is_none());
}

#[test]
fn msvc_score_reads_only_the_low_word_but_a_real_high_dependency_stays_wide() {
    // #113. The same EAX writes can also return a zero-extended u64.
    // Narrow only the input and keep the unsigned carrier of the result.
    let run = |body: &[Code<'_>], request| {
        let blocks: &[(u64, &[Code<'_>])] = &[
            (
                0x1000,
                &[
                    ("85c9", "next", &[]),
                    ("7903", "conditional_branch", &[0x1007, 0x1004]),
                ],
            ),
            (0x1004, &[("33c0", "next", &[]), ("c3", "return", &[])]),
            (0x1007, body),
        ];
        let graph = graph_of("pe", "x86_64", blocks);
        pipeline::run_with(&graph, &Context::for_profile(request), &NoCallees).decompilation
    };
    let score: &[Code<'_>] = &[
        ("8d044d07000000", "next", &[]),
        ("03c1", "next", &[]),
        ("c3", "return", &[]),
    ];
    let baseline = run(score, profile::outputs_026());
    let old = baseline.text();
    let encoded = serde_json::to_value(baseline.confidence.as_ref().unwrap()).unwrap();
    assert!(encoded.get("return_width_fallback").is_none());
    assert!(old.contains("uint64_t rcx"), "{old}");
    let result = run(score, profile::current());
    let new = result.text();
    let evidence = result
        .confidence
        .as_ref()
        .unwrap()
        .return_width_fallback
        .as_ref()
        .expect(&new);
    assert_eq!(evidence.register, "rax");
    assert_eq!(
        (evidence.register_bits, evidence.value_bits_at_most),
        (64, 32)
    );
    let full = run(
        &[("4889c8", "next", &[]), ("c3", "return", &[])],
        profile::current(),
    );
    assert!(full.confidence.unwrap().return_width_fallback.is_none());
    assert!(
        new.contains("uint64_t sub_1000(uint32_t rcx)") && new.contains("(int32_t)rcx"),
        "{new}"
    );
    let wide = run(
        &[
            ("4889c8", "next", &[]),
            ("48c1e820", "next", &[]),
            ("c3", "return", &[]),
        ],
        profile::current(),
    );
    let wide = wide.text();
    assert!(
        wide.contains("uint64_t rcx") && wide.contains(">>"),
        "{wide}"
    );
}

#[test]
fn a_path_that_does_not_set_rax_does_not_erase_the_other_paths_product() {
    // #193: test edi,1; jne done; mov rax,rsi; imul rax,rdi; done: ret
    let blocks: &[(u64, &[Code<'_>])] = &[
        (
            0x1000,
            &[
                ("f7c701000000", "next", &[]),
                ("7507", "conditional_branch", &[0x100f, 0x1008]),
            ],
        ),
        (
            0x1008,
            &[("4889f0", "next", &[]), ("480fafc7", "next", &[])],
        ),
        (0x100f, &[("c3", "return", &[])]),
    ];
    let old = render(blocks, profile::outputs_026());
    assert!(old.text().contains("void sub_1000"), "{}", old.text());
    let new = render(blocks, profile::current());
    let text = new.text();
    assert!(
        text.contains("rsi * rdi") || text.contains("rdi * rsi"),
        "{text}"
    );
    assert!(text.contains("return ") && text.contains("rax"), "{text}");
    let untouched = text
        .lines()
        .find(|line| line.contains("return rax;"))
        .unwrap();
    assert!(
        untouched.ends_with("/* rax as the function received it */"),
        "{text}"
    );
    assert_eq!(
        text.matches("as the function received it */").count(),
        1,
        "{text}"
    );
    assert_eq!(new.status, DecompilationStatus::Partial, "{text}");
    let confidence = new.confidence.unwrap();
    assert!(confidence.undecided_result);
    assert_eq!(confidence.min, super::confidence::Confidence::Low);
}

#[test]
fn a_possible_second_sse_result_keeps_its_computation_and_its_uncertainty() {
    // #167: movapd xmm2,xmm0; addsd xmm0,xmm1; mulsd xmm1,xmm2; ret.
    let code: &[Code<'_>] = &[
        ("660f28d0", "next", &[]),
        ("f20f58c1", "next", &[]),
        ("f20f59ca", "next", &[]),
        ("c3", "return", &[]),
    ];
    let blocks = &[(0x1000, code)];
    let old = render(blocks, profile::outputs_026()).text();
    assert!(!old.contains("multiply") && !old.contains("mulsd"), "{old}");
    let now = render(blocks, profile::current());
    let text = now.text();
    assert!(
        text.contains("zw_mulsd(") && text.contains("zw_addsd("),
        "{text}"
    );
    assert!(
        text.contains("xmm1 = ") && text.contains("second half"),
        "{text}"
    );
    assert_eq!(now.status, DecompilationStatus::Partial);
    assert_eq!(
        now.confidence.unwrap().min,
        super::confidence::Confidence::Low
    );
    let pe = graph_of("pe", "x86_64", blocks);
    let microsoft = pipeline::run(&pe, &Context::current()).decompilation.text();
    assert!(!microsoft.contains("second half"), "{microsoft}");
}

#[test]
fn a_wide_reload_of_two_spilled_doubles_recovers_the_result_only_when_xmm1_agrees() {
    // GCC -O0 on calls.c. The wide load into XMM0 picks up both
    // stack words. XMM1 independently receives the second word.
    let result = |last: &'static str| {
        let body: &[Code<'_>] = &[
            ("f30f1efa", "next", &[]),
            ("55", "next", &[]),
            ("4889e5", "next", &[]),
            ("53", "next", &[]),
            ("f20f1145e8", "next", &[]),
            ("f20f114de0", "next", &[]),
            ("f20f1045e8", "next", &[]),
            ("660f28c8", "next", &[]),
            ("f20f584de0", "next", &[]),
            ("f20f1045e8", "next", &[]),
            ("f20f5945e0", "next", &[]),
            ("66480f7ec8", "next", &[]),
            ("66480f7ec2", "next", &[]),
            ("488945d0", "next", &[]),
            ("488955d8", "next", &[]),
            ("660f6f45d0", "next", &[]),
            (last, "next", &[]),
            ("488b5df8", "next", &[]),
            ("c9", "next", &[]),
            ("c3", "return", &[]),
        ];
        render(&[(0x1000, body)], profile::current())
    };
    let now = result("66480f6eca");
    let text = now.text();
    assert!(
        !text.contains("void sub_1000") && !text.contains("return;"),
        "{text}"
    );
    assert!(
        text.contains("second half") && text.contains("xmm1 = "),
        "{text}"
    );
    assert_eq!(now.status, DecompilationStatus::Partial);
    let different = result("66480f6ec8").text();
    assert!(
        !different.contains("double sub_1000") && !different.contains("return (uint64_t)v1"),
        "{different}"
    );
}

#[test]
fn a_temporary_consumed_by_a_store_is_not_a_return() {
    let blocks: &[(u64, &[Code<'_>])] = &[
        (
            0x1000,
            &[
                ("85ff", "next", &[]),
                ("7406", "conditional_branch", &[0x100a, 0x1004]),
            ],
        ),
        (0x1004, &[("4889f8", "next", &[]), ("488906", "next", &[])]),
        (0x100a, &[("c3", "return", &[])]),
    ];
    let new = render(blocks, profile::current());
    let old = render(blocks, profile::outputs_026());
    assert_eq!(old.text(), render(blocks, profile::revision_2()).text());
    assert!(
        old.text().contains("*(uint64_t*)rsi = rdi;"),
        "{}",
        old.text()
    );
    assert_eq!(
        new.text(),
        "void sub_1000(uint64_t rdi, uint64_t *rsi) {\n    if ((uint32_t)rdi != 0) *rsi = rdi;\n}"
    );
}

#[test]
fn conditional_assignment_extends_signed_arm_before_c_conversions() {
    // #194: a negative short and an unsigned 32-bit shift join in RAX.
    let blocks: &[(u64, &[Code<'_>])] = &[
        (
            0x1000,
            &[
                ("85f6", "next", &[]),
                ("7406", "conditional_branch", &[0x100a, 0x1004]),
            ],
        ),
        (
            0x1004,
            &[
                ("480fbf02", "next", &[]),
                ("eb05", "unconditional_branch", &[0x100f]),
            ],
        ),
        (0x100a, &[("89f8", "next", &[]), ("c1e007", "next", &[])]),
        (
            0x100f,
            &[
                ("48894208", "next", &[]),
                ("b801000000", "next", &[]),
                ("c3", "return", &[]),
            ],
        ),
    ];
    let old = render(blocks, profile::outputs_026()).text();
    assert!(old.contains(" ? ") && old.contains(" : (int16_t)"), "{old}");
    let new = render(blocks, profile::current()).text();
    assert!(new.contains(" : (uint64_t)(int16_t)"), "{new}");
}

#[test]
fn a_folded_32_bit_division_feeds_a_64_bit_product() {
    // #195: both quotient and remainder clear the upper 32 register bits.
    for (imul, operator) in [("4869c2467d171f", " % "), ("4869c0467d171f", " / ")] {
        let code: &[Code<'_>] = &[
            ("89f8", "next", &[]),
            ("31d2", "next", &[]),
            ("f7f6", "next", &[]),
            (imul, "next", &[]),
            ("c3", "return", &[]),
        ];
        let blocks = &[(0x1000, code)];
        let old = render(blocks, profile::outputs_026()).text();
        assert!(old.contains("return (uint32_t)("), "{old}");
        let new = render(blocks, profile::current()).text();
        assert!(
            new.contains(&format!("return (uint64_t)(rdi{operator}(uint32_t)rsi)")),
            "{new}"
        );
        assert!(new.contains(" * 0x1f177d46"), "{new}");
    }
}

fn packed(body: &[u32], request: &'static SemanticProfile) -> Decompilation {
    let bytes: Vec<_> = body
        .iter()
        .map(|word| format!("{:08x}", word.swap_bytes()))
        .collect();
    let mut code: Vec<Code<'_>> = bytes
        .iter()
        .map(|b| (b.as_str(), "next", &[] as &[u64]))
        .collect();
    code.push(("c0035fd6", "return", &[]));
    let g = graph_of("elf", "aarch64", &[(0x1000, &code)]);
    pipeline::run_with(&g, &Context::for_profile(request), &NoCallees).decompilation
}

#[test]
fn packed_v0_results_keep_the_computation_instead_of_an_empty_body() {
    let before = packed(&[0x4e22_cc20], profile::revision_1());
    assert!(!before.text().contains("return "), "{}", before.text());
    for word in [
        0x4e22_cc20,
        0x4fa2_1820,
        0x4ea2_d420,
        0x4e21_d820,
        0x6e22_1420,
        0x4e22_9c20,
        0x4f03_f600,
    ] {
        let result = packed(&[word], profile::current());
        let text = result.text();
        assert!(
            text.contains("return ") && text.contains("uint128_t") && !text.contains("__opaque"),
            "{word:08x} {text} {:?}",
            result.status
        );
        assert_eq!(
            result.status,
            DecompilationStatus::Complete,
            "{word:08x} {text}"
        );
    }
}

#[test]
fn packed_operand_order_indices_and_aliases_survive_the_native_printer() {
    let show = |word| packed(&[word], profile::current()).text().to_owned();
    let a = show(0x4ea2_d420);
    let b = show(0x4ea1_d440);
    assert_ne!(a, b);
    assert!(
        a.contains("src1=v1, src2=v2") && b.contains("src1=v2, src2=v1"),
        "{a} {b}"
    );
    for i in 0..4 {
        let word = 0x4f80_1000 | ((i & 1) << 21) | ((i >> 1) << 11);
        let text = show(word);
        assert!(
            text.contains(&format!(
                "acc=v0, src1=v0, src2=__extract128_32_at{}(v0)",
                i * 32
            )),
            "{text}"
        );
    }
}

#[test]
fn packed_stores_and_competing_integer_results_do_not_imply_a_vector_return() {
    // Two loads, a multiply and a store. V0 is read to store through X0.
    let store = packed(
        &[0x3dc0_0000, 0x3dc0_0021, 0x4ea1_d400, 0x3d80_0000],
        profile::current(),
    );
    let text = store.text();
    assert!(
        text.contains("*x0 =") && !text.contains("return __aarch64_vector"),
        "{text}"
    );
    // An independent X0 result and V0 result. Do not silently discard either.
    let both = packed(&[0x4ea2_d420, 0xd280_00e0], profile::current());
    assert_ne!(
        both.status,
        DecompilationStatus::Complete,
        "{}",
        both.text()
    );
}

#[test]
fn boundary_stops_report_the_call_and_continuation_without_inventing_an_edge() {
    let mut graph = graph_of("elf", "aarch64", &[(0x1000, &[("40000094", "call", &[])])]);
    // The analysis pass removes fallthrough from both records, while the
    // fixture builder gives a call its ordinary fallthrough by default.
    graph.blocks[0].instructions[0].successors = (&[][..]).into();
    graph.blocks[0].successors = (&[][..]).into();
    graph.status = crate::analysis::AnalysisStatus::Partial;
    graph.warnings.push(format!(
        "{}call at 0x1000: end of declared range",
        crate::analysis::FUNCTION_END_WARNING_PREFIX
    ));
    let first = pipeline::run_with(
        &graph,
        &Context::for_profile(profile::revision_1()),
        &NoCallees,
    )
    .decompilation;
    let next = pipeline::run_with(
        &graph,
        &Context::for_profile(profile::current()),
        &NoCallees,
    )
    .decompilation;
    assert!(
        first.text().contains("__function_end()")
            && !first.text().contains("Possible continuation"),
        "{}",
        first.text()
    );
    assert_eq!(next.status, DecompilationStatus::Partial);
    assert_eq!(first.text(), next.text());
    assert!(!first.unknowns.iter().any(|u| u.reason.contains("0x1004")));
    assert!(
        next.unknowns
            .iter()
            .any(|u| u.address == Some(0x1000) && u.reason.contains("0x1004"))
    );
}

#[test]
fn aapcs64_only_uses_positive_integer_evidence_at_all_returns() {
    use super::pair_results::{ResultRead, ResultUse};
    use super::shared_returns_tests::{Cpu, decompile_as, words};
    struct Consumer(ResultUse, bool, bool);
    impl super::calls::CalleeSource for Consumer {
        fn result_read(&self, _: u64) -> Option<ResultRead> {
            Some(ResultRead {
                call: 0x3344,
                by: self.0,
                low_half: false,
                kept: self.1,
            })
        }
        fn returns_void(&self, _: &super::calls::Callee<'_>) -> bool {
            self.2
        }
    }
    let direct = Consumer(ResultUse::Read, false, false);
    let run = |body: &[u32], callee: &dyn super::calls::CalleeSource, profile| {
        decompile_as(Cpu::Aarch64, &words(body), Some("elf"), profile, callee).decompilation
    };
    // fmov d1,x0; cbz w1,out; add w0,w0,#1; out: ret
    let body = &[0x9e67_0001, 0x3400_0041, 0x1100_0400, 0xd65f_03c0];
    let old = run(body, &direct, profile::revision_1());
    assert_eq!(old.status, DecompilationStatus::Partial);
    assert!(
        old.unknowns
            .iter()
            .any(|u| u.reason.contains("floating-point return"))
    );
    let new = run(body, &direct, profile::current());
    let confidence = new.confidence.as_ref().unwrap();
    assert_eq!(confidence.abi_result_assumptions, 1);
    assert_eq!(confidence.abi_assumed_calls, 0);
    assert_eq!(new.status, DecompilationStatus::Complete, "{}", new.text());
    assert!(
        new.text().contains("0x3344 consumes x0") && new.text().contains("return "),
        "{}",
        new.text()
    );
    for other in [
        &NoCallees as &dyn super::calls::CalleeSource,
        &Consumer(ResultUse::Read, true, false),
        &Consumer(ResultUse::Kept, false, false),
        &Consumer(ResultUse::KeptWithOthers, false, false),
        &Consumer(ResultUse::Read, false, true),
    ] {
        let result = run(body, other, profile::current());
        assert_eq!(
            result.status,
            DecompilationStatus::Partial,
            "{}",
            result.text()
        );
        assert!(!result.text().contains("untouched v0"));
    }
    // A written floating result, a mere store of the original X0 and
    // an independent argument-order ambiguity each require more proof.
    let written = run(
        &[
            0x1e2e_1000,
            0xb400_0061,
            0x9100_0400,
            0xd65f_03c0,
            0xd65f_03c0,
        ],
        &direct,
        profile::current(),
    );
    assert!(!written.text().contains("untouched v0"));
    assert_eq!(written.status, DecompilationStatus::Partial);
    let stored = run(
        &[0x9e67_0001, 0xf900_0020, 0xd65f_03c0],
        &direct,
        profile::current(),
    );
    assert!(!stored.text().contains("untouched v0"));
    let mixed = run(
        &[0xfd00_0041, 0x3400_0041, 0x1100_0400, 0xd65f_03c0],
        &direct,
        profile::current(),
    );
    assert_eq!(mixed.status, DecompilationStatus::Partial);
    assert!(
        mixed
            .unknowns
            .iter()
            .any(|u| u.reason.contains("order between integer and floating"))
    );
}

#[test]
fn a_leaf_uses_the_new_rules_for_a_separate_landing_pad_only_when_present() {
    use super::calls::CalleeSource;
    use super::unwind_parts::{ExceptionTable, LandingPad, UnwindEntry};
    use crate::analysis::FunctionGraph;
    use std::sync::Arc;

    struct WithPad(bool);
    impl CalleeSource for WithPad {
        fn unwind_entry(&self, entry: u64) -> Option<Arc<UnwindEntry>> {
            if entry != 0x1000 {
                return None;
            }
            let pad = LandingPad {
                address: 0x1020,
                sites: vec![(0x1000, 0x1004)],
                more_sites: 0,
                cleanup: true,
                catches: 0,
                catch_all: false,
                filters: 0,
            };
            Some(Arc::new(UnwindEntry {
                start: entry,
                end: entry + 0x40,
                record: Some(0x2000),
                record_file_offset: None,
                record_kind: None,
                part: None,
                exceptions: Some(ExceptionTable {
                    lsda: Some(0x2100),
                    lsda_file_offset: None,
                    unread: None,
                    pads: if self.0 { vec![pad] } else { Vec::new() },
                    rows: u32::from(self.0),
                    stopped_at: None,
                    split_header: false,
                }),
            }))
        }

        fn landing_pad_graph(&self, pad: u64) -> Option<Arc<FunctionGraph>> {
            assert!(self.0);
            assert_eq!(pad, 0x1020);
            let mut g = graph_of("elf", "aarch64", &[(pad, &[("40000094", "call", &[])])]);
            g.blocks[0].instructions[0].successors = (&[][..]).into();
            g.blocks[0].successors = (&[][..]).into();
            g.status = crate::analysis::AnalysisStatus::Partial;
            g.warnings.push(format!(
                "{}call at 0x1020: declared function boundary",
                crate::analysis::FUNCTION_END_WARNING_PREFIX
            ));
            Some(Arc::new(g))
        }
    }

    let owner = graph_of(
        "elf",
        "aarch64",
        &[(
            0x1000,
            &[("20008052", "next", &[]), ("c0035fd6", "return", &[])],
        )],
    );
    let run = |source: &dyn CalleeSource, requested| {
        let selected = profile::for_graph_with_callees(requested, &owner, source);
        let output = pipeline::run_with(&owner, &Context::for_profile(selected), source);
        assert_eq!(selected.id, output.profile.id);
        output
    };
    let plain = run(&NoCallees, profile::current());
    assert_eq!(plain.profile.output_revision(), 1);
    assert_eq!(
        run(&WithPad(false), profile::current()).profile.id,
        plain.profile.id
    );
    let old = run(&WithPad(true), profile::revision_1());
    assert_eq!(old.profile.output_revision(), 1);
    let new = run(&WithPad(true), profile::current());
    assert_eq!(new.profile.output_revision(), 2);
    assert_eq!(old.decompilation.text(), new.decompilation.text());
    assert!(
        !old.decompilation
            .unknowns
            .iter()
            .any(|u| u.reason.contains("0x1024"))
    );
    assert!(
        new.decompilation
            .unknowns
            .iter()
            .any(|u| u.address == Some(0x1020)
                && u.reason.contains("0x1024")
                && u.reason.contains("landing pad")),
        "{:?}",
        new.decompilation.unknowns
    );
}

#[test]
fn vector_shift_parameters_are_visible_in_complete_return_expressions() {
    for (word, op) in [
        (0x0f0d_8c20, "rshrn_8b_by3"),
        (0x2f0d_8c20, "sqrshrun_8b_by3"),
        (0x6f0d_8c20, "sqrshrun2_16b_by3"),
        (0x4e22_5420, "srshl_16b"),
        (0x2e22_4020, "raddhn_8b"),
    ] {
        let new = packed(&[word], profile::current());
        let text = new.text();
        assert_eq!(
            new.status,
            DecompilationStatus::Complete,
            "{word:08x} {text}"
        );
        assert!(
            text.contains(op) && text.contains("return ") && !text.contains("__opaque"),
            "{text}"
        );
        assert!(!packed(&[word], profile::revision_1()).text().contains(op));
    }
}

#[test]
fn conditional_packed_stores_disclose_both_exit_values_and_preserve_callers() {
    use super::return_uses::float_results::{FloatResult, Shown};
    use super::shared_returns_tests::{Cpu, decompile_as, words};
    struct Reads;
    impl super::calls::CalleeSource for Reads {
        fn float_result(&self, _: u64, _: Shown) -> Option<FloatResult> {
            Some(FloatResult::Read)
        }
    }
    let run = |body: &[u32], callee: &dyn super::calls::CalleeSource, profile| {
        decompile_as(Cpu::Aarch64, &words(body), Some("elf"), profile, callee).decompilation
    };
    // cbz w2,done; mov w8,w2; loop: ldr q0,[x1],#16; subs x8,x8,#1;
    // rshrn v0.8b,v0.8h,#7; str d0,[x0],#8; b.ne loop; done: ret
    let low = [
        0x3400_00e2,
        0x2a02_03e8,
        0x3cc1_0420,
        0xf100_0508,
        0x0f09_8c00,
        0xfc00_8400,
        0x54ff_ff81,
        0xd65f_03c0,
    ];
    let mut full = low;
    full[4] = 0x4e60_5400; // srshl v0.8h,v0.8h,v0.8h
    full[5] = 0x3c81_0400; // str q0,[x0],#16
    for body in [low, full] {
        let old = run(&body, &NoCallees, profile::revision_1());
        assert!(!old.text().contains("v0 at return"));
        let new = run(&body, &NoCallees, profile::current());
        assert_eq!(
            new.status,
            DecompilationStatus::Complete,
            "{} {:?}",
            new.text(),
            new.unknowns
        );
        assert!(
            new.text().contains("v0 at return")
                && new.text().contains("temporary")
                && new.text().contains("__aarch64_"),
            "{}",
            new.text()
        );
        let confidence = new.confidence.unwrap();
        assert_eq!(confidence.abi_result_assumptions, 1);
        assert_eq!(confidence.abi_assumed_calls, 0);
    }
    let observed = run(&low, &Reads, profile::current());
    assert!(!observed.text().contains("v0 at return"));
    assert_eq!(
        observed.status,
        DecompilationStatus::Partial,
        "{}",
        observed.text()
    );

    for (at, word) in [
        (5, 0xfc00_8400), // D0 omits the high half of Q0.
        (5, 0x3d80_03e0), // A spill to the stack.
        (5, 0xd503_201f), // The register reaches the return with no store.
        (5, 0x3400_0042), // cbz w2,done skips the store.
        (2, 0xd503_201f), // Read the original V0 in the loop.
        (6, 0xd503_201f), // No loop.
    ] {
        let mut body = full;
        body[at] = word;
        let result = run(&body, &NoCallees, profile::current());
        assert!(
            !result.text().contains("v0 at return"),
            "{word:x} {}",
            result.text()
        );
        assert_eq!(result.confidence.unwrap().abi_result_assumptions, 0);
    }
}

#[test]
fn a_packed_store_may_consume_a_loaded_v0_but_must_store_that_specific_result() {
    use super::shared_returns_tests::{Cpu, decompile_as, words};
    // cbz w2,done; mov w8,w2; loop: ldr q2,[x0]; ldr q0,[x1],#16;
    // subs x8,x8,#1; ursra v2.8h,v0.8h,#4; str q2,[x0],#16; b.ne loop; done: ret
    let code = [
        0x3400_0102,
        0x2a02_03e8,
        0x3dc0_0002,
        0x3cc1_0420,
        0xf100_0508,
        0x6f1c_3402,
        0x3c81_0402,
        0x54ff_ff61,
        0xd65f_03c0,
    ];
    let run = |words_in: &[u32]| {
        decompile_as(
            Cpu::Aarch64,
            &words(words_in),
            Some("elf"),
            profile::current(),
            &NoCallees,
        )
        .decompilation
    };
    let yes = run(&code);
    assert_eq!(
        yes.status,
        DecompilationStatus::Complete,
        "{} {:?}",
        yes.text(),
        yes.unknowns
    );
    assert!(
        yes.text().contains("an input loaded") && yes.text().contains("ursra"),
        "{}",
        yes.text()
    );
    assert_eq!(yes.confidence.unwrap().abi_result_assumptions, 1);
    for (index, word) in [
        (6, 0x3c81_0401), // Different result.
        (6, 0xfc00_8402), // Half a store.
        (6, 0xd503_201f), // No store.
        (3, 0x3dc0_03e0), // Load from SP.
        (5, 0x6f1c_3422), // Another input, V0 reaches the end unused.
    ] {
        let mut other = code;
        other[index] = word;
        let no = run(&other);
        assert!(
            !no.text().contains("v0 at return"),
            "{word:x} {}",
            no.text()
        );
        assert_eq!(no.confidence.unwrap().abi_result_assumptions, 0);
    }
}

#[test]
fn packed_width_excludes_scalar_d_and_fpsr_writes() {
    use crate::ir::{Aarch64IntegerLanes as Lanes, Aarch64LaneShift as Shift};
    for bits in [64, 128] {
        for status in [true, false] {
            let op = Lanes::Shift {
                function: Shift::Variable {
                    bits,
                    lane: 64,
                    signed: true,
                    round: true,
                    saturate: true,
                },
                status,
            };
            assert_eq!(op.packed_width(), (bits == 128 && !status).then_some(128));
        }
    }
}

#[test]
fn packed_half_and_rounding_intrinsics_keep_width_direction_and_operands() {
    let show = |word| {
        let result = packed(&[word], profile::current());
        assert_eq!(
            result.status,
            DecompilationStatus::Complete,
            "{word:08x} {} {:?}",
            result.text(),
            result.unknowns
        );
        result.text().to_string()
    };
    for (word, tag) in [
        (0x4e42_1420, "fadd_8h"),
        (0x0e42_1420, "fadd_4h"),
        (0x0e21_7820, "fcvtl_4s"),
        (0x4e21_7820, "fcvtl2_4s"),
        (0x0e21_6820, "fcvtn_4h"),
        (0x4e21_6820, "fcvtn2_8h"),
        (0x4e21_8820, "frintn_4s"),
        (0x4ea1_9820, "frintz_4s"),
    ] {
        let text = show(word);
        assert!(text.contains(tag) && text.contains("return "), "{text}");
        assert!(!packed(&[word], profile::revision_1()).text().contains(tag));
    }
    let alias = show(0x4e21_6800);
    assert!(
        alias.contains("preserve_low=__extract128_64_at0(v0)"),
        "{alias}"
    );
    for i in 0..8 {
        let word = 0x4f02_1020 | ((i & 1) << 20) | (((i >> 1) & 1) << 21) | ((i >> 2) << 11);
        let text = show(word);
        assert!(
            text.contains(&format!(
                "acc=v0, src1=v1, src2=__extract128_16_at{}(v2)",
                i * 16
            )),
            "{text}"
        );
    }
}

#[test]
fn x64_neg_overflow_and_increment_use_the_unwrapped_threshold() {
    use super::structure_check::{self, TextCheck};
    for (op, branch, simplified) in [
        ("48f7d9", "7003", true),  // neg rcx / jo
        ("48ffc1", "7e03", true),  // inc rcx / jle
        ("4819d1", "7003", false), // sbb rcx,rdx / jo also depends on carry
    ] {
        let graph = graph_of(
            "pe",
            "x86_64",
            &[
                (
                    0x1000,
                    &[
                        (op, "next", &[]),
                        (branch, "conditional_branch", &[0x1008, 0x1005]),
                    ],
                ),
                (0x1005, &[("33c0", "next", &[]), ("c3", "return", &[])]),
                (
                    0x1008,
                    &[("b801000000", "next", &[]), ("c3", "return", &[])],
                ),
            ],
        );
        let run = |p| pipeline::run_with(&graph, &Context::for_profile(p), &NoCallees);
        let before = run(profile::revision_2()).decompilation.text();
        let after = run(profile::current());
        let text = after.decompilation.text();
        assert!(before.contains("__x86_cond_"), "{before}");
        assert_eq!(!text.contains("__x86_cond_"), simplified, "{text}");
        assert_eq!(
            structure_check::check(&after.ir, &after, 0..128),
            TextCheck::Passed { compared: 128 },
            "{text}"
        );
    }
}

#[test]
fn x64_parameter_views_distinguish_reads_writes_and_indirect_uses() {
    use super::structure_check::{self, TextCheck};
    for (format, bytes, ty, expression) in [
        ("pe", &["8b01"][..], "const uint32_t *", "*rcx"),
        (
            "elf",
            &["8b4704", "0307"],
            "const struct s_1000_1 *",
            "rdi->field_4",
        ),
        ("elf", &["8b04b7"], "const uint32_t *", "rdi[rsi]"),
        (
            "pe",
            &["488b01", "0fb600"],
            "const uint8_t * const *",
            "**rcx",
        ),
        (
            "elf",
            &["488b07", "8910", "31c0"],
            "uint32_t * const *",
            "**rdi",
        ),
        ("pe", &["8901"], "uint32_t *", "*rcx"),
    ] {
        let mut code: Vec<Code<'_>> = bytes.iter().map(|&hex| (hex, "next", &[][..])).collect();
        code.push(("c3", "return", &[]));
        let graph = graph_of(format, "x86_64", &[(0x1000, &code)]);
        let old = pipeline::run(&graph, &Context::for_profile(profile::revision_2()));
        let new = pipeline::run(&graph, &Context::current());
        let text = new.decompilation.text();
        assert!(
            new.fallback.is_none() && text.contains(ty) && text.contains(expression),
            "{text}"
        );
        let report = new.decompilation.library_types.as_ref().unwrap();
        let param = report
            .inferred
            .iter()
            .find(|name| name.kind == "parameter" && name.ty == ty);
        assert!(
            param.is_some_and(|p| p.c_type == ty && p.source == "inferred_from_use"),
            "{text}"
        );
        if ty.contains("const") {
            assert!(!old.decompilation.text().contains(ty));
        }
        assert_eq!(
            structure_check::check(&new.ir, &new, 0..64),
            TextCheck::Passed { compared: 64 },
            "{text}"
        );
    }
}

#[test]
fn x64_pointer_view_stops_at_escapes_and_width_conflicts() {
    for code in [
        &[
            ("8b07", "next", &[][..]),
            ("8937", "next", &[]),
            ("c3", "return", &[]),
        ][..], // write
        &[
            ("8b07", "next", &[]),
            ("48893e", "next", &[]),
            ("c3", "return", &[]),
        ], // escape into memory
        &[
            ("8b07", "next", &[]),
            ("0fb64f04", "next", &[]),
            ("01c8", "next", &[]),
            ("c3", "return", &[]),
        ],
        &[
            ("8b07", "next", &[]),
            ("e8f90f0000", "call", &[]),
            ("c3", "return", &[]),
        ],
    ] {
        let text = render(&[(0x1000, code)], profile::current()).text();
        assert!(!text.contains("const uint"), "{text}");
    }
}

#[test]
fn x64_packed_lanes_reach_the_output_with_their_width_and_operands() {
    use super::structure_check::{self, TextCheck};
    for (op, name) in [
        ("660fe802", "sub_sat_i8"),
        ("660fe902", "sub_sat_i16"),
        ("660fd802", "sub_sat_u8"),
        ("660fd902", "sub_sat_u16"),
        ("660fec02", "add_sat_i8"),
        ("660fed02", "add_sat_i16"),
        ("660fdc02", "add_sat_u8"),
        ("660fdd02", "add_sat_u16"),
        ("660f7402", "cmpeq_u8"),
        ("660f7502", "cmpeq_u16"),
        ("660f7602", "cmpeq_u32"),
        ("660f382902", "cmpeq_u64"),
        ("660f6402", "cmpgt_i8"),
        ("660f6502", "cmpgt_i16"),
        ("660f6602", "cmpgt_i32"),
        ("660f383702", "cmpgt_i64"),
        ("660f380002", "shuffle_bytes"),
        ("660f3a0f0207", "align_right_7_bytes"),
        ("660f3a0e02a5", "blend_words_0xa5"),
        ("660f6702", "pack_sat_i16_u8"),
        ("660f6302", "pack_sat_i16_i8"),
        ("660f6b02", "pack_sat_i32_i16"),
        ("660f382b02", "pack_sat_i32_u16"),
        ("660fda02", "min_u8"),
        ("660fde02", "max_u8"),
        ("660f383d02", "max_i32"),
        ("660ff602", "sum_abs_diff_u8"),
        ("660ff402", "mul_even_u32"),
        ("660ff502", "madd_i16"),
        ("660f380402", "madd_sat_u8_i8"),
        ("660ff202", "shl_u32"),
        ("660fd302", "shr_u64"),
        ("660fe102", "shr_i16"),
    ] {
        let code: &[Code<'_>] = &[
            ("f30f6f01", "next", &[]), // movdqu xmm0,[rcx]
            (op, "next", &[]),
            ("f3410f7f00", "next", &[]), // movdqu [r8],xmm0
            ("c3", "return", &[]),
        ];
        let graph = graph_of("pe", "x86_64", &[(0x1000, code)]);
        let old = pipeline::run(&graph, &Context::for_profile(profile::revision_2()));
        let new = pipeline::run(&graph, &Context::current());
        let text = new.decompilation.text();
        assert_eq!(old.ir.opaque_count, 1, "{op}: {}", old.decompilation.text());
        assert_eq!(new.ir.opaque_count, 0, "{op}: {text}");
        assert_eq!(
            new.ir.schema_version,
            crate::ir::X86_PACKED_IR_SCHEMA_VERSION
        );
        assert_eq!(new.ir.schema_version, new.profile.document_ir_schema());
        assert!(
            new.fallback.is_none() && text.contains(&format!("__x86_{name}(")),
            "{op}: {text}"
        );
        assert_eq!(
            structure_check::check(&new.ir, &new, 0..32),
            TextCheck::Passed { compared: 32 },
            "{op}: {text}"
        );
    }
}

#[test]
fn x64_vex_stores_both_halves_and_versions_the_document() {
    use super::structure_check::{self, TextCheck};
    for op in [
        "c5fdfec1",     // vpaddd
        "c4e27d00c1",   // vpshufb
        "c4e37d0fc107", // vpalignr
        "c5fd68c1",     // vpunpckhbw
        "c5fd70c11b",   // vpshufd
        "c4e37d46c121", // vperm2i128
        "c4e37d38c100", // vinserti128
        "c4e37d39c001", // vextracti128
        "c5fd73f90c",   // vpslldq
        "c5fd72f103",   // vpslld
        "c5fdf1c1",     // vpsllw
        "c5f9efc0",     // vpxor xmm
    ] {
        let code: &[Code<'_>] = &[
            ("c5fe6f01", "next", &[]), // vmovdqu ymm0,[rcx]
            ("c5fe6f0a", "next", &[]), // vmovdqu ymm1,[rdx]
            (op, "next", &[]),
            ("c4c17e7f00", "next", &[]), // vmovdqu [r8],ymm0
            ("c5f877", "next", &[]),     // vzeroupper
            ("c3", "return", &[]),
        ];
        let graph = graph_of("pe", "x86_64", &[(0x1000, code)]);
        let old = pipeline::run(&graph, &Context::for_profile(profile::revision_2()));
        let new = pipeline::run(&graph, &Context::current());
        let text = new.decompilation.text();
        assert!(
            old.ir.opaque_count >= 4,
            "{op}: {}",
            old.decompilation.text()
        );
        assert_eq!(new.ir.opaque_count, 0, "{op}: {text}");
        assert_eq!(
            new.ir.schema_version,
            crate::ir::X86_PACKED_IR_SCHEMA_VERSION
        );
        assert_eq!(new.ir.schema_version, new.profile.document_ir_schema());
        assert!(new.fallback.is_none(), "{op}: {text}");
        assert_eq!(
            structure_check::check(&new.ir, &new, 0..64),
            TextCheck::Passed { compared: 64 },
            "{op}: {text}"
        );
    }
}

#[test]
fn x64_signed_elements_and_pointer_fields_require_consistent_uses() {
    use super::structure_check::{self, TextCheck};
    for (bytes, ty, expr, kind) in [
        (&["486301"][..], "const int32_t *", "*rcx", "parameter"),
        (&["480fbf01"][..], "const int16_t *", "*rcx", "parameter"),
        (&["480fbe01"][..], "const int8_t *", "*rcx", "parameter"),
        // movsxd rax,[rcx+8]; add rax,[rcx]
        (
            &["48634108", "480301"][..],
            "int32_t",
            "rcx->field_8",
            "field",
        ),
        // mov rax,[rcx+8]; movzx eax,byte ptr[rax]; add eax,[rcx]
        (
            &["488b4108", "0fb600", "0301"][..],
            "const uint8_t *",
            "rcx->field_8",
            "field",
        ),
        // A loaded pointer, including offsets with no named base variable.
        (
            &["488b4108", "0fb74002", "0301"][..],
            "const uint16_t *",
            "rcx->field_8[1]",
            "field",
        ),
        (
            &["488b4108", "480fbf40fc", "480301"][..],
            "const int16_t *",
            "rcx->field_8[-2]",
            "field",
        ),
        (
            &["488b4108", "8b0490", "0301"][..],
            "const uint32_t *",
            "rcx->field_8[rdx]",
            "field",
        ),
        (
            &["488b4108", "895008", "8b01"][..],
            "uint32_t *",
            "rcx->field_8[2]",
            "field",
        ),
        (
            &["488b01", "480fbf4002"][..],
            "const int16_t * const *",
            "(*rcx)[1]",
            "parameter",
        ),
        // mov rax,[rcx+8]; mov [rax],edx; mov eax,[rcx]
        (
            &["488b4108", "8910", "8b01"][..],
            "uint32_t *",
            "rcx->field_8",
            "field",
        ),
    ] {
        let mut body: Vec<Code<'_>> = bytes.iter().map(|&s| (s, "next", &[][..])).collect();
        body.push(("c3", "return", &[]));
        let graph = graph_of("pe", "x86_64", &[(0x1000, &body)]);
        let before = pipeline::run(&graph, &Context::for_profile(profile::revision_2()));
        let after = pipeline::run(&graph, &Context::current());
        let text = after.decompilation.text();
        assert!(
            text.contains(ty) && text.contains(expr),
            "{bytes:x?} {text}"
        );
        let has = |d: &Decompilation| {
            d.library_types.as_ref().is_some_and(|r| {
                r.inferred.iter().any(|v| {
                    v.kind == kind
                        && v.ty == ty
                        && v.source == "inferred_from_use"
                        && (kind != "field" || v.name.ends_with(".field_8"))
                })
            })
        };
        assert!(!has(&before.decompilation));
        assert!(has(&after.decompilation), "{text}");
        assert!(
            before
                .decompilation
                .library_types
                .as_ref()
                .is_none_or(|r| r.layouts.is_empty())
        );
        if kind == "field" {
            use super::{
                library_types::FieldAccessKind,
                tokens::{EntityRef, TokenKind},
            };
            let report = after.decompilation.library_types.as_ref().unwrap();
            assert_eq!(report.layouts.len(), 1);
            assert!(!report.layouts_truncated);
            let layout = &report.layouts[0];
            assert!(layout.field_at(0).is_some());
            assert!(layout.field_at(1).is_none());
            assert!(layout.field_at(7).is_none());
            assert!(layout.field_at(layout.min_bytes).is_none());
            assert_eq!(layout.frame_bytes, None);
            let field = layout.field_at(8).unwrap();
            assert_eq!(field.name, "field_8");
            assert_eq!(field.ty, ty);
            assert_eq!(field.bits, if ty.ends_with('*') { 64 } else { 32 });
            assert_eq!(layout.min_bytes, 8 + u64::from(field.bits / 8));
            assert_eq!(field.accesses.len(), 1);
            assert!(!field.accesses_truncated);
            let access = &field.accesses[0];
            assert_eq!(access.kind, FieldAccessKind::Read);
            assert_eq!(access.bits, field.bits);
            assert!(access.instructions.contains(&0x1000), "{layout:?}");
            assert!(
                after
                    .decompilation
                    .lines
                    .iter()
                    .flat_map(|l| &l.tokens)
                    .any(|t| t.kind == TokenKind::Field
                        && t.entity == Some(EntityRef::Value { id: access.value }))
            );
            assert!(
                text.contains(&format!(
                    "{ty}{}field_8;",
                    if ty.ends_with('*') { "" } else { " " }
                )),
                "{text}"
            );
        }
        assert_eq!(
            structure_check::check(&after.ir, &after, 0..64),
            TextCheck::Passed { compared: 64 },
            "{text}"
        );
    }
}

#[test]
fn x64_layout_keeps_a_read_and_a_write_to_the_same_offset() {
    use super::library_types::{FieldAccessKind, LibraryTypes};
    let graph = graph_of(
        "pe",
        "x86_64",
        &[(
            0x1000,
            &[
                ("488b4108", "next", &[]),
                ("0fb600", "next", &[]),
                ("0301", "next", &[]),
                ("48895108", "next", &[]),
                ("c3", "return", &[]),
            ],
        )],
    );
    let d = pipeline::run(&graph, &Context::current()).decompilation;
    let t = d.text();
    let report = d.library_types.unwrap();
    let layout = report.layouts.first().unwrap_or_else(|| panic!("{t}"));
    let f = layout.field_at(8).unwrap();
    assert_eq!(f.ty, "uint64_t", "{t}");
    assert!(
        f.accesses
            .iter()
            .any(|a| a.kind == FieldAccessKind::Read && a.instructions.contains(&0x1000)),
        "{layout:?}"
    );
    assert!(
        f.accesses
            .iter()
            .any(|a| a.kind == FieldAccessKind::Write && a.instructions.contains(&0x1009)),
        "{layout:?}"
    );
    let raw = serde_json::to_vec(&report).unwrap();
    assert_eq!(
        serde_json::from_slice::<LibraryTypes>(&raw).unwrap(),
        report
    );
}

#[test]
fn x64_field_views_reject_writes_conflicting_element_widths_and_value_escape() {
    for bytes in [
        &["488b4108", "0fb600", "0301", "48895108"][..], // new value stored into the field
        &["488b4108", "0fb610", "0300", "0301", "410110"][..], // byte and word accesses
        &["488b4108", "0fb74003", "0301"][..],           // misaligned word
        &["488b4108", "0fb74002", "0301", "48895108"][..], // overwritten field
        &["488b4108", "0fb75002", "034004", "0301", "01d0"][..], // two incompatible access widths
        &["488b4108", "8b0450", "0301"][..],             // scale two for dwords
        &["488b4108", "0fb610", "480301", "410110"][..], // pointer participates in integer arithmetic
        &["48634108", "035108", "480301", "410110"][..], // both signed and untyped uses
    ] {
        let mut body: Vec<Code<'_>> = bytes.iter().map(|&s| (s, "next", &[][..])).collect();
        body.push(("c3", "return", &[]));
        let graph = graph_of("pe", "x86_64", &[(0x1000, &body)]);
        let d = pipeline::run(&graph, &Context::current()).decompilation;
        assert!(
            !d.library_types
                .as_ref()
                .is_some_and(|r| r.inferred.iter().any(|v| v.kind == "field")),
            "{}",
            d.text()
        );
    }
}

#[test]
fn x64_cursor_views_follow_all_definitions_and_refuse_writes() {
    use super::structure_check::{self, TextCheck};
    for (update, read_only) in [("6690", true), ("8801", false)] {
        // A byte sum with one loop-carried input. The second variant
        // stores the running total through that cursor before advancing.
        let graph = graph_of(
            "pe",
            "x86_64",
            &[
                (
                    0x1000,
                    &[
                        ("33c0", "next", &[]),
                        ("4885d2", "next", &[]),
                        ("7414", "conditional_branch", &[0x101b, 0x1007]),
                    ],
                ),
                (0x1007, &[("90", "next", &[])]),
                (
                    0x1008,
                    &[
                        ("440fb601", "next", &[]),
                        ("4103c0", "next", &[]),
                        (update, "next", &[]),
                        ("488d4901", "next", &[]),
                        ("4883ea01", "next", &[]),
                        ("75ed", "conditional_branch", &[0x1008, 0x101b]),
                    ],
                ),
                (0x101b, &[("c3", "return", &[])]),
            ],
        );
        let result = pipeline::run(&graph, &Context::current());
        let text = result.decompilation.text();
        assert_eq!(
            text.matches("const uint8_t *").count(),
            if read_only { 2 } else { 0 },
            "{text}"
        );
        assert!(text.contains("uint8_t *rcx"), "{text}");
        let types = &result
            .decompilation
            .library_types
            .as_ref()
            .unwrap()
            .inferred;
        for kind in ["parameter", "local"] {
            assert!(
                types.iter().any(|ty| ty.kind == kind
                    && ty.ty
                        == if read_only {
                            "const uint8_t *"
                        } else {
                            "uint8_t *"
                        }),
                "{types:#?}"
            );
        }
        for count in [0, 1, 2, 7, 32] {
            assert_eq!(
                structure_check::check_with_registers(
                    &result.ir,
                    &result,
                    0..16,
                    &[("rdx", count)]
                ),
                TextCheck::Passed { compared: 16 },
                "{text}"
            );
        }
    }
}

#[test]
fn x64_short_circuit_replays_hidden_stores_in_their_original_order() {
    use super::structure_check::{self, TextCheck};
    // In the first graph two tests share a block with a stack argument.
    // In the second a visible store to a local precedes the argument on
    // the right-hand side of ||. It produces that store's memory input.
    let shared = graph_of(
        "pe",
        "x86_64",
        &[
            (
                0x1000,
                &[
                    ("53", "next", &[]),
                    ("4883ec40", "next", &[]),
                    ("4c89cb", "next", &[]),
                    ("85c9", "next", &[]),
                    ("7411", "conditional_branch", &[0x101d, 0x100c]),
                ],
            ),
            (
                0x100c,
                &[
                    ("85d2", "next", &[]),
                    ("740d", "conditional_branch", &[0x101d, 0x1010]),
                ],
            ),
            (
                0x1010,
                &[
                    ("c70301000000", "next", &[]),
                    ("b808000000", "next", &[]),
                    ("eb1f", "unconditional_branch", &[0x103c]),
                ],
            ),
            (
                0x101d,
                &[
                    ("4889542420", "next", &[]),
                    ("4c8d442428", "next", &[]),
                    ("41b904000000", "next", &[]),
                    ("ba02000000", "next", &[]),
                    ("b901000000", "next", &[]),
                    ("e8d4000000", "call", &[]),
                ],
            ),
            (
                0x103c,
                &[
                    ("894304", "next", &[]),
                    ("4883c440", "next", &[]),
                    ("5b", "next", &[]),
                    ("c3", "return", &[]),
                ],
            ),
        ],
    );
    let ordered = graph_of(
        "pe",
        "x86_64",
        &[
            (
                0x1000,
                &[
                    ("53", "next", &[]),
                    ("4883ec40", "next", &[]),
                    ("4c89cb", "next", &[]),
                    ("85c9", "next", &[]),
                    ("7435", "conditional_branch", &[0x1041, 0x100c]),
                ],
            ),
            (
                0x100c,
                &[
                    ("48894c2428", "next", &[]),
                    ("4889542420", "next", &[]),
                    ("4c8d442428", "next", &[]),
                    ("41b904000000", "next", &[]),
                    ("ba02000000", "next", &[]),
                    ("b901000000", "next", &[]),
                    ("e8e0000000", "call", &[]),
                    ("85c0", "next", &[]),
                    ("740d", "conditional_branch", &[0x1041, 0x1034]),
                ],
            ),
            (
                0x1034,
                &[
                    ("c70301000000", "next", &[]),
                    ("b808000000", "next", &[]),
                    ("eb05", "unconditional_branch", &[0x1046]),
                ],
            ),
            (0x1041, &[("b804000000", "next", &[])]),
            (
                0x1046,
                &[
                    ("894304", "next", &[]),
                    ("4883c440", "next", &[]),
                    ("5b", "next", &[]),
                    ("c3", "return", &[]),
                ],
            ),
        ],
    );
    for (graph, why) in [(shared, "hidden register saves"), (ordered, "memory joins")] {
        let run = |p| pipeline::run_with(&graph, &Context::for_profile(p), &NoCallees);
        let old = run(profile::revision_2());
        let new = run(profile::current());
        let text = new.decompilation.text();
        let prior = structure_check::check(&old.ir, &old, 0..64);
        assert!(
            matches!(&prior,TextCheck::Skipped(msg) if msg.contains(why)),
            "{prior:?} {text}"
        );
        assert!(
            text.contains("stack arguments")
                && text.contains("||")
                && text.matches("sub_1110(").count() == 1,
            "{text}"
        );
        assert_eq!(
            structure_check::check(&new.ir, &new, 0..128),
            TextCheck::Passed { compared: 128 },
            "{text}"
        );
    }
}

#[test]
fn x64_large_pe_block_budget_is_selected_only_for_new_profiles() {
    use super::limits::MAX_BLOCKS;
    let step = [("90", "next", &[][..])];
    let ret = [("c3", "return", &[][..])];
    let mut blocks: Vec<_> = (0..MAX_BLOCKS)
        .map(|i| (0x1000 + i as u64, &step[..]))
        .collect();
    blocks.push((0x1000 + MAX_BLOCKS as u64, &ret[..]));
    let mut graph = graph_of("pe", "x86_64", &blocks);
    let run = |g, p| pipeline::run_with(g, &Context::for_profile(p), &NoCallees);
    assert!(run(&graph, profile::revision_2()).ssa.hir().is_none());
    let large = run(&graph, profile::current());
    assert!(
        large.ssa.hir().is_some() && large.emitted.is_some(),
        "{:?}",
        large.decompilation.status
    );
    assert_eq!(
        large.decompilation.coverage.recorded_instructions,
        MAX_BLOCKS + 1
    );
    graph.format = "elf".to_owned();
    assert!(
        pipeline::run_with(&graph, &Context::current(), &NoCallees)
            .ssa
            .hir()
            .is_none()
    );
}

#[test]
fn x64_packed_float_arithmetic_reads_both_vectors_and_selects_its_own_ir() {
    use super::structure_check::{self, TextCheck};
    use crate::ir::{Effect, X86FloatOp::*};
    for (bytes, op, lane) in [
        ("0f58c1", PackedAdd, 32),
        ("660f5cc1", PackedSubtract, 64),
        ("0f59c1", PackedMultiply, 32),
        ("660f5ec1", PackedDivide, 64),
        ("0f5dc1", PackedMinimum, 32),
        ("660f5fc1", PackedMaximum, 64),
        ("0f51c1", PackedSquareRoot, 32),
    ] {
        let g = graph_of(
            "pe",
            "x86_64",
            &[(
                0x1000,
                &[
                    ("f30f6f01", "next", &[]),
                    ("f30f6f0a", "next", &[]),
                    (bytes, "next", &[]),
                    ("f3410f7f00", "next", &[]),
                    ("c3", "return", &[]),
                ],
            )],
        );
        let prior = pipeline::run(&g, &Context::for_profile(profile::revision_2()));
        assert_ne!(
            prior.ir.schema_version,
            crate::ir::X86_PACKED_IR_SCHEMA_VERSION
        );
        assert!(prior.ir.opaque_count > 0);
        let out = pipeline::run(&g, &Context::current());
        assert_eq!(
            out.ir.schema_version,
            crate::ir::X86_PACKED_IR_SCHEMA_VERSION
        );
        assert_eq!(out.ir.opaque_count, 0, "{bytes}");
        let [
            Effect::X86Float {
                op: actual, bits, ..
            },
        ] = out.ir.blocks[0].instructions[2].effects.as_slice()
        else {
            panic!("missing {op:?}")
        };
        assert_eq!((*actual, *bits), (op, lane));
        let text = out.decompilation.text();
        assert!(
            text.contains("src=") && text.contains("xmm0=") == (op != PackedSquareRoot),
            "{text}"
        );
        assert_eq!(
            structure_check::check(&out.ir, &out, 0..64),
            TextCheck::Passed { compared: 64 },
            "{text}"
        );
    }
}

#[test]
fn x64_adx_is_selected_only_for_decoded_operations_and_replays_older_ir() {
    use super::structure_check::{self, TextCheck};
    use crate::ir::{BinaryOp, Effect, FlagRule, X86_PACKED_IR_SCHEMA_VERSION};
    use crate::ssa::{self, SsaIssue};
    for (op, rule, width) in [
        ("660f38f6c1", FlagRule::X86Adcx, 32),
        ("66480f38f602", FlagRule::X86Adcx, 64),
        ("f30f38f602", FlagRule::X86Adox, 32),
        ("f3480f38f6c1", FlagRule::X86Adox, 64),
    ] {
        let listing: &[Code<'_>] = &[
            ("4839ca", "next", &[]), // cmp rdx,rcx
            (op, "next", &[]),
            ("0f92c2", "next", &[]), // setb dl
            ("0f90c6", "next", &[]), // seto dh
            ("498910", "next", &[]), // mov [r8],rdx
            ("c3", "return", &[]),
        ];
        let graph = graph_of("pe", "x86_64", &[(0x1000, listing)]);
        let old = pipeline::run(&graph, &Context::for_profile(profile::revision_2()));
        assert_eq!(old.ir.opaque_count, 1);
        let new = pipeline::run(&graph, &Context::current());
        assert_eq!(new.ir.opaque_count, 0);
        assert_eq!(new.ir.schema_version, X86_PACKED_IR_SCHEMA_VERSION);
        let text = new.decompilation.text();
        assert!(new.fallback.is_none(), "{text}");
        assert_eq!(
            structure_check::check(&new.ir, &new, 0..64),
            TextCheck::Passed { compared: 64 },
            "{text}"
        );
        assert!(
            matches!(new.ir.blocks[0].instructions[1].effects.as_slice(),
            [Effect::Write{..},Effect::Flags{op:BinaryOp::Add,rule:r,bits,..}] if *r==rule && *bits==width)
        );
        assert!(
            !ssa::build_ssa(&new.ir)
                .issues
                .contains(&SsaIssue::SourceSchema)
        );
        let mut bad = new.ir.clone();
        bad.schema_version = old.ir.schema_version;
        assert!(
            ssa::build_ssa(&bad)
                .issues
                .contains(&SsaIssue::SourceSchema)
        );
        for (op, bits) in [(BinaryOp::Add, 16), (BinaryOp::Subtract, 64)] {
            let mut bad = new.ir.clone();
            let Effect::Flags {
                op: actual,
                bits: actual_bits,
                ..
            } = &mut bad.blocks[0].instructions[1].effects[1]
            else {
                unreachable!()
            };
            *actual = op;
            *actual_bits = bits;
            assert!(
                ssa::build_ssa(&bad)
                    .issues
                    .contains(&SsaIssue::SourceSchema)
            );
        }
    }
    // A mnemonic in an immediate and a segmented source must not opt in.
    for op in ["48b8f3480f38f6c10000", "6466480f38f602", "65f3480f38f602"] {
        let graph = graph_of(
            "pe",
            "x86_64",
            &[(0x1000, &[(op, "next", &[]), ("c3", "return", &[])])],
        );
        assert!(!crate::ir::graph_has_x86_packed_lanes(&graph), "{op}");
    }
}

#[test]
fn x64_pe_scratch_arguments_need_both_a_use_and_a_closed_bound() {
    use super::calls::{CalleeSource, Source};
    use super::structure_check::{self, TextCheck};
    use crate::ir::CallConvention;
    // The quick scan can see a self-zeroing edx as an input. Only the
    // complete use scan can rule out a value reaching the callee.
    struct Inputs(Option<u32>);
    impl CalleeSource for Inputs {
        fn argument_reads(&self, _: u64, _: CallConvention) -> Option<u32> {
            Some(0b11)
        }
        fn argument_reads_at_most(&self, _: u64, _: CallConvention) -> Option<u32> {
            self.0
        }
    }
    let run = |read: bool, mask, profile| {
        let body: &[Code<'_>] = &[
            ("ba00200000", "next", &[]),                       // mov edx, 0x2000
            (if read { "8b0a" } else { "89c1" }, "next", &[]), // mov ecx, [rdx] or mov ecx, eax
            ("e8f41f0000", "call", &[]),
            ("c3", "return", &[]),
        ];
        let graph = graph_of("pe", "x86_64", &[(0x1000, body)]);
        let out = pipeline::run_with(&graph, &Context::for_profile(profile), &Inputs(mask));
        let calls = &out.emitted.as_ref().unwrap().calls.calls;
        assert_eq!(calls.len(), 1, "{}", out.decompilation.text());
        assert_eq!(
            structure_check::check(&out.ir, &out, 0..8),
            TextCheck::Passed { compared: 8 }
        );
        (calls[0].args.len(), calls[0].arity)
    };
    assert_eq!(run(true, Some(1), profile::current()), (1, Source::Summary));
    // Retain the value where it may be used, there is no complete
    // answer, it was set purely for the call or the reader is older.
    for (read, mask) in [
        (true, Some(3)),
        (true, None),
        (false, Some(1)),
        (true, Some(2)),
    ] {
        assert_eq!(run(read, mask, profile::current()).0, 2);
    }
    assert_eq!(run(true, Some(1), profile::revision_2()).0, 2);
}
