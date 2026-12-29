//! Evidence on both sides of a PE x64 call. SSA must know the call sites
//! before merging clobbers. After the merge there may be no way to assign
//! each input to the right predecessor.

use super::calls::{
    ArgPlace, Callee, CalleeKind, CalleeSource, RecoveredArg, RecoveredCall, Source,
    argument_registers,
};
use super::confidence::Confidence;
use super::hir::{ArgLoc, CallSite, Declared, Function, Op, Target};
use super::pipeline::GraphSideInfo;
use super::xmm_results::Sites;
use crate::ir::{CallConvention, ControlTarget, Effect, FunctionIr};
use std::collections::BTreeMap;

const ABI: CallConvention = CallConvention::MicrosoftX64;
pub(super) const VOLATILE: [&str; 6] = ["rcx", "rdx", "r8", "r9", "r10", "r11"];

pub(super) fn reads(mask: u8, root: &str) -> bool {
    argument_registers(ABI)
        .iter()
        .enumerate()
        .any(|(i, &name)| name == root && mask & (1 << i) != 0)
}

// A quick scan alone can count a zeroing idiom. A may-read alone can
// include unresolved uses. Requiring agreement also excludes open targets
// and wrapper chains that hit a traversal bound.
fn prefix(callees: &dyn CalleeSource, target: u64, retries: &mut usize) -> Option<u8> {
    let callee = Callee::Address(target);
    if callees.prototype(&callee).is_some()
        || callees.fixed_prototype(&callee, Some(ABI)).is_some()
        || callees.msvc_x64_helper(target).is_some()
    {
        return None;
    }
    let Some(mask) = callees.closed_argument_reads(target, ABI) else {
        if *retries == 0 || callees.argument_reads(target, ABI) != Some(15) {
            return None;
        }
        *retries -= 1;
        let local = callees.pe_zeroed_prefix(target);
        return matches!(local, 1 | 3 | 7).then_some(local);
    };
    if !matches!(mask, 0 | 1 | 3 | 7 | 15)
        || callees.argument_reads_at_most(target, ABI)? != mask
        || callees.argument_reads(target, ABI)? != mask
    {
        return None;
    }
    Some(mask as u8)
}

pub(super) fn observe(
    ir: &FunctionIr,
    side: &mut GraphSideInfo,
    callees: &dyn CalleeSource,
    sites: &mut Sites,
) {
    if side.format != "pe" || side.architecture != "x86_64" {
        return;
    }
    let mut masks = BTreeMap::new();
    let mut retries = 8;
    let mut direct = Vec::new();
    for i in ir.blocks.iter().flat_map(|b| &b.instructions) {
        let [
            Effect::AbiCall {
                convention: ABI,
                target: ControlTarget::Direct { address },
                go_evidence: None,
                ..
            },
            rest @ ..,
        ] = i.effects.as_slice()
        else {
            continue;
        };
        if i.pe_import.is_some()
            || (!rest.is_empty() && crate::callee_effects::kept_call(&i.effects) != Some(ABI))
        {
            continue;
        }
        direct.push((i.address, *address));
        if sites.declared(i.address) != 0 || sites.shown(i.address) != 0 {
            continue;
        }
        if masks.len() >= super::callee_reads::MAX_BODIES && !masks.contains_key(address) {
            continue;
        }
        if let Some(mask) = *masks
            .entry(*address)
            .or_insert_with(|| prefix(callees, *address, &mut retries))
        {
            sites.pe_reads.insert(i.address, mask);
        }
    }
    // The graph filters out registers never named by the caller. One call
    // can still define an argument for the next without a move between them.
    // Ask for a missing definition only if another closed body consumes it.
    // This is a candidate set. SSA still has to prove the actual reaching
    // definition across intervening instructions and all paths.
    for (&target, mask) in &masks {
        if mask.is_none() {
            continue;
        }
        let mut wanted = masks
            .iter()
            .filter(|(other, _)| **other != target)
            .filter_map(|(_, m)| *m)
            .fold(0, |all, m| all | m);
        if wanted == 0 {
            continue;
        }
        let known = side.callee_outputs.iter().position(|(t, _)| *t == target);
        let regs = argument_registers(ABI);
        if let Some(index) = known {
            for (i, &root) in regs.iter().enumerate() {
                if side.callee_outputs[index].1.iter().any(|r| r == root) {
                    wanted &= !(1 << i);
                }
            }
        }
        if wanted == 0 {
            continue;
        }
        let proved = callees.pe_register_outputs(target) & wanted;
        if proved == 0 {
            continue;
        }
        let roots = regs
            .iter()
            .filter(|root| reads(proved, root))
            .map(|&r| r.to_owned());
        if let Some(index) = known {
            side.callee_outputs[index].1.extend(roots);
        } else {
            side.callee_outputs.push((target, roots.collect()));
        }
    }
    // Convert target addresses to the instruction addresses SSA needs.
    for (ip, target) in direct {
        if let Some((_, written)) = side.callee_outputs.iter().find(|(t, _)| *t == target) {
            let roots: Vec<_> = VOLATILE
                .into_iter()
                .filter(|root| written.iter().any(|r| r == root))
                .collect();
            if !roots.is_empty() {
                sites.left_behind.insert(ip, roots);
            }
        }
    }
}

/// Reconcile a pure integer argument list. Never displace a
/// floating-point or stack argument. An actual unknown SSA value remains
/// visible and partial. If a slot is unavailable, report the first gap.
pub(super) fn reconcile(
    f: &Function,
    site: &CallSite,
    args: &mut Vec<RecoveredArg>,
    unmet: &mut Option<&'static str>,
) -> bool {
    if site.convention != Some(ABI) || !matches!(site.target, Target::Direct { .. }) {
        return false;
    }
    let regs = argument_registers(ABI);
    let at = |root: &str| {
        site.args.iter().find(|a| {
            let ArgLoc::Register(var) = a.loc;
            a.declared == Declared::Body && !a.pointer && f.var_is(var, root)
        })
    };
    let Some(last) = regs.iter().rposition(|root| at(root).is_some()) else {
        return false;
    };
    let count = last + 1;
    if args.len() == count
        || args.len() > regs.len()
        || args.iter().zip(regs).any(|(a, root)| {
            a.float.is_some() || !matches!(a.place, ArgPlace::Register(v) if f.var_is(v, root))
        })
    {
        return false;
    }
    // A guessed pass-through from the same register at entry can be
    // omitted when the callee ignores it. Preserve deliberate setup.
    if args.len() > count {
        if args[count..].iter().any(|a| a.unknown ||
            !matches!((a.place, &f.value(a.value).op), (ArgPlace::Register(v), Op::LiveIn(r)) if v == *r)) {
            return false;
        }
        args.truncate(count);
        return true;
    }
    for &root in &regs[args.len()..count] {
        let Some(input) = at(root) else {
            unmet.get_or_insert(root);
            break;
        };
        let ArgLoc::Register(var) = input.loc;
        let value = f.value(input.value);
        args.push(RecoveredArg {
            place: ArgPlace::Register(var),
            value: input.value,
            confidence: if value.tainted || matches!(value.op, Op::Unknown { .. }) {
                Confidence::Low
            } else {
                Confidence::Medium
            },
            float: None,
            unknown: false,
        });
    }
    true
}

// A caller can set a register deliberately even if this compiled callee
// ignores it. Keep the expression but mark the proposed argument as a guess.
pub(super) fn mark_unused(f: &Function, call: &mut RecoveredCall, mask: u8) {
    let regs = argument_registers(ABI);
    if call.tail
        || call.convention != Some(ABI)
        || !matches!(call.kind, CalleeKind::Address | CalleeKind::Symbol)
        || !matches!(call.arity, Source::Heuristic | Source::Summary)
        || call.inferred.is_some()
        || call.signature_evidence.is_some()
        || call.args.len() > regs.len()
        || call.args.iter().zip(regs).any(|(a, root)| {
            a.float.is_some() || !matches!(a.place, ArgPlace::Register(v) if f.var_is(v, root))
        })
    {
        return;
    }
    for arg in call.args.iter_mut().skip(mask.count_ones() as usize) {
        arg.confidence = Confidence::Low;
        call.marked = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::pipeline::{self, Context};
    use crate::decompile::tail_paths_tests::{Code, graph_of};
    use crate::decompile::{DecompilationStatus, profile, structure_check};

    struct Reader(Option<u32>);
    impl CalleeSource for Reader {
        fn closed_argument_reads(&self, address: u64, _: CallConvention) -> Option<u32> {
            (address == 0x4000).then_some(3)
        }
        fn argument_reads(&self, address: u64, c: CallConvention) -> Option<u32> {
            self.closed_argument_reads(address, c)
        }
        fn argument_reads_at_most(&self, address: u64, _: CallConvention) -> Option<u32> {
            self.0.filter(|_| address == 0x4000)
        }
    }

    fn branches(last: &[Code<'_>]) -> crate::analysis::FunctionGraph {
        let mut graph = graph_of(
            "pe",
            "x86_64",
            &[
                (
                    0x1000,
                    &[("85c9", "next", &[]), ("7407", "branch", &[0x100b, 0x1004])],
                ),
                (
                    0x1004,
                    &[("e8f70f0000", "call", &[]), ("eb05", "jump", &[0x1010])],
                ),
                (0x100b, &[("e8f01f0000", "call", &[])]),
                (0x1010, last),
            ],
        );
        graph
            .warnings
            .push("callee writes: 0x2000 rdx; 0x3000 rdx".into());
        graph
    }

    #[test]
    fn call_result_joins_need_a_definition_on_both_paths() {
        let mut graph = branches(&[("03c2", "next", &[]), ("c3", "return", &[])]);
        let render = |graph: &crate::analysis::FunctionGraph, p| {
            pipeline::run(graph, &Context::for_profile(p))
        };
        let old = render(&graph, profile::revision_3());
        let new = render(&graph, profile::current());
        let code = new.decompilation.text();
        assert!(
            old.decompilation.text().contains("unknown_rdx"),
            "{}",
            old.decompilation.text()
        );
        assert_eq!(code.matches("__result_rdx()").count(), 2, "{code}");
        assert!(!code.contains("unknown_rdx"), "{code}");
        assert_eq!(
            structure_check::check(&new.ir, &new, 0..32),
            structure_check::TextCheck::Passed { compared: 32 },
            "{code}"
        );
        graph.warnings[0] = "callee writes: 0x2000 rdx; 0x3000 r8".into();
        let partial = render(&graph, profile::current());
        assert!(
            partial.decompilation.text().contains("unknown_rdx"),
            "{}",
            partial.decompilation.text()
        );
        assert_eq!(partial.decompilation.status, DecompilationStatus::Partial);
    }

    #[test]
    fn an_explicit_copy_to_rax_is_visible_even_when_its_source_is_not_proven() {
        let mut graph = branches(&[("4889d0", "next", &[]), ("c3", "return", &[])]);
        let old = pipeline::run(&graph, &Context::for_profile(profile::revision_3()));
        assert!(old.decompilation.text().contains("void sub_1000("));
        let new = pipeline::run(&graph, &Context::current());
        let code = new.decompilation.text();
        assert_eq!(code.matches("__result_rdx()").count(), 2, "{code}");
        assert!(!code.contains("unknown_rdx"), "{code}");
        graph.warnings.clear();
        let open = pipeline::run(&graph, &Context::current());
        let code = open.decompilation.text();
        assert!(code.contains("return unknown_rdx"), "{code}");
        assert_eq!(open.decompilation.status, DecompilationStatus::Partial);
    }

    #[test]
    fn implicit_forwarding_needs_a_definition_and_stops_at_an_intervening_write() {
        struct Chain(bool);
        impl CalleeSource for Chain {
            fn pe_register_outputs(&self, address: u64) -> u8 {
                if address == 0x2000 && self.0 { 2 } else { 0 }
            }
            fn closed_argument_reads(&self, address: u64, _: CallConvention) -> Option<u32> {
                match address {
                    0x2000 => Some(0),
                    0x4000 => Some(3),
                    _ => None,
                }
            }
            fn argument_reads(&self, address: u64, c: CallConvention) -> Option<u32> {
                self.closed_argument_reads(address, c)
            }
            fn argument_reads_at_most(&self, address: u64, c: CallConvention) -> Option<u32> {
                self.closed_argument_reads(address, c)
            }
        }
        let render = |write: bool, proved: bool| {
            let last = if write { "e8ec2f0000" } else { "e8f12f0000" };
            let mut code: Vec<Code<'_>> = vec![("e8fb0f0000", "call", &[])];
            if write {
                code.push(("ba1f000000", "next", &[]));
            }
            code.push(("b90d000000", "next", &[]));
            code.push((last, "call", &[]));
            code.push(("c3", "return", &[]));
            let graph = graph_of("pe", "x86_64", &[(0x1000, &code)]);
            pipeline::run_with(&graph, &Context::current(), &Chain(proved))
        };
        for (write, proved) in [(true, true), (false, true), (false, false)] {
            let output = render(write, proved);
            let text = output.decompilation.text();
            let row = &output.provenance.as_ref().unwrap().calls[1];
            let input = &row.inputs.as_ref().unwrap().positions[1];
            assert_eq!(input.callee_read, Some(true));
            assert_eq!(input.depends_on_unknown, !write && !proved, "{text}");
            if !write && proved {
                assert_eq!(input.producers.len(), 1, "{text}");
                assert_eq!(input.producers[0].call, 0x1000);
                assert_eq!(input.producers[0].target, Some(0x2000));
            } else {
                assert!(input.producers.is_empty(), "{text}");
            }
            if write {
                assert!(
                    matches!(&input.source, crate::decompile::provenance::InputSource::Constant { hex } if hex == "0x1f"),
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn joined_results_reach_a_proved_reader_in_place() {
        let mut graph = branches(&[
            ("b907000000", "next", &[]),
            ("e8e62f0000", "call", &[]),
            ("c3", "return", &[]),
        ]);
        let run = |g: &crate::analysis::FunctionGraph, mask| {
            pipeline::run_with(g, &Context::current(), &Reader(mask))
        };
        let out = run(&graph, Some(3));
        let code = out.decompilation.text();
        let arity = |o: &pipeline::Output| {
            o.provenance
                .as_ref()
                .unwrap()
                .calls
                .iter()
                .find(|c| c.target == Some(0x4000))
                .unwrap()
                .arguments
        };
        assert_eq!(arity(&out), 2, "{code}");
        assert_eq!(code.matches("__result_rdx()").count(), 2, "{code}");
        assert_eq!(
            structure_check::check(&out.ir, &out, 0..32),
            structure_check::TextCheck::Passed { compared: 32 },
            "{code}"
        );
        for other in [None, Some(1), Some(7)] {
            let unproved = run(&graph, other);
            assert!(
                !unproved.decompilation.text().contains("__result_rdx"),
                "{}",
                unproved.decompilation.text()
            );
        }
        graph.warnings.clear();
        let unknown = run(&graph, Some(3));
        assert_eq!(arity(&unknown), 2, "{}", unknown.decompilation.text());
        assert!(
            unknown.decompilation.text().contains("unknown_rdx"),
            "{}",
            unknown.decompilation.text()
        );
        assert_eq!(unknown.decompilation.status, DecompilationStatus::Partial);
    }
}
