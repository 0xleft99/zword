//! An extra register that a caller observes on PE x64. This is a
//! machine-level fact. It does not change Microsoft x64 aggregate passing,
//! the first result's type, or the interpretation of any unrelated call.
use super::*;

/// The call convention gives no value to a volatile register. Require a
/// whole definition on every path after the last call. Treat partial writes
/// and unknown effects as barriers, including on just one arm of a join.
fn definition(i: &crate::ir::InstructionIr, schema: u32, root: &str) -> Option<bool> {
    let mut result = None;
    for effect in &i.effects {
        match effect {
            Effect::Call { .. }
            | Effect::AbiCall { .. }
            | Effect::Opaque { .. }
            | Effect::BoundedOpaque { .. } => return Some(false),
            Effect::Write {
                destination: Location::Register { slice },
                zero_extend_upper,
                ..
            } if slice.root.as_str() == root => {
                if result.is_some() {
                    return Some(false);
                }
                result = Some(
                    slice.low_bit == 0
                        && (slice.bits == 64 || slice.bits == 32 && *zero_extend_upper),
                );
            }
            Effect::X86Float {
                op,
                register,
                integer_bits,
                ..
            } if op.to_integer() && register.root.as_str() == root => {
                if result.is_some() {
                    return Some(false);
                }
                result = Some(register.low_bit == 0 && matches!(integer_bits, Some(32 | 64)));
            }
            _ if writes_root(effect, schema, root) => return Some(false),
            _ => {}
        }
    }
    result
}

pub(in crate::decompile) fn plan(ir: &FunctionIr, callees: &dyn CalleeSource) -> Option<Plan> {
    if ir.opaque_count != 0
        || ir.blocks.len() > 512
        || ir
            .blocks
            .iter()
            .map(|b| b.instructions.len())
            .sum::<usize>()
            > 2048
    {
        return None;
    }
    let mut returns = BTreeSet::new();
    let mut names = false;
    for b in &ir.blocks {
        if let Some(last) = b.instructions.last().filter(|i| is_return(i)) {
            returns.insert(last.address);
        }
        names |= b.instructions.iter().flat_map(|i|&i.effects).any(|e|
            matches!(e,Effect::Write{destination:Location::Register{slice},..} if slice.root.as_str()=="rdx")
            ||matches!(e,Effect::X86Float{op,register,..} if op.to_integer() && register.root.as_str()=="rdx"));
    }
    if !names || returns.is_empty() {
        return None;
    }
    let answer = callees.second_result(ir.entry, SecondResultView::default())?;
    let SecondResult::Read { call } = *answer else {
        return None;
    };
    if call == 0
        || call.checked_add(5).is_none()
        || callees
            .fixed_prototype(
                &Callee::Address(ir.entry),
                Some(CallConvention::MicrosoftX64),
            )
            .is_some()
        || !["rdx", "rax"]
            .iter()
            .all(|root| before_every_return(ir, |i| definition(i, ir.schema_version, root)))
    {
        return None;
    }
    Some(Plan {
        // This field identifies the physical register order only. The PE
        // plan is settled separately from the SysV pair convention.
        convention: PairConvention::SysVAmd64,
        written: returns.clone(),
        returns,
        evidence: Evidence::PeRead { call },
        received: None,
    })
}

fn verified(f: &Function, final_values: bool) -> bool {
    let mut any = false;
    for block in &f.blocks {
        let values = match &block.term {
            Terminator::Return { values, .. } => values,
            Terminator::Jump(_)
            | Terminator::Branch { .. }
            | Terminator::Switch { .. }
            | Terminator::NoReturn => continue,
            _ => return false,
        };
        any = true;
        for (name, second) in [("rax", false), ("rdx", true)] {
            let Some((var, id)) = values.iter().find_map(|&(loc, id)| match loc {
                RetLoc::Integer(v) if !second => Some((v, id)),
                RetLoc::Second(v) if second => Some((v, id)),
                _ => None,
            }) else {
                return false;
            };
            if !f.var_is(var, name)
                || f.value(id).bits != 64
                || final_values && f.value(id).tainted
                || !crate::decompile::summary::returned_value(f, var, id)
                || unknown_on_a_path(f, id)
            {
                return false;
            }
        }
    }
    any
}

/// Before simplification unknown call results can still be resolved
/// by the call and type passes. Keep the operands live until the final
/// check, then decline any still tainted return on either side.
pub(super) fn settle(f: &mut Function, call: u64, final_values: bool) {
    if verified(f, final_values) {
        f.observed_rdx = Some(call);
    } else {
        f.observed_rdx = None;
        for b in &mut f.blocks {
            if let Terminator::Return { values, .. } = &mut b.term {
                values.retain(|(loc, _)| !matches!(loc, RetLoc::Second(_)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::test_x64_graph;
    use crate::decompile::{
        pipeline::{self, Context},
        profile,
        structure_check::{self, TextCheck},
    };
    use std::sync::Arc;

    struct Observer;
    impl CalleeSource for Observer {
        fn second_result(
            &self,
            address: u64,
            _view: SecondResultView,
        ) -> Option<Arc<SecondResult>> {
            (address == 0x1000).then(|| Arc::new(SecondResult::Read { call: 0x2100 }))
        }
    }
    #[test]
    fn pe_observed_registers_are_distinct_from_an_aggregate() {
        for code in [
            &[0x48, 0x8b, 0x01, 0x48, 0x8b, 0x51, 8, 0xc3][..], // adjacent words in memory
            &[0x31, 0xc0, 0x89, 0xca, 0xc3],                    // the full zero-extended EDX
            &[
                0x85, 0xc9, 0x75, 4, 0x31, 0xd2, 0xeb, 2, 0x89, 0xca, 0x8b, 0xc1, 0xc3,
            ],
        ] {
            let mut graph = test_x64_graph(code, 0x1000, 0x1000);
            graph.format = "pe".into();
            let before = pipeline::run_with(
                &graph,
                &Context::for_profile(profile::revision_2()),
                &Observer,
            );
            assert!(!before.decompilation.text().contains("__with_rdx"));
            let plain = pipeline::run(&graph, &Context::current());
            assert!(!plain.decompilation.text().contains("__with_rdx"));
            let p = pipeline::run_with(&graph, &Context::current(), &Observer);
            let t = p.decompilation.text();
            assert!(
                t.contains("__with_rdx(")
                    && t.contains("rdx read after call at 0x2100")
                    && !t.contains("zw_pair("),
                "{t}"
            );
            assert_eq!(p.ssa.hir().unwrap().observed_rdx, Some(0x2100), "{t}");
            let report = p.decompilation.library_types.as_ref().unwrap();
            assert_eq!(report.register_outputs.len(), 1);
            let value = &report.register_outputs[0];
            assert_eq!(value.register, "rdx");
            assert_eq!(value.bits, 64);
            assert_eq!(value.read_after_call, Some(0x2100));
            let mut json = serde_json::to_value(report).unwrap();
            type Types = crate::decompile::library_types::LibraryTypes;
            assert_eq!(
                serde_json::from_value::<Types>(json.clone()).unwrap(),
                *report
            );
            json.as_object_mut().unwrap().remove("register_outputs");
            let old = serde_json::from_value::<Types>(json.clone()).unwrap();
            assert!(old.register_outputs.is_empty());
            assert_eq!(serde_json::to_value(old).unwrap(), json);
            assert_eq!(
                structure_check::check(&p.ir, &p, 0..64),
                TextCheck::Passed { compared: 64 },
                "{t}"
            );
        }
    }

    #[test]
    fn pe_observed_registers_reject_incomplete_definitions() {
        for code in [
            &[0x89, 0xc8, 0xb2, 1, 0xc3][..],                     // DL only
            &[0x89, 0xc8, 0x85, 0xc9, 0x74, 2, 0x31, 0xd2, 0xc3], // one path leaves RDX alone
            &[0x31, 0xd2, 0xe8, 0x11, 0, 0, 0, 0x89, 0xc8, 0xc3], // intervening call
            &[0x31, 0xd2, 0xc3],                                  // RAX unobserved
            &[0x89, 0xc8, 0x48, 0x89, 0xd2, 0xc3],                // self move
        ] {
            let mut graph = test_x64_graph(code, 0x1000, 0x1000);
            graph.format = "pe".into();
            let p = pipeline::run_with(&graph, &Context::current(), &Observer);
            let t = p.decompilation.text();
            assert!(!t.contains("__with_rdx(") && !t.contains("zw_pair("), "{t}");
            assert!(
                p.decompilation
                    .library_types
                    .as_ref()
                    .is_none_or(|r| r.register_outputs.is_empty())
            );
        }
    }
}
