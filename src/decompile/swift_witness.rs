//! A named mutating Swift value witness on Intel Darwin returns no value.
//! See swift/include/swift/ABI/ValueWitness.def. A scratch address in RAX
//! can otherwise become a spurious load from the original image in C.
//! Only the HIR observation is removed. The graph, IR and SSA are unchanged.

use super::calls::{Callee, CalleeSource};
use super::hir::{Function, RetLoc, Terminator};
use super::library_types::TypedName;
use crate::demangle_swift::{Demangled, demangle_type};

pub(super) const PREFIX: &str = "swift_value_witness:";

fn split(raw: &str) -> Option<(&str, &'static str)> {
    let rest = raw.strip_prefix("_$s")?;
    let (ty, code) = rest.split_at_checked(rest.len().checked_sub(3)?)?;
    let kind = match code {
        "wxx" => "destroy",
        "wst" => "storeEnumTagSinglePayload",
        "wup" => "destructiveProjectEnumData",
        "wui" => "destructiveInjectEnumTag",
        _ => return None,
    };
    Some((ty, kind))
}

/// The table reader tests only the outer spelling. Recheck the full type
/// when this function is actually requested, including on log replay.
pub(super) fn candidate(raw: &str) -> bool {
    raw.len() <= super::callees::MAX_NAME_BYTES && split(raw).is_some()
}

#[derive(Debug, Clone)]
pub(super) struct Void {
    raw: String,
    kind: &'static str,
}

impl Void {
    pub(super) fn assumption(&self) -> String {
        format!(
            "the Swift ABI declares the {} value witness void",
            self.kind
        )
    }

    pub(super) fn report(&self) -> TypedName {
        TypedName {
            name: "return".to_owned(),
            kind: "return".to_owned(),
            ty: "void".to_owned(),
            c_type: "void".to_owned(),
            source: "symbol".to_owned(),
            via: vec![self.raw.clone()],
            role: self.assumption(),
        }
    }
}

/// The caller limits this to the new Intel Mach-O output and complete
/// graphs. A label, a suffix alone or a hand-written C name cannot qualify.
pub(super) fn forget_scratch(
    function: &mut Function,
    names: &dyn CalleeSource,
) -> Option<Box<Void>> {
    let evidence = names.name_evidence(function.entry)?;
    let raw = evidence.strip_prefix(PREFIX)?;
    if !candidate(raw) || raw.bytes().any(|byte| byte.is_ascii_control()) {
        return None;
    }
    let (ty, kind) = split(raw)?;
    let Demangled::Full(name) = demangle_type(ty.as_bytes(), 0, None) else {
        return None;
    };
    let display = super::callees::c_identifier(&format!("{kind} value witness for {name}"));
    if names.defined_name(function.entry)? != display
        || names.prototype(&Callee::Address(function.entry)).is_some()
        || function.float_tail.is_some()
        || function
            .insns
            .iter()
            .any(|insn| insn.status != crate::ir::LiftStatus::Exact)
    {
        return None;
    }
    let mut returns = false;
    for block in &function.blocks {
        match &block.term {
            Terminator::Return { values, .. } => {
                if values
                    .iter()
                    .any(|(loc, _)| matches!(loc, RetLoc::Second(_)))
                    || matches!(
                        super::emit::returned_at(function, values),
                        Some((RetLoc::Vector(_), _))
                    )
                {
                    return None;
                }
                returns = true;
            }
            Terminator::TailCall { .. } | Terminator::Unrecovered { .. } => return None,
            // A recovered graph table still has an IndirectJump here.
            // The emitter forms the switch only after return inference.
            Terminator::IndirectJump { targets, .. } if targets.is_empty() => return None,
            _ => {}
        }
    }
    if !returns {
        return None;
    }
    for block in &mut function.blocks {
        if let Terminator::Return { values, .. } = &mut block.term {
            values.retain(|(loc, _)| !matches!(loc, RetLoc::Integer(_)));
        }
    }
    function.recount();
    Some(Box::new(Void {
        raw: raw.to_owned(),
        kind,
    }))
}
