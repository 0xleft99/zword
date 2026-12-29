//! A small, closed subset of Microsoft x64 decorated import signatures.
//! Require the original symbol, never the display name. Avoid aggregate
//! returns (hidden pointers), templates, variadics and back-references.
use super::{
    ArgLoc, ArgPlace, CallSite, Class, Confidence, FloatLane, Function, Op, PeImportTarget,
    RecoveredArg,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Input {
    Integer,
    Boolean,
    Scalar(FloatLane),
}

fn parameters(symbol: &str) -> Option<Vec<Input>> {
    use Input::*;
    if symbol.len() > 256 {
        return None;
    }
    let (qualified, signature) = symbol.strip_prefix('?')?.split_once("@@")?;
    if qualified.split('@').any(|s| {
        s.is_empty()
            || !s.as_bytes()[0].is_ascii_alphabetic() && !s.starts_with('_')
            || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }) {
        return None;
    }
    let mut inputs = Vec::new();
    let ty = if let Some(ty) = signature
        .strip_prefix("QEAA")
        .or_else(|| signature.strip_prefix("QEBA"))
        .or_else(|| signature.strip_prefix("UEAA"))
        .or_else(|| signature.strip_prefix("UEBA"))
    {
        if !qualified.contains('@') {
            return None;
        }
        inputs.push(Integer); // this
        ty
    } else {
        signature
            .strip_prefix("YA")
            .or_else(|| signature.strip_prefix("SA"))?
    };
    fn scalar(s: &str) -> Option<(Input, &str)> {
        if let Some(rest) = s.strip_prefix("_N") {
            return Some((Boolean, rest));
        }
        Some((
            match *s.as_bytes().first()? {
                b'M' => Scalar(FloatLane::Float),
                b'N' => Scalar(FloatLane::Double),
                b'D'..=b'K' | b'C' => Integer,
                _ => return None,
            },
            &s[1..],
        ))
    }
    let mut args = ty.strip_suffix("@Z")?;
    args = match args.strip_prefix('X') {
        Some(rest) => rest,
        None => scalar(args)?.1,
    };
    if args.is_empty() {
        return None;
    }
    while !args.is_empty() {
        if inputs.len() == 4 {
            return None;
        }
        let (input, rest) = scalar(args)?;
        inputs.push(input);
        args = rest;
    }
    Some(inputs)
}

// Request the register before SSA discards a previous call's result.
// Use only definition sites the floating-point liveness pass also found.
pub(in crate::decompile) fn observe(
    ir: &crate::ir::FunctionIr,
    sites: &mut crate::decompile::xmm_results::Sites,
    callees: &dyn super::CalleeSource,
) {
    let mut remaining = 64;
    for i in ir.blocks.iter().flat_map(|b| &b.instructions) {
        let Some(import) = &i.pe_import else {
            if remaining != 0
                && sites.shown(i.address) & 14 != 0
                && sites.declared(i.address) == 0
                && let Some(target) = i.effects.iter().find_map(|effect| match effect {
                    crate::ir::Effect::AbiCall {
                        target: crate::ir::ControlTarget::Direct { address },
                        convention: crate::ir::CallConvention::MicrosoftX64,
                        ..
                    } => Some(*address),
                    crate::ir::Effect::Branch {
                        target: crate::ir::ControlTarget::Direct { address },
                        condition: None,
                        ..
                    } => Some(*address),
                    _ => None,
                })
                && !ir.blocks.iter().any(|b| b.start == target)
            {
                remaining -= 1;
                let mask = callees.pe_saved_vectors(target) & sites.shown(i.address) & 14;
                if mask != 0 {
                    sites.pe_saved_vectors.insert(i.address, mask);
                    sites.declared.insert(i.address, mask.into());
                }
            }
            continue;
        };
        if sites.declared(i.address) != 0 || import.target.ordinal.is_some() {
            continue;
        }
        let Some(inputs) = import
            .target
            .name
            .as_ref()
            .and_then(|s| parameters(&s.text))
        else {
            continue;
        };
        let mut mask = 0;
        for (n, p) in inputs.iter().enumerate() {
            if matches!(p, Input::Scalar(_)) {
                mask |= 1u16 << n;
            }
        }
        mask &= u16::from(sites.shown(i.address));
        if mask != 0 {
            sites.declared.insert(i.address, mask);
        }
    }
}

/// Preserve the existing inference about arity. Only change a position
/// when its ABI location and the actual reaching definition agree.
pub(super) fn refine(
    f: &Function,
    site: &CallSite,
    import: &PeImportTarget,
    args: &mut Vec<RecoveredArg>,
) -> u8 {
    let Some(inputs) = import.name.as_ref().and_then(|name| parameters(&name.text)) else {
        return 0;
    };
    if import.ordinal.is_some() || args.len() > inputs.len() {
        return 0;
    }
    let mut shown = 0;
    for (i, input) in inputs.into_iter().enumerate() {
        let int = ["rcx", "rdx", "r8", "r9"][i];
        let vector = ["xmm0", "xmm1", "xmm2", "xmm3"][i];
        let existing = args.get(i);
        if let Some(arg) = existing {
            let ArgPlace::Register(var) = arg.place else {
                break;
            };
            if f.var_name_ref(var) != (if arg.float.is_some() { vector } else { int }) {
                break;
            }
        }
        match input {
            Input::Boolean => {
                let Some(arg) = args.get_mut(i) else { break };
                if arg.float.is_some() || arg.unknown {
                    break;
                }
                if let Op::Insert { lo: 0, v, .. } = f.value(arg.value).op
                    && f.value(v).bits == 8
                    && f.value(v).class == Class::Int
                {
                    arg.value = v;
                }
            }
            Input::Scalar(lane) => {
                let Some(arg) = site.args.iter().find(|a| {
                    let ArgLoc::Register(var) = a.loc;
                    f.var_name_ref(var) == vector && !a.pointer
                }) else {
                    break;
                };
                let value = f.value(arg.value);
                if value.bits != 128 || value.class != Class::Int || value.tainted || !arg.written {
                    break;
                }
                let ArgLoc::Register(var) = arg.loc;
                let recovered = RecoveredArg {
                    place: ArgPlace::Register(var),
                    value: arg.value,
                    confidence: Confidence::Medium,
                    float: Some(lane),
                    unknown: false,
                };
                if i == args.len() {
                    args.push(recovered);
                } else {
                    args[i] = recovered;
                }
                shown |= 1 << i;
            }
            Input::Integer => {
                if existing.is_none_or(|a| a.float.is_some() || a.unknown) {
                    break;
                }
            }
        }
    }
    shown
}

#[test]
fn only_complete_scalar_signatures_determine_registers() {
    use Input::*;
    assert_eq!(
        parameters("?toggle@Box@@QEAAX_N@Z"),
        Some(vec![Integer, Boolean])
    );
    assert_eq!(
        parameters("?scale@Box@@UEBAXMN@Z"),
        Some(vec![
            Integer,
            Scalar(FloatLane::Float),
            Scalar(FloatLane::Double)
        ])
    );
    assert_eq!(
        parameters("?finite@@YA_NN@Z"),
        Some(vec![Scalar(FloatLane::Double)])
    );
    for bad in [
        "toggle",
        "?toggle@Box@@QEAAX_NZZ",
        "?toggle@Box@@QEAAX_N@Zxyz",
        "?f@@YA?AVC@@N@Z",
        "?f@Box@@QEAAX_NPAX@Z",
        "?f@@YAXNNNNN@Z",
        "?f@@YAX_N0@Z",
        "?f@@YAXé@Z",
    ] {
        assert_eq!(parameters(bad), None);
    }
}

/// Preserve the contiguous integer prefix. A direct callee saving an
/// XMM register does not justify displacing an existing integer argument.
pub(super) fn append_saved(
    f: &Function,
    site: &CallSite,
    call: &mut super::RecoveredCall,
    mask: u8,
) {
    if !matches!(
        call.kind,
        super::CalleeKind::Address | super::CalleeKind::Symbol
    ) || call.convention != Some(crate::ir::CallConvention::MicrosoftX64)
        || call.arity != super::Source::Heuristic
        || call.args.is_empty()
        || call.args.len() >= 4 || call.args.iter().enumerate().any(|(n, a)| {
        a.unknown
            || a.float.is_some()
            || !matches!(a.place,ArgPlace::Register(r) if f.var_is(r,["rcx","rdx","r8","r9"][n]))
    }) {
        return;
    }
    for n in call.args.len()..4 {
        if mask & (1 << n) == 0 {
            break;
        }
        let Some(arg) = site.args.iter().find(|a| {
            let ArgLoc::Register(var) = a.loc;
            f.var_is(var, ["xmm0", "xmm1", "xmm2", "xmm3"][n]) && !a.pointer && a.written
        }) else {
            break;
        };
        let value = f.value(arg.value);
        if value.bits != 128 || value.class != Class::Int || value.tainted {
            break;
        }
        let ArgLoc::Register(var) = arg.loc;
        call.args.push(RecoveredArg {
            place: ArgPlace::Register(var),
            value: arg.value,
            confidence: Confidence::Medium,
            float: Some(FloatLane::Register),
            unknown: false,
        });
        call.float_withheld &= !(1 << n);
    }
}
