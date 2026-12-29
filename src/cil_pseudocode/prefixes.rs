//! Prefix-aware effects for profile v7. Keep the operand tokens in a
//! symbolic call even when a generic instantiation is not available.
use super::*;

pub(super) fn classify_extended(
    op: &ClrInstruction,
    active: Prefixes,
    signature: Option<&CilStackSignature>,
    input: Option<&PseudocodeInput<'_>>,
) -> Effect {
    if active.unsupported {
        return Effect::Opaque("prefix sequence semantics unavailable");
    }
    match op.opcode {
        0xfe12 | 0xfe13 | 0xfe1e => return Effect::MemoryPrefix,
        0xfe16 => {
            let Some(ty) = op.operand_value.and_then(|v| u32::try_from(v).ok()) else {
                return Effect::Invalid("missing constrained. type token");
            };
            return if input.is_some_and(|i| i.valid_type(ty)) {
                Effect::Constrained(ty)
            } else {
                Effect::Opaque("type token unavailable")
            };
        }
        0xfe17 | 0xfe18 => {
            return Effect::Intrinsic {
                token: None,
                pops: 3,
                pushes: 0,
            };
        }
        _ => {}
    }
    if let Some(ty) = active.constrained {
        let Some(input) = input.filter(|i| i.valid_type(ty)) else {
            return Effect::Opaque("constrained. type token unavailable");
        };
        if matches!(op.opcode, 0x28 | 0xfe06) {
            let Some(token) = op.operand_value.and_then(|v| u32::try_from(v).ok()) else {
                return Effect::Invalid("missing constrained. method token");
            };
            let target = if token >> 24 == 43 {
                input.instantiated_call_signature(token)
            } else {
                input.call_signature(token)
            };
            let Some(target) = target else {
                return Effect::Opaque("constrained. method signature unavailable");
            };
            if target.has_this || target.constructor {
                return Effect::Invalid("constrained. call or ldftn requires a static method");
            }
            match input.static_interface_target(token) {
                Some(true) => {}
                Some(false) => {
                    return Effect::Invalid(
                        "constrained. target is not a static virtual interface method",
                    );
                }
                None => return Effect::Opaque("constrained. method owner unavailable"),
            }
            if op.opcode == 0xfe06 {
                return Effect::Intrinsic {
                    token: Some(token),
                    pops: 0,
                    pushes: 1,
                };
            }
            return classify_call(op.opcode, token, target);
        }
    }
    classify(op, signature, input, true, true)
}

/// Keep the qualifiers at the use site as well as the prefix's own row.
/// A page can begin at the qualified operation, with no previous row.
pub(super) fn render_prefixed(
    node: &Node,
    token: Option<u32>,
    first: usize,
    before: usize,
    pushes: usize,
    names: Option<&PseudocodeInput<'_>>,
) -> Option<String> {
    let op = &node.instruction;
    let active = node.prefixes;
    let dispatch = active
        .constrained
        .filter(|_| matches!(op.opcode, 0x28 | 0xfe06));
    if !active.memory() && dispatch.is_none() {
        return None;
    }
    let mut text = if pushes == 0 {
        String::new()
    } else {
        format!("s{first} = ")
    };
    text.push_str("cil.");
    if active.volatile {
        text.push_str("volatile.");
    }
    if active.alignment != 0 {
        text.push_str("unaligned.");
    }
    if active.readonly {
        text.push_str("readonly.");
    }
    if dispatch.is_some() {
        text.push_str("constrained.");
    }
    let _ = write!(text, "{}(", op.mnemonic);
    let mut separator = "";
    if let Some(ty) = dispatch {
        let target = token?;
        let receiver = names
            .and_then(|i| i.resolve_type_name(ty))
            .unwrap_or_else(|| format!("{ty:#010x}"));
        let method = names
            .and_then(|i| i.resolve_method_name(target))
            .unwrap_or_else(|| format!("{target:#010x}"));
        let _ = write!(text, "{receiver}, {method}");
        separator = ", ";
    } else {
        if active.alignment != 0 {
            let _ = write!(text, "{}", active.alignment);
            separator = ", ";
        }
        if let Some(token) = token {
            let field = || {
                let (owner, name) = names?.resolve_field_name(token)?;
                Some(match owner {
                    Some(owner) => format!("{owner}.{name}"),
                    None => name.to_string(),
                })
            };
            let name = match op.opcode {
                0x7b..=0x80 => field(),
                _ => names.and_then(|i| i.resolve_type_name(token)),
            }
            .unwrap_or_else(|| format!("{token:#010x}"));
            let _ = write!(text, "{separator}{name}");
            separator = ", ";
        }
    }
    if first < before {
        text.push_str(separator);
        push_slot_args(&mut text, first, before);
    }
    text.push(')');
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::super::exception_tests::{analyze, body};

    #[test]
    fn qualifiers_apply_to_one_access_and_preserve_the_stack() {
        for alignment in [1, 2, 4] {
            for swapped in [false, true] {
                let mut code = vec![0x1a, 0xfe, 0x0f, 0x25, 0x17];
                let prefix = if swapped {
                    [0xfe, 0x12, alignment, 0xfe, 0x13]
                } else {
                    [0xfe, 0x13, 0xfe, 0x12, alignment]
                };
                code.extend(prefix);
                code.push(0x54);
                code.extend(prefix);
                code.extend([0x4a, 0x26, 0x1a, 0xfe, 0x0f, 0x4a, 0x26, 0x2a]);
                let analysis = analyze(&code, &body(&code, Vec::new()), true);
                assert_eq!(analysis.status, "complete", "{:?}", analysis.diagnostics);
                let row = |index: usize| &analysis.lines[index];
                assert_eq!(row(4).stack_before, Some(3));
                assert_eq!(row(5).stack_after, Some(3));
                assert!(row(6).text.ends_with(&format!(
                    "cil.volatile.unaligned.stind.i4({alignment}, s1, s2)"
                )));
                assert_eq!(row(6).stack_after, Some(1));
                assert!(row(9).text.ends_with(&format!(
                    "s0 = cil.volatile.unaligned.ldind.i4({alignment}, s0)"
                )));
                assert_eq!(row(9).stack_after, Some(1));
                assert!(row(13).text.ends_with("s0 = cil.ldind.i4(s0)"));
            }
        }
    }

    #[test]
    fn block_operations_consume_destination_source_or_value_and_count() {
        for (op, name) in [(0x17, "cpblk"), (0x18, "initblk")] {
            let code = [0x14, 0x16, 0x16, 0xfe, 0x13, 0xfe, op, 0x2a];
            let result = analyze(&code, &body(&code, Vec::new()), true);
            assert_eq!(result.status, "complete");
            let row = &result.lines[4];
            assert_eq!((row.stack_before, row.stack_after), (Some(3), Some(0)));
            assert!(
                row.text
                    .ends_with(&format!("cil.volatile.{name}(s0, s1, s2)"))
            );
            let short = [0x14, 0x16, 0xfe, op, 0x2a];
            assert_eq!(
                analyze(&short, &body(&short, Vec::new()), true).status,
                "failed"
            );
        }
    }

    #[test]
    fn invalid_prefix_consumers_are_not_silently_dropped() {
        for code in [
            &[0xfe, 0x12, 3, 0x4a, 0x2a][..],
            &[0xfe, 0x12, 1, 0x7e, 1, 0, 0, 4, 0x2a],
            &[0xfe, 0x13, 0x00, 0x2a],
            &[0xfe, 0x13, 0x4a, 0x2a],
            &[0xfe, 0x1e, 0x00, 0x2a],
            &[0xfe, 0x16, 1, 0, 0, 6, 0x00, 0x2a],
            &[0xfe, 0x16, 1, 0, 0, 1, 0x00, 0x2a],
            &[0xfe, 0x13],
        ] {
            let result = analyze(code, &body(code, Vec::new()), true);
            assert_eq!(
                result.status, "failed",
                "{code:02x?} {:?}",
                result.diagnostics
            );
            assert!(!result.diagnostics.is_empty());
        }
    }

    #[test]
    fn unverified_and_unmodeled_prefixes_stay_partial() {
        for code in [
            &[0xfe, 0x1e, 0x28, 1, 0, 0, 6, 0x2a][..],
            &[0xfe, 0x16, 1, 0, 0, 1, 0x28, 1, 0, 0, 6, 0x2a],
            &[0xfe, 0x14, 0x28, 1, 0, 0, 6, 0x2a],
            &[0xfe, 0x13, 0xfe, 0x13, 0x4a, 0x2a],
        ] {
            let result = analyze(code, &body(code, Vec::new()), true);
            assert_eq!(result.status, "partial", "{code:02x?}");
            assert!(result.lines.iter().any(|r| r.text.contains("opaque")));
        }
    }
}
