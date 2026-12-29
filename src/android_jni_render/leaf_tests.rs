use super::*;
use crate::decompile::origin::{Basis, EMPTY_ORIGIN};
use crate::decompile::tokens::Token;
use Scalar::{Int, Long, Ref};
use TokenKind::{Global, Keyword, Literal, Operator, Param};

fn layout(abi: AbiId, inputs: &[Scalar], ret: Scalar) -> Option<Layout> {
    let args = [Ref, Ref]
        .into_iter()
        .chain(inputs.iter().copied())
        .enumerate()
        .map(|(i, scalar)| Argument {
            name: format!("a{i}"),
            ty: match scalar {
                Int => "jint",
                Long => "jlong",
                Ref => "jstring",
            },
            scalar,
        })
        .collect();
    Layout::new(abi, args, Some(ret))
}

fn line(text: &str, names: &[(&str, TokenKind)]) -> SourceLine {
    let text = format!("    return {text};");
    let mut start = 0;
    let tokens = std::iter::once(("return", Keyword))
        .chain(names.iter().copied())
        .map(|(name, kind)| {
            let pos = start + text[start..].find(name).unwrap();
            start = pos + name.len();
            Token {
                start: pos as u32,
                len: name.len() as u16,
                kind,
                basis: Basis::Derived,
                origin: EMPTY_ORIGIN,
                origin_truncated: false,
                entity: None,
                assumption: None,
            }
        })
        .collect();
    SourceLine {
        text,
        source: None,
        call_sites: Vec::new(),
        stack_accesses: Vec::new(),
        tokens,
    }
}

#[test]
fn wide_values_obey_register_alignment_and_the_return_address_slot() {
    let arm = layout(AbiId::Aapcs32, &[Long, Int], Int).unwrap();
    assert_eq!(
        arm.registers["arm_r2"],
        Word {
            argument: 2,
            high: false
        }
    );
    assert_eq!(
        arm.registers["arm_r3"],
        Word {
            argument: 2,
            high: true
        }
    );
    assert_eq!(arm.stack[&0].argument, 3);
    let aligned = layout(AbiId::Aapcs32, &[Ref, Long, Int], Int).unwrap();
    assert!(!aligned.registers.contains_key("arm_r3"));
    for (pos, word) in [(0, (3, false)), (4, (3, true)), (8, (4, false))] {
        assert_eq!(
            aligned.stack[&pos],
            Word {
                argument: word.0,
                high: word.1
            }
        );
    }
    let i386 = layout(AbiId::I386Cdecl, &[Ref, Long, Int], Int).unwrap();
    assert!(i386.registers.is_empty() && !i386.stack.contains_key(&0));
    assert_eq!(i386.stack[&16].argument, 3);
    assert!(i386.stack[&20].high);
    assert!(layout(AbiId::Aapcs32, &[Long], Long).is_none());
    assert!(layout(AbiId::I386Cdecl, &[Long], Long).is_none());
    assert!(layout(AbiId::Aapcs64, &[Long], Long).is_some());
}

#[test]
fn arbitrary_high_bits_of_an_int_cannot_be_observed() {
    let model = layout(AbiId::SysvAmd64, &[Int], Int).unwrap();
    let widths = BTreeMap::from([("rdx".to_owned(), 8)]);
    let render =
        |l: &SourceLine| native_expression(l, &model, &widths, Int, "jint", &BTreeSet::new());
    let add = line(
        "rdx + 5",
        &[("rdx", Param), ("+", Operator), ("5", Literal)],
    );
    assert_eq!(
        render(&add).as_deref(),
        Some("    return (jint)((uint64_t)(uint32_t)a2 + 5);")
    );
    for unproven in [
        line(
            "rdx >> 32",
            &[("rdx", Param), (">>", Operator), ("32", Literal)],
        ),
        line(
            "rdx != 0",
            &[("rdx", Param), ("!=", Operator), ("0", Literal)],
        ),
        line("rdx + other", &[("rdx", Param), ("+", Operator)]),
        line("rcx", &[("rcx", Param)]),
        line("rdx", &[("rdx", Global)]),
        line("foo(rdx)", &[("foo", TokenKind::Function), ("rdx", Param)]),
    ] {
        assert!(render(&unproven).is_none(), "{}", unproven.text);
    }
}

#[test]
fn a_stack_read_needs_both_a_proven_entry_offset_and_a_declaration() {
    let model = layout(AbiId::I386Cdecl, &[Long], Int).unwrap();
    let render = |offset: &str, observed: i32| {
        let text = format!("*(uint32_t*)(esp + {offset})");
        let body = line(
            &text,
            &[
                ("*(uint32_t*)", Operator),
                ("esp", Global),
                ("+", Operator),
                (offset, Literal),
            ],
        );
        native_expression(
            &body,
            &model,
            &BTreeMap::new(),
            Int,
            "jint",
            &BTreeSet::from([observed]),
        )
    };
    assert_eq!(
        render("0xc", 12).as_deref(),
        Some("    return (jint)((uint32_t)a2);")
    );
    assert_eq!(
        render("0x10", 16).as_deref(),
        Some("    return (jint)((uint32_t)((uint64_t)a2 >> 32));")
    );
    assert!(render("0xc", 16).is_none());
    assert!(render("0x14", 20).is_none());
    assert!(render("0", 0).is_none());
    assert!(render("0x8000000c", 12).is_none());
    assert!(render("0xc + 4", 16).is_none());
}

#[test]
fn references_preserve_identity_and_never_become_fabricated_handles() {
    let model = layout(AbiId::Aapcs64, &[Ref], Ref).unwrap();
    let render = |l: &SourceLine, name: &str, width| {
        let widths = BTreeMap::from([("x2".to_owned(), width)]);
        native_expression(l, &model, &widths, Ref, name, &BTreeSet::new())
    };
    let arg = line("x2", &[("x2", Param)]);
    assert!(render(&arg, "jstring", 8).is_some());
    assert!(render(&line("0", &[("0", Literal)]), "jobject", 8).is_some());
    assert!(render(&line("1", &[("1", Literal)]), "jobject", 8).is_none());
    assert!(render(&arg, "jstring", 4).is_none());
    assert!(render(&arg, "jclass", 8).is_none());
    assert!(
        render(
            &line("x2 + 1", &[("x2", Param), ("+", Operator), ("1", Literal)]),
            "jobject",
            8
        )
        .is_none()
    );
    for unknown in ["V", "D", "F", "Q", "B"] {
        assert!(Scalar::descriptor(unknown).is_none());
    }
}
