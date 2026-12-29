use super::*;
use crate::jvm::{pseudocode_input, tests::class_with_method};

fn call(major: u16, tag: u8, name: &[u8], descriptor: &[u8], opcode: u8) -> Vec<u8> {
    let mut body = Vec::new();
    if opcode != 0xb8 {
        body.push(0x2a);
    }
    body.extend([opcode, 0, 9]);
    if opcode == 0xb9 {
        body.extend([1, 0]);
    }
    if descriptor == b"()I" {
        body.push(0x57);
    }
    body.push(0xb1);
    let mut bytes = class_with_method(b"(LC;)V", &body, &[0; 4]);
    let mut extra = Vec::new();
    for string in [name, descriptor] {
        extra.push(1);
        extra.extend((string.len() as u16).to_be_bytes());
        extra.extend(string);
    }
    extra.extend([12, 0, 6, 0, 7, tag, 0, 2, 0, 8]);
    let end = crate::jvm::inspect_jvm(&bytes, 0, 1)
        .unwrap()
        .constant_pool_end;
    bytes.splice(end..end, extra);
    bytes[6..8].copy_from_slice(&major.to_be_bytes());
    bytes[8..10].copy_from_slice(&10u16.to_be_bytes());
    bytes
}

fn render_call(bytes: &[u8], profile: PseudocodeProfile) -> JvmPseudocode {
    let input = pseudocode_input(bytes, 0, 16, profile).unwrap();
    render(bytes, &input, profile)
}

fn rejected(bytes: &[u8], reason: &str) {
    let old = render_call(bytes, PseudocodeProfile::V4);
    assert_eq!(old.status, "complete", "{:?}", old.diagnostics);
    let new = render_call(bytes, PseudocodeProfile::CURRENT);
    assert_eq!(new.status, "failed", "{:?}", new.diagnostics);
    assert!(
        new.diagnostics.iter().any(|s| s.contains(reason)),
        "{:?}",
        new.diagnostics
    );
    assert_eq!(new.lines.len(), old.lines.len());
    for (before, after) in old.lines.iter().zip(new.lines) {
        assert_eq!(before.file_offset, after.file_offset);
        assert_eq!(before.bytes_hex, after.bytes_hex);
    }
}

#[test]
fn invocations_check_interface_constant_kind_against_the_declaring_class_version() {
    for opcode in [0xb7, 0xb8] {
        rejected(&call(51, 11, b"value", b"()I", opcode), "version 52");
        for (major, tag) in [(51, 10), (52, 10), (52, 11), (61, 11)] {
            let bytes = call(major, tag, b"value", b"()I", opcode);
            let valid = render_call(&bytes, PseudocodeProfile::CURRENT);
            assert_eq!(valid.status, "complete", "{:?}", valid.diagnostics);
        }
    }
    let bytes = call(50, 11, b"value", b"()I", 0xb9);
    assert_eq!(
        render_call(&bytes, PseudocodeProfile::CURRENT).status,
        "complete"
    );
}

#[test]
fn invocations_check_special_names_and_full_method_name_beyond_the_preview() {
    for (tag, opcode, desc) in [
        (10, 0xb6, b"()V"),
        (10, 0xb8, b"()V"),
        (11, 0xb9, b"()V"),
        (11, 0xb7, b"()V"),
        (10, 0xb7, b"()I"),
    ] {
        rejected(&call(52, tag, b"<init>", desc, opcode), "constructor");
    }
    for name in [
        b"<clinit>".as_slice(),
        b"bad<name",
        b"a/b",
        b"a.b",
        b"a;b",
        b"a[b",
        b"",
    ] {
        rejected(&call(52, 10, name, b"()V", 0xb8), "method name");
    }
    let mut long = vec![b'x'; 300];
    let good = call(52, 10, &long, b"()V", 0xb8);
    assert_eq!(
        render_call(&good, PseudocodeProfile::CURRENT).status,
        "complete"
    );
    for ch in [b'>', 0xff] {
        long[299] = ch;
        rejected(&call(52, 10, &long, b"()V", 0xb8), "method name");
    }
}

fn definition(major: u16, name: &[u8], descriptor: &[u8], flags: u16, interface: bool) -> Vec<u8> {
    let mut bytes = class_with_method(descriptor, &[0xb1], &[0; 4]);
    let class = crate::jvm::inspect_jvm(&bytes, 0, 1).unwrap();
    let method = &class.methods[0];
    let start = method.name.file_offset;
    bytes[6..8].copy_from_slice(&major.to_be_bytes());
    if interface {
        bytes[class.constant_pool_end..class.constant_pool_end + 2]
            .copy_from_slice(&0x0601u16.to_be_bytes());
    }
    bytes[method.file_offset..method.file_offset + 2].copy_from_slice(&flags.to_be_bytes());
    bytes[start - 2..start].copy_from_slice(&(name.len() as u16).to_be_bytes());
    bytes.splice(start..start + method.name.byte_length, name.iter().copied());
    bytes
}

#[test]
fn declarations_reject_illegal_names_flags_and_receiver_slot_overflow() {
    rejected(
        &definition(52, b"bad/name", b"()V", 9, false),
        "method name",
    );
    for (flags, interface) in [(9, false), (0x11, false), (1, true)] {
        rejected(
            &definition(52, b"<init>", b"()V", flags, interface),
            "constructor",
        );
    }
    rejected(
        &definition(52, b"<clinit>", b"()V", 1, false),
        "initializer",
    );
    rejected(
        &definition(52, b"<clinit>", b"(I)V", 8, false),
        "initializer",
    );
    for bytes in [
        definition(52, b"<clinit>", b"()V", 8, true),
        definition(50, b"<clinit>", b"(I)V", 8, false),
    ] {
        assert_eq!(
            render_call(&bytes, PseudocodeProfile::CURRENT).status,
            "complete"
        );
    }
    let params = format!("({})V", "I".repeat(255));
    for flags in [1, 9] {
        let mut bytes = definition(52, b"m", params.as_bytes(), flags, false);
        let method = crate::jvm::inspect_jvm(&bytes, 0, 1)
            .unwrap()
            .methods
            .pop()
            .unwrap();
        let code = method.code.unwrap();
        bytes[code.file_offset - 6..code.file_offset - 4].copy_from_slice(&256u16.to_be_bytes());
        if flags == 1 {
            rejected(&bytes, "including this");
        } else {
            assert_eq!(
                render_call(&bytes, PseudocodeProfile::CURRENT).status,
                "complete"
            );
        }
    }
}
