use super::*;

fn check(cpu: Cpu, expected: usize) {
    let mut count = 0;
    for byte in 0..=255 {
        let bytes = [byte, 0x81, 0x34];
        let full = Compact::decode(cpu, 0x8123, &bytes);
        let Some(insn) = full.insn() else {
            assert!(full.unknown_flow());
            assert_eq!(full.len, 1);
            assert!(full.target().is_none());
            continue;
        };
        count += 1;
        assert!(!full.unknown_flow());
        assert!((1..=3).contains(&full.len));
        assert!(full.text().starts_with(insn.name));
        assert_eq!(
            insn.target().is_some(),
            matches!(
                insn.flow,
                FlowControl::Call
                    | FlowControl::ConditionalBranch
                    | FlowControl::UnconditionalBranch
            )
        );
        for n in 0..usize::from(full.len) {
            let short = Compact::decode(cpu, 0x8123, &bytes[..n]);
            assert!(
                short.insn().is_none() && short.target().is_none(),
                "{byte:02x} {n}"
            );
            assert_eq!(usize::from(short.len), n.max(1));
        }
    }
    assert_eq!(count, expected, "{cpu:?}");
}

#[test]
fn documented_encodings_and_all_truncated_prefixes() {
    check(Cpu::Mos6502, 151);
    check(Cpu::W65c02, 212);
    check(Cpu::I8051, 255);
}

#[test]
fn mos_control_flow_and_byte_order() {
    let nmos = |pc, bytes: &[u8]| Compact::decode(Cpu::Mos6502, pc, bytes);
    let cmos = |pc, bytes: &[u8]| Compact::decode(Cpu::W65c02, pc, bytes);
    assert_eq!(nmos(0, &[0xd0, 0xfd]).target(), Some(0xffff));
    assert_eq!(nmos(0xfffe, &[0xd0, 4]).target(), Some(4));
    assert_eq!(nmos(0, &[0, 0x20]).len, 2);
    assert_eq!(nmos(0, &[0x20, 0x89, 0x67]).text(), "jsr 0x6789");
    assert_eq!(nmos(0, &[0xb1, 0xff]).text(), "lda (0xff),y");
    assert!(nmos(0, &[0x80, 4]).unknown_flow());
    assert_eq!(cmos(0, &[0x80, 4]).target(), Some(6));
    assert_eq!(
        cmos(0, &[0x7c, 0, 0x90]).flow(),
        Some(FlowControl::IndirectBranch)
    );
    assert_eq!(
        cmos(0x8000, &[0xdf, 0x70, 0xfa]).text(),
        "bbs5 0x70, 0x7ffd"
    );
    assert_eq!(cmos(0, &[0x92, 0xff]).text(), "sta (0xff)");
    assert_eq!(cmos(0, &[0x89, 0x20]).text(), "bit #0x20");
}

#[test]
fn mcs51_lengths_pages_and_reversed_direct_operands() {
    // Widths by opcode row, including the reserved 0xa5.
    let rows = [
        "1231121111111111",
        "3231121111111111",
        "3211221111111111",
        "3211221111111111",
        "2223221111111111",
        "2223221111111111",
        "2223221111111111",
        "2221232222222222",
        "2221132222222222",
        "3221221111111111",
        "2221102222222222",
        "2221333333333333",
        "2221121111111111",
        "2221131122222222",
        "1211121111111111",
        "1211121111111111",
    ];
    let decode = |pc, bytes: &[u8]| Compact::decode(Cpu::I8051, pc, bytes);
    for opcode in 0..=255u8 {
        let full = decode(0, &[opcode, 0x12, 0x81]);
        assert_eq!(
            full.insn().map_or(0, |i| i.len),
            rows[usize::from(opcode >> 4)].as_bytes()[usize::from(opcode & 15)] - b'0',
            "{opcode:02x}"
        );
    }
    assert_eq!(decode(0x7fe, &[0x31, 0x56]).target(), Some(0x0956));
    assert_eq!(decode(0xfffe, &[0xe1, 0x10]).target(), Some(0x710));
    assert_eq!(decode(0, &[0x12, 0x12, 0x34]).target(), Some(0x1234));
    assert_eq!(decode(0, &[0xb4, 0xf0, 0xfd]).target(), Some(0));
    assert_eq!(decode(0, &[0x85, 0x20, 0x90]).text(), "mov p1, 0x20");
    assert_eq!(decode(0, &[0x30, 0x2d, 0xfd]).text(), "jnb 0x25.5, 0x0000");
    assert_eq!(decode(0, &[0xc2, 0x97]).text(), "clr p1.7");
    assert_eq!(decode(0, &[0xe0]).text(), "movx a, @dptr");
    assert_eq!(decode(0, &[0x93]).text(), "movc a, @a+dptr");
}
