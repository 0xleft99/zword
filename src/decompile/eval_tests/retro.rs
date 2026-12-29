use super::*;
use crate::{
    analysis::{Block, InstructionRecord, RecordBytes},
    retro::{
        Cpu::{self, *},
        lift::lift_block,
    },
};

fn instructions(cpu: Cpu, rows: &[&[u8]]) -> Vec<(LiftStatus, Vec<Effect>)> {
    let mut address = 0x100;
    let instructions = rows
        .iter()
        .map(|row| {
            let instruction = InstructionRecord {
                address,
                size: row.len() as u32,
                bytes: RecordBytes::new(row),
                flow: "next".into(),
                text: String::new(),
                successors: Default::default(),
                thumb_it: None,
                jump_table: None,
                go_call: None,
                pe_import: None,
                xbe_kernel_import: None,
            };
            address += row.len() as u64;
            instruction
        })
        .collect();
    lift_block(
        &Block {
            start: 0x100,
            instructions,
            successors: Default::default(),
        },
        cpu,
    )
    .into_iter()
    .map(|i| (i.status, i.effects))
    .collect()
}

fn run(cpu: Cpu, rows: &[&[u8]]) -> IrTrace {
    let prog = instructions(cpu, rows);
    for (status, effects) in &prog {
        assert_eq!(*status, LiftStatus::Exact, "{effects:?}");
    }
    run_program(prog)
}

#[test]
fn retro_mos_zp_pointer_wrap_index_and_stack_page() {
    for cpu in [Mos6502, W65c02] {
        let trace = run(
            cpu,
            &[
                &[0xa9, 0x23],
                &[0x85, 0xff],
                &[0xa9, 0x81],
                &[0x85, 0x00], // pointer 8123 spans ff / 00
                &[0xa2, 0],
                &[0x9a],
                &[0xa9, 42],
                &[0x48], // stack page at 0100
                &[0xa0, 4],
                &[0x91, 0xff], // sta (ff),Y
                &[0xa2, 2],
                &[0xa9, 0],
                &[0xa1, 0xfd], // lda (fd,X) reads from 8123
                &[0x68],
                &[0x95, 0xff], // pull 42 and write zero-page 1
            ],
        );
        let m = trace.machine;
        assert_eq!(m.load(0x8127, 8), Some(42));
        assert_eq!(m.load(0x100, 8), Some(42));
        assert_eq!(m.load(1, 8), Some(42));
        assert_eq!(m.register("mos_sp"), Some(0));
        assert_eq!(m.register("mos_a"), Some(42));
    }
}

#[test]
fn retro_mos_binary_carry_borrow_and_overflow_have_defined_inputs() {
    let cases = [0u8, 1, 0xf, 0x7f, 0x80, 0x81, 0xfe, 0xff];
    for sub in [false, true] {
        for carry in [false, true] {
            for a in cases {
                for rhs in cases {
                    let trace = run(
                        Mos6502,
                        &[
                            &[0xd8],
                            &[if carry { 0x38 } else { 0x18 }],
                            &[0xa9, a],
                            &[if sub { 0xe9 } else { 0x69 }, rhs],
                        ],
                    );
                    let op = |a: i16, b: i16| {
                        if sub {
                            a - b - i16::from(!carry)
                        } else {
                            a + b + i16::from(carry)
                        }
                    };
                    let unsigned = op(i16::from(a), i16::from(rhs));
                    let signed = op(i16::from(a as i8), i16::from(rhs as i8));
                    let result = unsigned as u8;
                    for (name, value) in [
                        ("mos_a", result),
                        ("mos_z", u8::from(result == 0)),
                        ("mos_n", result >> 7),
                        (
                            "mos_c",
                            u8::from(if sub { unsigned >= 0 } else { unsigned > 255 }),
                        ),
                        ("mos_v", u8::from(i8::try_from(signed).is_err())),
                    ] {
                        assert_eq!(
                            trace.machine.register(name),
                            Some(u128::from(value)),
                            "{name}: sub={sub} {a} {rhs} carry={carry}"
                        );
                    }
                }
            }
        }
    }
    for rows in [
        &[&[0x69, 1][..]][..],
        &[&[0xd8], &[0xf8], &[0xe9, 1]],
        &[&[0xd8], &[0x28], &[0x69, 1]],
    ] {
        let steps = instructions(Mos6502, rows);
        let (status, effects) = steps.last().unwrap();
        assert_eq!(*status, LiftStatus::Partial);
        assert!(matches!(effects.as_slice(), [Effect::MosArithmetic { .. }]));
    }
}

#[test]
fn retro_mos_dynamic_adc_sbc_match_binary_and_decimal_integers() {
    let bcd = |n: i16| ((n / 10) * 16 + n % 10) as u8;
    for sub in [false, true] {
        for c in [false, true] {
            for x in 0i16..=255 {
                for y in 0i16..=255 {
                    let n = if sub {
                        x - y - i16::from(!c)
                    } else {
                        x + y + i16::from(c)
                    };
                    let [a, carry, neg, z, v] =
                        mos_arithmetic(x as u8, y as u8, c, false, sub, false);
                    assert_eq!(a, Some(n as u8 as u128));
                    assert_eq!(carry, Some(u128::from(if sub { n >= 0 } else { n >= 256 })));
                    assert_eq!(neg, Some(u128::from(n as u8 >> 7)));
                    assert_eq!(z, Some(u128::from(n as u8 == 0)));
                    let signed = n - 256 * i16::from(x >= 128)
                        + (if sub { 256 } else { -256 }) * i16::from(y >= 128);
                    assert_eq!(v, Some(u128::from(i8::try_from(signed).is_err())));
                    if x < 100 && y < 100 {
                        let value = bcd(n.rem_euclid(100));
                        for cmos in [false, true] {
                            let [a, carry, neg, z, v] =
                                mos_arithmetic(bcd(x), bcd(y), c, true, sub, cmos);
                            assert_eq!(a, Some(u128::from(value)));
                            assert_eq!(
                                carry,
                                Some(u128::from(if sub { n >= 0 } else { n >= 100 }))
                            );
                            assert_eq!(neg, cmos.then_some(u128::from(value >> 7)));
                            assert_eq!(z, cmos.then_some(u128::from(value == 0)));
                            assert_eq!(v, None);
                        }
                    }
                }
            }
        }
    }
    assert_eq!(mos_arithmetic(0x1a, 1, false, true, false, true), [None; 5]);
    assert_eq!(mos_arithmetic(1, 0xa0, true, true, true, false), [None; 5]);
}

#[test]
fn retro_mos_partial_decimal_preserves_independent_state_but_checks_the_bytes() {
    for cpu in [Mos6502, W65c02] {
        let mut rows = instructions(
            cpu,
            &[&[0xf8], &[0x18], &[0xa2, 0x74], &[0xa9, 0x95], &[0x69, 5]],
        );
        rows.push(exact(vec![Effect::Return { stack_pop_bytes: 0 }]));
        let mut ir = straight_line(rows);
        let row = &mut ir.blocks[0].instructions[4];
        row.size = 2;
        row.bytes = "6905".into();
        assert!(crate::retro::lift::guarded_arithmetic(row));
        let trace = run_ir(&ir, 4, 64).unwrap();
        assert_eq!(trace.machine.register("mos_a"), Some(0));
        assert_eq!(trace.machine.register("mos_c"), Some(1));
        assert_eq!(
            trace.machine.register("mos_z"),
            (cpu == W65c02).then_some(1)
        );
        assert_eq!(trace.machine.register("mos_x"), Some(0x74));
        let row = &mut ir.blocks[0].instructions[4];
        row.bytes = "6906".into();
        assert!(!crate::retro::lift::guarded_arithmetic(row));
    }
}

#[test]
fn retro_8051_bank_selection_bit_ram_and_harvard_spaces() {
    let trace = run(
        I8051,
        &[
            &[0x75, 0xd0, 0x18],
            &[0x78, 0x90], // RS=3: R0 at 18
            &[0x74, 0x11],
            &[0xf6],             // upper internal RAM 90
            &[0x75, 0x90, 0x22], // SFR 90
            &[0x90, 0, 0x90],
            &[0x74, 0x33],
            &[0xf0], // XDATA 90
            &[0x75, 0x20, 0],
            &[0xd2, 7], // set bit 7 in 20
            &[0x75, 0xd0, 0],
            &[0x78, 0x20],
            &[0xe6], // R0 in bank zero
            &[0xf5, 0x30],
            &[0x75, 0x82, 0xff],
            &[0x75, 0x83, 0xff],
            &[0xa3],
            &[0xf0],
        ],
    );
    for (addr, value) in [
        (0x20018, 0x90),
        (0x20000, 0x20),
        (0x20090, 0x11),
        (0x30090, 0x22),
        (0x10090, 0x33),
        (0x20020, 0x80),
        (0x20030, 0x80),
        (0x10000, 0x80),
    ] {
        assert_eq!(trace.machine.load(addr, 8), Some(value), "at {addr:x}");
    }
    assert_eq!(trace.machine.register("m51_dptr"), Some(0));
}

#[test]
fn retro_8051_decimal_adjust_all_inputs_and_carries() {
    for flags in [0u8, 0x40, 0x80, 0xc0] {
        for byte in 0..=u8::MAX {
            let trace = run(I8051, &[&[0x75, 0xd0, flags | 4], &[0x74, byte], &[0xd4]]);
            // Literal two-stage algorithm from the Intel manual. In
            // particular low-nibble correction cannot clear incoming CY.
            let mut a = u16::from(byte);
            if flags & 0x40 != 0 || a & 15 > 9 {
                a += 6;
            }
            if flags & 0x80 != 0 || a > 0x9f {
                a += 0x60;
            }
            let cy = flags & 0x80 != 0 || a > 0xff;
            assert_eq!(trace.machine.register("m51_a"), Some(u128::from(a as u8)));
            assert_eq!(
                trace.machine.register("m51_psw").unwrap() & 0xc4,
                u128::from((flags & 0x40) | 4 | (u8::from(cy) << 7)),
                "{byte:#x}, PSW {flags:#x}"
            );
        }
    }
}

#[test]
fn retro_8051_div_ab_guards_zero_and_keeps_flag_evidence() {
    for divisor in [1u8, 2, 3, 17, 127, 128, 255] {
        for a in [0, 1, 2, 127, 128, 254, 255] {
            let trace = run(
                I8051,
                &[
                    &[0x75, 0xd0, 0xc4],
                    &[0x74, a],
                    &[0x75, 0xf0, divisor],
                    &[0x84],
                ],
            );
            assert_eq!(
                trace.machine.register("m51_a"),
                Some(u128::from(a / divisor))
            );
            assert_eq!(
                trace.machine.register("m51_b"),
                Some(u128::from(a % divisor))
            );
            assert_eq!(trace.machine.register("m51_psw").unwrap() & 0xc4, 0x40);
        }
    }
    let mut rows = instructions(
        I8051,
        &[&[0x75, 0xd0, 0x80], &[0x74, 11], &[0x75, 0xf0, 0], &[0x84]],
    );
    rows.push(exact(vec![Effect::Return { stack_pop_bytes: 0 }]));
    let mut ir = straight_line(rows);
    let div = &mut ir.blocks[0].instructions[3];
    assert_eq!(div.status, LiftStatus::Partial);
    assert!(!crate::retro::lift::guarded_divide(div));
    div.bytes = "84".into();
    assert!(crate::retro::lift::guarded_divide(div));
    let trace = run_ir(&ir, 3, 64).unwrap();
    assert_eq!(trace.machine.register("m51_a"), None);
    assert_eq!(trace.machine.register("m51_b"), None);
    assert_eq!(trace.machine.register("m51_psw").unwrap() & 0x84, 4);
    let div = &mut ir.blocks[0].instructions[3];
    div.effects.pop();
    assert!(!crate::retro::lift::guarded_divide(div));
    // Writing a bit of B invalidates the constant divisor.
    let rows = instructions(I8051, &[&[0x75, 0xf0, 1], &[0xc2, 0xf0], &[0x84]]);
    assert_eq!(rows.last().unwrap().0, LiftStatus::Partial);
}

#[test]
fn retro_8051_addc_and_subb_psw_flags() {
    for (op, a, rhs, cy, result, flags) in [
        (0x34, 127, 0, 1, 128, 0x44),
        (0x34, 255, 0, 1, 0, 0xc0),
        (0x94, 128, 0, 1, 127, 0x44),
        (0x94, 0, 0, 1, 255, 0xc0),
        (0x24, 128, 128, 1, 0, 0x84),
        (0x24, 255, 0, 1, 255, 0),
    ] {
        let trace = run(I8051, &[&[0x75, 0xd0, cy << 7], &[0x74, a], &[op, rhs]]);
        assert_eq!(trace.machine.register("m51_a"), Some(result));
        assert_eq!(trace.machine.register("m51_psw").unwrap() & 0xc4, flags);
    }
}
