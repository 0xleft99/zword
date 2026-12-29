use super::*;
use crate::{
    analysis::{FunctionGraph, Limits, analyze_function},
    image::Image,
    ir::{ControlTarget, Effect, LiftStatus, X86SystemOp, lift_function},
};
use std::{io::Cursor, sync::Arc};

const HEADER: usize = 64;
const START: usize = HEADER + 16;
const ENTRY: u64 = 0x1_0000;
const CALLEE: u64 = 0x4_0004;
fn put(b: &mut [u8], at: usize, x: u16) {
    b[at..at + 2].copy_from_slice(&x.to_le_bytes());
}

// Only an in-memory input to the reader. Addresses 1:0034 and 4:0004
// refer to the same bytes but the far transfer names the latter.
fn mz() -> Vec<u8> {
    let mut b = vec![0; HEADER + 128];
    b[..2].copy_from_slice(b"MZ");
    for (at, x) in [
        (2, 192),
        (4, 1),
        (6, 1),
        (8, 4),
        (10, 2),
        (12, 0xffff),
        (14, 8),
        (16, 32),
        (22, 1),
        (24, 28),
        (28, 3),
        (30, 1),
    ] {
        put(&mut b, at, x);
    }
    b[START..START + 10].copy_from_slice(&[0x9a, 4, 0, 4, 0, 0xb8, 0, 0x4c, 0xcd, 0x21]);
    b[HEADER + 0x44..HEADER + 0x4a].copy_from_slice(&[0xb8, 42, 0, 0xca, 2, 0]);
    b
}

fn header(b: &[u8]) -> MzHeader {
    let mut cur = Cursor::new(b);
    cur.set_position(7);
    let h = probe(&mut cur, b.len() as u64).unwrap().unwrap();
    assert_eq!(cur.position(), 7);
    h
}

fn open(b: &[u8]) -> Result<Image> {
    Image::open_snapshot_bytes(Path::new("real_mode.bin"), Arc::from(b))
}

fn analyze(image: &Image, entry: u64) -> FunctionGraph {
    analyze_function(
        image,
        entry,
        Limits {
            max_blocks: 16,
            max_instructions: 64,
        },
    )
    .unwrap()
}

fn pseudo(graph: &FunctionGraph) -> String {
    crate::decompile::pipeline::run(graph, &crate::decompile::pipeline::Context::current())
        .decompilation
        .lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn overlapping_windows_keep_the_programs_far_target() {
    let b = mz();
    let h = header(&b);
    assert_eq!(
        (h.header_bytes, h.load_bytes, h.min_extra_bytes, h.entry),
        (64, 128, 32, ENTRY)
    );
    assert_eq!((h.ss, h.sp), (8, 32));
    let im = open(&b).unwrap();
    assert_eq!(im.info.format, MZ);
    assert_eq!(im.info.entry, Some(ENTRY));
    assert_eq!(
        im.read_code(CALLEE, 6).unwrap(),
        im.read_code(ENTRY + 0x34, 6).unwrap()
    );
    let stack = im
        .info
        .segments
        .iter()
        .find(|s| s.address == 0x8_0000)
        .unwrap();
    assert_eq!(
        (stack.file_size, stack.memory_size, stack.executable),
        (0, 32, false)
    );
    assert_eq!(im.dos_far_target(ENTRY), Some(CALLEE));
    let g = analyze(&im, ENTRY);
    assert_eq!(g.call_targets, [CALLEE]);
    assert_eq!(g.instruction_count, 3);
    let ir = lift_function(&g);
    assert!(matches!(
        ir.blocks[0].instructions[0].effects.first(),
        Some(Effect::Call {
            target: ControlTarget::Direct { address: CALLEE }
        })
    ));
    let text = pseudo(&g);
    assert!(
        text.contains("sub_40004(") && text.contains("DOS_21h_4Ch_exit("),
        "{text}"
    );
    let ret = lift_function(&analyze(&im, CALLEE));
    let last = &ret.blocks[0].instructions[1];
    assert_eq!(last.status, LiftStatus::Exact);
    assert!(matches!(
        &last.effects[..],
        [Effect::Write { .. }, Effect::Return { stack_pop_bytes: 4 }]
    ));
}

#[test]
fn unpatched_pointer_and_unbacked_pointer_are_not_code() {
    for (at, x) in [(6, 0), (START + 1, 0x40), (START + 3, 9)] {
        let mut b = mz();
        put(&mut b, at, x);
        let im = open(&b).unwrap();
        assert_eq!(im.dos_far_target(ENTRY), None);
        let g = analyze(&im, ENTRY);
        assert!(g.call_targets.is_empty());
        assert!(g.blocks[0].instructions[0].pe_import.is_none());
    }
    let mut b = mz();
    put(&mut b, 6, 2);
    put(&mut b, 32, 1);
    put(&mut b, 34, 1);
    assert_eq!(open(&b).unwrap().dos_far_target(ENTRY), None);
}

#[test]
fn far_jump_visits_only_its_relocated_target() {
    let mut b = mz();
    b[START] = 0xea;
    let g = analyze(&open(&b).unwrap(), ENTRY);
    let addresses: Vec<_> = g
        .blocks
        .iter()
        .flat_map(|b| b.instructions.iter().map(|r| r.address))
        .collect();
    assert_eq!(addresses, [ENTRY, CALLEE, CALLEE + 3]);
    assert!(g.call_targets.is_empty());
    // A subsequent CS-relative access must use the new paragraph.
    let ir = lift_function(&g);
    use crate::ir::{BinaryOp, Location, Value};
    assert!(matches!(ir.blocks[0].instructions[0].effects.as_slice(), [
        Effect::Write {
            destination: Location::Register{slice},
            value:Value::Binary { op:BinaryOp::Add, right, bits:16, .. }, ..
        },
        Effect::Branch { target:ControlTarget::Direct { address: CALLEE }, .. }
    ] if slice.root=="CS" && matches!(&**right,Value::Constant{value:3,bits:16})));
}

#[test]
fn dos_far_pointers_stay_dynamic_and_keep_both_words() {
    use crate::ir::{Location, Value};
    for (bytes, call, segment, base) in [
        (&[0xff, 0x1f, 0xc3][..], true, "DS", "BX"), // call far [bx]
        (&[0x2e, 0xff, 0x1e, 0x30, 0, 0xc3], true, "CS", ""),
        (&[0xff, 0x6e, 0x08], false, "SS", "BP"), // jmp far [bp+8]
        (&[0x26, 0xff, 0x2d], false, "ES", "DI"),
    ] {
        let g = analyze(&open(&with_code(bytes)).unwrap(), ENTRY);
        assert!(g.call_targets.is_empty());
        let ir = lift_function(&g);
        let insn = &ir.blocks[0].instructions[0];
        let target = match insn.effects.as_slice() {
            [Effect::Call { target }, Effect::Opaque { .. }]
                if call && insn.status == LiftStatus::Partial =>
            {
                target
            }
            [
                Effect::Write {
                    destination: Location::Register { slice },
                    ..
                },
                Effect::Branch {
                    target,
                    condition: None,
                },
            ] if !call && insn.status == LiftStatus::Exact && slice.root == "CS" => target,
            other => panic!("{bytes:x?} {other:?}"),
        };
        let ControlTarget::Indirect {
            value: Value::Read { location },
        } = target
        else {
            panic!("{target:?}")
        };
        let Location::Memory { address, bits: 32 } = location.as_ref() else {
            panic!("{location:?}")
        };
        assert_eq!(segment_register(address), Some(segment));
        assert_eq!(
            address.base.as_ref().map(|r| r.root.as_str()).unwrap_or(""),
            base
        );
        let text = pseudo(&g);
        assert!(
            !text.contains("malformed") && text.contains(segment),
            "{bytes:x?} {text}"
        );
    }
    // The 386 operand-size override makes a 16:32 pointer.
    let g = analyze(&open(&with_code(&[0x66, 0xff, 0x1f, 0xc3])).unwrap(), ENTRY);
    assert!(!matches!(
        lift_function(&g).blocks[0].instructions[0].effects.first(),
        Some(Effect::Call { .. })
    ));
}

#[test]
fn ah_is_evidence_only_inside_a_straight_line() {
    let mut b = mz();
    let bytes = [
        0xb4, 0x09, 0xba, 0x12, 0, 0xcd, 0x21, 0xb8, 0, 0x4c, 0xcd, 0x21, 0x90,
    ];
    b[START..START + bytes.len()].copy_from_slice(&bytes);
    put(&mut b, 6, 0);
    let graph = analyze(&open(&b).unwrap(), ENTRY);
    assert_eq!(graph.instruction_count, 5);
    let ir = lift_function(&graph);
    let mut ints = ir
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .filter_map(|i| {
            if let [
                Effect::X86System {
                    op: X86SystemOp::DosInterrupt(int),
                },
            ] = i.effects.as_slice()
            {
                assert_eq!(i.status, LiftStatus::Partial);
                Some(*int)
            } else {
                None
            }
        });
    let a = ints.next().unwrap();
    assert_eq!((a.ah, a.ah_source), (Some(9), Some(ENTRY)));
    assert!(a.resumes());
    let b_int = ints.next().unwrap();
    assert_eq!((b_int.ah, b_int.ah_source), (Some(0x4c), Some(ENTRY + 7)));
    assert!(!b_int.resumes());
    let text = pseudo(&graph);
    assert!(
        text.contains("DOS_21h_09h_display_string(") && text.contains("DOS_21h_4Ch_exit("),
        "{text}"
    );
    for (overwriter, vector) in [
        ([0x89, 0xd8], 0x21),
        ([0xeb, 0], 0x21),
        ([0x90, 0x90], 0x34),
        ([0x90, 0x90], 0x3d),
        ([0x90, 0x90], 0x3f),
    ] {
        b[START + 2..START + 4].copy_from_slice(&overwriter);
        b[START + 4..START + 6].copy_from_slice(&[0xcd, vector]);
        let g = analyze(&open(&b).unwrap(), ENTRY);
        assert!(
            g.blocks
                .iter()
                .flat_map(|b| &b.instructions)
                .all(|r| r.address <= ENTRY + 4)
        );
        let text = pseudo(&g);
        assert!(!text.contains("display_string"), "{text}");
    }
}

#[test]
fn bad_headers_and_payloads_are_never_analyzed_as_dos() {
    let mut appended = mz();
    appended.extend_from_slice(b"more");
    assert_eq!(header(&appended).overlay_bytes, 4);
    assert!(open(&appended).is_err());
    for (at, value, why) in [
        (4, 2, "truncated"),
        (26, 1, "overlay"),
        (10, 0xffff, "minimum"),
        (20, 0x70, "entry"),
        (24, 62, "relocation"),
        (24, 4, "relocation"),
    ] {
        let mut b = mz();
        put(&mut b, at, value);
        assert!(header(&b).reason.unwrap().contains(why));
        assert!(open(&b).is_err());
    }
    for (at, tag) in [(28, b"LZ90".as_slice()), (28, b"LZ91"), (30, b"PKLITE")] {
        let mut b = mz();
        put(&mut b, 6, 0);
        b[at..at + tag.len()].copy_from_slice(tag);
        assert!(header(&b).reason.unwrap().contains("packer"));
        assert!(open(&b).is_err());
    }
    for magic in [b"PE", b"NE", b"LE", b"LX"] {
        let mut b = mz();
        put(&mut b, 60, 96);
        b[96..98].copy_from_slice(magic);
        assert!(
            probe(&mut Cursor::new(&b), b.len() as u64)
                .unwrap()
                .is_none()
        );
    }
    for ip in [16u16, 18] {
        let mut b = mz();
        put(&mut b, 6, 0);
        put(&mut b, 20, ip);
        let end = START + usize::from(ip);
        b[end - 2..end].copy_from_slice(b"RB");
        assert!(header(&b).reason.unwrap().contains("EXEPACK"));
        assert!(open(&b).is_err());
        put(&mut b, 20, 20);
        assert!(header(&b).reason.is_none());
    }
    let mut b = mz();
    b.resize(512, 0);
    put(&mut b, 2, 0);
    assert_eq!(header(&b).load_bytes, 448);
    for (at, n) in [(2, 512), (4, 0), (8, 1), (8, 32)] {
        let mut invalid = b.clone();
        put(&mut invalid, at, n);
        assert!(probe(&mut Cursor::new(&invalid), 512).unwrap().is_none());
    }
}

#[test]
fn invalid_or_overlapping_segment_words_are_rejected() {
    for slot in [2, 3, 4, 111, 112] {
        let mut b = mz();
        put(&mut b, 6, 2);
        put(&mut b, 32, slot);
        put(&mut b, 34, 1);
        assert!(open(&b).is_err(), "{slot}");
    }
}

fn with_code(bytes: &[u8]) -> Vec<u8> {
    let mut b = mz();
    put(&mut b, 6, 0);
    b[START..START + bytes.len()].copy_from_slice(bytes);
    b
}

fn view_frame(bytes: &[u8], abi: Abi) -> Frame {
    let g = analyze(&open(&with_code(bytes)).unwrap(), ENTRY);
    Frame::inspect(&g, abi).unwrap()
}

#[test]
fn dos_bp_slots_depend_on_the_return_frame_and_cleanup() {
    let body = &[0x55, 0x89, 0xe5, 0x8b, 0x46, 4, 0x03, 0x46, 6, 0x5d, 0xc3];
    let c = view_frame(body, Abi::Cdecl);
    assert_eq!(c.return_form, Some("near"));
    assert_eq!(c.cleanup_bytes, Some(0));
    assert_eq!(c.words.len(), 2, "{c:?}");
    assert_eq!(c.words[0].location, "SS:[BP+4]");
    assert_eq!(c.words[1].first_read, "0x10006");
    assert!(view_frame(body, Abi::None).words.is_empty());
    assert!(view_frame(body, Abi::Pascal).words.is_empty());
    let far = &[
        0xc8, 8, 0, 0, 0x8b, 0x46, 4, 0x03, 0x46, 6, 0x2b, 0x46, 8, 0xc9, 0xca, 4, 0,
    ];
    let p = view_frame(far, Abi::Pascal);
    assert_eq!(p.return_form, Some("far"));
    assert_eq!(p.cleanup_bytes, Some(4));
    assert_eq!(p.words.len(), 2, "{p:?}");
    assert_eq!(p.words[0].location, "SS:[BP+8]");
    assert_eq!(p.words[1].location, "SS:[BP+6]");
    let conflict = view_frame(far, Abi::Cdecl);
    assert!(conflict.words.is_empty() && conflict.note.contains("conflicts"));
    for mid in [
        &[0x89, 0xc5][..], // BP changed
        &[0x8e, 0xd0],     // SS changed
        &[0x89, 0x07],     // store through an unknown pointer
        &[0x74, 4],        // two distinct return shapes
    ] {
        let bytes = [&body[..3], mid, &[0x8b, 0x46, 4, 0xc3, 0xcb]].concat();
        let c = view_frame(&bytes, Abi::Cdecl);
        assert!(c.words.is_empty(), "{c:?}");
        if mid[0] == 0x74 {
            assert_eq!(c.return_form, None);
        }
    }
}

#[test]
fn dos_watcom_words_are_reads_before_writes_and_not_a_source_signature() {
    let f = view_frame(&[0x01, 0xd0, 0x01, 0xd8, 0x01, 0xc8, 0xc3], Abi::Watcom);
    assert_eq!(
        f.words
            .iter()
            .map(|w| w.location.as_str())
            .collect::<Vec<_>>(),
        ["AX", "DX", "BX", "CX"]
    );
    let killed = view_frame(&[0xb4, 1, 0x31, 0xd2, 0x01, 0xd0, 0xc3], Abi::Watcom);
    assert!(killed.words.is_empty(), "{killed:?}");
    let far = view_frame(&[0xc5, 0x37, 0x0e, 0xe8, 1, 0, 0xc3, 0xcb], Abi::None);
    assert!(far.far_data_access);
    assert_eq!(far.push_cs_near_calls, ["0x10003"]);
}

fn switch_mz() -> Vec<u8> {
    with_code(&[
        0x83, 0xfb, 2, // cmp bx,2
        0x77, 7, // ja 12
        0xd1, 0xe3, // shl bx,1
        0x2e, 0xff, 0xa7, 28, 0, // jmp cs:[bx+28]
        0xb8, 7, 0, 0xc3, // default
        0xb8, 11, 0, 0xc3, // index 1
        0xb8, 22, 0, 0xc3, // index 0
        0xb8, 33, 0, 0xc3, // index 2
        20, 0, 16, 0, 24, 0,
    ])
}

#[test]
fn dos_switch_uses_guarded_index_keeps_near_window_and_emits_cases() {
    for (cmp, branch, bound, op, r, m) in [
        (0xfb, 0x77, 2, 0xd1, 0xe3, 0xa7), // shl bx,1
        (0xfe, 0x73, 3, 1, 0xf6, 0xa4),    // add si,si
        (0xff, 0x77, 2, 3, 0xff, 0xa5),    // add di,di
    ] {
        let mut b = switch_mz();
        for (at, v) in [(1, cmp), (2, bound), (3, branch), (5, op), (6, r), (9, m)] {
            b[START + at] = v;
        }
        let g = analyze(&open(&b).unwrap(), ENTRY);
        let jump = g
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .find(|x| x.address == ENTRY + 7)
            .unwrap();
        let t = jump.jump_table.as_ref().unwrap_or_else(|| panic!("{g:#?}"));
        assert_eq!(t.table_address, ENTRY + 28);
        assert_eq!(t.table_file_offset, START as u64 + 28);
        assert_eq!(t.target_base, Some(ENTRY));
        assert_eq!(
            t.entries
                .iter()
                .map(|e| e.target_address)
                .collect::<Vec<_>>(),
            [ENTRY + 20, ENTRY + 16, ENTRY + 24]
        );
        assert!(!t.assumptions.is_empty());
        assert_eq!(
            jump.successors.as_slice(),
            [ENTRY + 16, ENTRY + 20, ENTRY + 24]
        );
        let out =
            crate::decompile::pipeline::run(&g, &crate::decompile::pipeline::Context::current());
        let text = out
            .decompilation
            .lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            text.contains("switch (") && text.matches("case ").count() == 3,
            "{text}"
        );
        let f = out.ssa.hir().unwrap();
        let recover = |e| crate::decompile::switch::recover(f, &[(jump.address, e)]);
        let switches = recover((**t).clone());
        let sw = switches.values().next().unwrap();
        assert!(sw.assumed);
        assert_eq!(
            sw.cases
                .iter()
                .map(|&(v, b)| (v, f.blocks[b as usize].start))
                .collect::<Vec<_>>(),
            [(0, ENTRY + 20), (1, ENTRY + 16), (2, ENTRY + 24)]
        );
        let mut changed = (**t).clone();
        changed.entries[0].bytes = "1000".into();
        assert!(recover(changed).is_empty());
        let mut changed = (**t).clone();
        changed.target_base = Some(0);
        assert!(recover(changed).is_empty());
    }
}

#[test]
fn dos_switch_rejects_unbounded_or_mutated_rows_and_guard_reentry() {
    let unresolved = |b: &[u8]| {
        let g = analyze(&open(b).unwrap(), ENTRY);
        assert!(
            !g.blocks
                .iter()
                .flat_map(|b| &b.instructions)
                .any(|x| x.jump_table.is_some()),
            "{g:#?}"
        );
    };
    for (byte, v) in [
        (1, 0xfe),
        (2, 0xff),
        (3, 0x7f),
        (6, 0xe6),
        (7, 0x3e),
        (9, 0xa4),
        (10, 12),
        (11, 0xff),
        (28, 5),
        (28, 28),
        (28, 0xf0),
    ] {
        let mut b = switch_mz();
        b[START + byte] = v;
        unresolved(&b);
    }
    let mut b = switch_mz();
    b[START + 16..START + 18].copy_from_slice(&[0xeb, 0xf3]); // case 1 -> scale, bypass guard
    unresolved(&b);
    let mut b = switch_mz();
    put(&mut b, 6, 1);
    for slot in [2, 10, 27, 28, 31] {
        put(&mut b, 28, slot);
        unresolved(&b);
    }
}

#[test]
fn a_relocated_mov_ax_does_not_prove_an_interrupt_service() {
    // The value 0900h is modified by the loader. AH is not known.
    let mut b = with_code(&[0xb8, 0, 9, 0xcd, 0x21, 0xc3]);
    put(&mut b, 6, 1);
    put(&mut b, 28, 1);
    let g = analyze(&open(&b).unwrap(), ENTRY);
    assert_eq!(g.instruction_count, 2);
    let ir = lift_function(&g);
    assert!(matches!(
        ir.blocks[0].instructions[0].effects.first(),
        Some(Effect::Write {
            value: crate::ir::Value::Binary { .. },
            ..
        })
    ));
    let text = pseudo(&g);
    assert!(
        !text.contains("display_string") && text.contains("DOS_int_21h_unknown"),
        "{text}"
    );
    put(&mut b, 6, 0);
    let g = analyze(&open(&b).unwrap(), ENTRY);
    assert_eq!(g.instruction_count, 3);
    assert!(pseudo(&g).contains("display_string"));
}

#[test]
fn dos_rotate_through_carry_uses_the_original_slice_count_and_carry() {
    use crate::decompile::{eval, pipeline::build_options, profile, ssa_build};
    // Use single steps as the reference. Feed the carry after the rotate
    // to ADC so the test observes both outputs even when only CL was read.
    for (bits, high, op) in [(8, false, 0xd0), (8, true, 0xd4), (16, false, 0xd0)] {
        let shift = if high { 8 } else { 0 };
        let mask = (1u32 << bits) - 1;
        for left in [true, false] {
            for initial in [0, 1] {
                for count in [0, 1, 2, 8, 9, 16, 17, 31, 32, 33, 255] {
                    let bytes = [
                        0x31,
                        0xd2, // xor dx,dx
                        0xb8,
                        0x7e,
                        0xa5, // mov ax,0xa57e
                        0xb9,
                        count,
                        0x73,           // mov cx,0x73nn
                        0xf8 | initial, // clc or stc
                        if bits == 8 { 0xd2 } else { 0xd3 },
                        if left { op } else { op + 8 },
                        0x83,
                        0xd2,
                        0, // adc dx,0
                        0xc3,
                    ];
                    let g = analyze(&open(&with_code(&bytes)).unwrap(), ENTRY);
                    let ir = lift_function(&g);
                    let mut carry = u32::from(initial);
                    let mut part = (0xa57e >> shift) & mask;
                    for _ in 0..(count & 31) {
                        (part, carry) = if left {
                            (((part << 1) | carry) & mask, part >> (bits - 1))
                        } else {
                            ((part >> 1) | (carry << (bits - 1)), part & 1)
                        };
                    }
                    let ax = (0xa57e & !(mask << shift)) | (part << shift);
                    let trace = eval::run_ir(&ir, 29, 16).unwrap();
                    assert_eq!(trace.machine.register("AX"), Some(ax.into()), "{bytes:x?}");
                    assert_eq!(
                        trace.machine.register("DX"),
                        Some(carry.into()),
                        "{bytes:x?}"
                    );
                    let profile = profile::for_graph(profile::current(), &g);
                    let options = ssa_build::BuildOptions {
                        observe_all_exits: true,
                        ..build_options(profile)
                    };
                    let hir = ssa_build::build(&ir, &options).unwrap().function;
                    let built = eval::run_hir(&hir, 29, 16).unwrap();
                    eval::check_refines(&trace, &built)
                        .unwrap_or_else(|e| panic!("{bytes:x?} {e}"));
                }
            }
        }
    }
}

#[test]
fn dos_rotates_show_immediates_and_preserve_conditional_memory_writes() {
    for (bytes, expected) in [
        (
            &[0xb0, 0x5a, 0xc0, 0xd4, 3, 0xc3][..], // mov al,5a; rcl ah,3
            &["__x86_rcl8_high", "count=3"][..],
        ),
        (&[0xd3, 0xd8, 0xc3][..], &["__x86_rcr16_cl", "CX"][..]),
        (&[0xd1, 0xd0, 0xc3][..], &["__x86_rcl16", "count=1"][..]),
        (
            &[0x26, 0xd1, 0x57, 2, 0xc3][..],
            &["__x86_rcl16", "ES", "BX"][..],
        ),
    ] {
        let g = analyze(&open(&with_code(bytes)).unwrap(), ENTRY);
        let s = pseudo(&g);
        assert!(!s.contains("__opaque"), "{s}");
        for part in expected {
            assert!(s.contains(part), "missing {part} in {s}");
        }
    }
    for bytes in [
        &[0xd3, 0x17, 0xc3][..], // rcl word [bx],cl
        &[0xc1, 0x1f, 32, 0xc3], // rcr word [bx],32
        &[0xc0, 0x17, 9, 0xc3],  // rcl byte [bx],9
        &[0xc1, 0x17, 17, 0xc3], // rcl word [bx],17
    ] {
        let g = analyze(&open(&with_code(bytes)).unwrap(), ENTRY);
        assert_ne!(
            lift_function(&g).blocks[0].instructions[0].status,
            LiftStatus::Exact
        );
    }
}

#[test]
fn dos_word_instructions_keep_their_width_and_near_control() {
    let b = with_code(&[
        0xc8, 0x10, 0, 0, // enter 16,0
        0x60, 0x61, // pusha, popa
        0xc5, 0x1f, // lds bx,[bx]
        0xc4, 0x3c, // les di,[si]
        0xd1, 0xc0, 0xd1, 0xc8, // rol ax,1 / ror ax,1
        0xf8, 0xf9, 0xf5, 0xfc, 0xfd, 0x6a, 0xff, 0x5b, // push -1, pop bx
        0xc9, 0xcb,
    ]);
    let ir = lift_function(&analyze(&open(&b).unwrap(), ENTRY));
    let insns = &ir.blocks[0].instructions;
    assert_eq!(insns.len(), 16);
    for i in insns {
        assert_eq!(i.status, LiftStatus::Exact, "{i:?}");
    }
    for (i, len) in [(0, 3), (1, 9), (2, 8), (3, 2), (4, 2)] {
        assert_eq!(insns[i].effects.len(), len);
    }
    for (opcode, decrement, zf) in [
        (0xe0, true, Some(false)),
        (0xe1, true, Some(true)),
        (0xe2, true, None),
        (0xe3, false, None),
    ] {
        let b = with_code(&[opcode, 0xfe, 0xc3]);
        let g = analyze(&open(&b).unwrap(), ENTRY);
        let ir = lift_function(&g);
        let i = &ir.blocks[0].instructions[0];
        assert_eq!(i.status, LiftStatus::Exact, "{i:?}");
        assert!(matches!(i.effects.last(),Some(Effect::X86CountBranch{
            counter, target: ENTRY, decrement:d, zero_flag:z
        }) if counter.bits==16 && counter.root=="CX" && *d==decrement && *z==zf));
        assert_eq!(i.effects.len(), 1 + usize::from(decrement));
        assert!(!pseudo(&g).contains("__opaque"), "{}", pseudo(&g));
    }
    for bytes in [
        &[0xc8, 4, 0, 1, 0xc3][..],
        &[0x66, 0xcb],
        &[0x67, 0xe2, 0xfd, 0xc3],
    ] {
        let g = analyze(&open(&with_code(bytes)).unwrap(), ENTRY);
        assert_ne!(
            lift_function(&g).blocks[0].instructions[0].status,
            LiftStatus::Exact
        );
    }
}

#[test]
fn dos_segment_selection_follows_writes_and_defaults() {
    // The BP default and explicit DS override must read distinct inputs.
    for (bytes, root, absent) in [
        (&[0x8b, 0x46, 2, 0xc3][..], "SS", "DS"),
        (&[0x3e, 0x8b, 0x46, 2, 0xc3], "DS", "SS"),
        (&[0x26, 0x8b, 0x07, 0xc3], "ES", "DS"),
        (&[0x2e, 0x8b, 0x07, 0xc3], "CS", "DS"),
        (&[0x8b, 0x07, 0xc3], "DS", "SS"),
        // mov ds,cx / mov ax,[bx]. The incoming DS has no remaining use.
        (&[0x8e, 0xd9, 0x8b, 0x07, 0xc3], "CX", "DS"),
    ] {
        let graph = analyze(&open(&with_code(bytes)).unwrap(), ENTRY);
        let text = pseudo(&graph);
        assert!(
            text.contains(root)
                && !text.contains(absent)
                && text.contains("return ")
                && !text.contains("__opaque"),
            "{bytes:?} {text}"
        );
    }
    let graph = analyze(&open(&with_code(&[0x8d, 0x46, 2, 0xc3])).unwrap(), ENTRY);
    let text = pseudo(&graph);
    assert!(
        text.contains("BP") && !text.contains("SS") && !text.contains("DS"),
        "{text}"
    );
}

#[test]
fn whole_ax_result_is_distinct_from_a_pointer_or_a_byte() {
    for (bytes, keep) in [
        (&[0xb8, 42, 0, 0xcb][..], true),
        (&[0xb8, 42, 0, 0xc3][..], true),
        (&[0xb4, 42, 0xcb][..], false),
        (&[0x2e, 0xad, 0xc3][..], true),  // lodsw cs:[si]
        (&[0x2e, 0xac, 0xc3][..], false), // lodsb leaves AH alone
        (&[0xf3, 0xad, 0xc3][..], false), // rep lodsw with possibly zero CX
        (&[0xb0, 33, 0xb4, 42, 0xc3][..], true),
        (&[0xb4, 42, 0xb0, 33, 0xc3][..], true),
        (&[0xb4, 42, 0xb4, 33, 0xc3][..], false),
        (&[0xb8, 0, 42, 0xb0, 33, 0xc3][..], true),
        (&[0xd0, 0xd4, 0xc3][..], false),     // rcl ah,1 alone
        (&[0xc1, 0xd0, 32, 0xc3][..], false), // rcl ax,32 leaves AX alone
        // The branch can bypass the only definition of AL.
        (&[0x74, 2, 0xb0, 33, 0xb4, 42, 0xc3][..], false),
        // A definition of AL on both paths, and one of AH at the join.
        (
            &[0x74, 4, 0xb0, 33, 0xeb, 2, 0xb0, 44, 0xb4, 42, 0xc3][..],
            true,
        ),
        (&[0xba, 42, 0, 0xcb][..], false),
    ] {
        let g = analyze(&open(&with_code(bytes)).unwrap(), ENTRY);
        let text = pseudo(&g);
        assert_eq!(text.contains("uint16_t sub_10000("), keep, "{text}");
        assert_eq!(text.contains("return "), keep, "{text}");
    }
}

#[test]
fn port_and_flags_operations_are_visible_without_host_access() {
    use MachineOp::*;
    for (bytes, expected) in [
        (&[0xfa][..], Cli),
        (&[0xfb], Sti),
        (&[0x9c], Pushf),
        (&[0x9d], Popf),
        (&[0xe4, 0x60], In8(Some(0x60))),
        (&[0xe5, 0x80], In16(Some(0x80))),
        (&[0xe6, 0x61], Out8(Some(0x61))),
        (&[0xe7, 0x81], Out16(Some(0x81))),
        (&[0xec], In8(None)),
        (&[0xed], In16(None)),
        (&[0xee], Out8(None)),
        (&[0xef], Out16(None)),
    ] {
        let image = open(&with_code(&[bytes, &[0xc3]].concat())).unwrap();
        let g = analyze(&image, ENTRY);
        let ir = lift_function(&g);
        let ins = &ir.blocks[0].instructions[0];
        assert_eq!(ins.status, LiftStatus::Partial);
        assert_eq!(
            ins.effects,
            [Effect::X86System {
                op: X86SystemOp::DosMachine(expected)
            }]
        );
        let text = pseudo(&g);
        assert!(
            text.contains(&expected.name()) && !text.contains("__opaque"),
            "{bytes:x?} {text}"
        );
        if let Some(port) = expected.immediate() {
            assert!(text.contains(&format!("port={port:#x}")), "{text}");
        } else if matches!(expected, In8(_) | In16(_) | Out8(_) | Out16(_)) {
            assert!(text.contains("DX"), "{text}");
        }
    }
    for code in [0x9c, 0x9d, 0xe5, 0xe7, 0xed, 0xef] {
        let g = analyze(&open(&with_code(&[0x66, code, 0x60, 0xc3])).unwrap(), ENTRY);
        let ir = lift_function(&g);
        assert!(!crate::dos::modeled_system(&ir.blocks[0].instructions[0]));
    }
}

#[test]
fn dos_x87_reports_order_operands_and_status_without_host_rounding() {
    let b = with_code(&[
        0xd9, 0x46, 0xfc, // fld dword [bp-4]
        0xdc, 0x08, // fmul qword [bx+si]
        0xd9, 0xe8, // fld1
        0xde, 0xc1, // faddp st1,st0
        0x26, 0xdb, 0x3d, // fstp tbyte es:[di]
        0x9b, 0xdf, 0xe0, 0xa3, 0x50, 0, 0xc3, // wait / fnstsw ax / store
    ]);
    let g = analyze(&open(&b).unwrap(), ENTRY);
    let ir = lift_function(&g);
    let insns = &ir.blocks[0].instructions;
    for (i, insn) in insns[..7].iter().enumerate() {
        assert!(modeled_system(insn), "{i} {insn:?}");
        let [
            Effect::X86System {
                op: X86SystemOp::DosMachine(MachineOp::Coprocessor(op)),
            },
        ] = insn.effects.as_slice()
        else {
            panic!("{i} {insn:?}")
        };
        assert_eq!(op.stores(), i == 4);
        assert_eq!(op.status_ax(), i == 6);
    }
    let text = pseudo(&g);
    let mut rest = text.as_str();
    for part in [
        "__x87_fld_m32",
        "disp16=0xfffc",
        "__x87_fmul_m64",
        "__x87_fld1",
        "__x87_faddp_st1_st0",
        "__x87_fstp_m80",
        "__x87_wait",
        "__x87_fnstsw_ax",
    ] {
        let Some((_, after)) = rest.split_once(part) else {
            panic!("{part}: {text}")
        };
        rest = after;
    }
    for name in ["BP", "SS", "BX", "SI", "DI", "ES"] {
        assert!(text.contains(name), "{name} {text}");
    }
    assert!(
        !text.contains("__opaque") && !text.contains("malformed"),
        "{text}"
    );
    for prefix in [0x66, 0x67, 0x64, 0xf3] {
        let i = crate::analysis::decode_x86(16, &[prefix, 0xd9, 0x07], 0);
        assert!(MachineOp::decode(&i).is_none(), "{i:?}");
    }
}

#[test]
fn dos_x87_emulator_operands_are_hints_and_never_extra_instructions() {
    for (bytes, hint) in [
        (&[0xcd, 0x35, 0x46, 0xfc, 0xc3][..], "__x87_fld_m32"),
        (&[0xcd, 0x3c, 0xd9, 0x46, 4, 0xc3], "__x87_fld_m32"),
        (&[0xcd, 0x3d, 0xc3], "FWAIT"),
        (&[0xcd, 0x3f, 0xc3], "overlay"),
    ] {
        let g = analyze(&open(&with_code(bytes)).unwrap(), ENTRY);
        assert_eq!(g.instruction_count, 1);
        assert_eq!(g.blocks[0].instructions[0].size, 2);
        assert!(
            g.warnings.iter().any(|s| s.contains(hint)),
            "{bytes:x?} {:?}",
            g.warnings
        );
    }
    for (vector, tail) in [
        (0x35, &[][..]),
        (0x35, &[6, 2]),
        (0x3c, &[0xf9, 6, 1, 2]),
        (0x3c, &[0x19, 0xe8]),
        (0x3e, &[]),
    ] {
        assert!(
            interrupt_hint(vector, tail).is_none(),
            "{vector:x} {tail:x?}"
        );
    }
}

#[test]
fn dos_x87_selected_view_consumes_whole_ops_and_preserves_evidence() {
    let code: &[u8] = &[
        0xb4, 9, // AH survives the known floating-point operations
        0xcd, 0x35, 0x46, 0xfc, // fld dword ptr [bp-4]
        0xcd, 0x35, 0xe8, // fld1
        0xcd, 0x3a, 0xc1, // faddp st1,st0
        0xcd, 0x3c, 0xdb, 0x3d, // fstp tbyte ptr es:[di]
        0xcd, 0x3d, // wait
        0xcd, 0x21, 0xc3,
    ];
    let mut image = open(&with_code(code)).unwrap();
    let ordinary = analyze(&image, ENTRY);
    assert_eq!(ordinary.instruction_count, 2);
    image.dos_x87 = true;
    let g = analyze(&image, ENTRY);
    assert!(
        g.warnings.iter().any(|s| s == view::WARNING),
        "{:?}",
        g.warnings
    );
    let rows = &g.blocks[0].instructions;
    let sizes: Vec<u32> = rows.iter().map(|r| r.size).collect();
    assert_eq!(sizes, [2, 4, 3, 3, 4, 2, 2, 1]);
    let bytes: Vec<_> = rows
        .iter()
        .flat_map(|r| r.bytes.as_slice().iter().copied())
        .collect();
    assert_eq!(bytes, code);
    for r in &rows[1..6] {
        assert!(r.text.contains("assumed x87"), "{r:?}");
        let emu = Emulated::from_record(r).unwrap();
        assert_eq!(emu.size, r.size as usize);
        let mut wrong = r.clone();
        wrong.successors[0] += 1;
        assert!(Emulated::from_record(&wrong).is_none());
    }
    let mut raw_wait = rows[5].clone();
    raw_wait.flow = "trap".into();
    assert!(Emulated::from_record(&raw_wait).is_none());
    let text = pseudo(&g);
    for name in [
        "__dos_int35_emulated_x87_fld_m32",
        "disp16=0xfffc",
        "__dos_int35_emulated_x87_fld1",
        "__dos_int3a_emulated_x87_faddp_st1_st0",
        "__dos_int3c_emulated_x87_fstp_m80",
        "__dos_int3d_emulated_x87_wait",
        "DOS_21h_09h_display_string",
    ] {
        assert!(text.contains(name), "{name}: {text}");
    }
    assert!(!text.contains("__opaque"), "{text}");
    let status = with_code(&[0xb4, 9, 0xcd, 0x3b, 0xe0, 0xcd, 0x21, 0xc3]);
    let mut image = open(&status).unwrap();
    image.dos_x87 = true;
    let g = analyze(&image, ENTRY);
    assert_eq!(g.instruction_count, 3);
    assert!(!pseudo(&g).contains("09h_display_string"));
}

#[test]
fn dos_x87_emulation_rejects_invalid_crossing_and_relocated_operands() {
    for (vector, hardware, rm) in [
        (0x34, 0xd8, 0x06),
        (0x35, 0xd9, 0x06),
        (0x36, 0xda, 0x06),
        (0x37, 0xdb, 0x06),
        (0x38, 0xdc, 0x06),
        (0x39, 0xdd, 0x06),
        (0x3a, 0xde, 0x06),
        (0x3b, 0xdf, 0x06),
    ] {
        let bytes = [0xcd, vector, rm, 0x40, 0, 0xc3];
        for n in 0..5 {
            assert!(Emulated::decode(&bytes[..n], ENTRY).is_none());
        }
        let decoded = Emulated::decode(&bytes, ENTRY).unwrap();
        assert_eq!(decoded.size, 5);
        assert_eq!(
            decoded.op,
            X87::decode(&crate::analysis::decode_x86(
                16,
                &[hardware, rm, 0x40, 0],
                ENTRY
            ))
            .unwrap()
        );
        assert!(Emulated::decode(&bytes, ENTRY + 0xfffc).is_none());
    }
    for (seg, reg) in [Register::DS, Register::SS, Register::CS, Register::ES]
        .into_iter()
        .enumerate()
    {
        for alt in [0, 0x18] {
            let bytes = [0xcd, 0x3c, (seg as u8) << 6 | alt | 1, 6, 4, 1, 0xc3];
            let decoded = Emulated::decode(&bytes, ENTRY).unwrap();
            assert_eq!(decoded.size, 6);
            assert_eq!(decoded.instruction.memory_segment(), reg);
            for n in 0..6 {
                assert!(Emulated::decode(&bytes[..n], ENTRY).is_none());
            }
        }
    }
    for code in [
        &[0xcd, 0x3c, 0x31, 6, 0, 0, 0xc3][..],
        &[0xcd, 0x3c, 0x19, 0xe8, 0xc3],
        &[0xcd, 0x3f, 0xc3],
        &[0xcd, 0x3e, 0xc3],
        &[0xcd, 0x35, 0xd1, 0xc3],
    ] {
        let mut image = open(&with_code(code)).unwrap();
        image.dos_x87 = true;
        let g = analyze(&image, ENTRY);
        assert_eq!(g.instruction_count, 1, "{code:x?}");
        assert_eq!(g.blocks[0].instructions[0].size, 2);
    }
    let mut bytes = with_code(&[0xcd, 0x35, 6, 4, 0, 0xc3]);
    put(&mut bytes, 6, 1);
    let mut image = open(&bytes).unwrap();
    image.dos_x87 = true;
    let g = analyze(&image, ENTRY);
    assert_eq!(g.instruction_count, 1);
    assert!(!pseudo(&g).contains("emulated_x87"));
}

#[test]
fn dos_source_segment_does_not_change_the_destination_segment() {
    use crate::ir::X86WordSegment::*;
    for (prefix, segment, name) in [
        (0x2e, Cs, "_cs"),
        (0x26, Es, "_es"),
        (0x36, Ss, "_ss"),
        (0x3e, Ds, ""),
    ] {
        let g = analyze(
            &open(&with_code(&[prefix, 0xf3, 0xa4, 0xc3])).unwrap(),
            ENTRY,
        );
        let ir = lift_function(&g);
        assert!(matches!(&ir.blocks[0].instructions[0].effects[..],
            [Effect::X86WordString { source_segment, .. }] if *source_segment == segment));
        let s = pseudo(&g);
        assert!(
            s.contains(&format!("__x86_rep_movsb{name}"))
                && s.contains(segment.root())
                && s.contains("ES")
                && s.contains("SI")
                && s.contains("DI"),
            "{s}"
        );
        if segment != Ds {
            assert!(!s.contains("DS"), "{s}");
        }
    }
}

#[test]
fn math_and_strings_reach_the_dos_listing() {
    for (bytes, expected) in [
        ([0xf7, 0xe3], "mul16"),
        ([0xf7, 0xeb], "imul16"),
        ([0xf7, 0xf3], "div16"),
        ([0xf7, 0xfb], "idiv16"),
        ([0xf6, 0xf3], "div8"),
        ([0xf3, 0xa4], "rep_movsb"),
        ([0xf3, 0xab], "rep_stosw"),
    ] {
        let b = with_code(&[bytes[0], bytes[1], 0xcb]);
        let graph = analyze(&open(&b).unwrap(), ENTRY);
        let ir = lift_function(&graph);
        assert_eq!(ir.blocks[0].instructions[0].status, LiftStatus::Exact);
        let text = pseudo(&graph);
        assert!(
            text.contains(expected) && !text.contains("__opaque"),
            "{expected}: {text}"
        );
    }
    for bytes in [
        [0x67, 0xf3, 0xa4],
        [0x66, 0xf3, 0xab],
        [0x64, 0xf3, 0xa4], // FS is outside the real-mode segment model
        [0x65, 0xf3, 0xa4],
        [0x66, 0xf7, 0xe3],
    ] {
        let graph = analyze(
            &open(&with_code(&[bytes[0], bytes[1], bytes[2], 0xcb])).unwrap(),
            ENTRY,
        );
        assert_ne!(
            lift_function(&graph).blocks[0].instructions[0].status,
            LiftStatus::Exact
        );
    }
}
