use super::*;
use crate::jvm::{pseudocode_input, tests::class_with_method};

fn run(
    descriptor: &[u8],
    code: &[u8],
    words: u16,
    receiver: bool,
    handlers: &[(u16, u16, u16)],
) -> JvmPseudocode {
    let mut tail = (handlers.len() as u16).to_be_bytes().to_vec();
    for &(start, end, handler) in handlers {
        for value in [start, end, handler, 0] {
            tail.extend(value.to_be_bytes());
        }
    }
    tail.extend([0, 0]);
    let mut bytes = class_with_method(descriptor, code, &tail);
    let method = pseudocode_input(&bytes, 0, 16_384, PseudocodeProfile::CURRENT)
        .unwrap()
        .method;
    let start = method.code.unwrap().file_offset;
    bytes[start - 8..start - 6].copy_from_slice(&8u16.to_be_bytes());
    bytes[start - 6..start - 4].copy_from_slice(&words.to_be_bytes());
    if receiver {
        bytes[method.file_offset + 1] &= !8;
    }
    let input = pseudocode_input(&bytes, 0, 16_384, PseudocodeProfile::CURRENT).unwrap();
    render(&bytes, &input, PseudocodeProfile::CURRENT)
}

fn check(desc: &[u8], code: &[u8], words: u16) -> JvmPseudocode {
    run(desc, code, words, false, &[])
}

fn invalid(result: JvmPseudocode, at: usize, slot: usize) {
    assert_eq!(result.status, "failed", "{:?}", result.diagnostics);
    let row = result.lines.iter().find(|row| row.offset == at).unwrap();
    assert!(row.reachable && row.text.starts_with("opaque "), "{row:?}");
    assert!(row.stack_after.is_none());
    assert!(
        result
            .diagnostics
            .iter()
            .any(|reason| reason.starts_with(&format!("L{at}:"))
                && reason.contains(&format!("local {slot}"))),
        "{:?}",
        result.diagnostics
    );
}

fn valid(result: JvmPseudocode) {
    assert_eq!(result.status, "complete", "{:?}", result.diagnostics);
    assert!(result.diagnostics.is_empty());
}

#[test]
fn jvm_locals_require_a_reaching_assignment_in_the_requested_category() {
    valid(check(b"(I)I", &[0x1a, 4, 0x60, 0x3c, 0x1b, 0xac], 2));
    invalid(check(b"(I)I", &[0x1a, 4, 0x60, 0x57, 0x1b, 0xac], 2), 4, 1);
    invalid(check(b"(F)I", &[3, 0x3c, 0x1a, 0xac], 2), 2, 0);
    invalid(check(b"()V", &[0x84, 0, 1, 0xb1], 1), 0, 0);
    valid(check(b"(I)V", &[0x84, 0, 1, 0xb1], 1));
    invalid(check(b"(F)V", &[0x84, 0, 1, 0xb1], 1), 0, 0);
    invalid(check(b"()Ljava/lang/Object;", &[0x2a, 0xb0], 1), 0, 0);
    valid(run(b"()Ljava/lang/Object;", &[0x2a, 0xb0], 1, true, &[]));
    // Receiver, int, long, double, object, array occupy eight words.
    valid(run(
        b"(IJDLjava/lang/Object;[I)[I",
        &[0x19, 7, 0xb0],
        8,
        true,
        &[],
    ));
}

#[test]
fn jvm_locals_invalidate_both_halves_of_a_pair_and_allow_reuse() {
    valid(check(b"(J)J", &[5, 0x3d, 0x1e, 0x1c, 0x85, 0x61, 0xad], 3));
    invalid(
        check(b"(J)J", &[5, 0x3c, 0x1e, 0x1b, 0x85, 0x61, 0xad], 3),
        2,
        0,
    );
    invalid(check(b"(J)J", &[4, 0x3b, 0x1e, 0xad], 2), 2, 0);
    invalid(check(b"(D)D", &[4, 0x3c, 0x26, 0xaf], 2), 2, 0);
    invalid(check(b"(J)I", &[0x1b, 0xac], 2), 0, 1);
    invalid(check(b"(III)I", &[0x0e, 0x48, 0x1c, 0xac], 3), 2, 2);
    invalid(check(b"(D)D", &[0x09, 0x40, 0x26, 0xaf], 3), 2, 0);
    valid(check(b"(D)D", &[4, 0x3c, 0x0e, 0x47, 0x26, 0xaf], 2));
    valid(check(b"(J)I", &[4, 0x3c, 0x1b, 0xac], 2));
}

#[test]
fn jvm_locals_merge_both_branches_and_revisit_loop_headers() {
    // if (arg) l1 = 1; else l1 = 2; return l1
    let both = [0x1a, 0x99, 0, 8, 4, 0x3c, 0xa7, 0, 5, 5, 0x3c, 0x1b, 0xac];
    valid(check(b"(I)I", &both, 2));
    for store in [5, 10] {
        let mut path = both;
        path[store] = 0x57;
        invalid(check(b"(I)I", &path, 2), 11, 1);
    }
    let mut conflict = both.to_vec();
    conflict[9..11].copy_from_slice(&[0x0b, 0x44]); // fconst_0; fstore_1
    invalid(check(b"(I)I", &conflict, 2), 11, 1);
    conflict.splice(11..11, [3, 0x3c]);
    valid(check(b"(I)I", &conflict, 2)); // a fresh assignment repairs the merge
    let mut back = [
        3, 0x3c, 0x1b, 0x9a, 0, 8, 0x0b, 0x44, 0xa7, 0xff, 0xfa, 3, 0xac,
    ];
    invalid(check(b"()I", &back, 2), 2, 1);
    back[6..8].copy_from_slice(&[4, 0x3c]);
    valid(check(b"()I", &back, 2));
    // A dead local read is kept in the instruction inventory.
    let dead = check(b"()V", &[0xa7, 0, 4, 0x1a, 0xb1], 1);
    assert!(!dead.lines[1].reachable);
    valid(dead);
}

#[test]
fn jvm_locals_feed_handlers_the_frame_before_each_protected_instruction() {
    // l1 changes from int to float inside the method. The handler drops
    // the exception and reads l1 as int.
    let code = [4, 0x3c, 0x0b, 0x44, 3, 0xac, 0x57, 0x1b, 0xac];
    let checked = |regions: &[(u16, u16, u16)]| run(b"()I", &code, 2, false, regions);
    valid(checked(&[(2, 4, 6)])); // the store at 3 is last
    invalid(checked(&[(1, 4, 6)]), 7, 1); // l1 has not been set at 1
    invalid(checked(&[(2, 5, 6)]), 7, 1); // l1 contains a float at 4
    invalid(checked(&[(2, 3, 6), (4, 5, 6)]), 7, 1);
}

#[test]
fn jvm_locals_handle_wide_slots_without_allocating_a_full_frame_per_instruction() {
    let inc = [0xc4, 0x84, 0xff, 0xfe, 0xff, 0xff];
    let mut code = vec![3, 0xc4, 0x36, 0xff, 0xfe];
    for _ in 0..8_000 {
        code.extend(inc);
    }
    code.extend([0xc4, 0x15, 0xff, 0xfe, 0xac]);
    let result = check(b"()I", &code, u16::MAX);
    assert_eq!(result.lines.len(), 8_004);
    valid(result);
    invalid(check(b"()I", &code[5..], u16::MAX), 0, 65_534);
    let damaged = [
        0x09, 0xc4, 0x37, 1, 0, 3, 0xc4, 0x36, 1, 1, 0xc4, 0x16, 1, 0, 0xad,
    ];
    invalid(check(b"()J", &damaged, 258), 10, 256);
}

#[test]
fn jvm_locals_charge_shared_join_storage_and_keep_a_bounded_prefix_of_diagnostics() {
    // A legal shape with hundreds of simultaneously demanded categories.
    // Each conditional edge joins a NOP on the way to the next branch.
    let mut code = Vec::new();
    for index in 0..512u16 {
        code.extend([3, 0xc4, 0x36]); // iconst_0; wide istore
        code.extend(index.to_be_bytes());
    }
    for _ in 0..1100 {
        code.extend([3, 0x99, 0, 4, 0]);
    }
    for index in 0..512u16 {
        code.extend([0xc4, 0x15]); // wide iload
        code.extend(index.to_be_bytes());
        code.push(0x57);
    }
    code.push(0xb1);
    let result = check(b"()V", &code, 512);
    assert_eq!(result.status, "partial");
    assert_eq!(result.lines.len(), 512 * 4 + 1100 * 3 + 1);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.contains("local variable saved frame budget"))
    );
    assert_eq!(result.lines.last().unwrap().text, "return");
}

#[test]
fn jvm_locals_recheck_all_switch_edges_and_skip_unknown_subroutines() {
    // iload_0; lookupswitch {7: 22, default: 20}; two paths merge at 22.
    let mut code = vec![0x1a, 0xab, 0, 0];
    for value in [19i32, 1, 7, 21] {
        code.extend(value.to_be_bytes());
    }
    // Default overwrites l1. The other case can get to 22 directly.
    code.extend([4, 0x3c, 0x1b, 0xac]);
    invalid(check(b"(I)I", &code, 2), 22, 1);
    valid(check(b"(II)I", &code, 2));
    // The semantics of a returnAddress aren't handled. A continuation
    // after a legacy jsr is not proof of a missing local assignment.
    let result = check(b"()I", &[0xa8, 0, 5, 0x1a, 0xac, 0x4c, 4, 0x3b, 0xa9, 1], 2);
    assert_eq!(result.status, "partial", "{:?}", result.diagnostics);
}

#[test]
fn handler_outside_the_inline_preview_reaches_its_own_block() {
    let code = [0x00, 0xb1, 0x4b, 0xb1, 0x4b, 0xb1];
    let mut handlers = vec![(0, 1, 2); 64];
    handlers.push((0, 1, 4));
    let result = run(b"()V", &code, 1, false, &handlers);
    assert_eq!(result.status, "complete", "{:?}", result.diagnostics);
    assert!(result.lines.iter().all(|line| line.reachable));
    assert_eq!(result.lines[4].stack_before, Some(1));
    handlers[64].2 = 6;
    let invalid = run(b"()V", &code, 1, false, &handlers);
    assert_eq!(invalid.status, "failed");
    assert_eq!(invalid.lines.len(), code.len());
    assert!(invalid.diagnostics.iter().any(|s| s.contains("target L6")));
}
