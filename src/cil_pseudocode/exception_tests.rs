use super::*;
use crate::clr::ClrExceptionRegion;

fn clause(
    kind: &'static str,
    start: u32,
    end: u32,
    handler: u32,
    after: u32,
) -> ClrExceptionRegion {
    ClrExceptionRegion {
        section_file_offset: 0x500,
        file_offset: 0x504,
        size: 12,
        kind,
        flags: match kind {
            "catch" => 0,
            "filter" => 1,
            "finally" => 2,
            "fault" => 4,
            _ => unreachable!(),
        },
        try_il_offset: start,
        try_length: end - start,
        handler_il_offset: handler,
        handler_length: after - handler,
        catch_type_token: (kind == "catch").then_some(0x01000001),
        filter_il_offset: (kind == "filter").then_some(end),
    }
}

pub(super) fn body(code: &[u8], regions: Vec<ClrExceptionRegion>) -> ClrBody {
    ClrBody {
        format: "fat",
        header_size: 12,
        code_file_offset: 0x100,
        code_size: code.len(),
        max_stack: 3,
        local_signature_token: 0,
        initializes_locals: false,
        has_extra_sections: !regions.is_empty(),
        exception_regions_status: if regions.is_empty() {
            "absent"
        } else {
            "complete"
        },
        exception_regions_error: None,
        exception_regions: regions,
    }
}

pub(super) fn analyze(code: &[u8], body: &ClrBody, strict: bool) -> CilPseudocode {
    let result = render_with_options(
        code,
        body,
        Some(CilStackSignature {
            argument_count: 0,
            local_count: 0,
            return_slots: 0,
        }),
        None,
        RenderOptions {
            object_semantics: true,
            resolve_names: true,
            check_regions: strict,
            extended_prefixes: strict,
        },
    );
    assert_eq!(result.decoded_bytes, code.len());
    for line in &result.lines {
        assert_eq!(line.file_offset, 0x100 + line.il_offset);
        assert_eq!(line.bytes_hex.len(), line.size * 2);
    }
    result
}

fn changed(code: &[u8], regions: Vec<ClrExceptionRegion>, diagnostic: &str) {
    let body = body(code, regions);
    let old = analyze(code, &body, false);
    assert_eq!(old.status, "complete", "{:?}", old.diagnostics);
    let new = analyze(code, &body, true);
    assert_eq!(new.status, "failed", "{:?}", new.diagnostics);
    assert!(
        new.diagnostics.iter().any(|d| d.contains(diagnostic)),
        "{:?}",
        new.diagnostics
    );
    assert_eq!(old.lines.len(), new.lines.len());
    for (a, b) in old.lines.iter().zip(&new.lines) {
        assert_eq!(a.bytes_hex, b.bytes_hex);
        assert_eq!(a.il_offset, b.il_offset);
    }
}

#[test]
fn orphan_handlers_and_extra_stack_values_fail_without_losing_bytes() {
    changed(&[0xdc], vec![], "endfinally");
    changed(&[0xfe, 0x1a], vec![], "rethrow");
    changed(&[0x17, 0xfe, 0x11], vec![], "endfilter");
    changed(
        &[0x16, 0x17, 0xfe, 0x0f, 0x26, 0x26, 0x2a],
        vec![],
        "localloc",
    );
    changed(
        &[0, 0xde, 6, 0x17, 0xfe, 0x11, 0x26, 0xde, 0, 0x2a],
        vec![clause("filter", 0, 3, 6, 9)],
        "exactly one result",
    );
    changed(
        &[0x16, 0x26, 0xde, 1, 0xdc, 0x2a],
        vec![clause("finally", 1, 4, 4, 5)],
        "empty entry stack",
    );
}

#[test]
fn illegal_branches_leave_placement_and_fallthrough_have_locations() {
    changed(
        &[0, 0x2b, 2, 0, 0xdc, 0x2a],
        vec![clause("finally", 0, 3, 3, 5)],
        "IL_0001",
    );
    changed(
        &[0, 0xde, 2, 0xde, 0, 0x2a],
        vec![clause("finally", 0, 3, 3, 5)],
        "IL_0003",
    );
    changed(
        &[0, 0xdc],
        vec![clause("finally", 0, 1, 1, 2)],
        "handler boundary",
    );
    changed(
        &[0x2a, 0x26, 0xde, 0, 0x2a],
        vec![clause("catch", 0, 1, 1, 4)],
        "ret or jmp",
    );
    changed(
        &[0x2b, 1, 0, 0, 0xde, 1, 0xdc, 0x2a],
        vec![clause("finally", 2, 6, 6, 7)],
        "middle",
    );
    changed(
        &[0, 0xde, 2, 0, 0xdc, 0x2a],
        vec![clause("finally", 0, 4, 3, 5)],
        "overlaps",
    );
    changed(
        &[0, 0xde, 7, 0x26, 0, 0x2b, 0xfe, 0x26, 0xde, 0, 0x2a],
        vec![clause("filter", 0, 3, 7, 10)],
        "does not end",
    );
}

#[test]
fn a_late_switch_edge_cannot_jump_past_the_finally_clause() {
    let mut code = [
        0x16, 0x45, 2, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0xde, 1, 0xdc, 0x2a,
    ];
    changed(&code, vec![clause("finally", 0, 16, 16, 17)], "IL_0001");
    code[10] = 0;
    let valid = analyze(
        &code,
        &body(&code, vec![clause("finally", 0, 16, 16, 17)]),
        true,
    );
    assert_eq!(valid.status, "complete", "{:?}", valid.diagnostics);
}

#[test]
fn nested_scopes_and_all_32_shared_catches_keep_valid_leave_and_rethrow() {
    let code = [0, 0xde, 4, 0, 0xdc, 0, 0xdc, 0x2a];
    let sections = vec![clause("finally", 0, 3, 3, 5), clause("finally", 0, 5, 5, 7)];
    let valid = analyze(&code, &body(&code, sections), true);
    assert_eq!(valid.status, "complete", "{:?}", valid.diagnostics);
    let mut code = vec![0, 0xde, 96];
    let mut sections = Vec::new();
    for i in 0..32 {
        let pc = code.len() as u32;
        let mut row = clause("catch", 0, 3, pc, pc + 3);
        row.catch_type_token = Some(0x01000001 + i);
        sections.push(row);
        if i == 31 {
            // Leave from the last catch to the second instruction of its own try.
            code.extend([0x26, 0xde, (1i32 - (pc as i32 + 3)) as i8 as u8]);
        } else {
            code.extend([0x26, 0xfe, 0x1a]);
        }
    }
    code.push(0x2a);
    let valid = analyze(&code, &body(&code, sections), true);
    assert_eq!(valid.status, "complete", "{:?}", valid.diagnostics);
    assert_eq!(valid.lines[64].stack_before, Some(1));
}

#[test]
fn a_truncated_clause_list_is_never_treated_as_a_complete_region_map() {
    let code = [0xfe, 0x1a];
    let mut missing = body(&code, vec![]);
    missing.has_extra_sections = true;
    missing.exception_regions_status = "partial";
    let partial = analyze(&code, &missing, true);
    assert_eq!(partial.status, "partial");
    assert!(partial.lines[0].text.contains("opaque"));
    assert!(partial.lines[0].stack_before.is_none());
}
