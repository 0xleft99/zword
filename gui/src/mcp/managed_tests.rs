// theme-lint: 0
use super::*;

fn request(screen: Screen) -> Request {
    Source {
        id: "a".repeat(64),
        member: None,
    }
    .request(screen)
}

fn read(r: &Request, reply: &Value) -> Result<Page> {
    r.read(None, &mut |_, args| {
        assert!(args["path"].is_null());
        assert_eq!(args["binary_id"], "a".repeat(64));
        Ok(reply.clone())
    })
}

#[test]
fn token_and_index_selectors_stay_in_the_function_inventory() {
    assert_eq!(Managed::Cil.parse(" 0X0600000A ", 10), Some(0x0600_000a));
    assert_eq!(Managed::Cil.parse("06000001", 1), Some(0x0600_0001));
    for invalid in [
        "06000000",
        "06000002",
        "07000001",
        "0x0600000011",
        "0x100000000",
        "1",
        "-1",
    ] {
        assert_eq!(Managed::Cil.parse(invalid, 1), None, "{invalid}");
    }
    assert_eq!(Managed::Wasm.parse("0", 0), None);
    assert_eq!(Managed::Wasm.parse("0", 1), Some(0));
    assert_eq!(Managed::Wasm.parse("131", 131), None);
    assert_eq!(Managed::Wasm.parse("0x10", 131), None);
}

#[test]
fn a_native_pe_can_reuse_only_the_verified_import() {
    let key = "a".repeat(64);
    let native = json!({"binary_id":key,"observed":{"kind":"pe","size":4096}});
    let open = |reply: Value| {
        Request::open_managed(&key, "input.exe", Managed::Cil, &mut |tool, args| {
            assert_eq!(tool, "inspect_artifact");
            assert_eq!(args["path"], "input.exe");
            assert_eq!(args["pdb"], false);
            Ok(reply.clone())
        })
    };
    assert!(open(native.clone()).unwrap().is_none());
    let mut wrong = native.clone();
    wrong["binary_id"] = json!("b".repeat(64));
    assert!(open(wrong).is_err());
    let mut damaged = native;
    damaged["observed"]["clr"] = json!({"status":"failed","error":"missing MethodDef table"});
    let page = open(damaged).unwrap().unwrap();
    assert_eq!(page.status, Status::Failed);
    assert_eq!(page.notes, ["missing MethodDef table"]);
}

#[test]
fn cil_checks_methoddef_order_and_file_span_even_for_mixed_mode() {
    let r = request(Screen::ManagedMethods(Managed::Cil));
    let mut reply = json!({"binary_id":"a".repeat(64),"observed":{"kind":"pe","size":128,
    "clr":{"status":"partial","page":{
        "status":"partial","coverage":"method_defs_with_native_content",
        "start":0,"total_methods":1,"next":null,"methods":[{
            "token":0x0600_0001u32,"name":"Switch","body_status":"complete","rva":12800,
            "body":{"code_file_offset":120,"code_size":8,"exception_regions":[]}
        }]}}}});
    let page = read(&r, &reply).unwrap();
    assert!(page.notes[0].contains("Native functions"));
    assert!(page.rows[0].label.contains("Switch"));
    reply["observed"]["clr"]["page"]["methods"][0]["token"] = json!(0x0600_0002u32);
    assert!(read(&r, &reply).is_err());
    reply["observed"]["clr"]["page"]["methods"][0]["token"] = json!(0x0600_0001u32);
    reply["observed"]["clr"]["page"]["methods"][0]["body"]["code_size"] = json!(9);
    assert!(read(&r, &reply).is_err());
}

#[test]
fn cil_paged_read_pins_the_body_and_requires_contiguous_evidence() {
    let pin = "b".repeat(64);
    let r = request(Managed::Cil.code(0x0600_0001, Some(pin.clone())));
    let mut reply = json!({"artifact":{"artifact_id":pin,"binary_id":"a".repeat(64),
        "semantic_format":"cil_pseudocode","token":0x0600_0001u32,"input_size":102,
        "line_count":2,"decoded_bytes":2,"diagnostics":[],"status":"complete",
        "source":{"code_file_offset":100,"code_size":2}},
        "offset":0,"next_offset":1,"lines":[{"text":"nop","file_offset":100,
        "il_offset":0,"size":1,"mnemonic":"nop","bytes_hex":"00"}]});
    let next = read(&r, &reply).unwrap().next.unwrap();
    assert!(read(&next, &reply).is_err());
    reply["offset"] = json!(1);
    reply["next_offset"] = Value::Null;
    assert!(read(&next, &reply).is_err());
    reply["lines"][0]["file_offset"] = json!(101);
    reply["lines"][0]["il_offset"] = json!(1);
    assert!(read(&next, &reply).unwrap().next.is_none());
    for (key, value) in [
        ("artifact_id", json!("c".repeat(64))),
        ("binary_id", json!("c".repeat(64))),
        ("semantic_format", json!("cil_control_flow")),
        ("token", json!(0x0600_0002u32)),
        ("line_count", json!(3)),
        ("decoded_bytes", json!(1)),
    ] {
        let mut bad = reply.clone();
        bad["artifact"][key] = value;
        assert!(read(&next, &bad).is_err(), "{key}");
    }
    reply["lines"][0]["bytes_hex"] = json!("7g");
    assert!(read(&next, &reply).is_err());
}

#[test]
fn wasm_export_aliases_require_an_existing_function_and_a_progressing_cursor() {
    let r = request(Screen::WasmLinks { imports: false });
    let mut reply = json!({"binary_id":"a".repeat(64),"observed":{"kind":"wasm","size":30,"wasm":{
        "function_bodies_validated":false,"status":"complete","function_count":1,
        "import_count":0,"export_count":2,"exports":[{"index":0,"name":"alias",
        "kind":"func","byte_offset":12}],"offset":0,"next_offset":1}}});
    let p = read(&r, &reply).unwrap();
    assert_eq!(p.next.unwrap().offset, 1);
    assert_eq!(
        p.rows[0].next.as_ref().unwrap().screen,
        Managed::Wasm.code(0, None)
    );
    reply["observed"]["wasm"]["next_offset"] = json!(0);
    assert!(read(&r, &reply).is_err());
    reply["observed"]["wasm"]["next_offset"] = json!(1);
    reply["observed"]["wasm"]["exports"][0]["index"] = json!(1);
    assert!(read(&r, &reply).is_err());
}

#[test]
fn wasm_completed_body_requires_validation_modeled_operators_and_the_end_byte() {
    let pin = "b".repeat(64);
    let r = request(Managed::Wasm.code(0, Some(pin.clone())));
    let reply = json!({"artifact":{"artifact_id":pin,"binary_id":"a".repeat(64),
        "semantic_format":"wasm_pseudocode","index":0,"module_size":32,"operator_count":1,
        "unmodeled_operator_count":0,"function_body_validated":true,"status":"complete",
        "function":{"index":0,"body":{"byte_offset":30,"byte_size":2}}},
        "offset":0,"next_offset":null,"lines":[{"operator_index":0,"text":"return_values(0);",
        "source":{"byte_offset":31,"byte_size":1},"bytes":"0b","modeled":true,"indent":0}]});
    assert_eq!(read(&r, &reply).unwrap().total, 1);
    for (path, value) in [
        ("/artifact/function_body_validated", json!(false)),
        ("/artifact/unmodeled_operator_count", json!(1)),
        ("/artifact/function/index", json!(1)),
        ("/lines/0/modeled", json!(false)),
        ("/lines/0/source/byte_offset", json!(30)),
        ("/lines/0/source/byte_size", json!(2)),
        ("/lines/0/operator_index", json!(1)),
    ] {
        let mut bad = reply.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(read(&r, &bad).is_err(), "{path}");
    }
}

#[test]
fn completed_wasm_sweep_rejects_pending_rows_and_changed_plan_ids() {
    let plan = "b".repeat(64);
    let r = request(Screen::ManagedSweep {
        kind: Managed::Wasm,
        sweep_id: Some(plan.clone()),
        advance: false,
    });
    let mut progress = json!({"binary_id":"a".repeat(64),"sweep_id":plan,"status":"complete",
        "function_count":1,"imported_function_count":0,"pending":0,"complete":1,
        "partial":0,"unsupported":0,"failed":0});
    let mut page = json!({"binary_id":"a".repeat(64),"sweep_id":plan,"offset":0,"next_offset":null,
        "entries":[{"function_index":0,"imported":false,"result":{"status":"complete",
            "artifact_id":"c".repeat(64)}}]});
    let go = |p: &Value, rows: &Value| {
        r.read(None, &mut |tool, _| {
            Ok(match tool {
                "wasm_sweep_progress" => p.clone(),
                "read_wasm_sweep" => rows.clone(),
                _ => panic!("unexpected {tool}"),
            })
        })
    };
    assert!(go(&progress, &page).is_ok());
    progress["status"] = json!("partial");
    assert!(go(&progress, &page).is_err());
    progress["status"] = json!("complete");
    page["sweep_id"] = json!("d".repeat(64));
    assert!(go(&progress, &page).is_err());
    page["sweep_id"] = json!(plan);
    page["entries"][0]["result"] = Value::Null;
    assert!(go(&progress, &page).is_err());
}
