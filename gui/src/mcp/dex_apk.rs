// theme-lint: 0
//! Navigation from a verified APK to its existing materialization, ABI,
//! resource and sweep evidence. History requests never advance a sweep.
use super::{
    JniExport, LIMIT, Page, Request, Result, Row, Screen, Source, id, label, method_id, number,
    problem, require, text,
};
use serde_json::{Value, json};

const WINDOW: usize = 8;

fn value_text(value: &Value) -> String {
    if let Some(text) = value["string"]["text"].as_str() {
        return text::label(text);
    }
    let Some(data) = value["value_data"].as_u64() else {
        return String::new();
    };
    match value["value_type"].as_u64() {
        Some(1) => format!("@{data:#010x}"),
        Some(0x10) => (data as i32).to_string(),
        Some(0x12) => (data != 0).to_string(),
        Some(ty) => format!("type {ty:#x}  ·  {data:#x}"),
        None => String::new(),
    }
}

fn sweep_notes(page: &mut Page, progress: &Value, total: usize) -> Result<()> {
    let mut counts = Vec::new();
    let mut sum = 0usize;
    for key in ["complete", "partial", "unsupported", "failed", "pending"] {
        let n = number(&progress[key])?;
        sum = sum.checked_add(n).ok_or("Sweep count overflow.")?;
        counts.push(format!("{n} {key}"));
    }
    require(sum == total)?;
    page.pending = number(&progress["pending"])?;
    page.notes.push(counts.join("  ·  "));
    Ok(())
}

impl Request {
    pub(super) fn read_apk(
        &self,
        call: &mut dyn FnMut(&str, Value) -> Result<Value>,
    ) -> Result<Page> {
        let binary = &self.source.id;
        let offset = self.offset;
        match &self.screen {
            Screen::Package { advance } => {
                let reply = call(
                    "analyze_android_apk",
                    json!({
                        "binary_id":binary,"offset":offset,"limit":WINDOW,
                        "max_methods":if *advance {16} else {0}, "max_functions":if *advance {8} else {0},
                        "jni_limit":0,
                    }),
                )?;
                require(reply["binary_id"] == *binary && reply["schema_version"] == 1)?;
                let mut location = self.clone();
                location.screen = Screen::Package { advance: false };
                let mut page = location.page("APK analysis".into(), &reply);
                let inventory = &reply["inventory"];
                page.notes.push(format!(
                    "{} ZIP entries  ·  {} DEX  ·  {} libraries  ·  {} resource XML files",
                    number(&inventory["archive_entries"])?,
                    number(&inventory["dex"])?,
                    number(&inventory["native_libraries"])?,
                    number(&inventory["resource_xml"])?,
                ));
                if inventory["duplicate_names"] != 0 || inventory["invalid_names"] != 0 {
                    page.notes.push(format!(
                        "{} duplicate names  ·  {} invalid names",
                        number(&inventory["duplicate_names"])?,
                        number(&inventory["invalid_names"])?
                    ));
                }
                let items = page.rows(
                    &reply,
                    "members",
                    "offset",
                    number(&inventory["selected"])?,
                    "next_offset",
                )?;
                require(items.len() <= WINDOW)?;
                let mut previous = None;
                for item in items {
                    let index = number(&item["index"])?;
                    require(
                        index < number(&inventory["archive_entries"])?
                            && previous.is_none_or(|i| i < index),
                    )?;
                    previous = Some(index);
                    let name = label(&item["name"])?;
                    let status = label(&item["status"])?;
                    let report = &item["detail"];
                    let mut detail = vec![
                        format!("ZIP #{index}"),
                        status,
                        format!("{} bytes", number(&item["size"])?),
                    ];
                    if let Some(reason) = item["message"].as_str() {
                        detail.push(text::label(reason));
                    }
                    let sweep = &report["sweep"];
                    let next = if item["binary_id"].is_string() {
                        let source = Source {
                            id: id(&item["binary_id"])?,
                            member: Some(name.clone()),
                        };
                        let origin = id(&item["origin_id"])?;
                        if sweep.is_object() {
                            require(sweep["binary_id"] == source.id)?;
                            let pending = number(&sweep["pending"])?;
                            page.pending = page
                                .pending
                                .checked_add(pending)
                                .ok_or("Sweep count overflow.")?;
                            detail.push(format!("{pending} pending"));
                        }
                        match item["role"].as_str() {
                            Some("manifest") if report["manifest"].is_object() => {
                                detail.push(value_text(&report["manifest"]["package"]));
                                Some(source.request(Screen::Manifest { origin }))
                            }
                            Some("resource_table") if report["resource_id"].is_string() => {
                                require(
                                    report["binary_id"] == source.id
                                        && report["origin_id"] == origin,
                                )?;
                                detail.push(format!("{} rows", number(&report["row_count"])?));
                                Some(source.request(Screen::Resources {
                                    origin,
                                    pin: id(&report["resource_id"])?,
                                }))
                            }
                            Some("dex") if sweep.is_object() => {
                                detail.push(format!(
                                    "{} classes  ·  {} methods",
                                    number(&report["classes"])?,
                                    number(&sweep["method_count"])?
                                ));
                                Some(source.request(Screen::Classes))
                            }
                            Some("native_library") if sweep.is_object() => {
                                detail.push(format!(
                                    "{}  ·  {} candidates",
                                    label(&report["architecture"])?,
                                    number(&sweep["candidate_count"])?
                                ));
                                Some(source.request(Screen::NativeSweep {
                                    pin: id(&sweep["sweep_id"])?,
                                    advance: false,
                                }))
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    page.rows.push(Row {
                        label: name,
                        detail: detail.join("  ·  "),
                        next,
                    });
                }
                let total = number(&reply["jni"]["total"])?;
                if total != 0 {
                    page.notes.push(format!(
                        "{total} native declarations in these members  ·  runtime linking unknown"
                    ));
                    page.next_window = Some(self.source.request(Screen::Jni { window: offset }));
                }
                Ok(page)
            }
            Screen::Jni { window } => {
                let reply = call(
                    "analyze_android_apk",
                    json!({
                        "binary_id":binary,"offset":window,"limit":WINDOW,"max_methods":0,"max_functions":0,
                        "jni_offset":offset,"jni_limit":1,
                    }),
                )?;
                require(reply["binary_id"] == *binary && reply["offset"] == *window)?;
                let bindings = &reply["jni"];
                let entries = bindings["rows"].as_array().ok_or_else(|| problem(&reply))?;
                require(bindings["offset"] == offset && entries.len() == 1)?;
                let entry = &entries[0];
                let mut page = self.page("JNI declarations".into(), entry);
                page.total = number(&bindings["total"])?;
                require(offset < page.total)?;
                if offset + 1 < page.total {
                    require(bindings["next_offset"] == offset + 1)?;
                    page.next = Some(Request {
                        offset: offset + 1,
                        ..self.clone()
                    });
                } else {
                    require(bindings["next_offset"].is_null())?
                }
                let dex = number(&entry["dex_member_index"])?;
                let class = number(&entry["class_index"])?;
                let method = method_id(&entry["method_index"])?;
                page.notes.push(format!(
                    "ZIP #{dex}  ·  Class #{class}  ·  Method #{method}  ·  Runtime linking unknown"
                ));
                if let Some(name) = entry["method"].as_str() {
                    page.notes.push(format!(
                        "{} → {}",
                        label(&entry["class"])?,
                        text::label(name)
                    ));
                }
                if let Some(reason) = entry["message"].as_str() {
                    page.notes.push(text::label(reason));
                }
                let candidates = entry["candidates"]
                    .as_array()
                    .ok_or("Missing JNI candidates.")?;
                require(candidates.len() <= 4)?;
                for found in candidates {
                    let elf = number(&found["elf_member_index"])?;
                    let next = if found["status"] == "complete" {
                        Some(self.source.request(Screen::Binding {
                            pin: id(&found["binding_id"])?,
                            dex,
                            elf,
                            class,
                            method,
                        }))
                    } else {
                        None
                    };
                    let target = found["symbol"]
                        .as_str()
                        .or(found["message"].as_str())
                        .unwrap_or_default();
                    page.rows.push(Row {
                        label: format!("{}  ·  {}", label(&found["abi"])?, text::label(target)),
                        detail: format!(
                            "ZIP #{elf}  ·  {}  ·  {}",
                            label(&found["status"])?,
                            text::label(found["address"].as_str().unwrap_or_default())
                        ),
                        next,
                    });
                }
                Ok(page)
            }
            Screen::Binding {
                pin,
                dex,
                elf,
                class,
                method,
            } => {
                let reply = call("read_android_jni_binding", json!({"binding_id":pin}))?;
                require(
                    reply["binding_id"] == *pin
                        && reply["parent_binary_id"] == *binary
                        && reply["dex_member"]["index"] == *dex
                        && reply["elf_member"]["index"] == *elf
                        && reply["class_index"] == *class
                        && reply["method_index"] == *method,
                )?;
                let evidence = &reply["evidence"];
                let declaration = &evidence["declaration"];
                let export = &evidence["candidate"];
                require(
                    evidence["status"] == "complete" && evidence["runtime_resolution"] == "unknown",
                )?;
                let mut page = self.page("Static JNI match".into(), evidence);
                page.notes.push("Runtime resolution is unknown.".into());
                for (title, detail) in [
                    (
                        "Declaration",
                        super::method_label(&declaration["method"]["method"])?,
                    ),
                    ("JNI signature", label(&declaration["jni_signature"])?),
                    ("Loaded library", label(&evidence["loader"]["library"])?),
                    ("ZIP member", label(&reply["elf_member"]["name"])?),
                    ("Export", label(&export["symbol"])?),
                    (
                        "Entry",
                        format!(
                            "{}  ·  file {:#x}",
                            label(&export["address"])?,
                            number(&export["code_file_offset"])?
                        ),
                    ),
                    ("ELF ID", id(&reply["elf_member"]["binary_id"])?),
                ] {
                    page.rows.push(Row {
                        label: title.into(),
                        detail,
                        next: None,
                    });
                }
                let address = label(&export["address"])?;
                require(
                    address
                        .strip_prefix("0x")
                        .is_some_and(|s| u64::from_str_radix(s, 16).is_ok()),
                )?;
                let source = Source {
                    id: id(&reply["elf_member"]["binary_id"])?,
                    member: Some(label(&reply["elf_member"]["name"])?),
                };
                page.rows.push(Row {
                    label: "View typed JNI code".into(),
                    detail: "Open this export and compare it with the native pseudocode.".into(),
                    next: Some(source.request(Screen::JniCode {
                        export: Box::new(JniExport {
                            parent: binary.clone(),
                            binding: pin.clone(),
                            address,
                            elf: *elf,
                            dex: *dex,
                            class: *class,
                            method: *method,
                        }),
                        pin: None,
                    })),
                });
                page.total = page.rows.len();
                Ok(page)
            }
            Screen::JniCode { export, pin } => {
                require(offset == 0)?;
                let native = if let Some(saved) = pin {
                    saved.clone()
                } else {
                    // An APK declaration can resolve a library outside the displayed
                    // window. Materialize that exact member before analyzing it.
                    let child = call(
                        "materialize_member",
                        json!({
                            "binary_id":export.parent,"index":export.elf,"max_bytes":64*1024*1024
                        }),
                    )?;
                    if child["status"] != "complete" {
                        return Err(problem(&child));
                    }
                    require(
                        child["parent_binary_id"] == export.parent
                            && child["selection"] == "zip_member"
                            && child["index"] == export.elf
                            && child["kind"] == "elf"
                            && child["binary_id"] == *binary
                            && self
                                .source
                                .member
                                .as_deref()
                                .is_some_and(|s| child["zip_member"]["name"] == s),
                    )?;
                    id(&child["origin_id"])?;
                    let single = call(
                        "decompile",
                        json!({
                            "binary_id":binary,"address":export.address,
                            "detail":"full","max_bytes":4096,"max_reply_bytes":131072
                        }),
                    )?;
                    if !single["decompilation"]["artifact_id"].is_string() {
                        return Err(problem(&single));
                    }
                    require(single["binary_id"] == *binary && single["address"] == export.address)?;
                    id(&single["decompilation"]["artifact_id"])?
                };
                let reply = call(
                    "render_android_jni",
                    json!({
                        "binding_id":export.binding,"native_artifact_id":native
                    }),
                )?;
                let types = &reply["type_source"];
                require(
                    reply["schema_version"] == 2
                        && reply["binary_id"] == *binary
                        && reply["address"] == export.address
                        && reply["binding_id"] == export.binding
                        && reply["native_artifact_id"] == native
                        && reply["runtime_resolution"] == "unknown"
                        && types["dex_member_index"] == export.dex
                        && types["class_index"] == export.class
                        && types["method_index"] == export.method,
                )?;
                let location = self.source.request(Screen::JniCode {
                    export: export.clone(),
                    pin: Some(native),
                });
                let mut page =
                    location.page(format!("Typed JNI code  ·  {}", export.address), &reply);
                page.notes.push(label(&types["jni_signature"])?);
                page.notes.push(format!(
                    "Native {}  ·  IR {}  ·  SSA {}  ·  {} unknowns",
                    label(&reply["native_status"])?,
                    label(&reply["native_ir_status"])?,
                    label(&reply["native_ssa_status"])?,
                    number(&reply["native_unknown_count"])?
                ));
                page.notes.push("Runtime resolution is unknown.".into());
                for reason in [&reply["diagnostic"], &reply["native_issue"]["reason"]] {
                    if let Some(s) = reason.as_str() {
                        page.notes.push(text::line(s));
                    }
                }
                let lines = reply["lines"].as_array().ok_or("Missing JNI lines.")?;
                require(
                    lines.len() <= 128 && lines.is_empty() == (reply["status"] == "unsupported"),
                )?;
                for line in lines {
                    let origin = &line["origin"];
                    let mut detail = label(&origin["kind"])?.replace('_', " ");
                    if let Some(n) = origin["native_line"].as_u64() {
                        detail.push_str(&format!("  ·  native line {}", n.saturating_add(1)));
                    }
                    if let Some(address) = line["source"]["address"].as_u64() {
                        detail.push_str(&format!(
                            "  ·  {address:#x}  ·  {}",
                            label(&line["source"]["bytes"])?
                        ));
                    }
                    page.rows.push(Row {
                        label: text::line(line["text"].as_str().ok_or("Missing JNI text.")?),
                        detail,
                        next: None,
                    });
                }
                page.total = page.rows.len();
                Ok(page)
            }

            Screen::Manifest { origin } => {
                let reply = call(
                    "android_xml",
                    json!({"binary_id":binary, "origin_id":origin,
                    "offset":offset,"limit":LIMIT,"max_reply_bytes":262144}),
                )?;
                require(reply["binary_id"] == *binary && reply["origin_id"] == *origin)?;
                let summary = &reply["summary"];
                let fields = &summary["manifest"];
                require(fields.is_object())?;
                let mut page = self.page("AndroidManifest.xml".into(), summary);
                page.notes.push(format!(
                    "{}  ·  minimum SDK {}  ·  target SDK {}",
                    value_text(&fields["package"]),
                    value_text(&fields["min_sdk"]),
                    value_text(&fields["target_sdk"])
                ));
                page.notes.push(format!(
                    "{} components  ·  {} permissions  ·  label {}",
                    number(&fields["component_count"])?,
                    number(&fields["permission_count"])?,
                    value_text(&fields["label"])
                ));
                for row in page.rows(
                    &reply,
                    "rows",
                    "offset",
                    number(&summary["row_count"])?,
                    "next_offset",
                )? {
                    let index = number(&row["offset"])?;
                    let kind = label(&row["kind"])?;
                    let local = row["name"]["local"]["text"]
                        .as_str()
                        .or(row["uri"]["text"].as_str())
                        .or(row["data"]["text"].as_str())
                        .unwrap_or_default();
                    let ns = row["name"]["namespace"]["text"]
                        .as_str()
                        .map(|uri| format!("{}  ·  ", text::label(uri)))
                        .unwrap_or_default();
                    let value = value_text(&row["value"]);
                    let line = row["line"]
                        .as_u64()
                        .map(|n| format!("line {n}  ·  "))
                        .unwrap_or_default();
                    page.rows.push(Row {
                        label: format!("{kind}  {}  {value}", text::label(local)),
                        detail: format!(
                            "{ns}{line}file {index:#x}  ·  {} bytes",
                            number(&row["size"])?
                        ),
                        next: None,
                    });
                }
                Ok(page)
            }
            Screen::Resources { origin, pin } => {
                let reply = call(
                    "android_resources",
                    json!({
                        "binary_id":binary,"origin_id":origin,"resource_id":pin,
                        "offset":offset,"limit":LIMIT,"max_reply_bytes":262144,
                    }),
                )?;
                require(
                    reply["binary_id"] == *binary
                        && reply["origin_id"] == *origin
                        && reply["resource_id"] == *pin,
                )?;
                let mut page = self.page("resources.arsc".into(), &reply["summary"]);
                for row in page.bounds(&reply, "rows", "offset", "row_count", "next_offset")? {
                    let mut parts = vec![label(&row["kind"])?];
                    if let Some(id) = row["resource_id"].as_u64() {
                        parts.push(format!("{id:#010x}"));
                    }
                    if let Some(text) = row["text"].as_str() {
                        parts.push(text::label(text));
                    }
                    if let Some(index) = row["index"].as_u64() {
                        parts.push(format!("#{index}"));
                    }
                    let value = &row["value"];
                    let link = if let Some(pool) = value["string_pool_offset"].as_u64() {
                        format!(
                            "  ·  string #{} in pool {pool:#x}",
                            number(&value["value_data"])?
                        )
                    } else if let Some(pool) = row["pool_offset"].as_u64() {
                        format!("  ·  pool {pool:#x}")
                    } else {
                        String::new()
                    };
                    page.rows.push(Row {
                        label: parts.join("  ·  "),
                        detail: format!(
                            "file {:#x}  ·  {} bytes{link}",
                            number(&row["offset"])?,
                            number(&row["size"])?
                        ),
                        next: None,
                    });
                }
                Ok(page)
            }
            Screen::NativeSweep { pin, advance } => {
                let mut args = json!({"binary_id":binary,"sweep_id":pin});
                if *advance {
                    args["max_candidates"] = json!(16);
                }
                let progress = call(
                    if *advance {
                        "run_sweep_slice"
                    } else {
                        "sweep_progress"
                    },
                    args,
                )?;
                require(progress["binary_id"] == *binary && progress["sweep_id"] == *pin)?;
                let reply = call(
                    "read_sweep_page",
                    json!({"binary_id":binary,"sweep_id":pin,
                    "offset":offset,"limit":LIMIT,"max_reply_bytes":262144}),
                )?;
                require(reply["binary_id"] == *binary && reply["sweep_id"] == *pin)?;
                let mut location = self.clone();
                location.screen = Screen::NativeSweep {
                    pin: pin.clone(),
                    advance: false,
                };
                let mut page = location.page("Native sweep".into(), &progress);
                let total = number(&progress["candidate_count"])?;
                sweep_notes(&mut page, &progress, total)?;
                if progress["complete_zero_assumptions"].is_number()
                    && progress["complete_under_assumptions"].is_number()
                {
                    let zero = number(&progress["complete_zero_assumptions"])?;
                    let under = number(&progress["complete_under_assumptions"])?;
                    require(zero.checked_add(under) == Some(number(&progress["complete"])?))?;
                    page.notes.push(format!("Complete pseudocode  ·  {zero} without assumptions  ·  {under} under assumptions"));
                }
                page.notes.push(format!(
                    "Discovery {}  ·  {} unexplored bytes",
                    label(&progress["discovery_status"])?,
                    number(&progress["unexplored_bytes"])?
                ));
                for entry in page.rows(&reply, "entries", "offset", total, "next_offset")? {
                    let candidate = &entry["candidate"];
                    let address = label(&candidate["address"])?;
                    require(
                        address
                            .strip_prefix("0x")
                            .is_some_and(|s| u64::from_str_radix(s, 16).is_ok()),
                    )?;
                    let result = &entry["result"];
                    let name = text::label(candidate["name"].as_str().unwrap_or_default());
                    let status = text::label(result["status"].as_str().unwrap_or("pending"));
                    let next = if result["decompilation_artifact_id"].is_string() {
                        require(result["address"] == address)?;
                        Some(self.source.request(Screen::NativeCode {
                            address: address.clone(),
                            pin: id(&result["decompilation_artifact_id"])?,
                        }))
                    } else {
                        None
                    };
                    let detail = result["error"]
                        .as_str()
                        .map(text::label)
                        .unwrap_or_default();
                    let graph = result["graph_status"]
                        .as_str()
                        .map(text::label)
                        .map(|v| format!("  ·  graph {v}"))
                        .unwrap_or_default();
                    let assumptions = result["assumptions"]
                        .as_u64()
                        .map(|n| format!("  ·  {n} assumptions"))
                        .unwrap_or_default();
                    page.rows.push(Row {
                        label: format!("{address}  {name}"),
                        detail: format!("{status}{graph}{assumptions}  {detail}"),
                        next,
                    });
                }
                Ok(page)
            }
            Screen::NativeCode { address, pin } => {
                let reply = call(
                    "read_decompilation",
                    json!({
                        "binary_id":binary,"address":address,"artifact_id":pin,
                        "offset":offset,"limit":LIMIT,"max_reply_bytes":262144,
                    }),
                )?;
                require(
                    reply["binary_id"] == *binary
                        && reply["artifact_id"] == *pin
                        && reply["address"] == *address,
                )?;
                let mut page = self.page(format!("Native code  ·  {address}"), &reply);
                page.notes.push(format!(
                    "IR {}  ·  SSA {}  ·  {} unknowns",
                    label(&reply["ir_status"])?,
                    label(&reply["ssa_status"])?,
                    number(&reply["unknown_count"])?
                ));
                for line in page.bounds(&reply, "lines", "offset", "line_count", "next_offset")? {
                    let source = &line["source"];
                    let detail = if source.is_object() {
                        format!(
                            "{}  ·  {} bytes  ·  {}",
                            label(&source["address"])?,
                            number(&source["size"])?,
                            label(&source["bytes"])?
                        )
                    } else {
                        "No direct instruction span".into()
                    };
                    page.rows.push(Row {
                        label: text::line(line["text"].as_str().ok_or("Missing native text.")?),
                        detail,
                        next: None,
                    });
                }
                Ok(page)
            }
            _ => Err("Expected an APK analysis page.".into()),
        }
    }
}
