// theme-lint: 0
//! JVM navigation shares the existing snapshot, paging and sweep client.
//! Class indices are local to an archive inventory, method indices to a
//! class. Never pass an archive filename to the host filesystem.

use super::{
    LIMIT, Page, Request, Result, Row, Screen, Source, Status, id, label, number, preview, problem,
    require, text, valid_binary_id,
};
use serde_json::{Value, json};

type Call<'a> = dyn FnMut(&str, Value) -> Result<Value> + 'a;
const SLICE: usize = 32;

fn signature(method: &Value) -> Result<String> {
    Ok(format!(
        "{}{}",
        preview(&method["name"])?,
        preview(&method["descriptor"])?
    ))
}

fn handler_label(entry: &Value, length: usize, failed: bool) -> Result<String> {
    let first = number(&entry["start_offset"])?;
    let last = number(&entry["end_offset"])?;
    let target = number(&entry["handler_offset"])?;
    let index = number(&entry["catch_type_index"])?;
    let valid = first < last && last <= length && target < length;
    require(
        (valid || failed)
            && [first, last, target, index]
                .iter()
                .all(|x| *x <= u16::MAX as usize),
    )?;
    let label = if index == 0 {
        require(entry["catch_type"].is_null())?;
        "all".into()
    } else {
        preview(&entry["catch_type"])?
    };
    let warning = if valid {
        ""
    } else {
        "  ·  invalid range or target"
    };
    Ok(format!(
        "L{first}–L{last} (exclusive)  ·  catch {label} → L{target}{warning}"
    ))
}

fn methods(request: &Request, reply: &Value) -> Result<Page> {
    let class = &reply["observed"]["jvm"];
    require(reply["binary_id"] == request.source.id && reply["observed"]["kind"] == "java_class")?;
    if !class["methods"].is_array() {
        return Err(problem(class));
    }
    let mut page = request.page(preview(&class["class_name"])?, class);
    let total = number(&class["method_count"])?;
    // inspect_artifact identifies the start with the first method index.
    let rows = page.rows_at(class, "methods", request.offset, total, "next_offset")?;
    for (i, method) in rows.iter().enumerate() {
        let index = number(&method["index"])?;
        require(index == request.offset + i)?;
        let code = &method["code"];
        let detail = if code.is_null() {
            "no Code attribute".into()
        } else {
            format!(
                "{} bytes at {:#x}",
                number(&code["byte_length"])?,
                number(&code["file_offset"])?
            )
        };
        page.rows.push(Row {
            label: signature(method)?,
            detail: format!("Method #{index}  ·  {detail}"),
            next: Some(request.source.request(Screen::JvmCode {
                method: index,
                pc: 0,
                pin: None,
            })),
        });
    }
    Ok(page)
}

impl Request {
    /// A fat Mach-O can have the same magic as a class file. Use the
    /// server's classifier. A plain ZIP needs a matching entry as well.
    pub(crate) fn open_jvm(
        binary: &str,
        path: &str,
        prefix: &[u8; 4],
        call: &mut Call<'_>,
    ) -> Result<Option<Page>> {
        require(valid_binary_id(binary))?;
        let class = prefix == b"\xca\xfe\xba\xbe";
        let jmod = prefix == b"JM\x01\x00";
        let mut args = json!({"path":path,"limit":LIMIT});
        if !class && !jmod {
            args["name_contains"] = json!(".class");
        }
        let reply = call("inspect_artifact", args)?;
        let observed = &reply["observed"];
        // For Universal Mach-O the reply may identify the selected slice.
        // Consume no data from it here. The native list path verifies the
        // parent and child IDs together before accepting any functions.
        if class && observed["kind"] != "java_class" {
            return Ok(None);
        }
        require(reply["binary_id"] == binary)?;
        let source = Source {
            id: binary.to_owned(),
            member: None,
        };
        if class {
            return methods(&source.request(Screen::JvmMethods), &reply).map(Some);
        }
        if !jmod
            && (observed["kind"] != "zip"
                || !observed["archive"]["entries"]
                    .as_array()
                    .is_some_and(|entries| {
                        entries.iter().take(LIMIT).any(|e| {
                            e["is_directory"] == false
                                && e["name"]
                                    .as_str()
                                    .is_some_and(|name| name.ends_with(".class"))
                        })
                    }))
        {
            return Ok(None);
        }
        let progress = call("prepare_jvm_sweep", json!({"binary_id":binary}))?;
        let sweep_id = progress["sweep_id"]
            .as_str()
            .ok_or_else(|| problem(&progress))?;
        let request = source.request(Screen::JvmClasses {
            sweep_id: sweep_id.into(),
        });
        request.inventory(sweep_id, &progress, call).map(Some)
    }

    pub(super) fn read_jvm(&self, call: &mut Call<'_>) -> Result<Page> {
        let binary = &self.source.id;
        match &self.screen {
            Screen::JvmClasses { sweep_id } => {
                let progress = call(
                    "jvm_sweep_progress",
                    json!({"binary_id":binary,"sweep_id":sweep_id}),
                )?;
                self.inventory(sweep_id, &progress, call)
            }
            Screen::JvmMethods => {
                let reply = call(
                    "inspect_artifact",
                    json!({"binary_id":binary,"offset":self.offset,"limit":LIMIT}),
                )?;
                methods(self, &reply)
            }
            Screen::JvmSweep { sweep_id, advance } => {
                self.jvm_sweep(sweep_id.as_deref(), *advance, call)
            }
            Screen::JvmCode { method, pc, pin } => {
                self.jvm_code(*method, *pc, pin.as_deref(), call)
            }
            Screen::JvmHandlers { .. } => self.jvm_handlers(call),
            Screen::JvmSwitch { .. } => self.jvm_switch(call),
            _ => Err("Expected a JVM page.".into()),
        }
    }

    fn entries(&self, tool: &str, sweep: &str, call: &mut Call<'_>) -> Result<Value> {
        let reply = call(
            tool,
            json!({"binary_id":self.source.id,"sweep_id":sweep,
            "offset":self.offset,"limit":LIMIT}),
        )?;
        require(reply["binary_id"] == self.source.id && reply["sweep_id"] == sweep)?;
        Ok(reply)
    }

    fn inventory(&self, sweep: &str, progress: &Value, call: &mut Call<'_>) -> Result<Page> {
        require(
            valid_binary_id(sweep)
                && progress["sweep_id"] == sweep
                && progress["binary_id"] == self.source.id,
        )?;
        let total = number(&progress["class_count"])?;
        let failed = number(&progress["failed_classes"])?;
        let unsupported = number(&progress["unsupported_classes"])?;
        require(failed.checked_add(unsupported).is_some_and(|n| n <= total))?;
        let reply = self.entries("read_jvm_sweep_classes", sweep, call)?;
        let mut page = self.page("JVM class inventory".into(), progress);
        page.status = match (failed, unsupported) {
            (0, 0) => Status::Complete,
            (n, _) if n == total => Status::Failed,
            (_, n) if n == total => Status::Unsupported,
            _ => Status::Partial,
        };
        page.notes.push(format!(
            "{} methods  ·  {failed} failed classes  ·  {unsupported} unsupported classes",
            number(&progress["method_count"])?
        ));
        let entries = page.rows(&reply, "entries", "offset", total, "next_offset")?;
        for (i, e) in entries.iter().enumerate() {
            let ordinal = self.offset + i;
            let name = label(&e["entry_name"])?;
            let entry = number(&e["entry_index"])?;
            let mut next = None;
            let detail = if e["issue"].is_null() {
                let child = Source {
                    id: id(&e["binary_id"])?,
                    member: Some(format!("#{entry}  ·  {name}")),
                };
                next = Some(child.request(Screen::JvmMethods));
                format!("{} methods", number(&e["method_count"])?)
            } else if let Some(message) = e["issue"]["unsupported"].as_str() {
                format!("unsupported  ·  {}", text::line(message))
            } else {
                format!("failed  ·  {}", label(&e["issue"]["failed"])?)
            };
            page.rows.push(Row {
                label: name,
                detail: format!("Class #{ordinal}  ·  Entry #{entry}  ·  {detail}"),
                next,
            });
        }
        Ok(page)
    }

    fn jvm_sweep(
        &self,
        previous: Option<&str>,
        advance: bool,
        call: &mut Call<'_>,
    ) -> Result<Page> {
        let binary = &self.source.id;
        let progress = if let Some(pin) = previous {
            require(valid_binary_id(pin))?;
            if advance {
                call(
                    "run_jvm_sweep_slice",
                    json!({"binary_id":binary,"sweep_id":pin,"max_methods":SLICE}),
                )?
            } else {
                call(
                    "jvm_sweep_progress",
                    json!({"binary_id":binary,"sweep_id":pin}),
                )?
            }
        } else {
            require(!advance)?;
            call("prepare_jvm_sweep", json!({"binary_id":binary}))?
        };
        let sweep = progress["sweep_id"]
            .as_str()
            .ok_or_else(|| problem(&progress))?;
        require(
            valid_binary_id(sweep)
                && previous.is_none_or(|p| p == sweep)
                && progress["binary_id"] == *binary,
        )?;
        let total = number(&progress["method_count"])?;
        let classes = number(&progress["class_count"])?;
        let reply = self.entries("read_jvm_sweep", sweep, call)?;
        let mut location = self.clone();
        location.screen = Screen::JvmSweep {
            sweep_id: Some(sweep.into()),
            advance: false,
        };
        let mut page = location.page("JVM method sweep".into(), &progress);
        let mut summary = Vec::new();
        let mut sum = 0usize;
        for key in ["complete", "partial", "unsupported", "failed", "pending"] {
            let n = number(&progress[key])?;
            sum = sum.checked_add(n).ok_or("JVM method count overflow.")?;
            summary.push(format!("{n} {key}"));
        }
        require(sum == total)?;
        page.pending = number(&progress["pending"])?;
        page.notes.push(summary.join("  ·  "));
        page.notes.push(format!("{classes} classes  ·  {} failed  ·  {} unsupported. Method totals count absent bodies as unsupported.",
            number(&progress["failed_classes"])?,number(&progress["unsupported_classes"])?));
        for e in page.rows(&reply, "entries", "offset", total, "next_offset")? {
            let class = number(&e["class_ordinal"])?;
            let method = number(&e["method_index"])?;
            require(class < classes && method < usize::from(u16::MAX))?;
            let child = Source {
                id: id(&e["class_binary_id"])?,
                member: Some(format!("Class #{class}")),
            };
            let result = &e["result"];
            let (status, detail, next) = if result.is_null() {
                ("pending", String::new(), None)
            } else if result["artifact_id"].is_null() {
                require(result["status"] == "failed")?;
                ("failed", label(&result["diagnostic"])?, None)
            } else {
                let pin = id(&result["artifact_id"])?;
                let status = result["status"].as_str().ok_or("Missing method status.")?;
                require(matches!(
                    status,
                    "complete" | "partial" | "failed" | "unsupported" | "absent"
                ))?;
                let target = child.request(Screen::JvmCode {
                    method,
                    pc: 0,
                    pin: Some(pin.clone()),
                });
                (status, pin, Some(target))
            };
            page.rows.push(Row {
                label: format!("Class #{class}  ·  Method #{method}  ·  {status}"),
                detail,
                next,
            });
        }
        Ok(page)
    }

    fn jvm_code(
        &self,
        method: usize,
        initial_pc: usize,
        saved: Option<&str>,
        call: &mut Call<'_>,
    ) -> Result<Page> {
        let binary = &self.source.id;
        let mut args = json!({"binary_id":binary,"method_index":method});
        let pin = if let Some(pin) = saved {
            require(valid_binary_id(pin))?;
            pin.to_owned()
        } else {
            let built = call("decompile_jvm_method", args.clone())?;
            require(built["binary_id"] == *binary && built["method_index"] == method)?;
            id(&built["artifact_id"])?
        };
        args["artifact_id"] = json!(pin);
        args["offset"] = json!(self.offset);
        args["limit"] = json!(LIMIT);
        // Earlier pins can include a large inline exception table.
        args["max_reply_bytes"] = json!(262144);
        let reply = call("read_jvm_decompilation", args)?;
        let artifact = &reply["artifact"];
        require(
            artifact["binary_id"] == *binary
                && artifact["method_index"] == method
                && artifact["artifact_id"] == pin,
        )?;
        let mut location = self.clone();
        location.screen = Screen::JvmCode {
            method,
            pc: initial_pc,
            pin: Some(pin.clone()),
        };
        let meta = &artifact["method"];
        let title = if meta.is_object() {
            require(meta["index"] == method)?;
            signature(meta)?
        } else {
            require(matches!(
                artifact["status"].as_str(),
                Some("failed" | "unsupported")
            ))?;
            format!("JVM method #{method}")
        };
        require(matches!(
            artifact["status"].as_str(),
            Some("complete" | "partial" | "failed" | "absent" | "unsupported")
        ))?;
        let mut page = location.page(title, artifact);
        page.notes.extend(
            artifact["diagnostics"]
                .as_array()
                .into_iter()
                .flatten()
                .take(32)
                .filter_map(Value::as_str)
                .map(text::line),
        );
        let count = number(&artifact["line_count"])?;
        let lines = page.rows(&reply, "lines", "offset", count, "next_offset")?;
        let code = &meta["code"];
        let decoded = number(&artifact["decoded_bytes"])?;
        if code.is_null() {
            require(count == 0 && decoded == 0 && page.status != Status::Complete)?;
            if artifact["status"] == "absent" {
                page.notes.push("This method has no Code attribute.".into());
            }
            return Ok(page);
        }
        let start = number(&code["file_offset"])?;
        let length = number(&code["byte_length"])?;
        let end = start
            .checked_add(length)
            .ok_or("JVM method span overflow.")?;
        require(end <= number(&artifact["input_size"])? && decoded <= length && count <= decoded)?;
        if page.status == Status::Complete {
            require(decoded == length && count > 0)?;
        }
        let declared = number(&code["exception_table_count"])?;
        require(declared <= u16::MAX as usize)?;
        page.notes.push(format!("Method #{method}  ·  {decoded} of {length} bytes decoded  ·  {} locals  ·  {declared} exception entries",
            number(&code["max_locals"])?));
        if declared > 0 {
            let table = number(&code["exception_table_offset"])?;
            let input_size = number(&artifact["input_size"])?;
            require(end.checked_add(2) == Some(table) && table <= input_size)?;
            page.next_window = Some(self.source.request(Screen::JvmHandlers {
                method,
                pin,
                status: page.status.clone(),
                table,
                code_length: length,
                declared,
                available: None,
                input_size,
            }));
            if let Some(handlers) = artifact["exception_table"].as_array() {
                require(handlers.len() <= declared)?;
                if declared > handlers.len().min(4) {
                    page.notes.push(format!("Showing {} of {declared} entries. Open the exception table for all saved rows.", handlers.len().min(4)));
                }
                for entry in handlers.iter().take(4) {
                    page.notes
                        .push(handler_label(entry, length, page.status == Status::Failed)?);
                }
            }
        }
        require(
            artifact["status"] != "absent"
                && initial_pc >= self.offset
                && (self.offset != 0 || initial_pc == 0),
        )?;
        let mut expected = initial_pc;
        for line in lines {
            let pc = number(&line["offset"])?;
            let bytes = number(&line["byte_length"])?;
            let file = number(&line["file_offset"])?;
            let raw = line["bytes_hex"].as_str().ok_or("Missing JVM bytes.")?;
            let next = pc
                .checked_add(bytes)
                .ok_or("JVM instruction span overflow.")?;
            require(
                bytes > 0
                    && next <= decoded
                    && pc == expected
                    && start.checked_add(pc) == Some(file)
                    && raw.len() == bytes.min(1024) * 2
                    && raw.as_bytes().iter().all(u8::is_ascii_hexdigit)
                    && u8::from_str_radix(&raw[..2], 16).ok().map(usize::from)
                        == Some(number(&line["opcode"])?),
            )?;
            expected = next;
            let suffix = if bytes > 1024 { "…" } else { "" };
            let reachable = if line["reachable"] == true {
                ""
            } else {
                "  ·  no incoming state"
            };
            page.rows.push(Row {
                label: text::line(line["text"].as_str().ok_or("Missing JVM pseudocode.")?),
                detail: format!(
                    "L{pc}  ·  {file:#x}  ·  {}  ·  {raw}{suffix}{reachable}",
                    label(&line["mnemonic"])?
                ),
                next: matches!(number(&line["opcode"])?, 0xaa | 0xab).then(|| {
                    self.source.request(Screen::JvmSwitch {
                        method,
                        pc,
                        file,
                        size: bytes,
                        code_length: length,
                        preview: raw.to_owned(),
                    })
                }),
            });
        }
        if let Some(next) = &mut page.next {
            require(expected < decoded)?;
            if let Screen::JvmCode { pc, .. } = &mut next.screen {
                *pc = expected;
            }
        } else {
            require(expected == decoded)?;
        }
        Ok(page)
    }

    fn jvm_handlers(&self, call: &mut Call<'_>) -> Result<Page> {
        let Screen::JvmHandlers {
            method,
            pin,
            status,
            table,
            code_length,
            declared,
            available,
            input_size,
        } = &self.screen
        else {
            return Err("Expected a JVM exception table.".into());
        };
        require(valid_binary_id(pin))?;
        let reply = call(
            "read_jvm_decompilation",
            json!({"binary_id":self.source.id,"method_index":method,"artifact_id":pin,
                "handler_offset":self.offset,"limit":LIMIT}),
        )?;
        let saved = number(&reply["available_count"])?;
        require(
            reply["binary_id"] == self.source.id
                && reply["method_index"] == *method
                && reply["artifact_id"] == *pin
                && Status::parse(&reply["status"]) == *status
                && reply["table_file_offset"] == *table
                && reply["code_length"] == *code_length
                && reply["declared_count"] == *declared
                && saved <= *declared
                && *declared <= u16::MAX as usize
                && available.is_none_or(|expected| expected == saved)
                && (*status != Status::Complete || saved == *declared)
                && table
                    .checked_add(saved * 8)
                    .is_some_and(|end| end <= *input_size),
        )?;
        let mut page = self.page(format!("Method #{method}  ·  exception table"), &reply);
        if let Screen::JvmHandlers { available, .. } = &mut page.request.screen {
            *available = Some(saved);
        }
        page.notes.push(format!(
            "{saved} of {declared} entries saved in handler search order  ·  table at {table:#x}"
        ));
        let rows = page.bounds(
            &reply,
            "entries",
            "offset",
            "available_count",
            "next_offset",
        )?;
        for (i, entry) in rows.iter().enumerate() {
            let index = self.offset + i;
            let file = number(&entry["file_offset"])?;
            require(file == table + 8 * index)?;
            let cp = number(&entry["catch_type_index"])?;
            let detail = if cp == 0 {
                format!("Entry #{index}  ·  {file:#x}  ·  catch-all")
            } else {
                format!("Entry #{index}  ·  {file:#x}  ·  constant #{cp}")
            };
            page.rows.push(Row {
                label: handler_label(entry, *code_length, *status == Status::Failed)?,
                detail,
                next: None,
            });
        }
        Ok(page)
    }

    fn jvm_switch(&self, call: &mut Call<'_>) -> Result<Page> {
        let Screen::JvmSwitch {
            method,
            pc,
            file,
            size,
            code_length,
            ref preview,
        } = self.screen
        else {
            return Err("Expected a JVM switch.".into());
        };
        require(
            code_length <= 65_535
                && pc.checked_add(size).is_some_and(|end| end <= code_length)
                && file.checked_add(size).is_some()
                && preview.len() == 2 * size.min(1024)
                && preview.as_bytes().iter().all(u8::is_ascii_hexdigit),
        )?;
        let table = match preview
            .get(..2)
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        {
            Some(0xaa) => true,
            Some(0xab) => false,
            _ => return Err("Missing JVM switch opcode.".into()),
        };
        let name = if table { "tableswitch" } else { "lookupswitch" };
        let default = (pc + 1).next_multiple_of(4) - pc;
        let header = default + if table { 12 } else { 8 };
        let width = if table { 4 } else { 8 };
        let low = switch_word(preview, default + 4)?;
        let count = if table {
            switch_word(preview, default + 8)? - low + 1
        } else {
            low
        };
        require(
            count >= i64::from(table) && count <= 16_384 && header + width * count as usize == size,
        )?;
        let reply = call(
            "read_jvm_method_instructions",
            json!({
                "binary_id":self.source.id, "method_index":method,
                "offset":pc,"case_offset":self.offset,"limit":LIMIT
            }),
        )?;
        if !reply["cases"].is_array() {
            return Err(problem(&reply));
        }
        require(
            reply["binary_id"] == self.source.id
                && reply["method_index"] == method
                && reply["offset"] == pc
                && reply["file_offset"] == file
                && reply["byte_length"] == size
                && reply["code_length"] == code_length
                && reply["opcode"] == if table { 0xaa } else { 0xab }
                && reply["default_file_offset"] == file + default
                && reply["default_bytes_hex"] == preview[2 * default..2 * (default + 4)]
                && reply["case_count"] == count,
        )?;
        let invalid = number(&reply["invalid_targets"])?;
        let unknown = number(&reply["unverified_targets"])?;
        require(
            invalid
                .checked_add(unknown)
                .is_some_and(|n| n <= count as usize + 1)
                && (invalid == 0 || reply["status"] == "failed"),
        )?;
        let mut page = self.page(format!("{name}  ·  L{pc}"), &reply);
        let destination = |delta: i64, value: &Value, valid: Option<&Value>| -> Result<String> {
            let target = pc as i64 + delta;
            require(value == target)?;
            let suffix = match valid {
                Some(Value::Bool(true))
                    if (0..code_length as i64).contains(&target)
                        && (target <= pc as i64 || target >= (pc + size) as i64) =>
                {
                    ""
                }
                Some(Value::Bool(false)) if invalid > 0 => "  ·  invalid target",
                Some(Value::Null) if unknown > 0 => "  ·  unverified target",
                _ => return Err("Inconsistent JVM switch destination.".into()),
            };
            Ok(format!("L{target}{suffix}"))
        };
        let fallback = destination(
            switch_word(preview, default)?,
            &reply["default_target_offset"],
            reply.get("default_is_instruction"),
        )?;
        page.notes
            .push(format!("default → {fallback}  ·  {:#x}", file + default));
        if let Some(message) = reply["message"].as_str() {
            page.notes.push(text::line(message));
        }
        let entries = page.rows(
            &reply,
            "cases",
            "case_offset",
            count as usize,
            "next_case_offset",
        )?;
        let mut previous = None;
        for (i, entry) in entries.iter().enumerate() {
            let index = self.offset + i;
            let start = header + width * index;
            let raw = entry["bytes_hex"]
                .as_str()
                .ok_or("Missing JVM switch entry bytes.")?;
            require(
                entry["index"] == index
                    && entry["file_offset"] == file + start
                    && raw.len() == 2 * width
                    && raw.as_bytes().iter().all(u8::is_ascii_hexdigit),
            )?;
            if let Some(prefix) = preview.get(2 * start..2 * (start + width)) {
                require(prefix == raw)?;
            }
            let key = if table {
                low + index as i64
            } else {
                switch_word(raw, 0)?
            };
            require(entry["key"] == key && previous.is_none_or(|k| k < key))?;
            previous = Some(key);
            let target = destination(
                switch_word(raw, width - 4)?,
                &entry["target_offset"],
                entry.get("target_is_instruction"),
            )?;
            page.rows.push(Row {
                label: format!("{key} → {target}"),
                detail: format!("#{index}  ·  {:#x}  ·  {raw}", file + start),
                next: None,
            });
        }
        Ok(page)
    }
}

fn switch_word(bytes: &str, offset: usize) -> Result<i64> {
    let word = bytes
        .get(2 * offset..2 * offset + 8)
        .ok_or("Missing JVM switch word.")?;
    u32::from_str_radix(word, 16)
        .map(|v| i64::from(v as i32))
        .map_err(|_| "Invalid JVM switch word.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> Source {
        Source {
            id: "a".repeat(64),
            member: None,
        }
    }

    #[test]
    fn jvm_exception_pages_keep_the_pin_and_validate_ranges_and_cursors() {
        let req = source().request(Screen::JvmHandlers {
            method: 4,
            pin: "b".repeat(64),
            status: Status::Complete,
            table: 32,
            code_length: 5,
            declared: 2,
            available: None,
            input_size: 48,
        });
        let read = |req: &Request, reply: &Value| {
            req.read(None, &mut |op, args| {
                assert_eq!(op, "read_jvm_decompilation");
                assert_eq!(args["artifact_id"], "b".repeat(64));
                assert_eq!(args["handler_offset"], req.offset);
                assert!(args.get("offset").is_none());
                Ok(reply.clone())
            })
        };
        let mut data = json!({"binary_id":source().id,"method_index":4,"artifact_id":"b".repeat(64),
            "status":"complete","table_file_offset":32,"code_length":5,"declared_count":2,
            "available_count":2,"offset":0,"next_offset":1,"entries":[
                {"file_offset":32,"start_offset":0,"end_offset":3,"handler_offset":4,
                 "catch_type_index":7,"catch_type":{"value":"C"}}]});
        let first = read(&req, &data).unwrap();
        assert!(first.rows[0].label.contains("catch C → L4"));
        let next = first.next.unwrap();
        assert!(matches!(
            &next.screen,
            Screen::JvmHandlers {
                available: Some(2),
                ..
            }
        ));
        for (pointer, bad) in [
            ("/binary_id", json!("b".repeat(64))),
            ("/method_index", json!(3)),
            ("/artifact_id", json!("c".repeat(64))),
            ("/status", json!("partial")),
            ("/table_file_offset", json!(33)),
            ("/code_length", json!(4)),
            ("/declared_count", json!(1)),
            ("/available_count", json!(1)),
            ("/offset", json!(1)),
            ("/next_offset", json!(2)),
            ("/entries/0/file_offset", json!(40)),
            ("/entries/0/handler_offset", json!(5)),
            ("/entries/0/start_offset", json!(3)),
            ("/entries/0/end_offset", json!(6)),
            ("/entries/0/catch_type_index", json!(0)),
            ("/entries/0/catch_type", Value::Null),
        ] {
            let mut bad_page = data.clone();
            *bad_page.pointer_mut(pointer).unwrap() = bad;
            assert!(read(&req, &bad_page).is_err(), "{pointer}");
        }
        data["offset"] = json!(1);
        data["next_offset"] = Value::Null;
        data["entries"][0]["file_offset"] = json!(40);
        data["entries"][0]["catch_type_index"] = json!(0);
        data["entries"][0]["catch_type"] = Value::Null;
        let end = read(&next, &data).unwrap();
        assert!(end.next.is_none());
        assert!(end.rows[0].label.contains("catch all → L4"));
        let mut damaged = next;
        if let Screen::JvmHandlers { status, .. } = &mut damaged.screen {
            *status = Status::Failed;
        }
        data["status"] = json!("failed");
        data["entries"][0]["handler_offset"] = json!(5);
        assert!(
            read(&damaged, &data).unwrap().rows[0]
                .label
                .contains("invalid range or target")
        );
    }

    #[test]
    fn jvm_switch_pages_check_positions_displacements_and_case_order() {
        let request = source().request(Screen::JvmSwitch {
            method: 2,
            pc: 1,
            file: 1000,
            size: 23,
            code_length: 25,
            preview: "aa000000000017ffffffff00000000ffffffff00000017".into(),
        });
        let mut data = json!({
            "status":"partial", "binary_id":request.source.id, "method_index":2,
            "offset":1, "file_offset":1000, "byte_length":23, "opcode":170, "code_length":25,
            "default_file_offset":1003,"default_bytes_hex":"00000017",
            "default_target_offset":24,"default_is_instruction":true,
            "case_count":2,"case_offset":0,"next_case_offset":1,
            "cases":[{"index":0,"file_offset":1015,"bytes_hex":"ffffffff",
                "key":-1,"target_offset":0,"target_is_instruction":true}],
            "invalid_targets":0,"unverified_targets":0
        });
        let read = |req: &Request, reply: &Value| {
            req.read_jvm(&mut |tool, args| {
                assert_eq!(tool, "read_jvm_method_instructions");
                assert_eq!(args["case_offset"], req.offset);
                assert_eq!(args["offset"], 1);
                assert_eq!(args["limit"], LIMIT);
                Ok(reply.clone())
            })
        };
        let first = read(&request, &data).unwrap();
        assert_eq!(first.rows[0].label, "-1 → L0");
        assert!(first.notes[0].contains("default → L24"));
        let second = first.next.unwrap();
        assert_eq!(second.offset, 1);
        data["case_offset"] = json!(1);
        data["next_case_offset"] = Value::Null;
        data["cases"][0] = json!({"index":1,"file_offset":1019,"bytes_hex":"00000017",
            "key":0,"target_offset":24,"target_is_instruction":true});
        assert_eq!(read(&second, &data).unwrap().rows[0].label, "0 → L24");
        for (key, value) in [
            ("key", json!(1)),
            ("index", json!(0)),
            ("file_offset", json!(1020)),
            ("target_offset", json!(22)),
            ("bytes_hex", json!("fffffffe")),
            ("bytes_hex", json!("0123456é")),
            ("target_is_instruction", Value::Null),
        ] {
            let mut bad = data.clone();
            bad["cases"][0][key] = value;
            assert!(read(&second, &bad).is_err(), "{key}");
        }
        for key in [
            "method_index",
            "code_length",
            "case_count",
            "default_target_offset",
            "default_file_offset",
        ] {
            let mut bad = data.clone();
            bad[key] = json!(usize::MAX);
            assert!(read(&second, &bad).is_err(), "{key}");
        }
    }

    #[test]
    fn a_fat_macho_or_a_plain_zip_does_not_open_the_jvm_view() {
        for (magic, kind, name) in [
            (b"\xca\xfe\xba\xbe", "mach_o", "Fake.class"),
            (b"PK\x03\x04", "zip", "archive.class.txt"),
            (b"PK\x03\x04", "zip", "Icon.class/"),
        ] {
            let page = Request::open_jvm(&source().id, "file", magic, &mut |op, _| {
                assert_eq!(op, "inspect_artifact");
                Ok(json!({"binary_id":source().id,"observed":{"kind":kind,
                    "archive":{"entries":[{"is_directory":false, "name":name}]}}}))
            })
            .unwrap();
            assert!(page.is_none());
        }
    }

    #[test]
    fn a_default_macho_slice_goes_back_to_native_identity_checks() {
        let child = "f".repeat(64);
        let mut reply = json!({"binary_id":child,"observed":{"kind":"mach_o_slice_view"},
            "resolved_input":{"image_selection":{"container":"universal_macho",
            "container_binary_id":source().id,"binary_id":child}}});
        let read = |data: &Value| {
            Request::open_jvm(&source().id, "file", b"\xca\xfe\xba\xbe", &mut |_, _| {
                Ok(data.clone())
            })
        };
        assert!(read(&reply).unwrap().is_none());
        reply["observed"]["kind"] = json!("java_class");
        assert!(read(&reply).is_err());
    }

    #[test]
    fn jvm_method_pages_reject_wrong_source_index_or_cursor() {
        let request = source().request(Screen::JvmMethods);
        let mut data = json!({"binary_id":source().id,"observed":{"kind":"java_class",
            "jvm":{"status":"partial","method_count":2,"class_name":{"value":"Item"},
            "methods":[{"name":{"value":"test"},"descriptor":{"value":"()V"},"index":0}],
            "next_offset":1}}});
        let first = methods(&request, &data).unwrap();
        assert_eq!(first.rows[0].label, "test()V");
        assert_eq!(first.next.unwrap().offset, 1);
        for (pointer, value) in [
            ("/observed/jvm/methods/0/index", json!(2)),
            ("/observed/jvm/next_offset", json!(0)),
            ("/binary_id", json!("f".repeat(64))),
        ] {
            let mut changed = data.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(methods(&request, &changed).is_err());
        }
        data["observed"]["jvm"]["methods"] = json!([]);
        assert!(methods(&request, &data).is_err());
    }

    #[test]
    fn jvm_continuations_check_byte_offsets_across_pages_as_well_as_row_numbers() {
        let req = source().request(Screen::JvmCode {
            method: 0,
            pin: Some("b".repeat(64)),
            pc: 0,
        });
        let mut data = json!({"offset":0,"next_offset":1,"artifact":{
            "status":"complete","artifact_id":"b".repeat(64),"binary_id":source().id,"method_index":0,
            "method":{"index":0,"name":{"value":"f"},"descriptor":{"value":"()I"},
            "code":{"file_offset":20,"byte_length":4,"max_locals":0,"exception_table_count":0}},
            "decoded_bytes":4,"line_count":2,"input_size":40},
            "lines":[{"text":"s0 = 512", "offset":0,"file_offset":20,"opcode":17,
            "mnemonic":"sipush","byte_length":3,"bytes_hex":"110200","reachable":true}]});
        let read = |r: &Request, value: &Value| {
            r.read(None, &mut |op, args| {
                assert_eq!(op, "read_jvm_decompilation");
                assert_eq!(args["artifact_id"], "b".repeat(64));
                assert_eq!(args["offset"], r.offset);
                Ok(value.clone())
            })
        };
        let next = read(&req, &data).unwrap().next.unwrap();
        for (pointer, bad) in [
            ("/artifact/artifact_id", json!("c".repeat(64))),
            ("/artifact/method_index", json!(3)),
            ("/artifact/method/index", json!(4)),
            ("/artifact/input_size", json!(21)),
            ("/artifact/decoded_bytes", json!(3)),
            ("/lines/0/bytes_hex", json!("11xx00")),
            ("/lines/0/byte_length", json!(usize::MAX)),
            ("/lines/0/file_offset", json!(21)),
            ("/lines/0/opcode", json!(173)),
            ("/next_offset", json!(2)),
        ] {
            let mut changed = data.clone();
            *changed.pointer_mut(pointer).unwrap() = bad;
            assert!(read(&req, &changed).is_err(), "{pointer}");
        }
        data["offset"] = json!(1);
        data["next_offset"] = Value::Null;
        data["lines"] = json!([{"offset":3,"file_offset":23,"byte_length":1,"opcode":172,
            "mnemonic":"ireturn","bytes_hex":"ac","text":"return s0","reachable":true}]);
        assert!(read(&next, &data).unwrap().next.is_none());
        // A row can satisfy both the file coordinate and the method end
        // yet overlap the preceding page by one byte.
        data["lines"][0]["offset"] = json!(2);
        data["lines"][0]["file_offset"] = json!(22);
        data["lines"][0]["byte_length"] = json!(2);
        data["lines"][0]["bytes_hex"] = json!("ac00");
        assert!(read(&next, &data).is_err());
    }

    #[test]
    fn jvm_sweep_cursors_preserve_the_plan_and_never_keep_the_advance_flag() {
        let sweep = "f".repeat(64);
        let req = source().request(Screen::JvmSweep {
            sweep_id: Some(sweep.clone()),
            advance: true,
        });
        let mut n = 0;
        let page=req.read(None,&mut |op,args|{
            assert_eq!(args["sweep_id"],sweep);
            n+=1;
            match op{
                "run_jvm_sweep_slice"=>{
                    assert_eq!(args["max_methods"],32);
                    Ok(json!({"status":"in_progress","binary_id":source().id,"sweep_id":sweep,
                        "class_count":1,"failed_classes":0,"unsupported_classes":0,
                        "method_count":2,"pending":1,"complete":0,"unsupported":0,"failed":1,"partial":0}))
                }
                "read_jvm_sweep"=>Ok(json!({"binary_id":source().id,"sweep_id":sweep,
                    "offset":0,"next_offset":1,"entries":[{"class_ordinal":0,"class_binary_id":source().id,
                    "method_index":0, "result":{"status":"failed","artifact_id":null,"diagnostic":"isolated"}}]})),
                _=>panic!("unexpected request {op}"),
            }
        }).unwrap();
        assert_eq!(n, 2);
        assert_eq!(page.pending, 1);
        assert!(page.rows[0].next.is_none());
        assert_eq!(page.rows[0].detail, "isolated");
        assert_eq!(
            page.next.unwrap().screen,
            Screen::JvmSweep {
                sweep_id: Some(sweep),
                advance: false
            }
        );
        assert!(
            req.read(None, &mut |_, _| Ok(
                json!({"sweep_id":"e".repeat(64),"binary_id":source().id})
            ))
            .is_err()
        );
    }
}
