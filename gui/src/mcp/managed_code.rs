// theme-lint: 0
//! Pinned CIL and WebAssembly evidence. Never use display names as selectors.
use super::*;

fn checked_hex(value: &Value, length: usize) -> Result<String> {
    let raw = value.as_str().ok_or("Missing instruction bytes.")?;
    require(
        length.checked_mul(2) == Some(raw.len()) && raw.bytes().all(|b| b.is_ascii_hexdigit()),
    )?;
    Ok(text::label(raw))
}

fn depth(value: &Value) -> Result<String> {
    if value.is_null() {
        Ok("?".into())
    } else {
        number(value).map(|n| n.to_string())
    }
}

fn rendered(row: &Value) -> Result<String> {
    row["text"]
        .as_str()
        .map(text::line)
        .ok_or_else(|| "Missing pseudocode.".into())
}

fn cil_range(source: &Value, size: usize) -> Result<(usize, usize)> {
    let begin = number(&source["code_file_offset"])?;
    let length = number(&source["code_size"])?;
    let end = begin.checked_add(length).ok_or("CIL code span overflow.")?;
    require(end <= size)?;
    Ok((begin, end))
}

impl Request {
    pub(super) fn managed_code(&self, call: &mut Call<'_>) -> Result<Page> {
        let Screen::ManagedCode {
            kind,
            selector,
            ref pin,
            evidence,
            next_byte,
        } = self.screen
        else {
            return Err("Invalid code request.".into());
        };
        let binary = &self.source.id;
        let (prepare, read, format, rows, count) = match (kind, evidence) {
            (Managed::Cil, false) => (
                "decompile_cil_method",
                "read_cil_decompilation",
                "cil_pseudocode",
                "lines",
                "line_count",
            ),
            (Managed::Cil, true) => (
                "persist_cil_control_flow",
                "read_cil_artifact",
                "cil_control_flow",
                "edges",
                "edge_count",
            ),
            (Managed::Wasm, false) => (
                "decompile_wasm_function",
                "read_wasm_decompilation",
                "wasm_pseudocode",
                "lines",
                "operator_count",
            ),
            (Managed::Wasm, true) => (
                "persist_wasm_function",
                "read_wasm_function",
                "wasm_operator_stack",
                "operators",
                "operator_count",
            ),
        };
        let mut args = json!({"binary_id":binary});
        let key = match kind {
            Managed::Cil => {
                require((0x0600_0001..=0x06ff_ffff).contains(&selector))?;
                args["token"] = json!(format!("{selector:#010x}"));
                "token"
            }
            Managed::Wasm => {
                args["index"] = json!(selector);
                "index"
            }
        };
        let identity = |a: &Value| {
            a["binary_id"] == *binary && a[key] == selector && a["semantic_format"] == format
        };
        let pin = match pin {
            Some(pin) => {
                require(valid_binary_id(pin))?;
                pin.clone()
            }
            None => {
                require(self.offset == 0 && next_byte.is_none())?;
                let saved = call(prepare, args.clone())?;
                require(identity(&saved))?;
                id(&saved["artifact_id"])?
            }
        };
        args["artifact_id"] = json!(pin);
        args["offset"] = json!(self.offset);
        args["limit"] = json!(LIMIT);
        args["max_reply_bytes"] = json!(262144);
        let reply = call(read, args)?;
        let a = &reply["artifact"];
        require(identity(a) && a["artifact_id"] == pin)?;
        let mut location = self.clone();
        location.screen = Screen::ManagedCode {
            kind,
            selector,
            pin: Some(pin),
            evidence,
            next_byte,
        };
        let title = match (kind, evidence) {
            (Managed::Cil, false) => format!(
                "{}  ·  {}",
                kind.description(selector),
                a["source"]["method_name"]
                    .as_str()
                    .map(text::label)
                    .unwrap_or_else(|| "CIL".into())
            ),
            (Managed::Cil, true) => format!("{}  ·  Control flow", kind.description(selector)),
            (Managed::Wasm, false) => kind.description(selector),
            (Managed::Wasm, true) => format!("{}  ·  Operators", kind.description(selector)),
        };
        let mut page = location.page(title, a);
        require(
            matches!(
                page.status,
                Status::Complete | Status::Partial | Status::Unsupported | Status::Failed
            ) || (kind == Managed::Cil && page.status.label() == "absent"),
        )?;
        let items = page.rows(&reply, rows, "offset", number(&a[count])?, "next_offset")?;
        if !evidence {
            page.next_window = Some(self.source.request(Screen::ManagedCode {
                kind,
                selector,
                pin: None,
                evidence: true,
                next_byte: None,
            }));
        }
        match (kind, evidence) {
            (Managed::Cil, false) => page.cil_rows(a, items, next_byte)?,
            (Managed::Cil, true) => page.cil_edges(a, items)?,
            (Managed::Wasm, _) => page.wasm_rows(a, items, next_byte, evidence)?,
        }
        Ok(page)
    }
}

impl Page {
    fn remember_byte(&mut self, at: usize) {
        if let Some(Request {
            screen: Screen::ManagedCode { next_byte, .. },
            ..
        }) = &mut self.next
        {
            *next_byte = Some(at);
        }
    }

    fn cil_rows(&mut self, a: &Value, items: &[Value], cursor: Option<usize>) -> Result<()> {
        let size = number(&a["input_size"])?;
        for msg in a["diagnostics"]
            .as_array()
            .ok_or("Missing CIL diagnostics.")?
        {
            diagnostic(self, msg);
        }
        diagnostic(self, &a["coverage"]);
        let source = &a["source"];
        if items.is_empty() && self.total == 0 {
            require(self.status != Status::Complete)?;
            return Ok(());
        }
        let (base, end) = cil_range(source, size)?;
        let decoded = number(&a["decoded_bytes"])?;
        require(
            decoded <= end - base && (decoded == end - base || self.status != Status::Complete),
        )?;
        let mut at = if self.request.offset == 0 {
            base
        } else {
            cursor.ok_or("Missing CIL cursor.")?
        };
        for row in items {
            let il = number(&row["il_offset"])?;
            let file = number(&row["file_offset"])?;
            let length = number(&row["size"])?;
            require(length > 0 && file == at && base.checked_add(il) == Some(file))?;
            at = file.checked_add(length).ok_or("CIL row overflow.")?;
            require(at <= base + decoded)?;
            let hex = if row["bytes_hex"] == "" {
                require(row["mnemonic"] == "switch" && self.status != Status::Complete)?;
                format!("{length} bytes, preview omitted")
            } else {
                checked_hex(&row["bytes_hex"], length)?
            };
            self.rows.push(Row {
                label: rendered(row)?,
                detail: format!(
                    "IL_{il:04x}  ·  file {file:#x}  ·  {}  ·  {hex}  ·  stack {} → {}",
                    label(&row["mnemonic"])?,
                    depth(&row["stack_before"])?,
                    depth(&row["stack_after"])?
                ),
                next: None,
            });
        }
        require(if self.next.is_some() {
            at < base + decoded
        } else {
            at == base + decoded
        })?;
        self.remember_byte(at);
        Ok(())
    }

    fn cil_edges(&mut self, a: &Value, items: &[Value]) -> Result<()> {
        diagnostic(self, &a["error"]);
        let size = number(&a["input_size"])?;
        self.notes.push(format!(
            "{} invalid targets  ·  {} unresolved",
            number(&a["invalid_target_count"])?,
            number(&a["unresolved_target_count"])?
        ));
        if a["method"].is_null() || a["method"]["body"].is_null() {
            require(self.total == 0 && self.status != Status::Complete)?;
            return Ok(());
        }
        require(a["method"]["token"] == a["token"])?;
        let (start, end) = cil_range(&a["method"]["body"], size)?;
        let boundaries = a["exception_boundaries"]
            .as_array()
            .ok_or("Missing CIL boundaries.")?;
        require(boundaries.len() <= 32 * 5)?;
        for boundary in boundaries {
            self.notes.push(format!(
                "{}  ·  IL_{:04x}  ·  {}",
                label(&boundary["kind"])?,
                number(&boundary["il_offset"])?,
                label(&boundary["status"])?
            ));
        }
        for edge in items {
            let pc = number(&edge["source_il_offset"])?;
            let file = number(&edge["source_file_offset"])?;
            require(start.checked_add(pc) == Some(file) && file < end)?;
            let mut target = label(&edge["target_status"])?;
            if !edge["target_il_offset"].is_null() {
                let il = edge["target_il_offset"]
                    .as_i64()
                    .ok_or("Invalid CIL destination.")?;
                if let Ok(pc) = usize::try_from(il)
                    && pc < end - start
                {
                    require(number(&edge["target_file_offset"])? == start + pc)?;
                    target = format!("IL_{pc:04x}  ·  {target}");
                } else {
                    require(target == "invalid" && edge["target_file_offset"].is_null())?;
                    target = format!("{il}  ·  {target}");
                }
            }
            let case = match edge["switch_index"].as_u64() {
                Some(i) => format!(" case {i}"),
                None => String::new(),
            };
            self.rows.push(Row {
                label: format!(
                    "IL_{pc:04x}  {}{case}  →  {target}",
                    label(&edge["mnemonic"])?
                ),
                detail: format!(
                    "file {file:#x}  ·  {}  ·  {}",
                    label(&edge["kind"])?,
                    label(&edge["provenance"])?
                ),
                next: None,
            });
        }
        Ok(())
    }

    fn wasm_rows(
        &mut self,
        a: &Value,
        items: &[Value],
        cursor: Option<usize>,
        evidence: bool,
    ) -> Result<()> {
        let size = number(&a["module_size"])?;
        diagnostic(self, &a["diagnostic"]["message"]);
        let validated = a["function_body_validated"]
            .as_bool()
            .ok_or("Missing Wasm validation status.")?;
        require(validated || self.status != Status::Complete)?;
        self.notes.push(if validated {
            "Function body validated.".into()
        } else {
            "Function body not validated.".into()
        });
        if !evidence {
            let unmodeled = number(&a["unmodeled_operator_count"])?;
            require(
                unmodeled <= self.total && (self.status != Status::Complete || unmodeled == 0),
            )?;
            self.notes.push(format!("{unmodeled} unmodeled operators"));
        }
        let function = &a["function"];
        if !function.is_null() {
            require(function["index"] == a["index"])?;
        }
        if self.total == 0 {
            require(self.status != Status::Complete)?;
            return Ok(());
        }
        let (base, end) = span(&function["body"], size)?;
        let mut next = cursor;
        require(self.request.offset == 0 || next.is_some())?;
        for (i, row) in items.iter().enumerate() {
            let index = self.request.offset + i;
            let (at, after) = span(&row["source"], size)?;
            require(at > base && after <= end && next.is_none_or(|expected| at == expected))?;
            next = Some(after);
            let (label, detail) = if evidence {
                require(number(&row["index"])? == index)?;
                let text = text::line(row["decoded"].as_str().ok_or("Missing Wasm operator.")?);
                let stack = format!(
                    "stack {} → {}  ·  control {} → {}",
                    number(&row["stack_before"]["operand_height"])?,
                    number(&row["stack_after"]["operand_height"])?,
                    number(&row["stack_before"]["control_height"])?,
                    number(&row["stack_after"]["control_height"])?
                );
                let clipped = if row["decoded_truncated"] == true {
                    "  ·  truncated"
                } else {
                    ""
                };
                (text, format!("{stack}{clipped}"))
            } else {
                require(number(&row["operator_index"])? == index)?;
                let indent = number(&row["indent"])?.min(32);
                let hex = if row["bytes"].is_null() {
                    "preview omitted".to_owned()
                } else {
                    checked_hex(&row["bytes"], after - at)?
                };
                let modeled = row["modeled"].as_bool().ok_or("Missing operator status.")?;
                require(modeled || self.status != Status::Complete)?;
                (
                    format!("{}{}", "  ".repeat(indent), rendered(row)?),
                    if modeled {
                        hex
                    } else {
                        format!("{hex}  ·  unmodeled")
                    },
                )
            };
            self.rows.push(Row {
                label,
                detail: format!(
                    "#{index}  ·  file {at:#x}  ·  {} bytes  ·  {detail}",
                    after - at
                ),
                next: None,
            });
        }
        if let Some(next) = next {
            require(if self.next.is_some() {
                next < end
            } else {
                !validated || next == end
            })?;
            self.remember_byte(next);
        }
        Ok(())
    }
}
