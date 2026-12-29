// theme-lint: 0
//! CIL and core WebAssembly share the paged browser and the engine's
//! stored sweeps. Their method identities and byte coordinates differ.
use super::*;

#[path = "managed_code.rs"]
mod code;

#[cfg(test)]
#[path = "managed_tests.rs"]
mod tests;

type Call<'a> = dyn FnMut(&str, Value) -> Result<Value> + 'a;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Managed {
    Cil,
    Wasm,
}

impl Managed {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cil => "CIL",
            Self::Wasm => "WebAssembly",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Cil => "CIL methods",
            Self::Wasm => "WebAssembly functions",
        }
    }

    pub fn sweep(self) -> &'static str {
        match self {
            Self::Cil => "CIL sweep",
            Self::Wasm => "Wasm sweep",
        }
    }

    fn position(self, index: usize) -> Result<u32> {
        let n = u32::try_from(index).map_err(|_| "Function index out of range.")?;
        match self {
            Self::Cil => {
                require(n < 0x00ff_ffff)?;
                Ok(0x0600_0001 + n)
            }
            Self::Wasm => Ok(n),
        }
    }

    fn description(self, selector: u32) -> String {
        match self {
            Self::Cil => format!("{selector:#010x}"),
            Self::Wasm => format!("Function #{selector}"),
        }
    }

    pub fn parse(self, input: &str, total: usize) -> Option<u32> {
        let input = input.trim();
        match self {
            Self::Cil => {
                let hex = input
                    .strip_prefix("0x")
                    .or_else(|| input.strip_prefix("0X"))
                    .unwrap_or(input);
                let token = u32::from_str_radix(hex, 16).ok()?;
                let index = token.checked_sub(0x0600_0001)?;
                (token <= 0x06ff_ffff && (index as usize) < total).then_some(token)
            }
            Self::Wasm => input
                .parse::<u32>()
                .ok()
                .filter(|index| (*index as usize) < total),
        }
    }

    pub fn code(self, selector: u32, pin: Option<String>) -> Screen {
        Screen::ManagedCode {
            kind: self,
            selector,
            pin,
            evidence: false,
            next_byte: None,
        }
    }
}

fn diagnostic(page: &mut Page, message: &Value) {
    if let Some(msg) = message.as_str() {
        page.notes.push(text::line(msg));
    }
}

fn span(value: &Value, size: usize) -> Result<(usize, usize)> {
    let begin = number(&value["byte_offset"])?;
    let len = number(&value["byte_size"])?;
    let end = begin.checked_add(len).ok_or("Wasm source span overflow.")?;
    require(len > 0 && end <= size)?;
    Ok((begin, end))
}

impl Request {
    pub(crate) fn open_managed(
        binary: &str,
        path: &str,
        kind: Managed,
        call: &mut Call<'_>,
    ) -> Result<Option<Page>> {
        require(valid_binary_id(binary))?;
        let reply = call(
            "inspect_artifact",
            json!({"path":path,"limit":LIMIT,"pdb":false}),
        )?;
        require(reply["binary_id"] == binary)?;
        let observed = &reply["observed"];
        if kind == Managed::Cil && observed["clr"].is_null() {
            return Ok(None);
        }
        let request = Source {
            id: binary.into(),
            member: None,
        }
        .request(Screen::ManagedMethods(kind));
        request.managed_inventory(kind, &reply).map(Some)
    }

    pub(super) fn read_managed(&self, call: &mut Call<'_>) -> Result<Page> {
        match &self.screen {
            Screen::ManagedMethods(_) | Screen::WasmLinks { .. } => {
                let kind = match self.screen {
                    Screen::ManagedMethods(kind) => kind,
                    _ => Managed::Wasm,
                };
                let result = call(
                    "inspect_artifact",
                    json!({
                        "binary_id":self.source.id,"offset":self.offset,"limit":LIMIT,"pdb":false
                    }),
                )?;
                self.managed_inventory(kind, &result)
            }
            Screen::ManagedSweep {
                kind,
                sweep_id,
                advance,
            } => self.managed_sweep(*kind, sweep_id.as_deref(), *advance, call),
            Screen::ManagedCode { .. } => self.managed_code(call),
            _ => Err("Invalid bytecode view.".into()),
        }
    }

    fn managed_inventory(&self, kind: Managed, reply: &Value) -> Result<Page> {
        require(reply["binary_id"] == self.source.id)?;
        let observed = &reply["observed"];
        let size = number(&observed["size"])?;
        if kind == Managed::Wasm {
            require(observed["kind"] == "wasm")?;
            return self.wasm_inventory(&observed["wasm"], size);
        }
        require(observed["kind"] == "pe")?;
        let report = &observed["clr"];
        let methods = &report["page"];
        let mut page = self.page(kind.title().into(), report);
        require(matches!(
            page.status,
            Status::Complete | Status::Partial | Status::Unsupported | Status::Failed
        ))?;
        if methods.is_null() {
            require(matches!(
                page.status,
                Status::Failed | Status::Unsupported | Status::Partial
            ))?;
            diagnostic(&mut page, &report["error"]);
            return Ok(page);
        }
        require(methods["status"] == report["status"])?;
        let entries = page.bounds(methods, "methods", "start", "total_methods", "next")?;
        if methods["coverage"] == "method_defs_with_native_content" {
            page.notes.push("This assembly also contains native code. Switch to Native functions to inspect it.".into());
        }
        for (i, method) in entries.iter().enumerate() {
            let token = kind.position(self.offset + i)?;
            require(number(&method["token"])? == token as usize)?;
            let name = method["name"]
                .as_str()
                .map(text::label)
                .unwrap_or_else(|| "(name unavailable)".into());
            let rva = number(&method["rva"])?;
            let mut detail = format!("{}  ·  RVA {rva:#x}", label(&method["body_status"])?);
            if let Some(body) = method["body"].as_object() {
                let start = number(
                    body.get("code_file_offset")
                        .ok_or("Missing CIL file offset.")?,
                )?;
                let len = number(body.get("code_size").ok_or("Missing CIL code length.")?)?;
                require(start.checked_add(len).is_some_and(|end| end <= size))?;
                let regions = body
                    .get("exception_regions")
                    .and_then(Value::as_array)
                    .ok_or("Missing exception table.")?
                    .len();
                detail.push_str(&format!(
                    "  ·  file {start:#x}  ·  {len} bytes  ·  {regions} exception regions"
                ));
            }
            if let Some(reason) = method["body_error"].as_str() {
                detail.push_str(&format!("  ·  {}", text::line(reason)));
            }
            page.rows.push(Row {
                label: format!("{token:#010x}  ·  {name}"),
                detail,
                next: Some(self.source.request(kind.code(token, None))),
            });
        }
        Ok(page)
    }

    fn wasm_inventory(&self, module: &Value, size: usize) -> Result<Page> {
        let kind = Managed::Wasm;
        let (key, title) = match self.screen {
            Screen::WasmLinks { imports: true } => ("imports", "WebAssembly imports"),
            Screen::WasmLinks { imports: false } => ("exports", "WebAssembly exports"),
            _ => ("functions", kind.title()),
        };
        let mut page = self.page(title.into(), module);
        require(matches!(
            page.status,
            Status::Complete | Status::Partial | Status::Unsupported | Status::Failed
        ))?;
        let functions = number(&module["function_count"])?;
        let imports = number(&module["import_count"])?;
        let exports = number(&module["export_count"])?;
        let total = match key {
            "imports" => imports,
            "exports" => exports,
            _ => functions,
        };
        let offset = number(&module["offset"])?;
        let rows = module[key].as_array().ok_or_else(|| problem(module))?;
        require(offset == self.offset && rows.len() <= LIMIT && offset <= total)?;
        let end = offset
            .checked_add(rows.len())
            .ok_or("Wasm page overflow.")?;
        require(end <= total)?;
        // The server cursor advances all three tables together. Stop this
        // individual list at its own end, even if another table is longer.
        if let Some(next) = module["next_offset"].as_u64() {
            let next = usize::try_from(next).map_err(|_| "Wasm cursor overflow.")?;
            require(
                next > offset
                    && next <= offset.saturating_add(LIMIT)
                    && next < functions.max(imports).max(exports)
                    && end == next.min(total),
            )?;
            if next < total {
                page.next = Some(Request {
                    offset: next,
                    ..self.clone()
                });
            }
        } else {
            require(
                module["next_offset"].is_null()
                    && (end == total || page.status != Status::Complete),
            )?;
        }
        page.total = total;
        page.notes.push(format!(
            "{functions} functions  ·  {imports} imports  ·  {exports} exports"
        ));
        require(module["function_bodies_validated"].is_boolean())?;
        if module["function_bodies_validated"] == false {
            page.notes
                .push("Body validation is reported on each function page.".into());
        }
        diagnostic(&mut page, &module["diagnostic"]["message"]);
        for (i, row) in rows.iter().enumerate() {
            if key != "functions" {
                let importing = key == "imports";
                let name = label(&row["name"])?;
                let name = if importing {
                    format!("{}.{name}", label(&row["module"])?)
                } else {
                    name
                };
                let role = label(&row["kind"])?;
                let at = number(&row["byte_offset"])?;
                require(at < size)?;
                let mut detail = format!("{role}  ·  file {at:#x}");
                if row["name_truncated"] == true || row["module_truncated"] == true {
                    detail.push_str("  ·  truncated name");
                }
                let next = if role == "func" {
                    let index = number(&row[if importing { "function_index" } else { "index" }])?;
                    require(index < functions)?;
                    detail.push_str(&format!("  ·  function #{index}"));
                    Some(self.source.request(kind.code(kind.position(index)?, None)))
                } else {
                    None
                };
                page.rows.push(Row {
                    label: name,
                    detail,
                    next,
                });
                continue;
            }
            let index = kind.position(offset + i)?;
            require(number(&row["index"])? == index as usize)?;
            let ty = number(&row["type_index"])?;
            let mut detail = format!("Type #{ty}");
            if !row["signature"].is_null() {
                let sig = &row["signature"];
                detail.push_str(&format!(
                    "  ·  {} parameters  ·  {} results",
                    number(&sig["parameter_count"])?,
                    number(&sig["result_count"])?
                ));
            }
            if let Some(import) = row["import"].as_object() {
                require(row["body"].is_null() && row["import"]["function_index"] == index)?;
                detail.push_str(&format!(
                    "  ·  imported {}.{}",
                    label(import.get("module").ok_or("Missing import module.")?)?,
                    label(import.get("name").ok_or("Missing import name.")?)?
                ));
            } else if !row["body"].is_null() {
                let (start, end) = span(&row["body"], size)?;
                detail.push_str(&format!("  ·  file {start:#x}  ·  {} bytes", end - start));
            } else {
                require(page.status != Status::Complete)?;
                detail.push_str("  ·  missing body");
            }
            page.rows.push(Row {
                label: kind.description(index),
                detail,
                next: Some(self.source.request(kind.code(index, None))),
            });
        }
        Ok(page)
    }
}

impl Request {
    fn managed_sweep(
        &self,
        kind: Managed,
        previous: Option<&str>,
        advance: bool,
        call: &mut Call<'_>,
    ) -> Result<Page> {
        let binary = &self.source.id;
        let (key, count, budget) = match kind {
            Managed::Cil => ("cil", "method_count", "max_methods"),
            Managed::Wasm => ("wasm", "function_count", "max_functions"),
        };
        let progress = if let Some(pin) = previous {
            require(valid_binary_id(pin))?;
            let mut ids = json!({"binary_id":binary,"sweep_id":pin});
            if advance {
                ids[budget] = json!(32);
                call(&format!("run_{key}_sweep_slice"), ids)?
            } else {
                call(&format!("{key}_sweep_progress"), ids)?
            }
        } else {
            require(!advance && self.offset == 0)?;
            call(&format!("prepare_{key}_sweep"), json!({"binary_id":binary}))?
        };
        require(progress["binary_id"] == *binary)?;
        let sweep = id(&progress["sweep_id"])?;
        require(previous.is_none_or(|pin| pin == sweep))?;
        let total = number(&progress[count])?;
        let imports = if kind == Managed::Wasm {
            number(&progress["imported_function_count"])?
        } else {
            0
        };
        require(imports <= number(&progress["unsupported"])? && self.offset <= total)?;
        let mut pinned = self.clone();
        pinned.screen = Screen::ManagedSweep {
            kind,
            sweep_id: Some(sweep.clone()),
            advance: false,
        };
        let mut page = pinned.page(kind.sweep().into(), &progress);
        let mut sum = 0usize;
        let mut counters = Vec::new();
        for status in ["complete", "partial", "unsupported", "failed", "pending"] {
            let n = number(&progress[status])?;
            sum = sum.checked_add(n).ok_or("Invalid sweep count.")?;
            counters.push(format!("{n} {status}"));
        }
        require(sum == total)?;
        page.notes.push(counters.join("  ·  "));
        page.pending = number(&progress["pending"])?;
        let expected = if page.pending != 0 {
            if page.pending == total - imports {
                "pending"
            } else {
                "in_progress"
            }
        } else if progress["complete"] == total {
            "complete"
        } else if progress["unsupported"] == total {
            "unsupported"
        } else if progress["failed"] == total {
            "failed"
        } else {
            "partial"
        };
        require(progress["status"] == expected)?;
        page.notes.push(if kind == Managed::Cil {
            "MethodDefs without bodies count as unsupported.".into()
        } else {
            format!("{imports} imported functions have no local body.")
        });
        let reply = call(
            &format!("read_{key}_sweep"),
            json!({
                "binary_id":binary, "sweep_id":sweep, "offset":self.offset, "limit":LIMIT
            }),
        )?;
        require(reply["binary_id"] == *binary && reply["sweep_id"] == sweep)?;
        let rows = page.rows(&reply, "entries", "offset", total, "next_offset")?;
        for (i, row) in rows.iter().enumerate() {
            let index = self.offset + i;
            let selector = kind.position(index)?;
            let imported = index < imports;
            match kind {
                Managed::Cil => require(row["token"] == selector)?,
                Managed::Wasm => {
                    require(row["function_index"] == selector && row["imported"] == imported)?
                }
            }
            let result = row.get("result").ok_or("Missing sweep result.")?;
            let mut detail = result["error"].as_str().map(text::line).unwrap_or_default();
            let (status, next) = if result.is_null() {
                require(!imported && page.pending > 0)?;
                ("pending", None)
            } else {
                let status = result["status"].as_str().ok_or("Missing result status.")?;
                require(
                    matches!(status, "complete" | "partial" | "failed" | "unsupported")
                        || (status == "absent" && kind == Managed::Cil),
                )?;
                // A second worker may publish new rows after progress was
                // read. A finished index, however, is immutable.
                if page.pending == 0 {
                    let counter = if status == "absent" {
                        "unsupported"
                    } else {
                        status
                    };
                    require(number(&progress[counter])? > 0)?;
                }
                if imported {
                    require(status == "unsupported" && result["artifact_id"].is_null())?;
                    (status, None)
                } else if result["artifact_id"].is_null() {
                    require(status == "failed" && !detail.is_empty())?;
                    (status, None)
                } else {
                    let pin = id(&result["artifact_id"])?;
                    if detail.is_empty() {
                        detail.clone_from(&pin);
                    }
                    (
                        status,
                        Some(self.source.request(kind.code(selector, Some(pin)))),
                    )
                }
            };
            page.rows.push(Row {
                label: format!("{}  ·  {status}", kind.description(selector)),
                detail,
                next,
            });
        }
        Ok(page)
    }
}
