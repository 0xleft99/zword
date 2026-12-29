// theme-lint: 0
//! Shared navigation for bytecode, Apple packages and native children.
//! DEX pages have class and local method selectors, not native addresses.
//! Keep the parent snapshot on APK search pages and use the selected child
//! for subsequent decompilation and pinned reads.

use super::{session::valid_binary_id, text, tools::Status};
use serde_json::{Value, json};

#[path = "dex_apk.rs"]
mod apk;
#[path = "apple.rs"]
mod apple;
#[path = "jvm.rs"]
mod jvm;
#[path = "managed.rs"]
mod managed;
pub use managed::Managed;

const LIMIT: usize = 24;
pub(crate) const SLICE: usize = 128;
type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub id: String,
    pub member: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JniExport {
    pub parent: String,
    pub binding: String,
    pub address: String,
    pub elf: usize,
    pub dex: usize,
    pub class: usize,
    pub method: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Screen {
    ManagedMethods(Managed),
    WasmLinks {
        imports: bool,
    },
    ManagedSweep {
        kind: Managed,
        sweep_id: Option<String>,
        advance: bool,
    },
    ManagedCode {
        kind: Managed,
        selector: u32,
        pin: Option<String>,
        /// Select the separate transfer (CIL) or operator (Wasm) artifact.
        evidence: bool,
        /// A row number alone does not prove byte continuity across pages.
        next_byte: Option<usize>,
    },
    JvmClasses {
        sweep_id: String,
    },
    JvmMethods,
    JvmSweep {
        sweep_id: Option<String>,
        advance: bool,
    },
    JvmCode {
        method: usize,
        /// The next bytecode starts here, independently of the page's row index.
        pc: usize,
        pin: Option<String>,
    },
    JvmHandlers {
        method: usize,
        pin: String,
        status: Status,
        table: usize,
        code_length: usize,
        declared: usize,
        available: Option<usize>,
        input_size: usize,
    },
    JvmSwitch {
        method: usize,
        pc: usize,
        file: usize,
        size: usize,
        code_length: usize,
        preview: String,
    },
    Apple,
    AppleImage {
        parent: String,
        index: usize,
    },
    AppleTypes {
        swift: bool,
    },
    ObjcClass {
        name: String,
        address: String,
    },
    NativePrepare,
    NativeFunction {
        address: String,
    },
    Archive,
    Package {
        advance: bool,
    },
    Jni {
        window: usize,
    },
    Binding {
        pin: String,
        dex: usize,
        elf: usize,
        class: usize,
        method: u32,
    },
    JniCode {
        export: Box<JniExport>,
        pin: Option<String>,
    },
    Manifest {
        origin: String,
    },
    Resources {
        origin: String,
        pin: String,
    },
    NativeSweep {
        pin: String,
        advance: bool,
    },
    NativeCode {
        address: String,
        pin: String,
    },
    Member {
        index: usize,
        name: String,
    },
    Classes,
    Methods {
        class: usize,
    },
    Search {
        name: String,
        member_offset: Option<usize>,
    },
    Code {
        class: usize,
        method: u32,
        pin: Option<String>,
    },
    Sweep {
        sweep_id: Option<String>,
        advance: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub source: Source,
    pub screen: Screen,
    pub offset: usize,
}

#[derive(Debug, Clone)]
pub struct Row {
    pub label: String,
    pub detail: String,
    pub next: Option<Request>,
}

#[derive(Debug, Clone)]
pub struct Page {
    pub request: Request,
    pub title: String,
    pub status: Status,
    pub notes: Vec<String>,
    pub rows: Vec<Row>,
    pub total: usize,
    pub next: Option<Request>,
    pub next_window: Option<Request>,
    pub pending: usize,
}

fn number(value: &Value) -> Result<usize> {
    value
        .as_u64()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| "Invalid page number.".into())
}

fn label(value: &Value) -> Result<String> {
    value
        .as_str()
        .map(text::label)
        .ok_or_else(|| "Missing entry name.".into())
}

fn id(value: &Value) -> Result<String> {
    value
        .as_str()
        .filter(|id| valid_binary_id(id))
        .map(str::to_owned)
        .ok_or_else(|| "Invalid artifact ID.".into())
}

fn require(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err("Response does not match the requested source or page.".into())
    }
}

fn problem(reply: &Value) -> String {
    reply["issue"]["message"]
        .as_str()
        .or(reply["message"].as_str())
        .map(text::line)
        .unwrap_or_else(|| "The engine returned no readable data.".into())
}

fn preview(name: &Value) -> Result<String> {
    let mut value = label(&name["value"])?;
    if name["truncated"] == true {
        value.push('…');
    }
    if name["lossy"] == true {
        value.push_str(" (lossy)");
    }
    Ok(value)
}

fn method_label(method: &Value) -> Result<String> {
    let mut params = Vec::new();
    for parameter in method["parameter_types"]
        .as_array()
        .ok_or("Missing DEX parameter list.")?
    {
        params.push(preview(&parameter["descriptor"])?);
    }
    if number(&method["parameter_count"])? > params.len() {
        params.push("…".into());
    }
    Ok(format!(
        "{} → {}({}) {}",
        preview(&method["class_descriptor"])?,
        preview(&method["name"])?,
        params.join(", "),
        preview(&method["return_descriptor"])?
    ))
}

impl Source {
    pub fn request(&self, screen: Screen) -> Request {
        Request {
            source: self.clone(),
            screen,
            offset: 0,
        }
    }

    fn code(&self, class: usize, method: u32, pin: Option<String>) -> Request {
        self.request(Screen::Code { class, method, pin })
    }
}

impl Request {
    pub fn root(binary_id: String, apk: bool) -> Self {
        Source {
            id: binary_id,
            member: None,
        }
        .request(if apk {
            Screen::Archive
        } else {
            Screen::Classes
        })
    }

    /// Only the initial inspection uses the staged path. A child selection
    /// becomes a durable ID before the first class page is shown.
    pub fn read(
        &self,
        path: Option<&str>,
        call: &mut dyn FnMut(&str, Value) -> Result<Value>,
    ) -> Result<Page> {
        let binary = &self.source.id;
        require(valid_binary_id(binary))?;
        let offset = self.offset;
        match &self.screen {
            Screen::ManagedMethods(_)
            | Screen::ManagedSweep { .. }
            | Screen::ManagedCode { .. }
            | Screen::WasmLinks { .. } => self.read_managed(call),
            Screen::JvmClasses { .. }
            | Screen::JvmMethods
            | Screen::JvmSweep { .. }
            | Screen::JvmCode { .. }
            | Screen::JvmHandlers { .. }
            | Screen::JvmSwitch { .. } => self.read_jvm(call),
            Screen::Apple
            | Screen::AppleImage { .. }
            | Screen::AppleTypes { .. }
            | Screen::ObjcClass { .. }
            | Screen::NativePrepare
            | Screen::NativeFunction { .. } => self.read_apple(path, call),
            Screen::Package { .. }
            | Screen::Jni { .. }
            | Screen::Binding { .. }
            | Screen::JniCode { .. }
            | Screen::Manifest { .. }
            | Screen::Resources { .. }
            | Screen::NativeSweep { .. }
            | Screen::NativeCode { .. } => self.read_apk(call),
            Screen::Archive | Screen::Classes => {
                let mut args = json!({"offset": offset, "limit": LIMIT});
                if let Some(path) = path {
                    args["path"] = json!(path);
                } else {
                    args["binary_id"] = json!(binary);
                }
                if self.screen == Screen::Archive {
                    args["name_contains"] = json!(".dex");
                }
                let reply = call("inspect_artifact", args)?;
                require(reply["binary_id"] == *binary)?;
                let observed = &reply["observed"];
                if self.screen == Screen::Archive {
                    require(observed["kind"] == "zip")?;
                    let list = &observed["archive"];
                    let mut page = self.page("APK members matching .dex".into(), &reply);
                    let items =
                        page.bounds(list, "entries", "offset", "total_entries", "next_offset")?;
                    for entry in items {
                        let index = number(&entry["index"])?;
                        let name = entry["name"].as_str().ok_or("Missing ZIP member name.")?;
                        let size = number(&entry["size"])?;
                        let next =
                            (entry["is_directory"] == false && name.ends_with(".dex")).then(|| {
                                self.source.request(Screen::Member {
                                    index,
                                    name: name.to_owned(),
                                })
                            });
                        page.rows.push(Row {
                            label: text::label(name),
                            detail: format!("ZIP #{index}  ·  {size} bytes"),
                            next,
                        });
                    }
                    Ok(page)
                } else {
                    require(observed["kind"] == "dex")?;
                    let dex = &observed["dex"];
                    if !dex["issue"].is_null() {
                        return Err(problem(dex));
                    }
                    let header = &dex["header"];
                    let format = if header["compact"].is_object() {
                        "Compact DEX"
                    } else {
                        "DEX"
                    };
                    let mut page = self.page(
                        format!("{format} {}  ·  Classes", label(&header["version"])?),
                        dex,
                    );
                    let items =
                        page.bounds(&dex["classes"], "items", "start", "total", "next_start")?;
                    for (ordinal, class) in items.iter().enumerate() {
                        let index = number(&class["index"])?;
                        require(offset.checked_add(ordinal) == Some(index))?;
                        let mut detail = format!(
                            "Class #{index}  ·  file {:#x}",
                            number(&class["class_def_offset"])?
                        );
                        if let Some(header) = class["dex_header_offset"].as_u64() {
                            detail.push_str(&format!("  ·  header {header:#x}"));
                        }
                        page.rows.push(Row {
                            label: preview(&class["descriptor"])?,
                            detail,
                            next: Some(self.source.request(Screen::Methods { class: index })),
                        });
                    }
                    Ok(page)
                }
            }
            Screen::Member { index, name } => {
                let child = call(
                    "materialize_member",
                    json!({"binary_id":binary,"index":index,
                    "max_bytes":64 * 1024 * 1024}),
                )?;
                if child["status"] != "complete" {
                    return Err(problem(&child));
                }
                require(
                    child["parent_binary_id"] == *binary
                        && child["index"] == *index
                        && child["selection"] == "zip_member"
                        && child["zip_member"]["name"] == *name
                        && child["kind"] == "dex",
                )?;
                let selected = Source {
                    id: id(&child["binary_id"])?,
                    member: Some(text::label(name)),
                };
                let origin = id(&child["origin_id"])?;
                let mut page = selected.request(Screen::Classes).read(None, call)?;
                page.notes.push(format!("ZIP #{index}  ·  origin {origin}"));
                Ok(page)
            }
            Screen::Methods { class } => {
                let reply = call(
                    "read_dex_class_methods",
                    json!({"binary_id":binary,"class_index":class,
                    "offset":offset,"limit":LIMIT}),
                )?;
                require(reply["binary_id"] == *binary)?;
                if !reply["issue"].is_null() {
                    return Err(problem(&reply));
                }
                require(number(&reply["class"]["index"])? == *class)?;
                let mut page = self.page(format!("Class #{class}  ·  Methods"), &reply);
                let methods =
                    page.bounds(&reply["methods"], "items", "start", "total", "next_start")?;
                for (ordinal, definition) in methods.iter().enumerate() {
                    require(offset.checked_add(ordinal) == Some(number(&definition["ordinal"])?))?;
                    page.method(self.source.clone(), *class, definition)?;
                }
                Ok(page)
            }
            Screen::Search {
                name,
                member_offset,
            } => {
                require((1..=256).contains(&name.encode_utf16().count()))?;
                let mut args =
                    json!({"binary_id":binary,"name":name,"offset":offset,"limit":LIMIT});
                if let Some(start) = member_offset {
                    args["member_offset"] = json!(start);
                }
                let reply = call("find_dex_methods", args)?;
                if !reply["methods"].is_array() {
                    return Err(problem(&reply));
                }
                let apk = &reply["apk_search"];
                let mut page =
                    self.page(format!("Exact matches for {}", text::label(name)), &reply);
                if apk.is_object() {
                    require(
                        apk["container_binary_id"] == *binary
                            && number(&apk["member_offset"])? == member_offset.unwrap_or(0),
                    )?;
                    let good = number(&apk["members_searched"])?;
                    let skipped = number(&apk["members_skipped"])?;
                    let total = number(&apk["members_total"])?;
                    page.notes.push(format!(
                        "{good} searched  ·  {skipped} skipped  ·  {total} members in APK"
                    ));
                    for issue in apk["issues"].as_array().into_iter().flatten().take(4) {
                        page.notes
                            .push(format!("{} — {}", label(&issue["name"])?, problem(issue)));
                    }
                } else {
                    require(reply["binary_id"] == *binary && member_offset.is_none())?;
                }
                let rows = page.bounds(&reply, "methods", "offset", "total", "next_offset")?;
                for entry in rows {
                    let source = if apk.is_object() {
                        Source {
                            id: id(&entry["binary_id"])?,
                            member: Some(label(&entry["member"]["name"])?),
                        }
                    } else {
                        self.source.clone()
                    };
                    require(entry["method_index"] == entry["method"]["index"])?;
                    page.method(source, number(&entry["class_index"])?, entry)?;
                }
                if page.next.is_none() && !reply["next_member_offset"].is_null() {
                    let next = number(&reply["next_member_offset"])?;
                    require(
                        apk.is_object()
                            && next > member_offset.unwrap_or(0)
                            && next < number(&apk["members_total"])?,
                    )?;
                    page.next_window = Some(self.source.request(Screen::Search {
                        name: name.clone(),
                        member_offset: Some(next),
                    }));
                }
                Ok(page)
            }
            Screen::Code { class, method, pin } => {
                let mut args =
                    json!({"binary_id":binary,"class_index":class,"method_index":method});
                let pin = match pin {
                    Some(pin) => pin.clone(),
                    None => {
                        let built = call("decompile_dex_method", args.clone())?;
                        require(
                            built["binary_id"] == *binary
                                && built["class_index"] == *class
                                && built["method_index"] == *method,
                        )?;
                        id(&built["artifact_id"])?
                    }
                };
                require(valid_binary_id(&pin))?;
                args["artifact_id"] = json!(pin);
                args["offset"] = json!(offset);
                args["limit"] = json!(LIMIT);
                let reply = call("read_dex_decompilation", args)?;
                let artifact = &reply["artifact"];
                require(
                    artifact["binary_id"] == *binary
                        && artifact["class_index"] == *class
                        && artifact["method_index"] == *method
                        && artifact["artifact_id"] == pin,
                )?;
                let mut location = self.source.code(*class, *method, Some(pin));
                location.offset = offset;
                let title = if artifact["method"].is_object() {
                    method_label(&artifact["method"]["method"])?
                } else {
                    format!("Class #{class}  ·  Method #{method}")
                };
                let mut page = location.page(title, artifact);
                page.notes.extend(
                    artifact["diagnostics"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .take(16)
                        .filter_map(Value::as_str)
                        .map(text::line),
                );
                let count = number(&artifact["line_count"])?;
                let lines = page.rows(&reply, "lines", "offset", count, "next_offset")?;
                if page.status == Status::Complete {
                    require(
                        count > 0
                            && artifact["decoded_code_units"]
                                == artifact["code_item"]["instruction_code_units"],
                    )?;
                }
                let mut previous = None;
                for row in lines {
                    let start = number(&row["file_offset"])?;
                    let unit = number(&row["unit_offset"])?;
                    let width = number(&row["code_units"])?;
                    let base = number(&artifact["code_item"]["instruction_bytes_offset"])?;
                    let end = unit
                        .checked_add(width)
                        .ok_or("DEX instruction length overflow.")?;
                    require(
                        width > 0
                            && end <= number(&artifact["decoded_code_units"])?
                            && unit.checked_mul(2).and_then(|n| n.checked_add(base)) == Some(start)
                            && previous.is_none_or(|prior| prior == unit),
                    )?;
                    previous = Some(end);
                    let bytes = row["bytes_hex"]
                        .as_str()
                        .ok_or("Missing Dalvik instruction bytes.")?;
                    require(!bytes.is_empty() && bytes.bytes().all(|b| b.is_ascii_hexdigit()))?;
                    let mut detail = format!(
                        "L{unit}  ·  {start:#x}  ·  {}  ·  {}",
                        label(&row["mnemonic"])?,
                        text::label(bytes)
                    );
                    if row["handler_reachable"] == true {
                        detail.push_str("  ·  exception handler");
                    }
                    if row["reachable"] == false {
                        detail.push_str("  ·  outside normal flow");
                    }
                    page.rows.push(Row {
                        label: text::line(row["text"].as_str().ok_or("Missing Dalvik text.")?),
                        detail,
                        next: None,
                    });
                }
                Ok(page)
            }
            Screen::Sweep { sweep_id, advance } => {
                // A continuation already has the plan ID. Preparing it on
                // every page would repeat the complete inventory walk.
                let progress = if let Some(sweep) = sweep_id {
                    require(valid_binary_id(sweep))?;
                    if *advance {
                        call(
                            "run_dex_sweep_slice",
                            json!({"binary_id":binary,"sweep_id":sweep,"max_methods":SLICE}),
                        )?
                    } else {
                        call(
                            "dex_sweep_progress",
                            json!({"binary_id":binary,"sweep_id":sweep}),
                        )?
                    }
                } else {
                    require(!advance)?;
                    call("prepare_dex_sweep", json!({"binary_id":binary}))?
                };
                if !progress["sweep_id"].is_string() {
                    return Err(problem(&progress));
                }
                let sweep = id(&progress["sweep_id"])?;
                require(
                    progress["binary_id"] == *binary
                        && sweep_id.as_ref().is_none_or(|old| *old == sweep),
                )?;
                let reply = call(
                    "read_dex_sweep",
                    json!({"binary_id": binary,"sweep_id":sweep,
                    "offset":offset,"limit":LIMIT}),
                )?;
                require(reply["binary_id"] == *binary && reply["sweep_id"] == sweep)?;
                let mut location = self.source.request(Screen::Sweep {
                    sweep_id: Some(sweep),
                    advance: false,
                });
                location.offset = offset;
                let mut page = location.page("DEX sweep".into(), &progress);
                page.pending = number(&progress["pending"])?;
                let total = number(&progress["method_count"])?;
                let mut summary = Vec::new();
                let mut sum = 0usize;
                for key in ["complete", "partial", "unsupported", "failed", "pending"] {
                    let amount = number(&progress[key])?;
                    sum = sum.checked_add(amount).ok_or("DEX sweep count overflow.")?;
                    summary.push(format!("{amount} {key}"));
                }
                require(sum == total)?;
                page.notes.push(summary.join("  ·  "));
                for entry in page.rows(&reply, "entries", "offset", total, "next_offset")? {
                    let class = number(&entry["class_index"])?;
                    let method = method_id(&entry["method_index"])?;
                    let result = &entry["result"];
                    let status = result["status"].as_str().unwrap_or("pending");
                    let pin = result["artifact_id"]
                        .as_str()
                        .filter(|s| valid_binary_id(s));
                    let detail = result["error"]
                        .as_str()
                        .or(pin)
                        .map(text::label)
                        .unwrap_or_default();
                    page.rows.push(Row {
                        label: format!(
                            "Class #{class}  ·  Method #{method}  ·  {}",
                            text::label(status)
                        ),
                        detail,
                        next: pin.map(|pin| self.source.code(class, method, Some(pin.into()))),
                    });
                }
                Ok(page)
            }
        }
    }

    fn page(&self, title: String, value: &Value) -> Page {
        Page {
            request: self.clone(),
            title,
            status: Status::parse(&value["status"]),
            notes: Vec::new(),
            rows: Vec::new(),
            total: 0,
            next: None,
            next_window: None,
            pending: 0,
        }
    }
}

fn method_id(value: &Value) -> Result<u32> {
    number(value)?
        .try_into()
        .map_err(|_| "Invalid DEX method number.".into())
}

impl Page {
    fn method(&mut self, source: Source, class: usize, definition: &Value) -> Result<()> {
        let method = &definition["method"];
        let index = method_id(&method["index"])?;
        let mut detail = format!("Class #{class}  ·  Method #{index}");
        if let Some(member) = &source.member {
            detail.push_str(&format!("  ·  {member}"));
        }
        if let Some(header) = method["dex_header_offset"].as_u64() {
            detail.push_str(&format!("  ·  header {header:#x}"));
        }
        if definition["code_item_offset"].is_null() {
            detail.push_str("  ·  no code");
        }
        self.rows.push(Row {
            label: method_label(method)?,
            detail,
            next: Some(source.code(class, index, None)),
        });
        Ok(())
    }

    fn bounds<'a>(
        &mut self,
        page: &'a Value,
        key: &str,
        start: &str,
        total: &str,
        next: &str,
    ) -> Result<&'a [Value]> {
        self.rows(page, key, start, number(&page[total])?, next)
    }

    fn rows<'a>(
        &mut self,
        page: &'a Value,
        key: &str,
        start: &str,
        total: usize,
        next: &str,
    ) -> Result<&'a [Value]> {
        self.rows_at(page, key, number(&page[start])?, total, next)
    }

    fn rows_at<'a>(
        &mut self,
        page: &'a Value,
        key: &str,
        offset: usize,
        total: usize,
        next: &str,
    ) -> Result<&'a [Value]> {
        let items = page[key].as_array().ok_or_else(|| problem(page))?;
        let end = offset.checked_add(items.len()).ok_or("Page overflow.")?;
        require(offset == self.request.offset && items.len() <= LIMIT && end <= total)?;
        self.total = total;
        if end < total {
            require(end > offset && number(&page[next])? == end)?;
            self.next = Some(Request {
                offset: end,
                ..self.request.clone()
            });
        } else {
            require(page[next].is_null())?;
        }
        Ok(items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classes() -> Value {
        json!({"binary_id":"a".repeat(64),"observed":{"kind":"dex","dex":{
            "status":"partial","header":{"version":"041"},
            "classes":{"start":0,"total":2,"next_start":1,"items":[
                {"index":0,"descriptor":{"value":"LFirst;"},"class_def_offset":144,"dex_header_offset":0}
            ]}
        }}})
    }

    #[test]
    fn only_the_first_call_uses_the_path_and_paging_checks_the_same_snapshot() {
        let request = Request::root("a".repeat(64), false);
        let page = request
            .read(Some("classes.dex"), &mut |tool, args| {
                assert_eq!(tool, "inspect_artifact");
                assert_eq!(args["path"], "classes.dex");
                assert!(args["binary_id"].is_null());
                Ok(classes())
            })
            .unwrap();
        assert_eq!(page.rows[0].label, "LFirst;");
        assert_eq!(
            page.rows[0].next.as_ref().unwrap().screen,
            Screen::Methods { class: 0 }
        );
        let next = page.next.unwrap();
        assert_eq!(next.offset, 1);
        assert!(
            next.read(None, &mut |_, args| {
                assert!(args["path"].is_null());
                assert_eq!(args["binary_id"], "a".repeat(64));
                Ok(classes())
            })
            .is_err()
        );
        for key in ["binary_id", "offset", "index", "cursor"] {
            let mut reply = classes();
            let list = &mut reply["observed"]["dex"]["classes"];
            match key {
                "offset" => list["start"] = json!(1),
                "index" => list["items"][0]["index"] = json!(99),
                "cursor" => list["next_start"] = json!(0),
                _ => reply["binary_id"] = json!("b".repeat(64)),
            }
            assert!(request.read(None, &mut |_, _| Ok(reply.clone())).is_err());
        }
    }

    #[test]
    fn a_changed_member_cannot_replace_a_selected_origin() {
        let request = Request::root("b".repeat(64), true)
            .source
            .request(Screen::Member {
                index: 7,
                name: "classes2.dex".into(),
            });
        let mut calls = 0;
        let result = request.read(None, &mut |tool, args| {
            calls += 1;
            assert_eq!(tool, "materialize_member");
            assert_eq!(args["index"], 7);
            Ok(
                json!({"status":"complete","parent_binary_id":"b".repeat(64),
               "binary_id":"a".repeat(64),"selection":"zip_member","kind":"dex","index":7,
               "origin_id":"c".repeat(64),"zip_member":{"name":"classes3.dex"}}),
            )
        });
        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn saved_jni_views_verify_both_pins_the_method_and_the_elf_entry() {
        let source = Source {
            id: "e".repeat(64),
            member: Some("lib/x86/libtest.so".into()),
        };
        let export = JniExport {
            parent: "a".repeat(64),
            binding: "b".repeat(64),
            address: "0x1010".into(),
            elf: 5,
            dex: 1,
            class: 3,
            method: 4,
        };
        let request = source.request(Screen::JniCode {
            export: Box::new(export),
            pin: Some("c".repeat(64)),
        });
        let mut data = json!({"schema_version":2,"status":"partial","binary_id":"e".repeat(64),
            "address":"0x1010","binding_id":"b".repeat(64),"native_artifact_id":"c".repeat(64),
            "runtime_resolution":"unknown", "native_status":"partial", "native_ir_status":"complete",
            "native_ssa_status":"partial","native_unknown_count":1,"native_issue":{"reason":"floating return"},
            "type_source":{"dex_member_index":1,"class_index":3,"method_index":4,"jni_signature":"void (JNIEnv*, jclass)"},
            "lines":[{"text":"void f(JNIEnv* env, jclass type) {","origin":{"kind":"dex_declaration"}},
                     {"text":"}","source":{"address":4112,"size":1,"bytes":"c3"},"origin":{"kind":"native","native_line":1}}]});
        let read = |value: &Value| {
            request.read(None, &mut |tool, args| {
                assert_eq!(tool, "render_android_jni");
                assert_eq!(args["native_artifact_id"], "c".repeat(64));
                Ok(value.clone())
            })
        };
        let viewed = read(&data).unwrap();
        assert!(viewed.notes.iter().any(|n| n == "floating return"));
        assert!(viewed.rows[1].detail.contains("0x1010"));
        for key in [
            "address",
            "binary_id",
            "binding_id",
            "native_artifact_id",
            "runtime_resolution",
        ] {
            let mut wrong = data.clone();
            wrong[key] = json!("d".repeat(64));
            assert!(read(&wrong).is_err(), "{key}");
        }
        for key in ["class_index", "method_index", "dex_member_index"] {
            let mut wrong = data.clone();
            wrong["type_source"][key] = json!(20);
            assert!(read(&wrong).is_err(), "{key}");
        }
        data["lines"] = json!([]);
        assert!(read(&data).is_err());
        data["status"] = json!("unsupported");
        data["diagnostic"] = json!("outside the supported rendering form");
        assert!(read(&data).unwrap().rows.is_empty());
    }

    #[test]
    fn code_pages_require_the_pin_selector_and_original_byte_coordinates() {
        let request = Request::root("a".repeat(64), false)
            .source
            .code(1, 2, Some("b".repeat(64)));
        let reply = json!({"artifact":{"artifact_id":"b".repeat(64),"binary_id":"a".repeat(64),
            "class_index":1,"method_index":2,"line_count":1,"decoded_code_units":1,
            "code_item":{"instruction_bytes_offset":302,"instruction_code_units":1},"status":"complete"},
            "offset":0,"lines":[{"text":"return;","file_offset":302,"unit_offset":0,
                "code_units":1,"bytes_hex":"0e00","mnemonic":"return-void"}]});
        let valid = request
            .read(None, &mut |tool, _| {
                assert_eq!(tool, "read_dex_decompilation");
                Ok(reply.clone())
            })
            .unwrap();
        assert!(valid.rows[0].detail.contains("0x12e"));
        for key in ["pin", "method", "offset", "length", "empty"] {
            let mut invalid = reply.clone();
            match key {
                "pin" => invalid["artifact"]["artifact_id"] = json!("c".repeat(64)),
                "method" => invalid["artifact"]["method_index"] = json!(3),
                "offset" => invalid["lines"][0]["file_offset"] = json!(304),
                "length" => invalid["lines"][0]["code_units"] = json!(usize::MAX),
                _ => {
                    invalid["lines"] = json!([]);
                    invalid["artifact"]["line_count"] = json!(0);
                }
            }
            assert!(request.read(None, &mut |_, _| Ok(invalid.clone())).is_err());
        }
    }
}
