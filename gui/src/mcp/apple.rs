// theme-lint: 0
//! The package ID locates the directory. Only a verified child ID is
//! passed to the metadata and native readers, including for fat slices.

use super::{
    LIMIT, Page, Request, Result, Row, Screen, Source, id, label, number, problem, require, text,
};
use serde_json::{Value, json};

const WINDOW: usize = 4;
const LINKS: usize = 8;

fn address(value: &Value) -> Result<String> {
    let s = value.as_str().ok_or("Missing native address.")?;
    require(
        s.strip_prefix("0x")
            .is_some_and(|v| u64::from_str_radix(v, 16).is_ok()),
    )?;
    Ok(s.to_owned())
}

fn issues(page: &mut Page, value: &Value) -> Result<()> {
    if let Some(items) = value["issues"].as_array() {
        require(items.len() <= 32)?;
        for item in items {
            page.notes.push(label(item)?);
        }
        if let Some(total) = value["issue_count"].as_u64() {
            require(total >= items.len() as u64)?;
            if total > items.len() as u64 {
                page.notes
                    .push(format!("{} additional issues", total - items.len() as u64));
            }
        }
    }
    Ok(())
}

fn image_title(image: &Value) -> Result<String> {
    let member = &image["member"];
    let raw = member["name"].as_str().ok_or("Missing member name.")?;
    let name = text::label(raw.rsplit('/').next().unwrap_or_default());
    let arch = text::label(image["architecture"].as_str().unwrap_or("unknown CPU"));
    let slice = &image["slice"];
    let name = if name.is_empty() {
        "Mach-O".to_owned()
    } else {
        name
    };
    Ok(if slice.is_object() {
        format!("{name}  ·  slice {}  ·  {arch}", number(&slice["index"])?)
    } else {
        format!("{name}  ·  {arch}")
    })
}

fn image_source(image: &Value) -> Result<Source> {
    Ok(Source {
        id: id(&image["binary_id"])?,
        member: Some(image_title(image)?),
    })
}

impl Request {
    pub fn apple(binary_id: String) -> Self {
        Source {
            id: binary_id,
            member: None,
        }
        .request(Screen::Apple)
    }

    pub(super) fn read_apple(
        &self,
        path: Option<&str>,
        call: &mut dyn FnMut(&str, Value) -> Result<Value>,
    ) -> Result<Page> {
        let binary = &self.source.id;
        let offset = self.offset;
        require(path.is_none() || (self.screen == Screen::Apple && offset == 0))?;
        match &self.screen {
            Screen::Apple => {
                let mut args = json!({"offset":offset,"limit":WINDOW,"link_limit":LINKS});
                if let Some(name) = path {
                    args["path"] = json!(name);
                } else {
                    args["binary_id"] = json!(binary);
                }
                let reply = call("analyze_apple_bundle", args)?;
                require(
                    reply["binary_id"] == *binary
                        && reply["schema_version"] == 1
                        && reply["scope"] == "runtime_and_dependencies_page",
                )?;
                let inv = &reply["inventory"];
                let total = number(&inv["images"])?;
                let title = match inv["container"].as_str() {
                    Some("apple_zip") => "Apple bundle",
                    Some("universal_macho") => "Universal Mach-O",
                    Some("thin_macho") => "Mach-O",
                    _ => return Err(problem(&reply)),
                };
                let mut page = self.page(title.into(), &reply);
                page.notes.push(format!(
                    "{} images  ·  {} distinct  ·  {} unavailable  ·  {} unexamined",
                    total,
                    number(&inv["unique_images"])?,
                    number(&inv["unavailable"])?,
                    number(&inv["unexamined"])?
                ));
                if inv["container"] == "apple_zip" {
                    page.notes.push(format!("{} ZIP entries  ·  {} apps  ·  {} frameworks  ·  {} extensions  ·  {} dylibs",
                        number(&inv["archive_entries"])?,number(&inv["applications"])?,number(&inv["frameworks"])?,
                        number(&inv["extensions"])?,number(&inv["dylibs"])?));
                }
                issues(&mut page, inv)?;
                let images = page.rows(&reply, "images", "offset", total, "next_offset")?;
                require(images.len() <= WINDOW)?;
                for (i, item) in images.iter().enumerate() {
                    let index = number(&item["index"])?;
                    require(index == offset + i)?;
                    let member = &item["member"];
                    let next = if item["binary_id"].is_null() {
                        None
                    } else {
                        let source = image_source(item)?;
                        if member["zip_index"].is_number() {
                            id(&member["origin_id"])?;
                        }
                        if item["slice"].is_null() {
                            require(member["member_binary_id"] == source.id)?;
                        } else {
                            id(&member["member_binary_id"])?;
                        }
                        Some(source.request(Screen::AppleImage {
                            parent: binary.clone(),
                            index,
                        }))
                    };
                    let first = item["issues"][0]
                        .as_str()
                        .map(text::label)
                        .unwrap_or_default();
                    let more = if item["next_link_offset"].is_number() {
                        "  ·  more dependencies"
                    } else {
                        ""
                    };
                    page.rows.push(Row {
                        label: format!("#{index}  {}", image_title(item)?),
                        detail: format!(
                            "{}  ·  {}  ·  {} libraries{more}  {first}  {}",
                            label(&member["role"])?,
                            label(&item["status"])?,
                            number(&item["link_total"])?,
                            label(&member["name"])?
                        ),
                        next,
                    });
                }
                Ok(page)
            }
            Screen::AppleImage { parent, index } => {
                let reply = call(
                    "analyze_apple_bundle",
                    json!({"binary_id":parent,"offset":index,"limit":1,
                    "link_offset":offset,"link_limit":LINKS}),
                )?;
                require(
                    reply["binary_id"] == *parent
                        && reply["schema_version"] == 1
                        && reply["scope"] == "runtime_and_dependencies_page"
                        && reply["offset"] == *index,
                )?;
                let total = number(&reply["inventory"]["images"])?;
                let rows = reply["images"].as_array().ok_or_else(|| problem(&reply))?;
                require(rows.len() == 1 && *index < total)?;
                let item = &rows[0];
                require(item["index"] == *index && item["binary_id"] == *binary)?;
                let member = &item["member"];
                let mut page = self.page(image_title(item)?, item);
                page.request.source = image_source(item)?;
                let md = &item["metadata"];
                if md.is_object() {
                    let objc = &md["objc"];
                    let swift = &md["swift"];
                    if objc.is_object() && swift.is_object() {
                        page.notes.push(format!("Objective-C {}  ·  {} classes  ·  {} methods  ·  Swift {}  ·  {} types",
                            label(&md["objc_status"])?,number(&objc["classes"])?,number(&objc["methods"])?,
                            label(&md["swift_status"])?,number(&swift["types"])?));
                    }
                }
                if let Some(index) = member["zip_index"].as_u64() {
                    let origin = id(&member["origin_id"])?;
                    page.notes.push(label(&member["name"])?);
                    page.notes.push(format!(
                        "ZIP entry {index}  ·  {} bytes  ·  origin {origin}",
                        number(&member["size"])?
                    ));
                }
                if let Some(name) = member["declaration"]["identifier"].as_str() {
                    page.notes.push(text::label(name));
                }
                if let Some(base) = item["slice"]["offset"].as_u64() {
                    page.notes.push(format!(
                        "Slice at {base:#x}  ·  {} bytes",
                        number(&item["slice"]["size"])?
                    ));
                }
                if let Some(name) = item["install_name"].as_str() {
                    page.notes
                        .push(format!("Install name  {}", text::label(name)));
                }
                issues(&mut page, item)?;
                page.notes.push(format!("Static candidates  ·  {} imports without library ordinals  ·  runtime targets unknown",
                    number(&item["unscoped_imports"])?));
                let deps = page.bounds(
                    item,
                    "dependencies",
                    "link_offset",
                    "link_total",
                    "next_link_offset",
                )?;
                require(deps.len() <= LINKS)?;
                for (n, dep) in deps.iter().enumerate() {
                    let ordinal = number(&dep["ordinal"])?;
                    require(ordinal == offset + n + 1)?;
                    let name = dep["install_name"]
                        .as_str()
                        .map(text::label)
                        .unwrap_or_else(|| "Invalid library name".into());
                    let mut detail = format!(
                        "{}  ·  {}  ·  {} of {} imports matched",
                        label(&dep["load"])?,
                        label(&dep["resolution"])?,
                        number(&dep["matched_exports"])?,
                        number(&dep["imports"])?
                    );
                    let next = if dep["resolution"] == "package_candidate" {
                        let target = number(&dep["target_index"])?;
                        require(target < total)?;
                        let source = Source {
                            id: id(&dep["target_binary_id"])?,
                            member: Some(label(&dep["target_path"])?),
                        };
                        detail.push_str(&format!("  ·  image #{target}"));
                        Some(source.request(Screen::AppleImage {
                            parent: parent.clone(),
                            index: target,
                        }))
                    } else {
                        require(
                            dep["target_index"].is_null() && dep["target_binary_id"].is_null(),
                        )?;
                        None
                    };
                    let bindings = dep["bindings"]
                        .as_array()
                        .ok_or("Missing symbol matches.")?;
                    require(bindings.len() <= 4)?;
                    for binding in bindings {
                        let symbol = label(&binding["symbol"])?;
                        if let Some(address) = binding["export_address"].as_u64() {
                            require(next.is_some() && binding["issue"].is_null())?;
                            detail.push_str(&format!("  ·  {symbol} → {address:#x}"));
                        } else {
                            detail.push_str(&format!(
                                "  ·  {symbol} ({})",
                                label(&binding["issue"])?
                            ));
                        }
                    }
                    if dep["more_bindings"] == true {
                        detail.push_str("  ·  more symbols");
                    }
                    if dep["symbols_partial"] == true {
                        detail.push_str("  ·  partial symbol table");
                    }
                    page.rows.push(Row {
                        label: format!("{ordinal}  {name}"),
                        detail,
                        next,
                    });
                }
                page.next_window = Some(page.request.source.request(Screen::NativePrepare));
                Ok(page)
            }
            Screen::AppleTypes { swift } => {
                let (kind, title, key) = if *swift {
                    ("swift_types", "Swift types", "types")
                } else {
                    ("classes", "Objective-C classes", "classes")
                };
                let mut args =
                    json!({"binary_id":binary,"kind":kind,"offset":offset,"limit":LIMIT});
                if !*swift {
                    args["methods"] = json!(0);
                }
                let reply = call("metadata", args)?;
                require(reply["binary_id"] == *binary && reply["kind"] == kind)?;
                let mut page = self.page(title.into(), &reply);
                if let Some(message) = reply["message"].as_str() {
                    page.notes.push(text::line(message));
                }
                if !reply[key].is_array() {
                    return Err(problem(&reply));
                }
                for item in page.bounds(&reply, key, "offset", "total", "next_offset")? {
                    let name = item["name"].as_str();
                    let displayed = name.map(text::label).unwrap_or_else(|| "Unnamed".into());
                    let status = label(&item["status"])?;
                    if *swift {
                        let mut detail = format!(
                            "{}  ·  {}  ·  {} fields  ·  {status}",
                            label(&item["kind"])?,
                            address(&item["descriptor"])?,
                            number(&item["fields"])?
                        );
                        let next = if !item["access_function"].is_null() {
                            let addr = address(&item["access_function"])?;
                            detail.push_str(&format!("  ·  open metadata accessor {addr}"));
                            Some(
                                self.source
                                    .request(Screen::NativeFunction { address: addr }),
                            )
                        } else {
                            None
                        };
                        page.rows.push(Row {
                            label: displayed,
                            detail,
                            next,
                        });
                    } else {
                        let addr = address(&item["address"])?;
                        let next = name
                            .filter(|v| !v.is_empty() && v.len() <= 4096)
                            .map(|name| {
                                self.source.request(Screen::ObjcClass {
                                    name: name.to_owned(),
                                    address: addr.clone(),
                                })
                            });
                        page.rows.push(Row {
                            label: displayed,
                            detail: format!(
                                "{addr}  ·  {} instance methods  ·  {} class methods  ·  {status}",
                                number(&item["instance_methods"])?,
                                number(&item["class_methods"])?
                            ),
                            next,
                        });
                    }
                }
                Ok(page)
            }
            Screen::ObjcClass {
                name,
                address: class,
            } => {
                let reply = call(
                    "metadata",
                    json!({"binary_id":binary,"kind":"class","name":name,
                    "offset":offset,"limit":LIMIT}),
                )?;
                require(reply["binary_id"] == *binary && reply["kind"] == "class")?;
                let mut page = self.page(format!("{}  ·  methods", text::label(name)), &reply);
                if reply["candidates"].is_array() {
                    page.title = format!("{}  ·  ambiguous name", text::label(name));
                    require(reply["status"] == "partial")?;
                    page.notes.push(problem(&reply));
                    for item in
                        page.bounds(&reply, "candidates", "offset", "total", "next_offset")?
                    {
                        require(item["name"] == *name)?;
                        page.rows.push(Row {
                            label: address(&item["address"])?,
                            detail: text::label(name),
                            next: None,
                        });
                    }
                    return Ok(page);
                }
                if reply["class"].is_null() {
                    return Err(problem(&reply));
                }
                require(reply["class"]["name"] == *name && reply["class"]["address"] == *class)?;
                if let Some(message) = reply["message"].as_str() {
                    page.notes.push(text::line(message));
                }
                for item in
                    page.bounds(&reply, "methods", "offset", "methods_total", "next_offset")?
                {
                    let signature = item["signature"]
                        .as_str()
                        .map(text::line)
                        .unwrap_or_default();
                    let (detail, next) = if item["imp"].is_string() {
                        let addr = address(&item["imp"])?;
                        (
                            format!("{addr}  {signature}"),
                            Some(
                                self.source
                                    .request(Screen::NativeFunction { address: addr }),
                            ),
                        )
                    } else {
                        (format!("No implementation address  {signature}"), None)
                    };
                    page.rows.push(Row {
                        label: label(&item["name"])?,
                        detail,
                        next,
                    });
                }
                Ok(page)
            }
            Screen::NativePrepare => {
                let reply = call("prepare_sweep", json!({"binary_id":binary}))?;
                require(reply["binary_id"] == *binary)?;
                let next = self.source.request(Screen::NativeSweep {
                    pin: id(&reply["sweep_id"])?,
                    advance: false,
                });
                next.read_apk(call)
            }
            Screen::NativeFunction { address: addr } => {
                let reply = call(
                    "decompile",
                    json!({"binary_id":binary,"address":addr,
                    "detail":"full","max_bytes":4096,"max_reply_bytes":131072}),
                )?;
                require(reply["binary_id"] == *binary && reply["address"] == *addr)?;
                if !reply["decompilation"]["artifact_id"].is_string() {
                    return Err(problem(&reply));
                }
                let next = self.source.request(Screen::NativeCode {
                    address: addr.clone(),
                    pin: id(&reply["decompilation"]["artifact_id"])?,
                });
                next.read_apk(call)
            }
            _ => Err("Expected an Apple image or runtime record.".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Value {
        json!({
            "schema_version":1,"binary_id":"a".repeat(64),"offset":0,"next_offset":null,
            "scope":"runtime_and_dependencies_page","status":"complete",
            "inventory":{"container":"apple_zip","images":1,"unique_images":1,"archive_entries":2,
                "dylibs":0,"extensions":0,"applications":1,"frameworks":0,"unexamined":0,"unavailable":0},
            "images":[{"index":0,"binary_id":"b".repeat(64),"status":"complete","architecture":"arm64",
                "member":{"name":"Payload/Demo.app/Executable","zip_index":1,"size":4096,
                    "role":"application","origin_id":"f".repeat(64),"member_binary_id":"b".repeat(64)},
                "unscoped_imports":0,"link_offset":0,"link_total":1,"next_link_offset":null,
                "dependencies":[{"ordinal":1,"install_name":"/usr/lib/libSystem.B.dylib","load":"load",
                    "resolution":"external_system","imports":1,"matched_exports":0,"bindings":[]}]
            }]
        })
    }

    #[test]
    fn apple_root_and_links_refuse_wrong_sources_and_invalid_cursors() {
        let root = Request::apple("a".repeat(64));
        let page = root
            .read(Some("input"), &mut |tool, args| {
                assert_eq!(tool, "analyze_apple_bundle");
                assert_eq!(args["path"], "input");
                assert!(args.get("binary_id").is_none());
                Ok(report())
            })
            .unwrap();
        let view = page.rows[0].next.as_ref().unwrap();
        assert_eq!(view.source.id, "b".repeat(64));
        let child = view
            .read(None, &mut |_, args| {
                assert_eq!(args["binary_id"], "a".repeat(64));
                assert_eq!(args["offset"], 0);
                Ok(report())
            })
            .unwrap();
        assert!(child.rows[0].next.is_none());
        assert_eq!(child.next_window.unwrap().source.id, view.source.id);
        for (path, value) in [
            ("/binary_id", json!("c".repeat(64))),
            ("/images/0/member/origin_id", json!("not an ID")),
            ("/images/0/index", json!(1)),
            ("/offset", json!(1)),
            ("/next_offset", json!(0)),
            ("/images/0/member/member_binary_id", json!("a".repeat(64))),
        ] {
            let mut bad = report();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(
                root.read(None, &mut |_, _| Ok(bad.clone())).is_err(),
                "{path}"
            );
        }
        for (path, value) in [
            ("/images/0/binary_id", json!("c".repeat(64))),
            ("/images/0/index", json!(1)),
            ("/images/0/link_offset", json!(1)),
            ("/images/0/next_link_offset", json!(0)),
            ("/images/0/dependencies/0/ordinal", json!(7)),
            (
                "/images/0/dependencies/0/resolution",
                json!("package_candidate"),
            ),
        ] {
            let mut bad = report();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(
                view.read(None, &mut |_, _| Ok(bad.clone())).is_err(),
                "{path}"
            );
        }
    }

    #[test]
    fn apple_class_methods_do_not_cross_descriptor_or_image_boundaries() {
        let src = Source {
            id: "b".repeat(64),
            member: None,
        };
        let request = src.request(Screen::ObjcClass {
            name: "Foo".into(),
            address: "0x80".into(),
        });
        let mut detail = json!({"status":"complete","kind":"class","binary_id":src.id,
            "offset":0,"class":{"name":"Foo","address":"0x88"},"methods_total":1,
            "methods":[{"name":"-[Foo read]","imp":"0x400"}],"next_offset":null});
        assert!(request.read(None, &mut |_, _| Ok(detail.clone())).is_err());
        detail["class"]["address"] = json!("0x80");
        let page = request.read(None, &mut |_, _| Ok(detail.clone())).unwrap();
        let method = page.rows[0].next.as_ref().unwrap();
        assert_eq!(method.source.id, src.id);
        assert!(
            method
                .read(None, &mut |_, _| Ok(json!({"binary_id":"a".repeat(64),
            "address":"0x400","decompilation":{"artifact_id":"c".repeat(64)}})))
                .is_err()
        );
        detail["offset"] = json!(1);
        assert!(request.read(None, &mut |_, _| Ok(detail.clone())).is_err());
        let ambiguous = json!({"status":"partial","kind":"class","binary_id":src.id,"offset":0,
            "candidates":[{"name":"Foo","address":"0x80"},{"name":"Foo","address":"0x88"}],
            "total":2,"next_offset":null});
        let page = request
            .read(None, &mut |_, _| Ok(ambiguous.clone()))
            .unwrap();
        assert_eq!(page.total, 2);
        assert!(page.rows.iter().all(|r| r.next.is_none()));
    }
}
