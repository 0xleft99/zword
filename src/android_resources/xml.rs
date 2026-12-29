//! Bounded Android binary XML event pages. Validate the full hierarchy on
//! each read, even when only an early page is requested. All offsets are
//! relative to the uncompressed XML member.
use super::{
    Chunk, MAX_CHUNKS, MAX_PAGE_ROWS, NO_ENTRY, Parser, PoolLayout, PoolRole, ResourceRecord,
    ResourceStatus, ResourceValue, STRING_POOL, dword, word,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{collections::HashSet, sync::Arc};

const XML: u16 = 0x0003;
const RESOURCE_MAP: u16 = 0x0180;
const START_NAMESPACE: u16 = 0x0100;
const END_NAMESPACE: u16 = 0x0101;
const START_ELEMENT: u16 = 0x0102;
const END_ELEMENT: u16 = 0x0103;
const CDATA: u16 = 0x0104;
const ANDROID_URI: &str = "http://schemas.android.com/apk/res/android";
const MAX_DEPTH: usize = 256;
const MAX_ATTRIBUTES: usize = 262_144;
const MAX_PAGE_BYTES: usize = 128 * 1024;
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Text {
    pub index: u32,
    pub offset: usize,
    pub text: Option<Arc<str>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Name {
    pub namespace: Option<Text>,
    pub local: Text,
}

impl Name {
    fn parts(&self) -> (Option<&str>, &str) {
        (
            self.namespace.as_ref().and_then(|x| x.text.as_deref()),
            self.local.text.as_deref().unwrap_or_default(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TypedValue {
    #[serde(flatten)]
    pub value: ResourceValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string: Option<Text>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    pub offset: usize,
    pub size: usize,
    pub line: Option<u32>,
    pub depth: usize,
    #[serde(flatten)]
    pub event: Event,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    StartNamespace {
        prefix: Option<Text>,
        uri: Text,
    },
    EndNamespace {
        prefix: Option<Text>,
        uri: Text,
    },
    StartElement {
        name: Name,
        attribute_count: usize,
        id_index: u16,
        class_index: u16,
        style_index: u16,
    },
    EndElement {
        name: Name,
    },
    Attribute {
        element_offset: usize,
        name: Name,
        resource_id: Option<u32>,
        raw: Option<Text>,
        value: TypedValue,
    },
    Cdata {
        data: Text,
        value: Option<TypedValue>,
    },
    Unknown {
        chunk_type: u16,
    },
}

/// Direct declarations only. No defaults, overlay resolution, package
/// manager decisions or implicit changes of type are applied here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Manifest {
    pub package: Option<TypedValue>,
    pub min_sdk: Option<TypedValue>,
    pub target_sdk: Option<TypedValue>,
    pub application: Option<TypedValue>,
    pub label: Option<TypedValue>,
    pub has_code: Option<TypedValue>,
    pub debuggable: Option<TypedValue>,
    pub component_count: usize,
    pub permission_count: usize,
    pub application_count: usize,
    pub uses_sdk_count: usize,
    pub unresolved_fields: usize,
}

impl Manifest {
    /// For a component, return the attribute naming its implementation.
    fn element(
        &mut self,
        depth: usize,
        in_application: bool,
        name: &Name,
    ) -> Option<(&'static str, u32)> {
        match (depth, name.parts()) {
            (1, (None, "uses-sdk")) => self.uses_sdk_count += 1,
            (1, (None, "application")) => self.application_count += 1,
            (1, (None, "uses-permission" | "uses-permission-sdk-23")) => self.permission_count += 1,
            (2, (None, "activity" | "activity-alias" | "service" | "receiver" | "provider"))
                if in_application =>
            {
                self.component_count += 1;
                return Some(if name.parts().1 == "activity-alias" {
                    ("targetActivity", 0x01010202)
                } else {
                    ("name", 0x01010003)
                });
            }
            _ => {}
        }
        None
    }

    fn attribute(
        &mut self,
        depth: usize,
        owner: &Name,
        name: &Name,
        id: Option<u32>,
        value: &TypedValue,
    ) {
        let (field, expected) = match (depth, owner.parts(), name.parts()) {
            (0, (None, "manifest"), (None, "package")) => (&mut self.package, None),
            (1, (None, "uses-sdk"), (Some(ANDROID_URI), "minSdkVersion")) => {
                (&mut self.min_sdk, Some(0x0101020c))
            }
            (1, (None, "uses-sdk"), (Some(ANDROID_URI), "targetSdkVersion")) => {
                (&mut self.target_sdk, Some(0x01010270))
            }
            (1, (None, "application"), (Some(ANDROID_URI), "name")) => {
                (&mut self.application, Some(0x01010003))
            }
            (1, (None, "application"), (Some(ANDROID_URI), "label")) => {
                (&mut self.label, Some(0x01010001))
            }
            (1, (None, "application"), (Some(ANDROID_URI), "hasCode")) => {
                (&mut self.has_code, Some(0x0101000c))
            }
            (1, (None, "application"), (Some(ANDROID_URI), "debuggable")) => {
                (&mut self.debuggable, Some(0x0101000f))
            }
            _ => return,
        };
        if id != expected || field.is_some() {
            self.unresolved_fields += 1;
            return;
        }
        *field = Some(value.clone());
    }

    fn finish(&mut self) {
        if self
            .package
            .as_ref()
            .and_then(|v| v.string.as_ref())
            .and_then(|v| v.text.as_deref())
            .is_none_or(|s| s.is_empty() || s.contains('\0'))
        {
            self.unresolved_fields += 1;
        }
        if self.application_count > 1 {
            self.unresolved_fields += 1;
            self.application = None;
            self.label = None;
            self.has_code = None;
            self.debuggable = None;
        }
        if self.uses_sdk_count > 1 {
            self.unresolved_fields += 1;
            self.min_sdk = None;
            self.target_sdk = None;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub status: ResourceStatus,
    pub input_size: usize,
    pub root: Name,
    pub manifest: Option<Manifest>,
    pub string_count: usize,
    pub resource_id_count: usize,
    pub element_count: usize,
    pub attribute_count: usize,
    pub row_count: usize,
    pub unknown_chunk_count: usize,
    pub extended_record_count: usize,
    pub unknown_value_count: usize,
    pub truncated_string_count: usize,
    pub truncated_style_count: usize,
}

#[derive(Debug, Serialize)]
pub struct Page {
    pub summary: Summary,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub rows: Vec<Row>,
}

pub fn recognizes(bytes: &[u8]) -> bool {
    bytes.starts_with(&XML.to_le_bytes())
        && word(bytes, 2).is_ok_and(|v| v >= 8 && v.is_multiple_of(4))
}

pub fn summary(bytes: &[u8]) -> Result<Summary> {
    Ok(parse(bytes, 0, 0, None)?.summary)
}

/// Retain only direct component class references, sharing the validated
/// pool strings. An activity alias names a target, not a class of its own.
pub(crate) fn component_summary(bytes: &[u8]) -> Result<(Summary, Vec<Arc<str>>)> {
    let mut names = Vec::new();
    let summary = parse(bytes, 0, 0, Some(&mut names))?.summary;
    Ok((summary, names))
}

pub fn page(bytes: &[u8], offset: usize, limit: usize) -> Result<Page> {
    ensure!(
        (1..=MAX_PAGE_ROWS).contains(&limit),
        "Android XML row limit must be 1 to 64"
    );
    parse(bytes, offset, limit, None)
}

struct Window {
    rows: Vec<Row>,
    offset: usize,
    limit: usize,
    count: usize,
    bytes_left: usize,
}

impl Window {
    fn push(&mut self, row: Row) -> Result<()> {
        if self.count >= self.offset && self.rows.len() < self.limit {
            let size = serde_json::to_vec(&row)?.len() + 1;
            if size > self.bytes_left {
                ensure!(
                    !self.rows.is_empty(),
                    "Android XML row exceeds its byte budget"
                );
                // Never skip a large row to emit a later, smaller one.
                self.limit = 0;
            } else {
                self.bytes_left -= size;
                self.rows.push(row);
            }
        }
        self.count += 1;
        Ok(())
    }
}

struct Reader<'a> {
    values: Parser,
    strings: Vec<Text>,
    resource_map: &'a [u8],
    elements: Vec<Name>,
    namespaces: Vec<(usize, Option<Text>, Text)>,
    root: Option<Name>,
    manifest: Option<Manifest>,
    components: Option<&'a mut Vec<Arc<str>>>,
    element_count: usize,
    attribute_count: usize,
    unknown: usize,
    extended: usize,
    window: Window,
}

impl Reader<'_> {
    fn text(&self, index: u32) -> Result<Text> {
        self.strings
            .get(index as usize)
            .cloned()
            .context("Android XML string index exceeds its pool")
    }

    fn optional(&self, index: u32) -> Result<Option<Text>> {
        (index != NO_ENTRY).then(|| self.text(index)).transpose()
    }

    fn name(&self, bytes: &[u8], at: usize) -> Result<Name> {
        let namespace = self.optional(dword(bytes, at)?)?;
        let local = self.text(dword(bytes, at + 4)?)?;
        for part in namespace.iter().chain([&local]) {
            ensure!(
                part.text
                    .as_deref()
                    .is_some_and(|s| !s.is_empty() && !s.contains('\0')),
                "invalid or overlong Android XML name"
            );
        }
        Ok(Name { namespace, local })
    }

    fn value(&mut self, node: Chunk<'_>, at: usize, room: usize) -> Result<TypedValue> {
        let value = self.values.full_value(node, at)?;
        ensure!(
            value.size <= room,
            "Android XML typed value exceeds its record"
        );
        let string = value
            .string_pool_offset
            .map(|_| self.text(value.value_data))
            .transpose()?;
        Ok(TypedValue { value, string })
    }

    fn start(&mut self, node: Chunk<'_>, line: Option<u32>) -> Result<()> {
        let depth = self.elements.len();
        ensure!(depth < MAX_DEPTH, "Android XML nesting exceeds its budget");
        let ext = &node.bytes[node.header_size..];
        let name = self.name(ext, 0)?;
        let first = usize::from(word(ext, 8)?);
        let stride = usize::from(word(ext, 10)?);
        let count = usize::from(word(ext, 12)?);
        let id_index = word(ext, 14)?;
        let class_index = word(ext, 16)?;
        let style_index = word(ext, 18)?;
        ensure!(
            first >= 20
                && stride >= 20
                && first <= ext.len()
                && count <= (ext.len() - first) / stride
                && [id_index, class_index, style_index]
                    .into_iter()
                    .all(|i| usize::from(i) <= count),
            "invalid Android XML attribute array"
        );
        self.extended +=
            usize::from(first != 20 || stride != 20 || first + count * stride != ext.len());
        self.attribute_count += count;
        ensure!(
            self.attribute_count <= MAX_ATTRIBUTES,
            "Android XML attributes exceed their budget"
        );
        if depth == 0 {
            ensure!(self.root.is_none(), "multiple Android XML root elements");
            self.root = Some(name.clone());
            self.manifest = (name.parts() == (None, "manifest")).then(Manifest::default);
        }
        let in_application = self
            .elements
            .last()
            .is_some_and(|e| e.parts() == (None, "application"));
        let component_attr = self
            .manifest
            .as_mut()
            .and_then(|manifest| manifest.element(depth, in_application, &name));
        self.element_count += 1;
        self.window.push(Row {
            offset: node.offset,
            size: node.bytes.len(),
            line,
            depth,
            event: Event::StartElement {
                name: name.clone(),
                attribute_count: count,
                id_index,
                class_index,
                style_index,
            },
        })?;
        let mut names = HashSet::new();
        for i in 0..count {
            let at = first + stride * i;
            let attr = self.name(ext, at)?;
            let key = (
                attr.namespace.as_ref().and_then(|v| v.text.clone()),
                attr.local.text.clone(),
            );
            ensure!(names.insert(key), "duplicate Android XML attribute");
            let raw = self.optional(dword(ext, at + 8)?)?;
            let value = self.value(node, node.header_size + at + 12, stride - 12)?;
            let resource_id = self
                .resource_map
                .as_chunks::<4>()
                .0
                .get(attr.local.index as usize)
                .copied()
                .map(u32::from_le_bytes)
                .filter(|&id| id != 0);
            if let Some(manifest) = &mut self.manifest {
                manifest.attribute(depth, &name, &attr, resource_id, &value);
                if let Some(names) = &mut self.components
                    && let Some((key, id)) = component_attr
                    && attr.parts() == (Some(ANDROID_URI), key)
                    && resource_id == Some(id)
                    && let Some(text) = value.string.as_ref().and_then(|s| s.text.as_ref())
                {
                    names.push(text.clone());
                }
            }
            self.window.push(Row {
                offset: node.offset + node.header_size + at,
                size: stride,
                line,
                depth,
                event: Event::Attribute {
                    element_offset: node.offset,
                    name: attr,
                    resource_id,
                    raw,
                    value,
                },
            })?;
        }
        self.elements.push(name);
        Ok(())
    }

    fn node(&mut self, node: Chunk<'_>) -> Result<()> {
        let depth = self.elements.len();
        let ext = &node.bytes[node.header_size..];
        let known = matches!(
            node.kind,
            START_NAMESPACE | END_NAMESPACE | START_ELEMENT | END_ELEMENT | CDATA
        );
        let line = if known {
            ensure!(node.header_size >= 16, "short Android XML node header");
            self.extended += usize::from(node.header_size != 16);
            self.optional(dword(node.bytes, 12)?)?;
            Some(dword(node.bytes, 8)?)
        } else {
            None
        };
        let event = match node.kind {
            START_ELEMENT => return self.start(node, line),
            END_ELEMENT => {
                let name = self.name(ext, 0)?;
                let start = self
                    .elements
                    .pop()
                    .context("unmatched Android XML end element")?;
                ensure!(
                    start.parts() == name.parts(),
                    "mismatched Android XML element"
                );
                ensure!(
                    self.namespaces
                        .last()
                        .is_none_or(|(level, ..)| *level < depth),
                    "unclosed namespace in Android XML element"
                );
                self.extended += usize::from(ext.len() != 8);
                Event::EndElement { name }
            }
            START_NAMESPACE | END_NAMESPACE => {
                let prefix = self.optional(dword(ext, 0)?)?;
                let uri = self.text(dword(ext, 4)?)?;
                self.extended += usize::from(ext.len() != 8);
                if node.kind == START_NAMESPACE {
                    ensure!(
                        self.namespaces.len() < MAX_DEPTH,
                        "too many Android XML namespaces"
                    );
                    ensure!(
                        depth != 0 || self.root.is_none(),
                        "Android XML namespace after root"
                    );
                    self.namespaces.push((depth, prefix.clone(), uri.clone()));
                    Event::StartNamespace { prefix, uri }
                } else {
                    let opened = self
                        .namespaces
                        .pop()
                        .context("unmatched Android XML end namespace")?;
                    ensure!(
                        opened.0 == depth && opened.1 == prefix && opened.2 == uri,
                        "mismatched Android XML namespace"
                    );
                    Event::EndNamespace { prefix, uri }
                }
            }
            CDATA => {
                ensure!(depth > 0, "Android XML text outside root");
                let data = self.text(dword(ext, 0)?)?;
                // AAPT2 can leave the entire Res_value slot zeroed for text.
                // Do not interpret it as TYPE_NULL or relax attribute checks.
                let value = if ext.get(4..12) == Some(&[0; 8]) {
                    None
                } else {
                    Some(self.value(node, node.header_size + 4, ext.len() - 4)?)
                };
                self.extended += usize::from(ext.len() != 12);
                Event::Cdata { data, value }
            }
            STRING_POOL | RESOURCE_MAP => {
                anyhow::bail!("misplaced Android XML pool or resource map")
            }
            chunk_type => {
                self.unknown += 1;
                Event::Unknown { chunk_type }
            }
        };
        self.window.push(Row {
            offset: node.offset,
            size: node.bytes.len(),
            line,
            depth: self.elements.len(),
            event,
        })
    }

    fn finish(mut self) -> Result<Page> {
        ensure!(
            self.elements.is_empty() && self.namespaces.is_empty(),
            "unclosed Android XML scope"
        );
        let root = self.root.context("missing Android XML root element")?;
        if let Some(manifest) = &mut self.manifest {
            manifest.finish();
        }
        let info = self.values.table.summary;
        let extended_record_count = self.extended + info.extended_value_count;
        let status = if info.status == ResourceStatus::Partial
            || self.unknown > 0
            || extended_record_count > 0
            || self
                .manifest
                .as_ref()
                .is_some_and(|m| m.unresolved_fields != 0)
        {
            ResourceStatus::Partial
        } else {
            ResourceStatus::Complete
        };
        let Window {
            rows,
            offset,
            count: row_count,
            ..
        } = self.window;
        ensure!(offset <= row_count, "Android XML offset exceeds row count");
        let end = offset + rows.len();
        Ok(Page {
            summary: Summary {
                status,
                input_size: info.input_size,
                root,
                manifest: self.manifest,
                string_count: self.strings.len(),
                resource_id_count: self.resource_map.len() / 4,
                element_count: self.element_count,
                attribute_count: self.attribute_count,
                row_count,
                unknown_chunk_count: self.unknown,
                extended_record_count,
                unknown_value_count: info.unknown_value_count,
                truncated_string_count: info.truncated_string_count,
                truncated_style_count: info.truncated_style_count,
            },
            offset,
            next_offset: (end < row_count).then_some(end),
            rows,
        })
    }
}

fn parse(
    bytes: &[u8],
    offset: usize,
    limit: usize,
    components: Option<&mut Vec<Arc<str>>>,
) -> Result<Page> {
    ensure!(
        bytes.len() <= MAX_INPUT_BYTES,
        "Android XML exceeds its input byte budget"
    );
    let envelope = Chunk::read(bytes, 0)?;
    ensure!(
        envelope.kind == XML && envelope.bytes.len() == bytes.len(),
        "invalid Android XML envelope"
    );
    let mut values = Parser::new(bytes.len());
    let children = envelope.children(&mut values.chunks_left)?;
    let mut nodes = children.into_iter().peekable();
    let pool = nodes
        .next()
        .filter(|c| c.kind == STRING_POOL)
        .context("missing Android XML string pool")?;
    let layout = PoolLayout::read(pool)?;
    // Reuse the checked ARSC pool and value reader. Bound its transient
    // rows, including the allowance for shared style lists.
    ensure!(
        pool.bytes.len() - layout.strings_end <= 4 * MAX_CHUNKS,
        "Android XML style area exceeds its budget"
    );
    values.strings_left = MAX_CHUNKS;
    values.string_bytes_left = 2 * MAX_INPUT_BYTES;
    values.global_pool = Some(layout.info);
    values.pool(pool, PoolRole::GlobalValues, None)?;
    let strings: Vec<_> = std::mem::take(&mut values.table.rows)
        .into_iter()
        .filter_map(|row| match row.record {
            ResourceRecord::String { index, text, .. } => Some(Text {
                index,
                offset: row.offset,
                text,
            }),
            _ => None,
        })
        .collect();
    let mut extended = usize::from(envelope.header_size != 8)
        + usize::from(pool.header_size != 28 || layout.wire_flags & !0x101 != 0);
    let resource_map = if let Some(map) = nodes.next_if(|c| c.kind == RESOURCE_MAP) {
        extended += usize::from(map.header_size != 8);
        let data = &map.bytes[map.header_size..];
        ensure!(
            data.len() / 4 <= strings.len(),
            "Android XML resource map exceeds its string pool"
        );
        data
    } else {
        &[]
    };
    let mut reader = Reader {
        values,
        strings,
        resource_map,
        elements: Vec::new(),
        namespaces: Vec::new(),
        root: None,
        manifest: None,
        components,
        element_count: 0,
        attribute_count: 0,
        unknown: 0,
        extended,
        window: Window {
            rows: Vec::with_capacity(limit),
            offset,
            limit,
            count: 0,
            bytes_left: MAX_PAGE_BYTES,
        },
    };
    for node in nodes {
        reader
            .node(node)
            .with_context(|| format!("reading Android XML node at {:#x}", node.offset))?;
    }
    reader.finish()
}

#[cfg(test)]
#[path = "xml_tests.rs"]
pub(crate) mod tests;
