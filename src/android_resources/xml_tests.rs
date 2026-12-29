use super::*;
use crate::android_resources::tests::{chunk, typed, words};

fn pool(strings: &[&str], utf8: bool) -> Vec<u8> {
    let mut header = Vec::new();
    let n = strings.len() as u32;
    words(
        &mut header,
        &[n, 0, if utf8 { 0x100 } else { 0 }, 28 + n * 4, 0],
    );
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for s in strings {
        words(&mut offsets, &[data.len() as u32]);
        let len = s.encode_utf16().count();
        if utf8 {
            data.extend([len as u8, s.len() as u8]);
            data.extend(s.as_bytes());
            data.push(0);
        } else {
            data.extend((len as u16).to_le_bytes());
            data.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
            data.extend([0, 0]);
        }
    }
    offsets.extend(data);
    chunk(STRING_POOL, &header, &offsets)
}

fn node(kind: u16, payload: &[u32]) -> Vec<u8> {
    let mut header = Vec::new();
    words(&mut header, &[17, NO_ENTRY]);
    let mut body = Vec::new();
    words(&mut body, payload);
    chunk(kind, &header, &body)
}

fn element(name: u32, attrs: &[(u32, u32, u8, u32)]) -> Vec<u8> {
    let mut header = Vec::new();
    words(&mut header, &[18, NO_ENTRY]);
    let mut body = Vec::new();
    words(
        &mut body,
        &[NO_ENTRY, name, 0x0014_0014, attrs.len() as u32, 0],
    );
    for &(ns, local, ty, value) in attrs {
        words(&mut body, &[ns, local, NO_ENTRY]);
        body.extend(typed(ty, value));
    }
    chunk(START_ELEMENT, &header, &body)
}

fn sample(utf8: bool) -> Vec<u8> {
    let mut body = pool(
        &[
            "label",
            "manifest",
            "android",
            ANDROID_URI,
            "package",
            "example.test",
            "application",
            "activity",
            "名字 🦀",
        ],
        utf8,
    );
    body.extend(chunk(RESOURCE_MAP, &[], &0x01010001u32.to_le_bytes()));
    body.extend(node(START_NAMESPACE, &[2, 3]));
    body.extend(element(1, &[(NO_ENTRY, 4, 3, 5)]));
    body.extend(element(6, &[(3, 0, 1, 0x7f01_0000)]));
    body.extend(element(7, &[(3, 0, 3, 8)]));
    for i in [7, 6, 1] {
        body.extend(node(END_ELEMENT, &[NO_ENTRY, i]));
    }
    body.extend(node(END_NAMESPACE, &[2, 3]));
    chunk(XML, &[], &body)
}

pub(crate) fn visibility_manifest(unresolved: bool) -> Vec<u8> {
    let mut body = pool(
        &[
            "name",
            "targetActivity",
            "manifest",
            "application",
            "package",
            ANDROID_URI,
            "android",
            "x",
            "activity",
            "activity-alias",
            "service",
            "receiver",
            ".ABCD",
            "x.ABCD",
            "y.EFGH",
            "Only",
            ".Alias",
            "provider",
        ],
        true,
    );
    let mut ids = Vec::new();
    words(&mut ids, &[0x01010003, 0x01010202]);
    body.extend(chunk(RESOURCE_MAP, &[], &ids));
    body.extend(node(START_NAMESPACE, &[6, 5]));
    body.extend(element(2, &[(NO_ENTRY, 4, 3, 7)]));
    body.extend(element(3, &[(5, 0, 3, 12)]));
    for (tag, attrs) in [
        (8, &[(5, 0, 3, 12)][..]),
        (9, &[(5, 0, 3, 16), (5, 1, 3, 13)]),
        (10, &[(5, 0, 3, 14)]),
        (11, &[(5, 0, 3, 15)]),
    ] {
        body.extend(element(tag, attrs));
        body.extend(node(END_ELEMENT, &[NO_ENTRY, tag]));
    }
    if unresolved {
        body.extend(element(17, &[(5, 0, 1, 0x7f010000)]));
        body.extend(node(END_ELEMENT, &[NO_ENTRY, 17]));
    }
    for tag in [3, 2] {
        body.extend(node(END_ELEMENT, &[NO_ENTRY, tag]));
    }
    body.extend(node(END_NAMESPACE, &[6, 5]));
    chunk(XML, &[], &body)
}

#[test]
fn manifest_attributes_and_byte_evidence_survive_one_row_pages() -> Result<()> {
    for utf8 in [false, true] {
        let bytes = sample(utf8);
        let doc = summary(&bytes)?;
        assert_eq!(doc.status, ResourceStatus::Complete);
        let manifest = doc.manifest.as_ref().unwrap();
        assert_eq!(
            manifest
                .package
                .as_ref()
                .unwrap()
                .string
                .as_ref()
                .unwrap()
                .text
                .as_deref(),
            Some("example.test")
        );
        assert_eq!(
            manifest.label.as_ref().unwrap().value.value_data,
            0x7f010000
        );
        assert_eq!(manifest.component_count, 1);
        assert_eq!(doc.element_count, 3);
        assert_eq!(doc.attribute_count, 3);
        assert_eq!(doc.row_count, 11);
        let all = page(&bytes, 0, 64)?;
        for index in 0..all.rows.len() {
            let one = page(&bytes, index, 1)?;
            assert_eq!(one.summary, doc);
            assert_eq!(one.rows, &all.rows[index..=index]);
            assert_eq!(
                one.next_offset,
                (index + 1 < doc.row_count).then_some(index + 1)
            );
            let row = &one.rows[0];
            assert!(row.offset + row.size <= bytes.len());
            if let Event::Attribute {
                value, resource_id, ..
            } = &row.event
            {
                assert_eq!(value.value.offset, row.offset + 12);
                assert_eq!(dword(&bytes, row.offset + 16)?, value.value.value_data);
                if row.depth == 2 {
                    assert_eq!(*resource_id, Some(0x01010001));
                    assert_eq!(
                        value.string.as_ref().unwrap().text.as_deref(),
                        Some("名字 🦀")
                    );
                }
            }
        }
        assert!(page(&bytes, doc.row_count, 1)?.rows.is_empty());
        assert!(page(&bytes, doc.row_count + 1, 1).is_err());
        assert!(page(&bytes, 0, 65).is_err());
        assert!(page(&bytes, 0, 0).is_err());
    }
    Ok(())
}

#[test]
fn a_page_validates_later_nodes_and_attribute_spans() -> Result<()> {
    let bytes = sample(false);
    let all = page(&bytes, 0, 64)?;
    let start = all.rows[1].offset;
    let a = all.rows[2].offset;
    let end = all.rows[9].offset;
    let ns = all.rows[10].offset;
    for (at, value) in [
        (start + 24, 0x0014_0000u32),
        (start + 24, 0x0010_0014),
        (start + 28, 0xffff),
        (start + 28, 0x0002_0001),
        (a + 4, 9),
        (a + 8, 9),
        (a + 12, 0x0300_0009),
        (a + 16, 9),
        (end + 20, 7),
        (ns + 20, 5),
        (ns + 16, 1),
    ] {
        let mut mutated = bytes.clone();
        mutated[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(
            page(&mutated, 0, 1).is_err(),
            "accepted invalid record at {at:#x}"
        );
    }
    for n in 0..bytes.len() {
        assert!(summary(&bytes[..n]).is_err(), "accepted prefix {n}");
    }
    Ok(())
}

#[test]
fn duplicate_attributes_extra_roots_and_unbalanced_scopes_fail() {
    let start = element(0, &[]);
    let end = node(END_ELEMENT, &[NO_ENTRY, 0]);
    let attr = (NO_ENTRY, 1, 3, 1);
    for nodes in [
        element(0, &[]),
        [element(0, &[attr, attr]), end.clone()].concat(),
        [start.clone(), end.clone(), start.clone(), end.clone()].concat(),
        [
            node(START_NAMESPACE, &[NO_ENTRY, 1]),
            start.clone(),
            end.clone(),
        ]
        .concat(),
        [
            start.clone(),
            node(START_NAMESPACE, &[NO_ENTRY, 1]),
            end.clone(),
            node(END_NAMESPACE, &[NO_ENTRY, 1]),
        ]
        .concat(),
        [start.repeat(MAX_DEPTH + 1), end.repeat(MAX_DEPTH + 1)].concat(),
    ] {
        let bytes = chunk(XML, &[], &[pool(&["view", "item"], true), nodes].concat());
        assert!(summary(&bytes).is_err());
    }
}

#[test]
fn unknown_chunks_and_value_types_are_never_complete() -> Result<()> {
    let mut body = pool(&["view", "text", "caption"], true);
    body.extend(element(0, &[(NO_ENTRY, 1, 0x80, 10)]));
    body.extend(node(0x0111, &[0]));
    body.extend(node(CDATA, &[2, 0x03000008, 2]));
    body.extend(node(END_ELEMENT, &[NO_ENTRY, 0]));
    let p = page(&chunk(XML, &[], &body), 0, 64)?;
    assert_eq!(p.summary.status, ResourceStatus::Partial);
    assert_eq!(p.summary.unknown_chunk_count, 1);
    assert_eq!(p.summary.unknown_value_count, 1);
    assert!(p.summary.manifest.is_none());
    assert!(matches!(p.rows[3].event, Event::Cdata { .. }));
    Ok(())
}

#[test]
fn text_only_cdata_keeps_the_string_and_checks_the_entire_typed_slot() -> Result<()> {
    for (low, high, accepted) in [(0, 0, true), (0, 1, false), (1, 0, false)] {
        let mut body = pool(&["item", "12.34"], false);
        body.extend(element(0, &[]));
        body.extend(node(CDATA, &[1, low, high]));
        body.extend(node(END_ELEMENT, &[NO_ENTRY, 0]));
        let result = page(&chunk(XML, &[], &body), 0, 64);
        if accepted {
            let p = result?;
            assert_eq!(p.summary.status, ResourceStatus::Complete);
            let Event::Cdata { data, value } = &p.rows[1].event else {
                panic!("expected text")
            };
            assert_eq!(data.text.as_deref(), Some("12.34"));
            assert!(value.is_none());
        } else {
            assert!(result.is_err());
        }
    }
    Ok(())
}
