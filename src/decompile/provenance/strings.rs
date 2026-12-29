//! Typed links between printed literals, data addresses and call arguments.
//! An address by itself cannot identify a slice: two values may share a
//! pointer but have different lengths. Resolve ties only with SSA origins.

use super::{Provenance, SourceLine};
use crate::decompile::{
    calls::CallTable,
    confidence::Confidence,
    hir::{Function, ValueId},
    literals::StringEvidence,
    tokens::{EntityRef, Token, TokenKind},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod stores;
pub use stores::{StringStore, StringWrite};

const MAX_SITES: usize = 1024;
const MAX_CALLS: usize = 8;

/// A displayed argument directly using this SSA value. The argument
/// position is zero-based and the call address is the transfer instruction.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct StringArgument {
    pub call: u64,
    pub target: Option<u64>,
    pub position: u32,
    pub confidence: Confidence,
}

/// Optional metadata for a printed use. The same value may have other uses
/// in the function. A call is linked by SSA identity, never by proximity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredString {
    pub line: u32,
    pub start: u32,
    pub address: u64,
    pub value: ValueId,
    pub evidence: StringEvidence,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<StringArgument>,
    pub arguments_truncated: bool,
    /// Pointer stores of this same SSA value. Their address arguments
    /// are distinct from the direct string arguments above.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stores: Vec<StringStore>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stores_truncated: bool,
}

impl SourceLine {
    /// The address, rendered expression (including any cast) and source
    /// token of every literal on this line. Byte ranges are UTF-8 checked.
    pub fn string_tokens(&self) -> impl Iterator<Item = (u64, &str, &Token)> {
        self.tokens.iter().filter_map(|token| {
            let Some(EntityRef::Address { address }) = &token.entity else {
                return None;
            };
            if token.kind != TokenKind::String || token.len == 0 {
                return None;
            }
            let start = token.start as usize;
            let end = start.checked_add(usize::from(token.len))?;
            Some((*address, self.text.get(start..end)?, token))
        })
    }
}

fn unique<K: Ord>(map: &mut BTreeMap<K, Option<ValueId>>, key: K, id: ValueId) {
    map.entry(key).and_modify(|v| *v = None).or_insert(Some(id));
}

/// Match before remapping the token origins for storage. Only printed
/// views contribute records. Ambiguity leaves the bare token available.
pub(super) fn collect(
    function: &Function,
    calls: &CallTable,
    lines: &[SourceLine],
) -> Vec<StoredString> {
    let constants = &calls.constants;
    if constants.string_evidence.is_empty() {
        return Vec::new();
    }
    let mut exact = BTreeMap::new();
    for &id in constants.string_evidence.keys() {
        let Some(shown) = constants.get(id) else {
            continue;
        };
        let Some(value) = function.values.get(id as usize) else {
            continue;
        };
        // The same value can be assigned both to an integer and to a
        // pointer. In the second context give() prints the bare literal.
        // Accept exactly those two spellings with the same source origin.
        let text = shown.text.as_str();
        unique(&mut exact, (shown.address, text, value.origin), id);
        if text.starts_with('(')
            && let Some(bare) = crate::decompile::emit_text::without_integer_cast(text, value.bits)
        {
            unique(&mut exact, (shown.address, bare, value.origin), id);
        }
    }
    let mut arguments: BTreeMap<ValueId, (Vec<StringArgument>, bool)> = BTreeMap::new();
    for call in &calls.calls {
        let Some(insn) = function.insns.get(call.instruction as usize) else {
            continue;
        };
        for (position, arg) in call.displayed_arguments().iter().enumerate() {
            if arg.unknown || !constants.string_evidence.contains_key(&arg.value) {
                continue;
            }
            let (rows, more) = arguments.entry(arg.value).or_default();
            if rows.len() >= MAX_CALLS {
                *more = true;
                continue;
            }
            rows.push(StringArgument {
                call: insn.address,
                target: call.target,
                position: position as u32,
                confidence: arg.confidence,
            });
        }
    }
    let stores = stores::collect(function, calls);
    let mut sites = Vec::new();
    'lines: for (line, source) in lines.iter().enumerate() {
        for (address, rendered, token) in source.string_tokens() {
            if sites.len() == MAX_SITES {
                break 'lines;
            }
            let Some(&Some(id)) = exact.get(&(address, rendered, token.origin)) else {
                continue;
            };
            let Some(&evidence) = constants.string_evidence.get(&id) else {
                continue;
            };
            let (arguments, arguments_truncated) = arguments.get(&id).cloned().unwrap_or_default();
            let (stores, stores_truncated) = stores.get(&id).cloned().unwrap_or_default();
            sites.push(StoredString {
                line: line as u32,
                start: token.start,
                address,
                value: id,
                evidence,
                arguments,
                arguments_truncated,
                stores,
                stores_truncated,
            });
        }
    }
    sites.sort_unstable_by_key(|site| (site.line, site.start));
    sites
}

/// A literal use on a pinned page. Absent optional evidence does not change
/// the address and token observed in the original pseudocode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StringUse {
    /// None denotes the main function. Otherwise token and value IDs
    /// refer to the routine at the specified entry address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routine: Option<u64>,
    pub line: usize,
    pub address: u64,
    pub rendered: String,
    pub token: Token,
    /// Instructions cited by this token, including folded expressions.
    pub instructions: Vec<u64>,
    pub details: Option<StoredString>,
}

/// The page follows pseudocode line offsets, including lines with no
/// literal. A page can be empty and still have a next offset.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StringUsePage {
    pub offset: usize,
    pub lines_read: usize,
    pub next_offset: Option<usize>,
    pub uses: Vec<StringUse>,
}

impl StringUsePage {
    pub(crate) fn from_lines(
        offset: usize,
        lines: &[SourceLine],
        next_offset: Option<usize>,
        doc: Option<&Provenance>,
    ) -> Self {
        let mut uses = Vec::new();
        for (index, source) in lines.iter().enumerate() {
            let line = offset + index;
            for (address, text, token) in source.string_tokens() {
                let instructions = doc
                    .map(|p| {
                        p.members(token.origin)
                            .iter()
                            .filter_map(|&i| p.instructions.get(i as usize).map(|row| row.0))
                            .collect()
                    })
                    .unwrap_or_default();
                let details = doc.and_then(|p| {
                    let key = (u32::try_from(line).ok()?, token.start);
                    let index = p
                        .strings
                        .binary_search_by_key(&key, |s| (s.line, s.start))
                        .ok()?;
                    let site = &p.strings[index];
                    (site.address == address).then(|| site.clone())
                });
                uses.push(StringUse {
                    routine: None,
                    line,
                    address,
                    rendered: text.to_owned(),
                    token: token.clone(),
                    instructions,
                    details,
                });
            }
        }
        if let Some(doc) = doc {
            for routine in doc.routines_on(offset, lines.len()) {
                uses.extend(routine.strings_on(offset, lines).cloned());
            }
        }
        Self {
            offset,
            lines_read: lines.len(),
            next_offset,
            uses,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::literals::{SliceLength, StringEncoding};
    use crate::{
        Engine, Page, Result,
        test_fixtures::{self as fixtures, Scratch},
    };

    #[test]
    fn pinned_slice_survives_reopen_and_one_line_pages() -> Result<()> {
        let scratch = Scratch::new("string-uses");
        let input = fixtures::write(
            &scratch.0,
            &fixtures::pe64_sections(
                &[
                    0x48, 0x83, 0xec, 0x28, 0x48, 0x8d, 0x0d, 0xf5, 0x0f, 0,
                    0, // lea rcx,[0x140002000]
                    0xba, 6, 0, 0, 0, // mov edx,6
                    0xe8, 5, 0, 0, 0, // call 0x14000101a
                    0x48, 0x83, 0xc4, 0x28, 0xc3, 0x0f, 0xb6, 1, 0x03, 0xc2, 0xc3,
                ],
                &["雨雪山川".as_bytes(), b"\xff"].concat(),
            ),
        );
        let root = scratch.0.join("store");
        let engine = Engine::new(&root)?;
        let page = engine.open(&input)?.decompile(0x140001000)?;
        let pin = page.pin();
        let whole = engine.read_string_uses(&pin, Page::new(0, 32))?;
        assert_eq!(whole.uses.len(), 1, "{whole:?}");
        let item = &whole.uses[0];
        assert_eq!(item.address, 0x140002000);
        assert!(
            item.rendered.contains("雨雪") && !item.rendered.contains("山川"),
            "{item:?}"
        );
        assert!(item.instructions.contains(&0x140001004), "{item:?}");
        let site = item.details.as_ref().unwrap();
        assert_eq!(site.evidence.encoding, StringEncoding::Utf8);
        assert_eq!(site.evidence.byte_len, 6);
        assert_eq!(site.evidence.slice, Some(SliceLength::Bytes(6)));
        assert_eq!(site.evidence.zero_after, Some(false));
        assert!(!site.evidence.truncated);
        assert_eq!(site.arguments.len(), 1);
        let arg = &site.arguments[0];
        assert_eq!(
            (arg.call, arg.target, arg.position),
            (0x140001010, Some(0x14000101a), 0)
        );
        drop(engine);
        let reader = Engine::new(&root)?;
        let mut offset = 0;
        let mut rows = Vec::new();
        loop {
            let page = reader.read_string_uses(&pin, Page::new(offset, 1))?;
            let joined = reader.read_native_annotations(&pin, Page::new(offset, 1))?;
            assert_eq!(joined.strings, page.uses);
            assert!(joined.switches.is_empty());
            assert_eq!(
                (joined.offset, joined.lines_read, joined.next_offset),
                (page.offset, page.lines_read, page.next_offset)
            );
            assert_eq!(page.offset, offset);
            assert_eq!(page.lines_read, 1);
            rows.extend(page.uses);
            let Some(next) = page.next_offset else { break };
            assert_eq!(next, offset + 1);
            offset = next;
        }
        assert_eq!(rows, whole.uses);
        let mut streamed = Vec::new();
        for page in reader.annotated_native_pages(&pin, Page::new(0, 1)) {
            let page = page?;
            assert_eq!(page.lines.len(), page.annotations.lines_read);
            let mut notes =
                reader.read_native_annotations(&pin, Page::new(page.annotations.offset, 1))?;
            assert_eq!(notes.strings, page.annotations.strings);
            assert_eq!(notes.types, page.annotations.types);
            streamed.append(&mut notes.strings);
        }
        assert_eq!(streamed, whole.uses);
        assert!(reader.read_string_uses(&pin, Page::new(0, 0)).is_err());
        Ok(())
    }

    #[test]
    fn slice_store_evidence_is_separate_from_direct_arguments() -> Result<()> {
        // Only the slot address reaches the call, not the string itself.
        // Change one byte of either field or pass another address. Each
        // variant keeps the original plain stores in its SSA history.
        for (index, (middle, offset, expected)) in [
            (&[][..], 0x20, true),
            (&[0xc6, 0x44, 0x24, 0x30, 0x41][..], 0x20, true), // immediately after
            (&[0xc6, 0x44, 0x24, 0x1f, 0x41][..], 0x20, true), // immediately before
            (&[0xc6, 0x44, 0x24, 0x27, 0x41][..], 0x20, false),
            (&[0xc6, 0x44, 0x24, 0x2f, 0x41][..], 0x20, false),
            (&[0xc6, 0x02, 0x41][..], 0x20, false), // possible alias at rdx
            (&[][..], 0x28, false),
            (&[0xe8, 0, 0, 0, 0][..], 0x20, false), // earlier call
        ]
        .into_iter()
        .enumerate()
        {
            let scratch = Scratch::new(&format!("store-link-{index}"));
            let mut bytes = vec![
                0x48, 0x83, 0xec, 0x48, // sub rsp,0x48
                0x48, 0x8d, 0x05, 0xf5, 0x0f, 0, 0, // lea rax, pool
                0x48, 0x89, 0x44, 0x24, 0x20, // [rsp+32] = rax
                0x48, 0xc7, 0x44, 0x24, 0x28, 6, 0, 0, 0, // [rsp+40] = 6
            ];
            let mid = bytes.len();
            bytes.extend(middle);
            bytes.extend([0x48, 0x8d, 0x4c, 0x24, offset]);
            let call = 0x140001000 + bytes.len() as u64;
            bytes.extend([
                0xe8, 5, 0, 0, 0, 0x48, 0x83, 0xc4, 0x48, 0xc3, 0x48, 0x8b, 1, 0x48, 3, 0x41, 8,
                0xc3,
            ]);
            if middle.first() == Some(&0xe8) {
                let delta = (bytes.len() - mid - 5) as i32;
                bytes[mid + 1..mid + 5].copy_from_slice(&delta.to_le_bytes());
                bytes.push(0xc3);
            }
            let input = fixtures::write(
                &scratch.0,
                &fixtures::pe64_sections(&bytes, &["雨雪山川".as_bytes(), b"\xff"].concat()),
            );
            let root = scratch.0.join("store");
            let engine = Engine::new(&root)?;
            let pin = engine.open(&input)?.decompile(0x140001000)?.pin();
            let mut diagnostic = Vec::new();
            engine.write_code(&pin, &mut diagnostic)?;
            let page = engine.read_string_uses(&pin, Page::new(0, 64))?;
            let site = page
                .uses
                .first()
                .and_then(|s| s.details.as_ref())
                .unwrap_or_else(|| {
                    panic!(
                        "variant {index}: {page:?} {}",
                        String::from_utf8_lossy(&diagnostic)
                    )
                });
            assert!(
                site.arguments.is_empty() && !site.stores_truncated,
                "{site:?}"
            );
            assert_eq!(site.evidence.slice, Some(SliceLength::Bytes(6)));
            let [saved] = site.stores.as_slice() else {
                panic!("{site:?}");
            };
            assert!(
                saved.pointer.instructions.contains(&0x14000100b),
                "{saved:?}"
            );
            assert!(
                saved
                    .length
                    .as_ref()
                    .unwrap()
                    .instructions
                    .contains(&0x140001010)
            );
            assert!(!saved.arguments_truncated);
            assert_eq!(
                saved.passed_by_address.len(),
                usize::from(expected),
                "variant {index}: {site:?}"
            );
            if let Some(arg) = saved.passed_by_address.first() {
                assert_eq!(
                    (arg.call, arg.target, arg.position),
                    (call, Some(call + 10), 0)
                );
            }
            drop(engine);
            let reopened = Engine::new(&root)?;
            assert_eq!(
                reopened
                    .read_native_annotations(&pin, Page::new(0, 64))?
                    .strings,
                page.uses
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_token_offsets_produce_no_evidence() {
        use crate::decompile::origin::Basis;
        let mut line = SourceLine {
            text: "\"春\"".into(),
            source: None,
            call_sites: vec![],
            stack_accesses: vec![],
            tokens: vec![Token {
                start: 0,
                len: 5,
                kind: TokenKind::String,
                entity: Some(EntityRef::Address { address: 0x110 }),
                origin: 0,
                basis: Basis::Observed,
                origin_truncated: false,
                assumption: None,
            }],
        };
        let page = StringUsePage::from_lines(7, std::slice::from_ref(&line), Some(8), None);
        assert_eq!(page.uses.len(), 1);
        let item = &page.uses[0];
        assert_eq!(item.line, 7);
        assert!(item.details.is_none() && item.instructions.is_empty());
        for (start, len) in [(1, 1), (3, 2), (0, 6), (0, 0), (u32::MAX, 1)] {
            line.tokens[0].start = start;
            line.tokens[0].len = len;
            assert_eq!(line.string_tokens().count(), 0);
        }
    }
}
