//! An optional *read-time* view of scalar SSE. Only builtin tokens emitted
//! after the lane proof qualify. Cached lines, exact C and helper calls
//! with observable MXCSR outputs are never changed.
use crate::decompile::SourceLine;
use crate::decompile::tokens::{EntityRef, Token, TokenKind};
use crate::image::Image;
use std::collections::HashMap;
use std::ops::Range;

/// A page can have many uses of the same few constants. Cache refusals too.
#[derive(Default)]
pub(super) struct View {
    constants: HashMap<(u64, usize), Option<String>>,
}

fn constant(image: &Image, address: u64, size: usize) -> Option<String> {
    if image.info.architecture != "x86_64" {
        return None;
    }
    let end = address.checked_add(size as u64)?;
    let mut covering = image
        .info
        .segments
        .iter()
        .filter(|s| s.address < end && address < s.address.saturating_add(s.memory_size));
    let section = covering.next()?;
    let relative = address.checked_sub(section.address)?;
    if covering.next().is_some()
        || !section.readable
        || section.writable
        || section.executable
        || end
            > section
                .address
                .checked_add(section.memory_size.min(section.file_size))?
    {
        return None;
    }
    // The table reader also proves the loader leaves the original bytes
    // alone (including PE relocation targets, imports and TLS).
    let (offset, bytes) = image.read_static_dispatch_table(address, size).ok()?;
    if offset != section.file_offset.checked_add(relative)? {
        return None;
    }
    literal(&bytes)
}

/// Rust's shortest round-tripping decimal preserves signed zero. Avoid
/// replacing payloads or denormals whose treatment depends on MXCSR.
fn literal(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => {
            let x = f32::from_le_bytes(bytes.try_into().ok()?);
            (x.is_normal() || x == 0.0).then(|| format!("{x:?}f"))
        }
        8 => {
            let x = f64::from_le_bytes(bytes.try_into().ok()?);
            (x.is_normal() || x == 0.0).then(|| format!("{x:?}"))
        }
        _ => None,
    }
}

struct Edit {
    from: Range<usize>,
    text: String,
    /// The new token relative to the start of the replacement.
    token: Option<Token>,
}

/// Return the comma between the two data operands, only for the complete
/// three-argument spelling on this line. Parentheses in nested operands
/// are balanced. A split or unfamiliar spelling stays verbatim.
fn separator(text: &str) -> Option<usize> {
    let mut depth = 0_usize;
    let mut comma = None;
    for (i, b) in text.bytes().take(2048).enumerate() {
        match b {
            b'(' => depth += 1,
            b')' if depth == 0 => return comma.filter(|&start| i > start + 2),
            b')' => depth -= 1,
            b',' if depth == 0 => {
                if comma.is_some() || i == 0 || text.as_bytes().get(i + 1) != Some(&b' ') {
                    return None;
                }
                comma = Some(i);
            }
            b'"' | b'\'' | b'\n' | b'\r' => return None,
            _ => {}
        }
    }
    None
}

fn operator(name: &str) -> Option<&'static str> {
    match name {
        "zw_addss" | "zw_addsd" => Some(" + "),
        "zw_subss" | "zw_subsd" => Some(" - "),
        "zw_mulss" | "zw_mulsd" => Some(" * "),
        "zw_divss" | "zw_divsd" => Some(" / "),
        // MINSS/MAXSS select the right operand for equal zeros and NaNs.
        _ => None,
    }
}

fn load(name: &str, tail: &str) -> Option<(u64, usize, usize)> {
    let (prefix, size) = match name {
        "zw_as_float" => ("(*(uint32_t*)0x", 4),
        "zw_as_double" => ("(*(uint64_t*)0x", 8),
        _ => return None,
    };
    let digits = tail.strip_prefix(prefix)?;
    let n = digits
        .as_bytes()
        .iter()
        .take(17)
        .take_while(|c| c.is_ascii_hexdigit())
        .count();
    if n == 0 || n > 16 || digits.as_bytes().get(n) != Some(&b')') {
        return None;
    }
    Some((
        u64::from_str_radix(&digits[..n], 16).ok()?,
        size,
        prefix.len() + n + 1,
    ))
}

impl View {
    pub(super) fn render<'a>(
        &mut self,
        line: &mut SourceLine,
        image: impl Fn() -> Option<&'a Image>,
    ) {
        let mut edits = Vec::new();
        for token in &line.tokens {
            if token.kind != TokenKind::Intrinsic || token.entity.is_some() {
                continue;
            }
            let start = token.start as usize;
            let end = start + usize::from(token.len);
            let Some(name) = line.text.get(start..end) else {
                return;
            };
            let tail = &line.text[end..];
            if let Some(op) = operator(name) {
                let Some(args) = tail.strip_prefix("(mxcsr, ") else {
                    continue;
                };
                let Some(split) = separator(args) else {
                    continue;
                };
                let left = line.text.len() - args.len();
                let comma = left + split;
                edits.push(Edit {
                    from: start..left,
                    text: "(".to_owned(),
                    token: None,
                });
                edits.push(Edit {
                    from: comma..comma + 2,
                    text: op.to_owned(),
                    token: Some(Token {
                        start: 1,
                        len: 1,
                        kind: TokenKind::Operator,
                        ..token.clone()
                    }),
                });
            } else if let Some((address, size, consumed)) = load(name, tail) {
                let key = (address, size);
                if self.constants.len() >= 128 && !self.constants.contains_key(&key) {
                    continue;
                }
                let value = self
                    .constants
                    .entry(key)
                    .or_insert_with(|| constant(image()?, address, size));
                let Some(value) = value else { continue };
                edits.push(Edit {
                    from: start..end + consumed,
                    text: format!("{value} /* {address:#x} */"),
                    token: Some(Token {
                        start: 0,
                        len: value.len() as u16,
                        kind: TokenKind::Literal,
                        entity: Some(EntityRef::Address { address }),
                        ..token.clone()
                    }),
                });
            }
        }
        if !edits.is_empty() {
            let _ = apply(line, edits);
        }
    }
}

/// Remap byte ranges in source order. If any edit would split a token or
/// overlap another edit, leave the entire line and its evidence intact.
fn apply(line: &mut SourceLine, mut edits: Vec<Edit>) -> Option<()> {
    edits.sort_unstable_by_key(|e| e.from.start);
    let mut text = String::with_capacity(line.text.len());
    let mut tokens = Vec::with_capacity(line.tokens.len());
    let mut old = line.tokens.iter().peekable();
    let mut cursor = 0;
    let mut keep = |cursor: usize,
                    until: usize,
                    text: &mut String,
                    tokens: &mut Vec<Token>,
                    skip_to: usize|
     -> Option<()> {
        while let Some(&token) = old.peek() {
            let start = token.start as usize;
            let end = start + usize::from(token.len);
            if start >= skip_to {
                break;
            }
            if start < cursor || end > skip_to || (start < until && end > until) {
                return None;
            }
            if start < until {
                let mut moved = token.clone();
                moved.start = (text.len() + (start - cursor)).try_into().ok()?;
                tokens.push(moved);
            }
            old.next();
        }
        text.push_str(line.text.get(cursor..until)?);
        Some(())
    };
    for edit in edits {
        keep(
            cursor,
            edit.from.start,
            &mut text,
            &mut tokens,
            edit.from.end,
        )?;
        if let Some(mut token) = edit.token {
            token.start = (text.len() + token.start as usize).try_into().ok()?;
            tokens.push(token);
        }
        text.push_str(&edit.text);
        cursor = edit.from.end;
    }
    keep(
        cursor,
        line.text.len(),
        &mut text,
        &mut tokens,
        line.text.len(),
    )?;
    if old.next().is_some() {
        return None;
    }
    line.text = text;
    line.tokens = tokens;
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::origin::Basis;

    fn line(text: &str, spellings: &[(&str, TokenKind)]) -> SourceLine {
        let mut at = 0;
        let tokens = spellings
            .iter()
            .map(|&(name, kind)| {
                let start = at + text[at..].find(name).unwrap();
                at = start + name.len();
                Token {
                    start: start as u32,
                    len: name.len() as u16,
                    kind,
                    basis: Basis::Derived,
                    origin: 9,
                    origin_truncated: false,
                    entity: None,
                    assumption: None,
                }
            })
            .collect();
        SourceLine {
            text: text.into(),
            source: None,
            tokens,
            call_sites: Vec::new(),
            stack_accesses: Vec::new(),
        }
    }

    #[test]
    fn operators_keep_nested_grouping_and_move_byte_spans() {
        use TokenKind::*;
        let mut row = line(
            "    return zw_subss(mxcsr, zw_mulss(mxcsr, xmm0, zw_as_float(*(uint32_t*)0x2000)), v2);",
            &[
                ("return", Keyword),
                ("zw_subss", Intrinsic),
                ("mxcsr", Global),
                ("zw_mulss", Intrinsic),
                ("mxcsr", Global),
                ("xmm0", Param),
                ("zw_as_float", Intrinsic),
                ("v2", Local),
            ],
        );
        let mut view = View::default();
        view.constants.insert((0x2000, 4), Some("0.45f".to_owned()));
        view.render(&mut row, || panic!("re-read cached constant"));
        assert_eq!(row.text, "    return ((xmm0 * 0.45f /* 0x2000 */) - v2);");
        let tokens = row
            .tokens
            .iter()
            .map(|t| {
                assert_eq!(t.origin, 9);
                let start = t.start as usize;
                (&row.text[start..start + usize::from(t.len)], t.kind)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            tokens,
            [
                ("return", Keyword),
                ("xmm0", Param),
                ("*", Operator),
                ("0.45f", Literal),
                ("-", Operator),
                ("v2", Local)
            ]
        );
        assert_eq!(
            row.tokens[3].entity,
            Some(EntityRef::Address { address: 0x2000 })
        );
    }

    #[test]
    fn unknown_calls_non_constants_and_special_values_stay_explicit() {
        for (text, name, kind) in [
            ("zw_addss(mxcsr, v1, v2)", "zw_addss", TokenKind::Function),
            ("zw_minss(mxcsr, v1, v2)", "zw_minss", TokenKind::Intrinsic),
            ("zw_divsd(other, v1, v2)", "zw_divsd", TokenKind::Intrinsic),
            ("zw_mulss(mxcsr, v1,", "zw_mulss", TokenKind::Intrinsic),
            (
                "zw_as_double(*(uint64_t*)(rdx + 8))",
                "zw_as_double",
                TokenKind::Intrinsic,
            ),
            (
                "zw_as_float(*(uint32_t*)0x1234)",
                "zw_as_float",
                TokenKind::Intrinsic,
            ),
        ] {
            let mut row = line(text, &[(name, kind)]);
            let old = row.clone();
            View::default().render(&mut row, || None);
            assert_eq!(row.text, old.text);
            assert_eq!(row.tokens, old.tokens);
        }
        assert_eq!(literal(&(-0.0_f32).to_le_bytes()).as_deref(), Some("-0.0f"));
        assert_eq!(literal(&13.0_f64.to_le_bytes()).as_deref(), Some("13.0"));
        for bytes in [
            f32::NAN.to_le_bytes(),
            f32::INFINITY.to_le_bytes(),
            1_u32.to_le_bytes(),
        ] {
            assert_eq!(literal(&bytes), None);
        }
    }
}
