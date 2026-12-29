//! The instruction decoder, control-flow pass and switch pages share the
//! same signed displacements, alignment rules and lookup key validation.

use super::{
    JvmError, JvmOperand, JvmSwitchCase, Reader, bytes_hex, code_bytes, decode_instruction,
    malformed, method_at,
};
use serde::Serialize;

pub const MAX_CASE_PAGE: usize = 64;

/// HotSpot's verifier requires zero padding through class version 50.
/// From 51 onwards only the alignment matters (JVMS 6.5). Never infer a
/// modern version from raw Code bytes supplied without a class header.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Padding {
    Zero,
    Opaque,
}

impl Padding {
    pub(super) fn for_version(major: u16) -> Self {
        if major >= 51 {
            Self::Opaque
        } else {
            Self::Zero
        }
    }

    pub(super) fn for_class(bytes: &[u8], code_start: usize) -> Self {
        match bytes {
            [0xca, 0xfe, 0xba, 0xbe, _, _, hi, lo, ..] if code_start >= 8 => {
                Self::for_version(u16::from_be_bytes([*hi, *lo]))
            }
            _ => Self::Zero,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct JvmSwitchEntry {
    pub index: usize,
    /// Start of the encoded displacement or lookup key/displacement pair.
    pub file_offset: usize,
    pub bytes_hex: String,
    pub key: i32,
    pub target_offset: i64,
    /// Unknown when an earlier decoding failure prevented a boundary check.
    pub target_is_instruction: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct JvmSwitchPage {
    pub method_index: usize,
    pub offset: usize,
    pub file_offset: usize,
    pub byte_length: usize,
    pub opcode: u8,
    pub code_length: usize,
    pub default_target_offset: i64,
    pub default_is_instruction: Option<bool>,
    pub default_file_offset: usize,
    pub default_bytes_hex: String,
    pub case_count: usize,
    pub case_offset: usize,
    pub cases: Vec<JvmSwitchEntry>,
    pub next_case_offset: Option<usize>,
    /// Counts cover all encoded destinations including the default.
    pub invalid_targets: usize,
    pub unverified_targets: usize,
    pub error: Option<JvmError>,
    pub scope: &'static str,
}

struct Table<'a> {
    pc: usize,
    default_file_offset: usize,
    default: i32,
    first: Option<i32>,
    entries: &'a [u8],
}

impl<'a> Table<'a> {
    fn default_target(&self) -> i64 {
        self.pc as i64 + i64::from(self.default)
    }

    fn cases(&self) -> impl ExactSizeIterator<Item = (JvmSwitchCase, &'a [u8])> + '_ {
        let size = if self.first.is_some() { 4 } else { 8 };
        self.entries
            .chunks_exact(size)
            .enumerate()
            .map(move |(i, bytes)| {
                let key = match self.first {
                    Some(low) => low + i as i32,
                    None => signed_word(&bytes[..4]),
                };
                let target_offset = self.pc as i64 + i64::from(signed_word(&bytes[size - 4..]));
                (JvmSwitchCase { key, target_offset }, bytes)
            })
    }
}

fn signed_word(bytes: &[u8]) -> i32 {
    i32::from_be_bytes(bytes.try_into().expect("four-byte switch word"))
}

fn read_table<'a>(
    reader: &mut Reader<'a>,
    offset: usize,
    table: bool,
    policy: Padding,
) -> Result<Table<'a>, JvmError> {
    let file_offset = reader.offset() - 1;
    let padding = (4 - (offset + 1) % 4) % 4;
    let pad = reader.take(padding)?;
    if policy == Padding::Zero && pad.iter().any(|byte| *byte != 0) {
        return Err(malformed(file_offset, "nonzero switch padding"));
    }
    let default_file_offset = reader.offset();
    let default = reader.u32()? as i32;
    let first = reader.u32()? as i32;
    let (count, width) = if table {
        let high = reader.u32()? as i32;
        if high < first {
            return Err(malformed(
                file_offset,
                "tableswitch high key precedes low key",
            ));
        }
        (i64::from(high) - i64::from(first) + 1, 4)
    } else {
        (i64::from(first), 8)
    };
    if count < 0 || count * width > (reader.bytes.len() - reader.cursor) as i64 {
        return Err(malformed(
            file_offset,
            "invalid or truncated switch case table",
        ));
    }
    let entries = reader.take((count * width) as usize)?;
    if !table {
        let mut previous = None;
        for entry in entries.chunks_exact(8) {
            let key = signed_word(&entry[..4]);
            if previous.is_some_and(|prior| key <= prior) {
                return Err(malformed(
                    file_offset,
                    "lookupswitch keys are not strictly increasing",
                ));
            }
            previous = Some(key);
        }
    }
    Ok(Table {
        pc: offset,
        default_file_offset,
        default,
        first: table.then_some(first),
        entries,
    })
}

pub(super) fn decode_switch(
    reader: &mut Reader<'_>,
    offset: usize,
    table: bool,
    limit: usize,
    policy: Padding,
) -> Result<JvmOperand, JvmError> {
    let table = read_table(reader, offset, table, policy)?;
    Ok(JvmOperand::Switch {
        default_target_offset: table.default_target(),
        case_count: table.cases().len(),
        cases: table.cases().take(limit).map(|(case, _)| case).collect(),
    })
}

/// Visit all case targets even if only a few cases fit in the text preview.
pub(crate) fn visit_targets(
    raw: &[u8],
    offset: usize,
    opcode: u8,
    count: usize,
    mut add: impl FnMut(i64),
) -> Result<(), JvmError> {
    let mut reader = Reader::new(raw, 0);
    if reader.u8()? != opcode || !matches!(opcode, 0xaa | 0xab) {
        return Err(malformed(0, "expected a JVM switch"));
    }
    // This span already passed the versioned instruction decoder.
    let table = read_table(&mut reader, offset, opcode == 0xaa, Padding::Opaque)?;
    if reader.has_data() || table.cases().len() != count {
        return Err(malformed(0, "inconsistent switch span"));
    }
    for (case, _) in table.cases() {
        add(case.target_offset);
    }
    Ok(())
}

/// Page the encoded cases at a bytecode PC. A single walk over the bounded
/// Code body checks every destination, including those outside the page.
/// Only the requested entries allocate case records.
pub fn switch_cases(
    bytes: &[u8],
    method_index: usize,
    offset: usize,
    case_offset: usize,
    limit: usize,
) -> Result<JvmSwitchPage, JvmError> {
    if !(1..=MAX_CASE_PAGE).contains(&limit) {
        return Err(JvmError::Malformed(format!(
            "switch page limit must be 1..={MAX_CASE_PAGE}"
        )));
    }
    let method = method_at(bytes, method_index)?;
    let code = method
        .code
        .ok_or_else(|| malformed(method.file_offset, "method has no Code array"))?;
    let body = code_bytes(bytes, &code, offset)?;
    let mut reader = Reader::new(body, code.file_offset);
    let padding = Padding::for_class(bytes, code.file_offset);
    let mut boundaries = vec![false; body.len()];
    while reader.cursor < offset {
        let instruction = decode_instruction(&mut reader, 0, padding)?;
        boundaries[instruction.offset] = true;
    }
    let file_offset = code.file_offset + offset;
    if reader.cursor != offset {
        return Err(malformed(file_offset, "offset is inside an instruction"));
    }
    let opcode = reader.u8()?;
    if !matches!(opcode, 0xaa | 0xab) {
        return Err(malformed(
            file_offset,
            "expected tableswitch or lookupswitch",
        ));
    }
    let table = read_table(&mut reader, offset, opcode == 0xaa, padding)?;
    let byte_length = reader.cursor - offset;
    let first_entry = reader.offset() - table.entries.len();
    let case_count = table.cases().len();
    if case_offset > case_count {
        return Err(malformed(file_offset, "case offset exceeds switch size"));
    }
    let end = case_offset.saturating_add(limit).min(case_count);
    boundaries[offset] = true;
    let mut decoded = reader.cursor;
    let mut error = None;
    while reader.has_data() {
        match decode_instruction(&mut reader, 0, padding) {
            Ok(instruction) => {
                boundaries[instruction.offset] = true;
                decoded = reader.cursor;
            }
            Err(issue) => {
                error = Some(issue);
                break;
            }
        }
    }
    let mut invalid_targets = 0;
    let mut unverified_targets = 0;
    let mut check = |target: i64| {
        let known = match usize::try_from(target) {
            Ok(pc) if pc < decoded => Some(boundaries[pc]),
            Ok(pc) if pc < body.len() => None,
            _ => Some(false),
        };
        invalid_targets += usize::from(known == Some(false));
        unverified_targets += usize::from(known.is_none());
        known
    };
    let default_is_instruction = check(table.default_target());
    let mut cases = Vec::with_capacity(end - case_offset);
    for (index, (case, raw)) in table.cases().enumerate() {
        let target_is_instruction = check(case.target_offset);
        if (case_offset..end).contains(&index) {
            cases.push(JvmSwitchEntry {
                index,
                file_offset: first_entry + index * raw.len(),
                bytes_hex: bytes_hex(raw),
                key: case.key,
                target_offset: case.target_offset,
                target_is_instruction,
            });
        }
    }
    Ok(JvmSwitchPage {
        method_index,
        offset,
        file_offset,
        byte_length,
        opcode,
        code_length: body.len(),
        default_target_offset: table.default_target(),
        default_is_instruction,
        default_file_offset: table.default_file_offset,
        default_bytes_hex: bytes_hex(&table.default.to_be_bytes()),
        case_count,
        case_offset,
        cases,
        next_case_offset: (end < case_count).then_some(end),
        invalid_targets,
        unverified_targets,
        error,
        scope: "Structural switch operands. Target offsets are relative to Code. Boundary checks include the default and all cases. Stack and local validity require method analysis.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jvm::{method_jvm, tests::class_with_method};

    fn code(pc: usize, table: bool, keys: &[i32]) -> Vec<u8> {
        let mut code = vec![0; pc];
        code.push(if table { 0xaa } else { 0xab });
        code.resize(code.len().next_multiple_of(4), 0);
        let after = code.len()
            + if table {
                12 + keys.len() * 4
            } else {
                8 + keys.len() * 8
            };
        code.extend(((after - pc) as i32).to_be_bytes());
        if table {
            code.extend(keys[0].to_be_bytes());
            code.extend(keys.last().unwrap().to_be_bytes());
        } else {
            code.extend((keys.len() as i32).to_be_bytes());
        }
        for (i, key) in keys.iter().enumerate() {
            if !table {
                code.extend(key.to_be_bytes());
            }
            code.extend(
                if i % 2 == 1 {
                    -(pc as i32)
                } else {
                    (after - pc) as i32
                }
                .to_be_bytes(),
            );
        }
        code.push(0xb1);
        code
    }

    #[test]
    fn paged_switches_preserve_signed_keys_alignment_and_every_entry() {
        for pc in 0..4 {
            for table in [false, true] {
                let mut keys: Vec<i32> = (-80..=80).collect();
                if !table {
                    keys[0] = i32::MIN;
                    *keys.last_mut().unwrap() = i32::MAX;
                }
                let raw = code(pc, table, &keys);
                let bytes = class_with_method(b"()V", &raw, &[0; 4]);
                let original = method_jvm(&bytes, 0, pc, 1).unwrap();
                let code = original.method.unwrap().code.unwrap();
                let Some(JvmOperand::Switch {
                    cases, case_count, ..
                }) = &original.instructions[0].operand
                else {
                    panic!("switch expected");
                };
                assert_eq!(cases.len(), 16);
                assert_eq!(*case_count, keys.len());
                let mut offset = 0;
                loop {
                    let page = switch_cases(&bytes, 0, pc, offset, 31).unwrap();
                    assert_eq!(page.offset, pc);
                    assert_eq!(page.file_offset, code.file_offset + pc);
                    assert_eq!(page.byte_length, raw.len() - 1 - pc);
                    assert_eq!(page.default_target_offset, (raw.len() - 1) as i64);
                    assert_eq!(page.default_is_instruction, Some(true));
                    assert_eq!(
                        page.default_bytes_hex,
                        bytes_hex(&bytes[page.default_file_offset..page.default_file_offset + 4])
                    );
                    assert_eq!((page.invalid_targets, page.unverified_targets), (0, 0));
                    assert_eq!((page.case_count, page.case_offset), (keys.len(), offset));
                    let size = if table { 4 } else { 8 };
                    for entry in page.cases {
                        assert_eq!(entry.index, offset);
                        assert_eq!(entry.key, keys[offset]);
                        assert_eq!(
                            entry.target_offset,
                            if offset % 2 == 1 {
                                0
                            } else {
                                (raw.len() - 1) as i64
                            }
                        );
                        assert_eq!(entry.target_is_instruction, Some(true));
                        assert_eq!(
                            entry.bytes_hex,
                            bytes_hex(&bytes[entry.file_offset..entry.file_offset + size])
                        );
                        offset += 1;
                    }
                    if let Some(next) = page.next_case_offset {
                        assert_eq!(next, offset);
                    } else {
                        break;
                    }
                }
                assert_eq!(offset, keys.len());
                assert!(
                    switch_cases(&bytes, 0, pc, offset, 1)
                        .unwrap()
                        .cases
                        .is_empty()
                );
                assert!(switch_cases(&bytes, 0, pc, usize::MAX, 1).is_err());
                assert!(switch_cases(&bytes, 0, pc + 1, 0, 1).is_err());
            }
        }
    }

    #[test]
    fn empty_lookup_and_malformed_tables_have_distinct_outcomes() {
        let class = |raw: &[u8]| class_with_method(b"()V", raw, &[0; 4]);
        let empty = class(&code(1, false, &[]));
        let page = switch_cases(&empty, 0, 1, 0, 4).unwrap();
        assert!(page.cases.is_empty() && page.next_case_offset.is_none());
        assert_eq!(page.default_is_instruction, Some(true));
        for (method, pc, limit) in [
            (0, 0, 1),
            (0, 1, 0),
            (0, 1, MAX_CASE_PAGE + 1),
            (1, 1, 1),
            (0, usize::MAX, 1),
        ] {
            assert!(switch_cases(&empty, method, pc, 0, limit).is_err());
        }
        // Key order is checked even after the requested window.
        for keys in [[1, 2, 2], [1, 2, 0]] {
            assert!(switch_cases(&class(&code(0, false, &keys)), 0, 0, 0, 1).is_err());
        }
        let mut bad = code(1, true, &[0]);
        bad[2] = 1;
        let mut legacy = class(&bad);
        legacy[6..8].copy_from_slice(&50u16.to_be_bytes());
        assert!(switch_cases(&legacy, 0, 1, 0, 1).is_err());
        bad[2] = 0;
        bad[12..16].copy_from_slice(&i32::MAX.to_be_bytes());
        assert!(switch_cases(&class(&bad), 0, 1, 0, 1).is_err());
        let mut negative = code(1, false, &[1, 2]);
        negative[8..12].copy_from_slice(&(-1i32).to_be_bytes());
        assert!(switch_cases(&class(&negative), 0, 1, 0, 1).is_err());
    }

    #[test]
    fn padding_is_opaque_from_class_version_51_in_every_instruction_walk() {
        for table in [true, false] {
            for pc in [0, 1, 2, 3] {
                let mut raw = code(pc, table, &[1, 2]);
                let aligned = (pc + 1usize).next_multiple_of(4);
                raw[pc + 1..aligned].fill(0xff);
                let mut bytes = class_with_method(b"()V", &raw, &[0; 4]);
                for version in [50u16, 51, 52, 61, 70] {
                    bytes[6..8].copy_from_slice(&version.to_be_bytes());
                    let valid = version >= 51 || aligned == pc + 1;
                    let first = method_jvm(&bytes, 0, pc, 1).unwrap();
                    assert_eq!(first.error.is_none(), valid, "version {version}, pc {pc}");
                    assert_eq!(method_jvm(&bytes, 0, raw.len() - 1, 1).is_ok(), valid);
                    let page = switch_cases(&bytes, 0, pc, 1, 1);
                    assert_eq!(page.is_ok(), valid, "version {version}, pc {pc}");
                    if valid {
                        let page = page.unwrap();
                        assert_eq!(page.default_file_offset, page.file_offset + aligned - pc);
                        assert_eq!(page.invalid_targets, 0);
                        assert_eq!(page.cases[0].key, 2);
                        let mut seen = Vec::new();
                        visit_targets(&raw[pc..raw.len() - 1], pc, raw[pc], 2, |dest| {
                            seen.push(dest)
                        })
                        .unwrap();
                        assert_eq!(seen, [(raw.len() - 1) as i64, 0]);
                    }
                }
            }
        }
    }

    #[test]
    fn invalid_targets_and_an_undecoded_suffix_remain_visible_across_pages() {
        let mut raw = code(2, true, &[-1, 0, 1]);
        raw[4..8].copy_from_slice(&i32::MIN.to_be_bytes());
        raw[20..24].copy_from_slice(&1i32.to_be_bytes());
        *raw.last_mut().unwrap() = 0xff;
        let bytes = class_with_method(b"()V", &raw, &[0; 4]);
        let start = switch_cases(&bytes, 0, 2, 0, 1).unwrap();
        assert!(start.error.is_some());
        assert_eq!(start.default_is_instruction, Some(false));
        assert_eq!(start.cases[0].target_is_instruction, None);
        assert_eq!((start.invalid_targets, start.unverified_targets), (2, 2));
        let second = switch_cases(&bytes, 0, 2, 1, 1).unwrap();
        assert_eq!(second.cases[0].target_is_instruction, Some(false));
        assert_eq!((second.invalid_targets, second.unverified_targets), (2, 2));
    }
}
