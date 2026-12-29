//! Indexed renderer. The visitor persists each complete row before requesting
//! the next one. Lookahead is exactly one instruction for invoke/move-result.
use super::*;
use crate::dex::{DexPayload, ReadResult};
use crate::dex_pseudocode_store::Profile;
use anyhow::{Result, ensure};

pub(crate) struct Summary {
    pub status: &'static str,
    pub diagnostics: Vec<String>,
}

fn checked<T>(value: ReadResult<T>) -> Result<T> {
    value.map_err(|(_, issue)| anyhow::anyhow!("DEX read at {:?}: {}", issue.offset, issue.message))
}

pub(crate) fn render_indexed(
    source: DexBytes<'_>,
    index: &Index<'_>,
    item: &DexCodeItem,
    method: &DexDefinedMethod,
    refs: &DalvikReferences<'_>,
    profile: Profile,
    records: &mut Emit<'_>,
) -> Result<Summary> {
    let paged = profile >= Profile::V8;
    let code = index.code.bytes;
    let context = RenderContext {
        code,
        rows: &[],
        index: Some(index),
        item,
        method,
        fully_decoded: index.complete,
        references: Some(refs),
        array_payloads: true,
    };
    let mut flow = checked(index.validate())?;
    let mut exceptions = dalvik_exceptions::indexed(source, item, index, refs, paged);
    if paged {
        exceptions.emit_pages(source, index, item, refs, |page| {
            records(Record::Handler(page))
        })?;
    }
    let mut emit = |line: &DalvikPseudocodeLine| records(Record::Line(line));
    checked(index.walk(
        exceptions.handler_units.iter().copied(),
        Mark::Handler,
        &mut flow,
    ))?;
    let mut failed = flow.failed || exceptions.failed;
    let mut partial = flow.partial || exceptions.partial || !index.complete;
    let mut diagnostics = flow.diagnostics;
    diagnostics.append(&mut exceptions.diagnostics);
    diagnostics.truncate(MAX_DIAGNOSTICS);
    let mut note = |message| {
        if diagnostics.len() < MAX_DIAGNOSTICS {
            diagnostics.push(message)
        }
    };
    check_frame(
        code.len(),
        item,
        method,
        true,
        &mut failed,
        &mut partial,
        &mut note,
    );

    let mut calls = dalvik_calls::CallCursor::new(code, item, refs, true, profile >= Profile::V10);
    let mut current = (index.end != 0)
        .then(|| checked(index.decode(0)))
        .transpose()?;
    while let Some(row) = current.take() {
        let unit = row.unit_offset;
        let end = unit + row.code_units;
        current = (end < index.end)
            .then(|| checked(index.decode(end)))
            .transpose()?;
        let transfer = index.transfer(&row);
        let call = calls.text(&row, Some(&transfer), current.as_ref(), |unit| {
            index.has(unit, Mark::Target)
        });
        if let Some(payload) = &row.payload
            && split(payload, row.code_units)
        {
            if !payload_lines(code, &row, payload, &mut emit)? {
                partial = true;
                break;
            }
            continue;
        }

        let raw = checked(code.window(unit * 2..end * 2))?;
        ensure!(
            raw.get(..2) == Some(&row.opcode_unit.to_le_bytes()),
            "Dalvik instruction changed during rendering"
        );
        let decoded = context.lower(
            &raw,
            &row,
            &transfer,
            call,
            Some((exceptions.handler_units.contains(&unit), exceptions.partial)),
        );
        let text = result_text(decoded, &row, &mut failed, &mut partial, &mut note);
        if !emit(&DalvikPseudocodeLine {
            unit_offset: unit,
            file_offset: row.file_offset,
            code_units: row.code_units,
            opcode_unit: row.opcode_unit,
            mnemonic: row.mnemonic.into_owned(),
            bytes_hex: hex(&raw),
            text,
            reachable: index.has(unit, Mark::Normal),
            exception_region: exceptions.take_region(unit),
            handler_reachable: index.has(unit, Mark::Handler),
        })? {
            partial = true;
            break;
        }
    }
    Ok(Summary {
        status: if failed {
            "failed"
        } else if partial {
            "partial"
        } else {
            "complete"
        },
        diagnostics,
    })
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        text.push(DIGITS[usize::from(byte >> 4)] as char);
        text.push(DIGITS[usize::from(byte & 15)] as char);
    }
    text
}

fn split(payload: &DexPayload, units: usize) -> bool {
    match payload {
        DexPayload::ArrayData { element_width, .. } => {
            units * 2 > 8 + array_data_budget(usize::from(*element_width))
        }
        _ => units * 2 > MAX_ROW_BYTES,
    }
}

/// Large payload rows form a nonoverlapping partition of the original byte
/// interval. Relative tables remain correct even when shared by two switches.
fn payload_lines(
    code: DexBytes<'_>,
    row: &DexInstruction,
    payload: &DexPayload,
    emit: &mut dyn FnMut(&DalvikPseudocodeLine) -> Result<bool>,
) -> Result<bool> {
    let label = row.unit_offset;
    let start = label * 2;
    let end = start + row.code_units * 2;
    let (header, text) = match *payload {
        DexPayload::ArrayData {
            element_width,
            size,
        } => (
            8,
            format!("L{label}: array_data(width={element_width}, count={size});"),
        ),
        DexPayload::PackedSwitch { first_key, size } => (
            8,
            format!("L{label}: packed_switch_table(first_key={first_key}, count={size});"),
        ),
        DexPayload::SparseSwitch { size } => {
            (4, format!("L{label}: sparse_switch_table(count={size});"))
        }
    };
    let mut part = |at: usize, raw: &[u8], text: String| -> Result<bool> {
        ensure!(
            raw.len() >= 2 && raw.len().is_multiple_of(2) && at >= start && at + raw.len() <= end,
            "invalid Dalvik payload segment"
        );
        emit(&DalvikPseudocodeLine {
            unit_offset: at / 2,
            file_offset: row.file_offset + (at - start),
            code_units: raw.len() / 2,
            opcode_unit: u16::from_le_bytes([raw[0], raw[1]]),
            mnemonic: if at == start {
                row.mnemonic.to_string()
            } else {
                format!("{}-data", row.mnemonic)
            },
            bytes_hex: hex(raw),
            text,
            reachable: false,
            exception_region: None,
            handler_reachable: false,
        })
    };
    if !part(start, &checked(code.window(start..start + header))?, text)? {
        return Ok(false);
    }
    let data = start + header;
    match *payload {
        DexPayload::ArrayData {
            element_width,
            size,
        } => {
            let width = usize::from(element_width);
            ensure!(matches!(width, 1 | 2 | 4 | 8), "invalid Dalvik array width");
            let bytes = width * size as usize;
            ensure!(
                end - data == bytes.next_multiple_of(2),
                "invalid Dalvik array extent"
            );
            for at in (data..end).step_by(1024) {
                let raw = checked(code.window(at..at.saturating_add(1024).min(end)))?;
                let mut text = format!("L{label}[{}..] = raw_bits[", (at - data) / width);
                // Raw evidence includes the final alignment byte. It never
                // contributes an extra element to the semantic array.
                for (i, value) in raw[..raw.len().min(bytes - (at - data))]
                    .chunks_exact(width)
                    .enumerate()
                {
                    if i != 0 {
                        text.push_str(", ");
                    }
                    text.push_str("0x");
                    for byte in value.iter().rev() {
                        let _ = write!(text, "{byte:02x}");
                    }
                }
                text.push_str("];");
                if !part(at, &raw, text)? {
                    return Ok(false);
                }
            }
        }
        DexPayload::PackedSwitch { .. } | DexPayload::SparseSwitch { .. } => {
            let (count, first) = match *payload {
                DexPayload::PackedSwitch { size, first_key } => {
                    (usize::from(size), Some(first_key))
                }
                DexPayload::SparseSwitch { size } => (usize::from(size), None),
                _ => unreachable!(),
            };
            let targets = if first.is_some() {
                data
            } else {
                data + 4 * count
            };
            ensure!(targets + 4 * count == end, "invalid Dalvik switch extent");
            if first.is_none() {
                for i in (0..count).step_by(64) {
                    let at = data + i * 4;
                    let raw = checked(code.window(at..data + 4 * (i + 64).min(count)))?;
                    let mut text = format!("L{label}.keys[{i}..] = [");
                    for (k, value) in raw.as_chunks::<4>().0.iter().enumerate() {
                        if k != 0 {
                            text.push_str(", ");
                        }
                        let _ = write!(text, "{}", i32::from_le_bytes(*value));
                    }
                    text.push_str("];");
                    if !part(at, &raw, text)? {
                        return Ok(false);
                    }
                }
            }
            for i in (0..count).step_by(64) {
                let at = targets + i * 4;
                let raw = checked(code.window(at..targets + 4 * (i + 64).min(count)))?;
                let mut text = format!("L{label}.cases[{i}..] {{");
                for (k, value) in raw.as_chunks::<4>().0.iter().enumerate() {
                    let key = match first {
                        Some(first) => i64::from(first) + (i + k) as i64,
                        None => i64::from(checked(code.u32(data + 4 * (i + k)))? as i32),
                    };
                    let delta = i32::from_le_bytes(*value);
                    let _ = write!(text, " case {key}: goto base{delta:+};");
                }
                text.push_str(" }");
                if !part(at, &raw, text)? {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}
