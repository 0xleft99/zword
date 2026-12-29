//! Raw little-endian ARM32 with a user-specified instruction map. File
//! offsets, including all unclassified data, are covered exactly once.
//! A new descriptor version prevents readers unaware of the instruction
//! sets from silently treating a Thumb range as A32.

use super::{
    ArmMode, MAX_VIEW_ENTRIES, MAX_VIEW_SEGMENTS, RawArch, RawFirmwareView, ViewEntry, ViewSegment,
    publish_view,
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};

/// Inspect only the initial straight-line reset block, optionally after
/// one unconditional branch. In particular a matching word in a literal
/// pool after a return must not switch the decoder.
pub(super) fn reset_masks_interrupts(bytes: &[u8], code_end: u64) -> bool {
    let start = crate::firmware_base::reset_offset(bytes, RawArch::Arm32) as usize;
    let Some(block) = bytes.get(start..code_end as usize) else {
        return false;
    };
    for (index, word) in block.as_chunks::<4>().0.iter().take(32).enumerate() {
        if crate::arm32::a32_interrupt_mask(u32::from_le_bytes(*word)).is_some() {
            return true;
        }
        let insn = crate::arm32::decode_with_profile(
            ArmMode::Arm,
            word,
            (start + index * 4) as u64,
            crate::arm32::DecodeProfile::Raw,
        );
        if insn.flow() != Some(iced_x86::FlowControl::Next) {
            break;
        }
    }
    false
}

#[derive(Clone, Debug, Default)]
pub struct ArmLayout {
    pub base: Option<u64>,
    /// Half-open file offsets.
    pub ranges: Vec<(u64, u64, ArmMode)>,
    /// Virtual addresses with optional interworking bit or explicit mode.
    pub entries: Vec<(u64, Option<ArmMode>)>,
}

fn alignment(mode: ArmMode) -> u64 {
    match mode {
        ArmMode::Arm => 4,
        ArmMode::Thumb => 2,
    }
}

fn checked_entry(
    segments: &[ViewSegment],
    given: u64,
    hint: Option<ArmMode>,
) -> Result<(u64, ArmMode)> {
    let address = given & !1;
    let mode = segments
        .iter()
        .find(|s| address >= s.address && address - s.address < s.file_size)
        .and_then(|s| s.mode)
        .with_context(|| format!("entry 0x{given:x} is outside declared code"))?;
    ensure!(
        hint.is_none_or(|hint| hint == mode) && (given & 1 == 0 || mode == ArmMode::Thumb),
        "entry 0x{given:x} contradicts the declared ARM32 mode"
    );
    ensure!(
        address.is_multiple_of(alignment(mode)),
        "unaligned ARM32 entry 0x{given:x}"
    );
    Ok((address, mode))
}

fn segments(
    base: u64,
    size: u64,
    mut ranges: Vec<(u64, u64, ArmMode)>,
) -> Result<Vec<ViewSegment>> {
    ensure!(
        !ranges.is_empty() && ranges.len() <= MAX_VIEW_SEGMENTS,
        "expected 1..={MAX_VIEW_SEGMENTS} raw ARM32 code ranges"
    );
    ranges.sort_unstable();
    let segment = |start, end, mode: Option<ArmMode>| ViewSegment {
        mode,
        name: match mode {
            Some(ArmMode::Arm) => "arm",
            Some(ArmMode::Thumb) => "thumb",
            None => "data",
        }
        .to_owned(),
        address: base + start,
        file_offset: start,
        file_size: end - start,
        memory_size: end - start,
        executable: mode.is_some(),
        writable: false,
    };
    let mut next = 0;
    let mut result: Vec<ViewSegment> = Vec::new();
    for (start, end, mode) in ranges {
        ensure!(
            start < end && end <= size,
            "ARM32 code range [0x{start:x}, 0x{end:x}) is empty or outside the input"
        );
        ensure!(
            start >= next,
            "overlapping ARM32 code ranges at file offset 0x{start:x}"
        );
        ensure!(
            (base + start).is_multiple_of(alignment(mode))
                && (end - start).is_multiple_of(alignment(mode)),
            "unaligned {mode:?} code range [0x{start:x}, 0x{end:x}) at base 0x{base:x}"
        );
        if next < start {
            result.push(segment(next, start, None));
        }
        // Adjacent identical modes do not create a fake decode boundary.
        if let Some(prev) = result.last_mut().filter(|s| s.mode == Some(mode)) {
            prev.file_size += end - start;
            prev.memory_size = prev.file_size;
        } else {
            result.push(segment(start, end, Some(mode)));
        }
        next = end;
    }
    if next < size {
        result.push(segment(next, size, None));
    }
    ensure!(
        result.len() <= MAX_VIEW_SEGMENTS,
        "ARM32 map exceeds {MAX_VIEW_SEGMENTS} segments including data"
    );
    Ok(result)
}

pub(crate) fn declared_arm32(
    bytes: &[u8],
    layout: ArmLayout,
    selection: Option<(&Path, &str)>,
) -> Result<Value> {
    let size = bytes.len() as u64;
    ensure!(size > 0, "empty ARM32 input");
    ensure!(
        layout.entries.len() <= MAX_VIEW_ENTRIES,
        "too many raw ARM32 entries"
    );
    let arch = RawArch::Arm32;
    let header = crate::iboot::header_candidates(bytes, arch);
    let evidence = crate::firmware_base::infer(bytes, arch, &header, layout.base);
    let base = evidence
        .base
        .context("no ARM32 load base inferred, pass --base")?;
    ensure!(
        crate::firmware_base::loadable(arch, base, size),
        "ARM32 image exceeds the 32-bit address space"
    );
    let segments = segments(base, size, layout.ranges)?;
    let first = segments
        .iter()
        .find(|s| s.executable)
        .context("missing ARM32 code")?;
    // An explicit entry can skip a header, a vector table or an initial pool.
    // Merely changing the instruction set need not start another function.
    let mut starts = layout.entries.into_iter();
    let (address, hint) = starts.next().unwrap_or((first.address, first.mode));
    let (entry, mode) = checked_entry(&segments, address, hint)?;
    let mut additional = BTreeMap::new();
    for (given, hint) in starts {
        let (address, mode) = checked_entry(&segments, given, hint)?;
        if address != entry {
            additional.insert(address, mode);
        }
    }
    let entries: Vec<_> = additional
        .into_iter()
        .map(|(address, mode)| ViewEntry {
            address,
            name: "user_entry".to_owned(),
            mode: Some(mode),
            slot: None,
        })
        .collect();
    let code_end = segments
        .iter()
        .rev()
        .find(|s| s.executable)
        .map(|s| s.file_offset + s.file_size);
    let state = "declared_arm32";
    let report = json!({
        "status": "complete", "payload_kind": "raw_arm32", "architecture": "arm",
        "input_size": size, "payload_size": size, "origin": {"container": "raw", "transform": "none"},
        "base": evidence, "entry": entry, "entry_mode": mode, "entries": entries,
        "layout": {"state": state, "code_end": code_end, "segments": segments},
    });
    let Some((root, id)) = selection else {
        return Ok(report);
    };
    let view = RawFirmwareView {
        keil: None,
        version: 2,
        parent_binary_id: id.to_ascii_lowercase(),
        label: "Raw ARM32".to_owned(),
        architecture: "arm".to_owned(),
        entry: Some(entry),
        entry_mode: Some(mode),
        base: Some(base),
        base_state: evidence.state.to_owned(),
        base_confidence: evidence.confidence.to_owned(),
        layout_state: state.to_owned(),
        segments,
        entries,
        abi: None,
        platform: None,
    };
    Ok(publish_view(root, view, report)?.2)
}

/// Called after the common size, overflow and descriptor checks. Never
/// accept a persisted instruction map merely because its digest is valid.
pub(super) fn validate(view: &RawFirmwareView) -> Result<()> {
    ensure!(
        view.architecture == "arm"
            && view.layout_state == "declared_arm32"
            && view.platform.is_none()
            && view.abi.is_none(),
        "invalid ARM32 layout descriptor"
    );
    let base = view.base.context("missing ARM32 base")?;
    let mut offset = 0;
    let mut previous = None;
    for segment in &view.segments {
        ensure!(
            segment.file_size != 0
                && segment.memory_size == segment.file_size
                && base.checked_add(offset) == Some(segment.address)
                && segment.file_offset == offset
                && !segment.writable
                && segment.executable == segment.mode.is_some()
                && previous != Some(segment.mode),
            "invalid ARM32 segment at file offset 0x{offset:x}"
        );
        if let Some(mode) = segment.mode {
            ensure!(
                segment.address.is_multiple_of(alignment(mode))
                    && segment.file_size.is_multiple_of(alignment(mode)),
                "unaligned declared ARM32 code"
            );
        }
        offset = segment.file_offset + segment.file_size;
        previous = Some(segment.mode);
    }
    let entry = view.entry.context("missing ARM32 entry")?;
    let mode = view.entry_mode.context("missing ARM32 entry mode")?;
    ensure!(entry & 1 == 0, "noncanonical ARM32 entry");
    checked_entry(&view.segments, entry, Some(mode))?;
    let mut last = None;
    for extra in &view.entries {
        ensure!(
            extra.address != entry
                && extra.slot.is_none()
                && extra.name == "user_entry"
                && last.is_none_or(|prev| prev < extra.address),
            "invalid additional ARM32 entry"
        );
        checked_entry(&view.segments, extra.address, extra.mode)?;
        last = Some(extra.address);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raw_firmware::validate_view;

    #[test]
    fn a32_reset_stops_at_branches_and_the_code_end() {
        let reset = [0xea00_0000_u32, 0, 0xe3a0_0000, 0xf10c_00c0]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        assert!(reset_masks_interrupts(&reset, 16));
        assert!(!reset_masks_interrupts(&reset, 14));
        let pool = [0xe12f_ff1e_u32, 0xf10c_00c0]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        assert!(!reset_masks_interrupts(&pool, 8));
    }

    #[test]
    fn stored_arm32_ranges_cannot_disagree_with_bytes_or_entry_modes() {
        let view = RawFirmwareView {
            keil: None,
            version: 2,
            parent_binary_id: "a".repeat(64),
            label: "Raw ARM32".into(),
            architecture: "arm".into(),
            entry: Some(0x8000),
            entry_mode: Some(ArmMode::Arm),
            base: Some(0x8000),
            base_state: "user_supplied".into(),
            base_confidence: "user".into(),
            layout_state: "declared_arm32".into(),
            segments: segments(
                0x8000,
                28,
                vec![(0, 8, ArmMode::Arm), (12, 24, ArmMode::Thumb)],
            )
            .unwrap(),
            entries: vec![ViewEntry {
                address: 0x800e,
                mode: Some(ArmMode::Thumb),
                name: "user_entry".into(),
                slot: None,
            }],
            abi: None,
            platform: None,
        };
        validate_view(&view).unwrap();
        assert!(view.validate_length(27).is_err());
        assert!(view.validate_length(29).is_err());
        view.validate_length(28).unwrap();
        let changes: &[fn(&mut RawFirmwareView)] = &[
            |v| v.version = 1,
            |v| v.layout_state = "inferred_layout".into(),
            |v| v.platform = Some("gba".into()),
            |v| v.segments[0].file_size -= 1,
            |v| v.segments[1].mode = Some(ArmMode::Thumb),
            |v| v.segments[2].file_offset = 8,
            |v| v.segments[2].address += 4,
            |v| v.segments[2].writable = true,
            |v| v.entries[0].slot = Some(0),
            |v| v.entries[0].mode = Some(ArmMode::Arm),
            |v| v.entry = Some(0x800a),
            |v| v.entry = Some(0x8002),
            |v| v.entry_mode = Some(ArmMode::Thumb),
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut altered = view.clone();
            change(&mut altered);
            assert!(validate_view(&altered).is_err(), "accepted alteration {i}");
        }
    }
}
