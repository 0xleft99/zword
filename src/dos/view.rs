//! A separate firmware view is the opt-in for software x87 interrupts.
//! The parent is left untouched. A COM layout remains fixed and an MZ
//! layout is checked against the real loader on every reopen.

use super::*;
use std::fs::File;

pub(crate) const VERSION: u32 = 5;
pub(crate) const WARNING: &str = "Assumed DOS x87 emulator for INT 34h through INT 3Dh. Only recognized operand forms resume. The installed interrupt handlers and floating-point state are unknown.";

const LAYOUT: &str = "dos_x87";
const MZ_LABEL: &str = "DOS MZ with x87 emulation";
const COM_LABEL: &str = "DOS COM with x87 emulation";

pub(crate) fn enable_com(view: &mut RawFirmwareView) {
    view.version = VERSION;
    view.label = COM_LABEL.into();
    view.layout_state = LAYOUT.into();
}

pub(crate) fn validate(view: &RawFirmwareView) -> Result<()> {
    ensure!(
        view.version == VERSION
            && view.layout_state == LAYOUT
            && view.architecture == ARCHITECTURE
            && view.keil.is_none()
            && view.abi.is_none()
            && view.entries.is_empty()
            && view.entry_mode.is_none()
            && view.base_state == "declared"
            && view.base_confidence == "format",
        "invalid DOS x87 view"
    );
    if view.platform.as_deref() == Some(COM) {
        ensure!(view.label == COM_LABEL, "invalid DOS COM x87 view");
        return validate_com(view);
    }
    ensure!(
        view.platform.as_deref() == Some(MZ)
            && view.label == MZ_LABEL
            && view.base == Some(0)
            && (1..=MAX_WINDOWS).contains(&view.segments.len()),
        "invalid DOS MZ x87 view"
    );
    let entry = view.entry.context("missing DOS MZ entry")?;
    let mut prior = None;
    let mut has_entry = false;
    for s in &view.segments {
        ensure!(
            s.mode.is_none()
                && s.address <= u64::from(u32::MAX)
                && s.address & 0xffff == 0
                && prior.is_none_or(|p| p < s.address)
                && s.name == format!("seg_{:04x}", s.address >> 16)
                && s.writable
                && s.file_offset >= 32
                && s.file_size <= s.memory_size
                && (1..=WINDOW).contains(&s.memory_size),
            "invalid DOS MZ segment in x87 view"
        );
        prior = Some(s.address);
        has_entry |= s.executable && (s.address..s.address + s.file_size).contains(&entry);
    }
    ensure!(has_entry, "DOS MZ x87 entry is not in loaded code");
    Ok(())
}

fn segments(info: &ImageInfo) -> Vec<ViewSegment> {
    info.segments
        .iter()
        .map(|s| ViewSegment {
            name: s.name.clone().unwrap_or_default(),
            address: s.address,
            file_offset: s.file_offset,
            file_size: s.file_size,
            memory_size: s.memory_size,
            executable: s.executable,
            writable: s.writable,
            mode: None,
        })
        .collect()
}

pub(crate) fn verify_mz(view: &RawFirmwareView, info: &ImageInfo) -> Result<()> {
    ensure!(
        info.format == MZ
            && info.architecture == ARCHITECTURE
            && info.entry == view.entry
            && segments(info) == view.segments,
        "DOS MZ x87 mapping disagrees with parent"
    );
    Ok(())
}

pub(crate) fn mz(path: &Path, selection: Option<(&Path, &str)>) -> Result<Value> {
    let mut file = File::open(path)?;
    let length = file.metadata()?.len();
    let header =
        probe(&mut file, length)?.context("dos-mz-x87 requires a real-mode DOS MZ image")?;
    let loaded = load(&mut file, &header)?;
    let report = json!({"status":"complete","payload_kind":MZ,"input_size":length,"payload_size":header.load_bytes,
        "origin":{"container":"dos_mz","transform":"none"},"dos":header,"assumption":WARNING});
    let Some((root, parent_id)) = selection else {
        return Ok(report);
    };
    let view = RawFirmwareView {
        version: VERSION,
        parent_binary_id: parent_id.to_ascii_lowercase(),
        label: MZ_LABEL.into(),
        platform: Some(MZ.into()),
        architecture: ARCHITECTURE.into(),
        entry: Some(header.entry),
        base: Some(0),
        base_state: "declared".into(),
        base_confidence: "format".into(),
        layout_state: LAYOUT.into(),
        segments: segments(&loaded.info),
        keil: None,
        abi: None,
        entries: vec![],
        entry_mode: None,
    };
    Ok(crate::raw_firmware::publish_view(root, view, report)?.2)
}
