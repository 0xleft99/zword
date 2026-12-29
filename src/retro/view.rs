//! A view denotes one 16-bit code address space. For banked ROMs the
//! caller can map common bytes and one bank from different file offsets.
//! No bytes of another bank become fallthrough or direct call targets.

use super::{Cpu, mcs51};
use crate::raw_firmware::{self, RawFirmwareView, ViewEntry, ViewSegment};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

const END: u64 = 0x10000;
const MOS_VECTORS: u64 = 0xfffa;
const MAX_ENTRIES: usize = 256;
const MAX_MAPS: usize = 60;
const FLAT: &str = "flat_8bit";
const MAPPED: &str = "mapped_8051";
const VECTORS: &str = "vectors_8bit";
const BANK_VECTORS: &str = "vectors_8051_mapped";

fn segment(name: &str, file_offset: u64, address: u64, size: u64, executable: bool) -> ViewSegment {
    ViewSegment {
        name: name.into(),
        address,
        file_offset,
        file_size: size,
        memory_size: size,
        writable: false,
        executable,
        mode: None,
    }
}

fn data_spaces() -> [ViewSegment; 3] {
    [
        ("XDATA", mcs51::XDATA, END),
        ("IDATA", mcs51::IDATA, 256),
        ("SFR", mcs51::SFR + 128, 128),
    ]
    .map(|(name, address, size)| ViewSegment {
        writable: true,
        memory_size: size,
        ..segment(name, 0, address, 0, false)
    })
}

fn contains(segments: &[ViewSegment], address: u64) -> bool {
    segments
        .iter()
        .any(|s| s.executable && address >= s.address && address - s.address < s.file_size)
}

fn vectors(file: &mut File, cpu: Cpu, segments: &[ViewSegment]) -> Result<Vec<ViewEntry>> {
    let mut entries = Vec::new();
    if cpu == Cpu::I8051 {
        ensure!(
            contains(segments, 0),
            "the MCS-51 reset vector must be mapped at zero"
        );
        for (address, name) in [
            (0, "reset"),
            (3, "int0"),
            (11, "timer0"),
            (19, "int1"),
            (27, "timer1"),
            (35, "serial"),
        ] {
            if contains(segments, address) {
                entries.push(ViewEntry {
                    address,
                    name: name.into(),
                    mode: None,
                    slot: None,
                });
            }
        }
    } else {
        let table = segments.last().context("missing 6502 vector table")?;
        let mut bytes = [0; 6];
        file.seek(SeekFrom::Start(table.file_offset))?;
        file.read_exact(&mut bytes)?;
        for (offset, name) in [(2, "reset"), (0, "nmi"), (4, "irq_brk")] {
            let address = u64::from(u16::from_le_bytes([bytes[offset], bytes[offset + 1]]));
            ensure!(
                offset != 2 || contains(segments, address),
                "the 6502 reset vector points outside code"
            );
            if contains(segments, address) {
                entries.push(ViewEntry {
                    address,
                    name: name.into(),
                    mode: None,
                    slot: Some(table.file_offset + offset as u64),
                });
            }
        }
    }
    Ok(entries)
}

#[derive(Clone)]
pub struct Layout {
    pub cpu: Cpu,
    pub base: Option<u64>,
    pub entries: Vec<u64>,
    pub vectors: bool,
    /// (file offset, CODE address, size)
    pub maps: Vec<(u64, u64, u64)>,
}

impl Layout {
    pub(super) fn build(
        mut self,
        file: &mut File,
        length: u64,
        parent: String,
    ) -> Result<RawFirmwareView> {
        let cpu = self.cpu;
        let mapped = !self.maps.is_empty();
        ensure!(
            (1..=raw_firmware::MAX_FIRMWARE_BYTES).contains(&length),
            "invalid {} image size",
            cpu.name()
        );
        ensure!(self.entries.len() <= MAX_ENTRIES, "too many 8-bit entries");
        let mut segments = Vec::new();
        if mapped {
            ensure!(
                cpu == Cpu::I8051 && self.base.is_none() && self.maps.len() <= MAX_MAPS,
                "use up to {MAX_MAPS} --map OFFSET:CODE:SIZE ranges with --arch 8051 and no --base"
            );
            self.maps.sort_by_key(|&(_, address, _)| address);
            let mut next = 0;
            for (offset, address, size) in self.maps {
                ensure!(
                    size > 0
                        && address >= next
                        && address.checked_add(size).is_some_and(|end| end <= END)
                        && offset.checked_add(size).is_some_and(|end| end <= length),
                    "8051 CODE ranges overlap or exceed the file or 16-bit address space"
                );
                segments.push(segment("CODE", offset, address, size, true));
                next = address + size;
            }
        } else {
            let base = self.base.unwrap_or(0);
            ensure!(
                base.checked_add(length).is_some_and(|end| end <= END),
                "raw {} image exceeds the 16-bit address space",
                cpu.name()
            );
            if self.vectors && cpu != Cpu::I8051 {
                ensure!(
                    base < MOS_VECTORS && base + length == END,
                    "6502 vectors need code and the bytes at 0xfffa..0xffff"
                );
                segments.push(segment("CODE", 0, base, length - 6, true));
                segments.push(segment("vectors", length - 6, MOS_VECTORS, 6, false));
            } else {
                segments.push(segment("CODE", 0, base, length, true));
            }
        }
        let base = segments[0].address;
        let mut entries = if self.vectors {
            vectors(file, cpu, &segments)?
        } else {
            Vec::new()
        };
        let primary = self
            .entries
            .first()
            .copied()
            .or_else(|| entries.first().map(|e| e.address))
            .unwrap_or(base);
        for address in self.entries {
            ensure!(
                contains(&segments, address),
                "entry 0x{address:x} is outside the code mapping"
            );
            if address != primary && !entries.iter().any(|e| e.address == address) {
                entries.push(ViewEntry {
                    address,
                    name: "user_entry".into(),
                    mode: None,
                    slot: None,
                });
            }
        }
        if cpu == Cpu::I8051 {
            segments.extend(data_spaces());
        }
        let layout_state = match (mapped, self.vectors) {
            (false, false) => FLAT,
            (true, false) => MAPPED,
            (false, true) => VECTORS,
            (true, true) => BANK_VECTORS,
        };
        ensure!(
            entries.len() <= MAX_ENTRIES,
            "too many 8-bit entries including vectors"
        );
        let supplied = mapped || self.base.is_some();
        Ok(RawFirmwareView {
            keil: None,
            version: 4,
            parent_binary_id: parent,
            label: format!("raw {}", cpu.name()),
            architecture: cpu.name().into(),
            entry: Some(primary),
            entry_mode: None,
            base: Some(base),
            base_state: if supplied { "user_supplied" } else { "default" }.into(),
            base_confidence: if supplied { "user" } else { "assumed" }.into(),
            layout_state: layout_state.into(),
            segments,
            entries,
            abi: None,
            platform: None,
        })
    }
}

pub(crate) fn open(
    input: &Path,
    layout: Layout,
    selection: Option<(&Path, &str)>,
) -> Result<Value> {
    let mut file = File::open(input)?;
    let length = file.metadata()?.len();
    let parent = selection.map_or(String::new(), |(_, id)| id.to_ascii_lowercase());
    let view = layout.build(&mut file, length, parent)?;
    let mut report = json!({"status":"complete","payload_kind":"raw_firmware","input_size":length,
        "origin":{"container":"raw","transform":"none"},"architecture":view.architecture,
        "base":view.base,"entry":view.entry,"entries":view.entries,"layout_state":view.layout_state,
        "segments":view.segments,"warnings":warnings(&view)});
    if let Some((root, _)) = selection {
        report = raw_firmware::publish_view(root, view, report)?.2;
        report["next_steps"] = json!([
            "Use this binary_id with find/decompile/xrefs/callers/sweep.",
            "Use --entry for other code starts. Distinct mappings have separate binary IDs."
        ]);
    }
    Ok(report)
}

pub(crate) fn validate(view: &RawFirmwareView) -> Result<()> {
    let cpu = Cpu::parse(&view.architecture).context("unknown 8-bit architecture")?;
    let mapped = matches!(view.layout_state.as_str(), MAPPED | BANK_VECTORS);
    let vectors = matches!(view.layout_state.as_str(), VECTORS | BANK_VECTORS);
    ensure!(
        matches!(
            view.layout_state.as_str(),
            FLAT | MAPPED | VECTORS | BANK_VECTORS
        ) && view.platform.is_none()
            && view.entry_mode.is_none()
            && view.abi.is_none()
            && (!mapped || cpu == Cpu::I8051)
            && view.entries.len() <= MAX_ENTRIES
            && view.segments.len() <= MAX_MAPS + 3,
        "invalid 8-bit layout"
    );
    let mut code = view.segments.as_slice();
    if cpu == Cpu::I8051 {
        code = code
            .strip_suffix(&data_spaces())
            .context("invalid MCS-51 data spaces")?;
    } else if vectors {
        let base = view.base.context("missing base")?;
        ensure!(
            base < MOS_VECTORS
                && code.last()
                    == Some(&segment(
                        "vectors",
                        MOS_VECTORS - base,
                        MOS_VECTORS,
                        6,
                        false
                    )),
            "invalid 6502 vectors"
        );
        code = &code[..code.len() - 1];
    }
    ensure!(
        !code.is_empty()
            && view.base == Some(code[0].address)
            && (mapped || (code.len() == 1 && code[0].file_offset == 0)),
        "invalid 8-bit CODE layout"
    );
    let mut next = 0;
    for s in code {
        ensure!(
            s.file_size > 0
                && s.address >= next
                && s.address
                    .checked_add(s.file_size)
                    .is_some_and(|end| end <= END)
                && s.file_offset
                    .checked_add(s.file_size)
                    .is_some_and(|end| end <= raw_firmware::MAX_FIRMWARE_BYTES)
                && *s == segment("CODE", s.file_offset, s.address, s.file_size, true),
            "invalid 8-bit CODE segment"
        );
        next = s.address + s.file_size;
    }
    ensure!(
        cpu == Cpu::I8051 || !vectors || next == MOS_VECTORS,
        "code overlaps or misses the vector table"
    );
    if let Some(bank) = view.keil.as_ref() {
        ensure!(
            mapped
                && code.len() == 2
                && code[0].address == 0
                && u64::from(bank.helper) < code[0].file_size
                && code[0].file_size == code[1].address
                && bank.number < 64
                && (code[0].file_offset + code[0].file_size <= code[1].file_offset
                    || code[1].file_offset + code[1].file_size <= code[0].file_offset),
            "invalid Keil common or bank region"
        );
    }
    ensure!(
        view.entry.is_some_and(|address| contains(code, address))
            && view.entries.iter().all(|e| contains(code, e.address)
                && e.mode.is_none()
                && (e.name == "user_entry" && e.slot.is_none()
                    || vectors && e.name.len() <= 16
                    || view.keil.is_some() && e.name == "keil_target" && e.slot.is_some())),
        "invalid 8-bit function entry"
    );
    Ok(())
}

pub(crate) fn validate_length(view: &RawFirmwareView, length: u64) -> Result<()> {
    ensure!(
        length <= raw_firmware::MAX_FIRMWARE_BYTES
            && (matches!(view.layout_state.as_str(), MAPPED | BANK_VECTORS)
                || view
                    .segments
                    .iter()
                    .try_fold(0_u64, |size, s| size.checked_add(s.file_size))
                    == Some(length)),
        "8-bit layout does not cover its parent"
    );
    Ok(())
}

pub(crate) fn check_parent(view: &RawFirmwareView, file: &mut File, length: u64) -> Result<()> {
    // Rebuild vector targets from the actual bytes. A saved descriptor
    // cannot invent a reset handler, bypass the map limits or add entries
    // under an unverified label.
    let mapped = matches!(view.layout_state.as_str(), MAPPED | BANK_VECTORS);
    let layout = Layout {
        cpu: Cpu::parse(&view.architecture).context("unknown 8-bit architecture")?,
        base: if mapped || view.base_state == "default" {
            None
        } else {
            view.base
        },
        entries: view
            .entry
            .into_iter()
            .chain(
                view.entries
                    .iter()
                    .filter(|e| e.name == "user_entry")
                    .map(|e| e.address),
            )
            .collect(),
        vectors: matches!(view.layout_state.as_str(), VECTORS | BANK_VECTORS),
        maps: view
            .segments
            .iter()
            .filter(|s| mapped && s.executable)
            .map(|s| (s.file_offset, s.address, s.file_size))
            .collect(),
    };
    let mut expected = layout.build(file, length, view.parent_binary_id.clone())?;
    if let Some(bank) = &view.keil {
        super::banks::check_parent(file, view, bank, &mut expected)?;
    }
    ensure!(
        expected == *view,
        "8-bit layout or vectors do not match the parent"
    );
    Ok(())
}

pub(crate) fn warnings(view: &RawFirmwareView) -> Vec<String> {
    let mut items = vec![format!(
        "raw {}: function starts use entries, selected vectors and direct calls. No calling convention is assumed.",
        view.architecture
    )];
    if view.base_state == "default" {
        items.push("the code base defaults to zero".into());
    }
    if view.architecture == "8051" {
        items.push("8051 address bases: CODE 0, XDATA 0x10000, IDATA 0x20000, SFR 0x30000. Device-specific registers and peripherals are unknown.".into());
        if let Some(bank) = &view.keil {
            items.push(format!("Keil C51 bank {}, declared ?B_BANK{} at 0x{:04x}. Only this bank is visible. Cross-bank calls are listed separately by firmware select.",bank.number,bank.number,bank.helper));
        } else if matches!(view.layout_state.as_str(), MAPPED | BANK_VECTORS) {
            items.push(
                "this view represents one selected CODE mapping. Bank switches are not inferred."
                    .into(),
            );
        }
    }
    items
}
