//! DOS real-mode images. Addresses are load-relative CS:IP pairs, not
//! linear physical addresses. A pair is encoded as (CS << 16) | IP. This
//! keeps near branches in the right segment, even with overlapping windows.
//! File layout follows the MS-DOS Encyclopedia, section II, EXE file header.
//! No image bytes are patched and no DOS program is run.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use iced_x86::{Code, Instruction, Mnemonic, OpKind, Register};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    image::{ImageInfo, Segment},
    ne::{ARCHITECTURE, NeRelocation},
    raw_firmware::{RawFirmwareView, ViewSegment},
};

mod frame;
mod machine;
pub(crate) mod switches;
pub(crate) mod view;
mod x87;
pub use frame::Abi;
pub(crate) use frame::Frame;
pub use machine::MachineOp;
pub use x87::X87;
pub(crate) use x87::{Emulated, interrupt_hint};

pub const MZ: &str = "dos_mz";
pub const COM: &str = "dos_com";
const WINDOW: u64 = 0x1_0000;
const LIMIT: u64 = 0x10_0000;
const MAX_WINDOWS: usize = 128;
const MAX_POINTERS: usize = 262_144;

pub fn is_real_mode(format: &str) -> bool {
    matches!(format, MZ | COM)
}

/// An address expression at runtime uses the current value of the segment
/// register in paragraphs. Image addresses use a separate load-relative
/// pair encoding for lookup. Lower-case NE selectors stay opaque.
pub(crate) fn segment_register(address: &crate::ir::EffectiveAddress) -> Option<&str> {
    if address.address_bits != 16 || address.linear_bits != Some(32) {
        return None;
    }
    address
        .segment
        .as_deref()
        .filter(|s| matches!(*s, "CS" | "DS" | "ES" | "SS"))
}

pub(crate) fn segmented(format: &str) -> bool {
    format == crate::ne::FORMAT || is_real_mode(format)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arithmetic {
    Mul,
    Imul,
    Div,
    Idiv,
}

impl Arithmetic {
    pub(crate) fn divide(self) -> bool {
        matches!(self, Self::Div | Self::Idiv)
    }
    pub(crate) fn signed(self) -> bool {
        matches!(self, Self::Imul | Self::Idiv)
    }
}

/// The defining instruction, not a backwards search for a byte matching
/// MOV AH. The instruction stream and the lift keep identical block-local
/// state. An unsupported writer or a control transfer forgets the value.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Services {
    ah: Option<(u8, u64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interrupt {
    pub vector: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ah: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ah_source: Option<u64>,
}

impl Services {
    pub(crate) fn observe(
        &mut self,
        image: &crate::image::Image,
        insn: &Instruction,
        at: u64,
    ) -> Option<Interrupt> {
        if image.dos_segment_word(at, insn.len()).is_some() {
            self.ah = None;
            return None;
        }
        self.step(insn, at)
    }

    pub(crate) fn step(&mut self, insn: &Instruction, at: u64) -> Option<Interrupt> {
        if let Some(op) = X87::decode(insn) {
            if op.status_ax() {
                self.ah = None;
            }
            return None;
        }
        if insn.code() == Code::Int_imm8 && insn.len() == 2 {
            let vector = insn.immediate8();
            let ah = self.ah.take().filter(|_| vector == 0x21);
            return Some(Interrupt {
                vector,
                ah: ah.map(|v| v.0),
                ah_source: ah.map(|v| v.1),
            });
        }
        self.ah = match (
            insn.mnemonic(),
            insn.op0_kind(),
            insn.op0_register(),
            insn.op1_kind(),
        ) {
            (Mnemonic::Mov, OpKind::Register, Register::AH, OpKind::Immediate8) => {
                Some((insn.immediate8(), at))
            }
            (Mnemonic::Mov, OpKind::Register, Register::AX, OpKind::Immediate16) => {
                Some(((insn.immediate16() >> 8) as u8, at))
            }
            (
                Mnemonic::Xor | Mnemonic::Sub,
                OpKind::Register,
                reg @ (Register::AH | Register::AX),
                OpKind::Register,
            ) if insn.op1_register() == reg => Some((0, at)),
            (Mnemonic::Nop | Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push, ..) => self.ah,
            (Mnemonic::Mov | Mnemonic::Lea, OpKind::Register, reg, _)
                if reg == Register::AL || reg.full_register() != Register::RAX =>
            {
                self.ah
            }
            _ => None,
        };
        None
    }
}

impl Interrupt {
    pub(crate) fn terminates(self) -> bool {
        self.vector == 0x20 || self.vector == 0x21 && matches!(self.ah, Some(0 | 0x31 | 0x4c))
    }

    /// Only allow documented returning services to extend discovery.
    /// In particular 34h..3Dh may introduce x87 operand bytes and 3Fh
    /// may transfer to an overlay. None of those imply a fallthrough.
    pub(crate) fn resumes(self) -> bool {
        self.vector == 0x21 && self.service().is_some() && !self.terminates()
    }

    fn service(self) -> Option<(&'static str, &'static [&'static str])> {
        if self.vector != 0x21 {
            return None;
        }
        Some(match self.ah? {
            0 => ("terminate", &["AX"]),
            1 => ("read_char_echo", &["AX"]),
            2 => ("write_char", &["AX", "DX"]),
            6 => ("direct_console_io", &["AX", "DX"]),
            7 => ("read_char_raw", &["AX"]),
            8 => ("read_char", &["AX"]),
            9 => ("display_string", &["AX", "DS", "DX"]),
            0x0a => ("buffered_input", &["AX", "DS", "DX"]),
            0x0b => ("input_status", &["AX"]),
            0x0e => ("set_drive", &["AX", "DX"]),
            0x19 => ("current_drive", &["AX"]),
            0x1a => ("set_transfer_area", &["AX", "DS", "DX"]),
            0x2a => ("get_date", &["AX"]),
            0x2c => ("get_time", &["AX"]),
            0x2f => ("get_transfer_area", &["AX"]),
            0x30 => ("get_version", &["AX"]),
            0x31 => ("stay_resident", &["AX", "DX"]),
            0x35 => ("get_vector", &["AX"]),
            0x36 => ("disk_space", &["AX", "DX"]),
            0x39 => ("make_directory", &["AX", "DS", "DX"]),
            0x3a => ("remove_directory", &["AX", "DS", "DX"]),
            0x3b => ("change_directory", &["AX", "DS", "DX"]),
            0x3c => ("create", &["AX", "CX", "DS", "DX"]),
            0x3d => ("open", &["AX", "DS", "DX"]),
            0x3e => ("close", &["AX", "BX"]),
            0x3f => ("read", &["AX", "BX", "CX", "DS", "DX"]),
            0x40 => ("write", &["AX", "BX", "CX", "DS", "DX"]),
            0x41 => ("delete", &["AX", "DS", "DX"]),
            0x42 => ("seek", &["AX", "BX", "CX", "DX"]),
            0x43 => ("file_attributes", &["AX", "CX", "DS", "DX"]),
            0x45 => ("duplicate_handle", &["AX", "BX"]),
            0x46 => ("force_duplicate_handle", &["AX", "BX", "CX"]),
            0x47 => ("get_directory", &["AX", "DX", "DS", "SI"]),
            0x48 => ("allocate", &["AX", "BX"]),
            0x49 => ("free", &["AX", "ES"]),
            0x4a => ("resize", &["AX", "ES", "BX"]),
            0x4b => ("exec", &["AX", "DS", "DX", "ES", "BX"]),
            0x4c => ("exit", &["AX"]),
            0x4d => ("exit_status", &["AX"]),
            0x4e => ("find_first", &["AX", "CX", "DS", "DX"]),
            0x4f => ("find_next", &["AX"]),
            0x56 => ("rename", &["AX", "DS", "DX", "ES", "DI"]),
            0x57 => ("file_time", &["AX", "BX", "CX", "DX"]),
            0x5a => ("create_temporary", &["AX", "CX", "DS", "DX"]),
            0x5b => ("create_new", &["AX", "CX", "DS", "DX"]),
            _ => return None,
        })
    }

    pub(crate) fn name(self) -> String {
        match (self.vector, self.ah, self.service()) {
            (0x20, _, _) => "DOS_20h_terminate".into(),
            (0x21, Some(ah), Some((name, _))) => format!("DOS_21h_{ah:02X}h_{name}"),
            (0x21, Some(ah), None) => format!("DOS_21h_{ah:02X}h_unknown"),
            (v, _, _) => format!("DOS_int_{v:02X}h_unknown"),
        }
    }

    pub(crate) fn inputs(self) -> &'static [&'static str] {
        if self.vector == 0x20 {
            return &[];
        }
        self.service().map_or(CLOBBERS, |(_, regs)| regs)
    }
}

/// The register and memory state after an interrupt is conservative.
pub(crate) const CLOBBERS: &[&str] = &["AX", "BX", "CX", "DX", "SI", "DI", "BP", "DS", "ES"];

/// These partial effects account for the unknown register, flags, device
/// and memory results. Lower only the complete, single effect.
pub(crate) fn modeled_system(instruction: &crate::ir::InstructionIr) -> bool {
    use crate::ir::{Effect, LiftStatus, X86SystemOp};
    instruction.status == LiftStatus::Partial
        && matches!(
            &instruction.effects[..],
            [Effect::X86System {
                op: X86SystemOp::DosInterrupt(_) | X86SystemOp::DosMachine(_)
            }]
        )
}

pub(crate) fn address(segment: u16, offset: u16) -> u64 {
    u64::from(segment) << 16 | u64::from(offset)
}

fn linear(segment: u16, offset: u16) -> u64 {
    u64::from(segment) * 16 + u64::from(offset)
}

fn word(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

#[derive(Clone, Debug, Serialize)]
pub struct MzHeader {
    pub header_bytes: u64,
    pub declared_bytes: u64,
    pub load_bytes: u64,
    pub overlay_bytes: u64,
    pub overlay_number: u16,
    pub min_extra_bytes: u64,
    pub max_extra_paragraphs: u16,
    pub cs: u16,
    pub ip: u16,
    pub ss: u16,
    pub sp: u16,
    pub relocation_offset: u16,
    pub relocation_count: u16,
    pub entry: u64,
    pub initial_ds_es: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

/// A valid DOS stub of a newer executable is never admitted as a raw
/// program. In a small DOS header 0x3c can fall inside the program itself.
pub(crate) fn probe(
    file: &mut (impl Read + Seek),
    length: u64,
) -> std::io::Result<Option<MzHeader>> {
    let old = file.stream_position()?;
    let answer = read_header(file, length);
    file.seek(SeekFrom::Start(old))?;
    answer
}

fn read_header(file: &mut (impl Read + Seek), length: u64) -> std::io::Result<Option<MzHeader>> {
    if length < 32 {
        return Ok(None);
    }
    let mut bytes = [0u8; 64];
    let n = length.min(64) as usize;
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut bytes[..n])?;
    if !bytes.starts_with(b"MZ") {
        return Ok(None);
    }
    let get = |at| word(&bytes, at);
    let header_bytes = u64::from(get(8)) * 16;
    let pages = u64::from(get(4));
    let last = u64::from(get(2));
    if header_bytes < 32 || pages == 0 || last >= 512 {
        return Ok(None);
    }
    if n == 64 {
        let offset = u64::from(u32::from_le_bytes(bytes[60..64].try_into().unwrap()));
        if offset >= 28 && offset + 2 <= length {
            let mut magic = [0u8; 2];
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut magic)?;
            if matches!(&magic, b"PE" | b"NE" | b"LE" | b"LX" | b"W3" | b"W4") {
                return Ok(None);
            }
        }
    }
    let declared_bytes = (pages - 1) * 512 + if last == 0 { 512 } else { last };
    let Some(load_bytes) = declared_bytes.checked_sub(header_bytes).filter(|n| *n > 0) else {
        return Ok(None);
    };
    let cs = get(22);
    let ip = get(20);
    let relocation_count = get(6);
    let relocation_offset = get(24);
    let overlay_number = get(26);
    let min_extra_bytes = u64::from(get(10)) * 16;
    let overlay_bytes = length.saturating_sub(declared_bytes);
    let reason = if declared_bytes > length {
        Some("truncated DOS MZ load image")
    } else if overlay_number != 0 || overlay_bytes != 0 {
        Some(
            "DOS MZ overlay, appended data or extender payload: the primary image alone is not analyzed",
        )
    } else if load_bytes.next_multiple_of(16) + min_extra_bytes > LIMIT {
        Some("DOS MZ minimum allocation exceeds the real-mode address space")
    } else if linear(cs, ip) >= load_bytes {
        Some("DOS MZ entry is outside the file-backed load image")
    } else if relocation_count > 0
        && (relocation_offset < 28
            || u64::from(relocation_offset) + 4 * u64::from(relocation_count) > header_bytes)
    {
        Some("DOS MZ relocation table is outside its header")
    } else if packed_header(
        &bytes[..n.min(header_bytes as usize)],
        relocation_offset,
        relocation_count,
    ) {
        Some("recognized DOS packer marker in the header: only metadata is available")
    } else if relocation_count == 0 && matches!(ip, 16 | 18) && {
        // An EXEPACK header occupies the bytes before CS:IP, with
        // either size ending in the signature. Never scan the body
        // for incidental occurrences of these two letters.
        file.seek(SeekFrom::Start(header_bytes + linear(cs, ip) - 2))?;
        let mut tag = [0; 2];
        file.read_exact(&mut tag)?;
        tag == *b"RB"
    } {
        Some("possible DOS EXEPACK header: only metadata is available")
    } else {
        None
    };
    Ok(Some(MzHeader {
        header_bytes,
        declared_bytes,
        load_bytes,
        overlay_bytes,
        overlay_number,
        min_extra_bytes,
        max_extra_paragraphs: get(12),
        cs,
        ip,
        ss: get(14),
        sp: get(16),
        relocation_offset,
        relocation_count,
        entry: address(cs, ip),
        initial_ds_es: "psp",
        reason,
    }))
}

fn packed_header(bytes: &[u8], offset: u16, count: u16) -> bool {
    // Only reserved header bytes, never text found arbitrarily in data.
    let end = if count == 0 {
        bytes.len()
    } else {
        bytes.len().min(usize::from(offset))
    };
    let reserved = bytes.get(28..end).unwrap_or_default();
    reserved.starts_with(b"LZ90")
        || reserved.starts_with(b"LZ91")
        || reserved.get(2..8) == Some(b"PKLITE")
}

pub(crate) struct Loaded {
    pub info: ImageInfo,
    pub pointers: BTreeMap<u64, NeRelocation>,
    pub segment_words: BTreeSet<usize>,
}

pub(crate) fn load(file: &mut (impl Read + Seek), header: &MzHeader) -> Result<Loaded> {
    if let Some(reason) = header.reason {
        anyhow::bail!("{reason}");
    }
    let n = usize::from(header.relocation_count);
    let mut entries = vec![0; n * 4];
    if n > 0 {
        file.seek(SeekFrom::Start(u64::from(header.relocation_offset)))?;
        file.read_exact(&mut entries)?;
    }
    // Bounded by the real-mode address space, independent of file length.
    let mut bytes = vec![0u8; usize::try_from(header.load_bytes)?];
    file.seek(SeekFrom::Start(header.header_bytes))?;
    file.read_exact(&mut bytes)?;
    let memory = header.load_bytes.next_multiple_of(16) + header.min_extra_bytes;
    let mut windows = BTreeMap::from([(header.cs, true)]);
    if linear(header.ss, 0) < memory {
        windows.entry(header.ss).or_insert(false);
    }
    let mut slots = BTreeSet::new();
    let mut transfers = BTreeMap::new();
    for row in entries.as_chunks::<4>().0 {
        let slot = linear(word(row, 2), word(row, 0)) as usize;
        ensure!(
            slot + 2 <= bytes.len(),
            "DOS MZ relocation is outside the load image"
        );
        ensure!(
            slots.insert(slot)
                && !slots.contains(&(slot + 1))
                && (slot == 0 || !slots.contains(&(slot - 1))),
            "overlapping DOS MZ relocation words"
        );
        let segment = word(&bytes, slot);
        if linear(segment, 0) < memory {
            windows.entry(segment).or_insert(false);
        }
        // A relocation patches a *segment word*, not an arbitrary
        // offset:segment pair. Only a complete immediate far transfer
        // with this segment word can acquire an internal code target.
        if slot >= 3 && matches!(bytes[slot - 3], 0x9a | 0xea) {
            let offset = word(&bytes, slot - 2);
            if linear(segment, offset) < header.load_bytes {
                transfers.insert((slot - 2) as u64, address(segment, offset));
            }
        }
        ensure!(
            windows.len() <= MAX_WINDOWS,
            "DOS MZ image has more than {MAX_WINDOWS} segment windows"
        );
    }
    // Another relocation changing the opcode or either offset byte
    // invalidates the supposed far transfer.
    transfers.retain(|&place, _| {
        let slot = place as usize + 2;
        !(slot.saturating_sub(4)..slot).any(|at| slots.contains(&at))
    });
    for target in transfers.values() {
        windows.insert((target >> 16) as u16, true);
    }
    let mut segments = Vec::new();
    let mut pointers = BTreeMap::new();
    for (segment, executable) in windows {
        let from = linear(segment, 0);
        let size = (memory - from).min(WINDOW);
        let backed = header.load_bytes.saturating_sub(from).min(size);
        let start = address(segment, 0);
        segments.push(Segment {
            name: Some(format!("seg_{segment:04x}")),
            address: start,
            memory_size: size,
            file_offset: header.header_bytes + from.min(header.load_bytes),
            file_size: backed,
            readable: true,
            writable: true,
            executable,
        });
        if executable {
            for (&place, &target) in transfers.range((from + 1)..(from + backed).max(from + 1)) {
                if place + 4 > from + backed {
                    continue;
                }
                ensure!(
                    pointers.len() < MAX_POINTERS,
                    "DOS MZ far transfer map is too large"
                );
                pointers.insert(
                    start + place - from,
                    NeRelocation::Internal { address: target },
                );
            }
        }
    }
    Ok(Loaded {
        info: ImageInfo {
            format: MZ.to_owned(),
            architecture: ARCHITECTURE.to_owned(),
            entry: Some(header.entry),
            segments,
            cli_directory: None,
            encryption: None,
            architecture_variant: None,
            armv7_macho_entry: None,
        },
        pointers,
        segment_words: slots,
    })
}

pub(crate) const WARNING: &str = "DOS real-mode addresses are load-relative (segment << 16) | offset. Segments can alias. Code and data share memory. A whole AX write reaching the return on every path is a possible result. Argument convention and source type are unknown.";

/// COM has no identifying header. Only an explicit user request selects it.
/// At load time the program starts after the 256-byte PSP. Reserve two
/// bytes at the top of the segment for the initial zero word on the stack.
pub(crate) fn com(file: &Path, selection: Option<(&Path, &str)>, emulated: bool) -> Result<Value> {
    let size = std::fs::metadata(file)?.len();
    ensure!(
        (1..=0xfefe).contains(&size),
        "a DOS COM image must contain 1..=65278 bytes"
    );
    let mut report = json!({"status":"complete","payload_kind":COM,"input_size":size,"payload_size":size,
        "origin":{"container":"raw","transform":"none"},
        "dos":{"entry":256,"cs":0,"ip":256,"initial_segments":"CS=DS=ES=SS","psp_size":256}
    });
    if emulated {
        report["assumption"] = json!(view::WARNING);
    }
    let Some((root, parent_id)) = selection else {
        return Ok(report);
    };
    let mut view = RawFirmwareView {
        keil: None,
        version: 3,
        parent_binary_id: parent_id.to_ascii_lowercase(),
        label: "DOS COM".into(),
        architecture: ARCHITECTURE.into(),
        platform: Some(COM.into()),
        entry: Some(0x100),
        entry_mode: None,
        base: Some(0x100),
        base_state: "declared".into(),
        base_confidence: "format".into(),
        layout_state: "dos_com".into(),
        entries: Vec::new(),
        abi: None,
        segments: vec![ViewSegment {
            mode: None,
            name: "program".into(),
            address: 0x100,
            file_offset: 0,
            file_size: size,
            memory_size: 0xff00,
            executable: true,
            writable: true,
        }],
    };
    if emulated {
        view::enable_com(&mut view);
    }
    Ok(crate::raw_firmware::publish_view(root, view, report)?.2)
}

pub(crate) fn validate_com(view: &RawFirmwareView) -> Result<()> {
    let s = view
        .segments
        .first()
        .context("DOS COM view requires one segment")?;
    ensure!(
        view.platform.as_deref() == Some(COM)
            && view.architecture == ARCHITECTURE
            && view.entry == Some(0x100)
            && view.base == view.entry
            && view.entry_mode.is_none()
            && view.entries.is_empty()
            && view.abi.is_none()
            && (view.layout_state == COM || view.version == view::VERSION)
            && view.segments.len() == 1
            && s.mode.is_none()
            && s.address == 0x100
            && s.memory_size == 0xff00
            && s.file_offset == 0
            && (1..=0xfefe).contains(&s.file_size)
            && s.executable
            && s.writable,
        "invalid DOS COM mapping"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
