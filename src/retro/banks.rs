//! Evidence for the Keil BL51 common-area calling convention. A declared
//! ?B_BANKn address is the only source of a bank number. We follow reachable
//! calls to a common MOV DPTR,#target / [AL]JMP ?B_BANKn thunk. The actual
//! latch and ?B_SWITCHn implementation are board-specific. A transfer never
//! turns into a same-address code edge in a different bank's graph.
//!
//! See https://www.keil.com/support/docs/1059.htm (BL51 banking mechanism).

use super::{Compact, Cpu, Operand, view::Layout};
use crate::raw_firmware::{self, KeilBank, RawFirmwareView, ViewEntry};
use anyhow::{Context, Result, ensure};
use iced_x86::FlowControl;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

const MAX_BANKS: usize = 64;
const MAX_SITES: usize = 1024;
const MAX_ENTRIES: usize = 256;
const LINEAR_SIZE: usize = 65536;

#[derive(Clone, Debug)]
pub struct Region {
    pub bank: KeilBank,
    pub file_offset: u64,
    pub address: u64,
    pub size: u64,
}

#[derive(Serialize)]
struct Transfer {
    from_bank: u8,
    call_site: u16,
    trampoline: u16,
    helper: u16,
    to_bank: u8,
    target: u16,
    target_file_offset: u64,
}

fn read_region(file: &mut File, offset: u64, size: u64) -> Result<Vec<u8>> {
    ensure!(size <= LINEAR_SIZE as u64, "invalid 8051 region size");
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0; size as usize];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Recognize the documented layout only within the declared common
/// bytes. Do not pair instructions across a mapping boundary.
fn thunk(common: &[u8], pc: u16) -> Option<(u16, u16)> {
    let bytes = common.get(usize::from(pc)..)?;
    let [0x90, hi, lo, tail @ ..] = bytes else {
        return None;
    };
    let dest = u16::from_be_bytes([*hi, *lo]);
    let jump = Compact::decode(Cpu::I8051, u64::from(pc) + 3, tail).insn()?;
    if !matches!(jump.name, "ljmp" | "ajmp") {
        return None;
    }
    let Operand::Target(helper) = jump.operands[0] else {
        return None;
    };
    if usize::from(helper) >= common.len() || (pc..pc + 3 + u16::from(jump.len)).contains(&helper) {
        return None;
    }
    Some((helper, dest))
}

fn seed(view: &mut RawFirmwareView, stub: u16, address: u16) -> bool {
    let address = u64::from(address);
    if view.entry == Some(address) || view.entries.iter().any(|e| e.address == address) {
        return true;
    }
    if view.entries.len() >= MAX_ENTRIES {
        return false;
    }
    view.entries.push(ViewEntry {
        address,
        name: "keil_target".into(),
        mode: None,
        slot: Some(view.segments[0].file_offset + u64::from(stub)),
    });
    true
}

pub(super) fn check_parent(
    file: &mut File,
    view: &RawFirmwareView,
    bank: &KeilBank,
    rebuilt: &mut RawFirmwareView,
) -> Result<()> {
    let common = &view.segments[0];
    let window = &view.segments[1];
    let bytes = read_region(file, common.file_offset, common.file_size)?;
    rebuilt.keil = Some(bank.clone());
    for entry in view.entries.iter().filter(|e| e.name == "keil_target") {
        let stub = entry
            .slot
            .and_then(|at| at.checked_sub(common.file_offset))
            .and_then(|at| u16::try_from(at).ok())
            .context("invalid Keil trampoline slot")?;
        ensure!(
            entry.address >= window.address
                && entry.address - window.address < window.file_size
                && thunk(&bytes, stub) == Some((bank.helper, entry.address as u16))
                && seed(rebuilt, stub, entry.address as u16),
            "Keil target does not match the declared bank and trampoline"
        );
    }
    Ok(())
}

struct Image {
    mapping: RawFirmwareView,
    code: Vec<u8>,
    visited: Vec<bool>,
}

impl Image {
    fn enqueue(&mut self, bank: usize, pc: u16, work: &mut VecDeque<(usize, u16)>) -> bool {
        let Some(seen) = self.visited.get_mut(usize::from(pc)) else {
            return false;
        };
        if !std::mem::replace(seen, true) {
            work.push_back((bank, pc));
        }
        true
    }
}

#[derive(Default)]
struct Walk {
    transfers: Vec<Transfer>,
    truncated: bool,
    visited: usize,
    unresolved: usize,
}

fn walk(common: &[u8], regions: &[Region], images: &mut [Image]) -> Walk {
    let helpers: BTreeMap<_, _> = regions
        .iter()
        .enumerate()
        .map(|(i, r)| (r.bank.helper, i))
        .collect();
    let mut result = Walk::default();
    let mut work = VecDeque::new();
    for (bank, image) in images.iter_mut().enumerate() {
        let starts: Vec<_> = image
            .mapping
            .entry
            .into_iter()
            .chain(image.mapping.entries.iter().map(|e| e.address))
            .collect();
        for entry in starts {
            image.enqueue(bank, entry as u16, &mut work);
        }
    }
    // Each address in each selected mapping can enter the queue once.
    // Processing is iterative even for mutually recursive cross-bank calls.
    while let Some((bank, pc)) = work.pop_front() {
        result.visited += 1;
        let source = &images[bank].code[usize::from(pc)..];
        let Some(i) = Compact::decode(Cpu::I8051, u64::from(pc), source).insn() else {
            result.unresolved += 1;
            continue;
        };
        if matches!(
            i.flow,
            FlowControl::Next | FlowControl::ConditionalBranch | FlowControl::Call
        ) && !images[bank].enqueue(bank, pc.wrapping_add(u16::from(i.len)), &mut work)
        {
            result.unresolved += 1;
        }
        if i.flow == FlowControl::IndirectBranch {
            result.unresolved += 1;
        }
        let Some(target) = i.target().map(|at| at as u16) else {
            continue;
        };
        if i.flow == FlowControl::Call
            && let Some((helper, dest)) = thunk(common, target)
            && let Some(&other) = helpers.get(&helper)
        {
            let region = &regions[other];
            if u64::from(dest) < region.address || u64::from(dest) - region.address >= region.size {
                result.unresolved += 1;
                continue;
            }
            if result.transfers.len() >= MAX_SITES
                || !seed(&mut images[other].mapping, target, dest)
            {
                result.truncated = true;
                continue;
            }
            result.transfers.push(Transfer {
                from_bank: regions[bank].bank.number,
                call_site: pc,
                trampoline: target,
                helper,
                to_bank: region.bank.number,
                target: dest,
                target_file_offset: region.file_offset + (u64::from(dest) - region.address),
            });
            images[other].enqueue(other, dest, &mut work);
        } else if !images[bank].enqueue(bank, target, &mut work) {
            result.unresolved += 1;
        }
    }
    result
}

pub(crate) fn open(
    input: &Path,
    layout: Layout,
    mut regions: Vec<Region>,
    selection: Option<(&Path, &str)>,
) -> Result<Value> {
    ensure!(
        layout.cpu == Cpu::I8051
            && layout.base.is_none()
            && layout.maps.len() == 1
            && (1..=MAX_BANKS).contains(&regions.len()),
        "Keil requires 8051, one common OFFSET:0:SIZE, 1..=64 banks and no --base"
    );
    let (common_offset, start, size) = layout.maps[0];
    let mut file = File::open(input)?;
    let length = file.metadata()?.len();
    ensure!(
        start == 0
            && size > 0
            && size < LINEAR_SIZE as u64
            && length <= raw_firmware::MAX_FIRMWARE_BYTES
            && common_offset
                .checked_add(size)
                .is_some_and(|end| end <= length),
        "invalid Keil common mapping"
    );
    let common = read_region(&mut file, common_offset, size)?;
    let mut helpers = BTreeSet::new();
    let mut numbers = BTreeSet::new();
    let mut files = vec![(common_offset, common_offset + size)];
    regions.sort_by_key(|r| r.bank.number);
    for r in &regions {
        ensure!(
            r.address == size
                && r.size > 0
                && r.size == regions[0].size
                && r.address
                    .checked_add(r.size)
                    .is_some_and(|end| end <= LINEAR_SIZE as u64)
                && r.file_offset
                    .checked_add(r.size)
                    .is_some_and(|end| end <= length),
            "Keil banks need one window directly after the common bytes and within the input"
        );
        ensure!(
            r.bank.number < 64
                && u64::from(r.bank.helper) < size
                && numbers.insert(r.bank.number)
                && helpers.insert(r.bank.helper),
            "duplicate or invalid Keil bank number or ?B_BANKn address"
        );
        files.push((r.file_offset, r.file_offset + r.size));
    }
    files.sort_unstable();
    ensure!(
        files.windows(2).all(|pair| pair[0].1 <= pair[1].0),
        "Keil file ranges overlap"
    );
    let parent = selection.map_or(String::new(), |(_, id)| id.to_ascii_lowercase());
    let mut images = Vec::new();
    for r in &regions {
        let mut selected = layout.clone();
        selected.maps.push((r.file_offset, r.address, r.size));
        let mut mapping = selected.build(&mut file, length, parent.clone())?;
        mapping.keil = Some(r.bank.clone());
        let mut code = common.clone();
        code.extend(read_region(&mut file, r.file_offset, r.size)?);
        images.push(Image {
            mapping,
            visited: vec![false; code.len()],
            code,
        });
    }
    let result = walk(&common, &regions, &mut images);
    // Each ordinary view is still independently reproducible and can
    // be opened with the normal callers, xrefs and sweep commands.
    let mut banks = Vec::new();
    for image in images {
        let view = image.mapping;
        let mut summary = json!({"bank":view.keil.as_ref().map(|b|b.number),"view":view});
        if let Some((root, _)) = selection {
            let (snapshot, _, _) = raw_firmware::publish_view(root, view, json!({}))?;
            summary["binary_id"] = json!(snapshot.binary_id);
        }
        banks.push(summary);
    }
    let mut answer = json!({"status":if result.truncated || result.unresolved!=0 {"partial"}else{"complete"},
        "payload_kind":"raw_firmware","architecture":"8051","input_size":length,
        "origin":{"container":"raw","transform":"none"},
        "layout_state":"keil_banks","banks":banks,"transfers":result.transfers,
        "coverage":{"visited":result.visited,"unresolved":result.unresolved,"truncated":result.truncated},
        "warnings":["Each bank view assumes that bank active. Only calls to common DPTR trampolines with a declared ?B_BANKn are resolved. Latch writes and ?B_SWITCHn internals are not inferred."]});
    if selection.is_some() {
        answer["kind"] = json!("raw_firmware_views");
        answer["next_steps"] = json!([
            "Select the binary_id in banks for the desired bank. Resolve a transfer using to_bank and target."
        ]);
    }
    Ok(answer)
}
