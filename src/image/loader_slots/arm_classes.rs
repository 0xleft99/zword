//! Pointer evidence for 32-bit Arm Itanium RTTI. REL, RELA, APS2 and
//! both sets of RELR dynamic tags use the loader slot reader. A dynamic
//! image can supply a pointer only where the loader writes one. In
//! particular, never erase bit zero on a pointer to a *name*.
//!
//! See AAELF32 "Dynamic relocations" and "Symbol values".

use super::{Image, Imports, MAX_PACKED_BYTES, MAX_RELOCATIONS, Page, SymbolReader};
use crate::image::ArmPackedPointers;
use anyhow::{Context, Result, bail, ensure};
use object::elf;
use std::collections::{BTreeMap, HashMap, HashSet};

const STANDARD: (u64, u64, u64) = (36, 35, 37);
const ANDROID: (u64, u64, u64) = (0x6fff_e000, 0x6fff_e001, 0x6fff_e003);
const MAX_WORDS: usize = 1 << 20;
type Tags = BTreeMap<u64, u64>;

pub(super) fn size_tag(tag: u64) -> bool {
    matches!(tag, 9 | 19 | 37 | 0x6fff_e003)
}

pub(super) fn has_packed(tags: &Tags) -> bool {
    [STANDARD.1, ANDROID.1]
        .into_iter()
        .chain(
            crate::elf_aps2::EXTENT_TAGS
                .into_iter()
                .map(|(_, size)| size),
        )
        .any(|tag| tags.get(&tag).is_some_and(|&size| size > 0))
}

fn table(tags: &Tags, address: u64, size: u64, width: u64) -> Result<Option<(u64, u64)>> {
    match (tags.get(&address), tags.get(&size)) {
        (None, None) | (_, Some(0)) => Ok(None),
        (Some(&at), Some(&len))
            if len.is_multiple_of(width)
                && at.checked_add(len).is_some_and(|end| end <= 1 << 32) =>
        {
            Ok(Some((at, len)))
        }
        _ => bail!("incomplete or overflowing ARM32 relocation table"),
    }
}

fn relr(tags: &Tags) -> Result<Option<(u64, u64)>> {
    let mut chosen = None;
    for (address, size, entry) in [STANDARD, ANDROID] {
        if let Some(one) = table(tags, address, size, 4)? {
            ensure!(
                tags.get(&entry).is_none_or(|&n| n == 4)
                    && one.0.is_multiple_of(4)
                    && one.1 <= MAX_PACKED_BYTES
                    && chosen.is_none_or(|other| one == other),
                "invalid or inconsistent ARM32 RELR tables"
            );
            chosen = Some(one);
        }
    }
    Ok(chosen)
}

pub(super) fn validate(tags: &Tags) -> Result<()> {
    let mut regions = Vec::new();
    for (address, size, entry, width) in [(17, 18, 19, 8), (7, 8, 9, 12)] {
        if let Some((at, len)) = table(tags, address, size, width)? {
            ensure!(
                at.is_multiple_of(4) && tags.get(&entry).is_none_or(|&n| n == width),
                "invalid ARM32 relocation size"
            );
            regions.push((at, at + len));
        }
    }
    if let [a, b] = &regions[..] {
        ensure!(
            a.1 <= b.0 || b.1 <= a.0,
            "conflicting ARM32 REL and RELA bytes"
        );
    }
    if tags.contains_key(&23) || tags.contains_key(&2) {
        let width = match tags.get(&20) {
            Some(7) => 12,
            Some(17) => 8,
            _ => bail!("missing ARM32 PLT relocation type"),
        };
        if let Some((at, len)) = table(tags, 23, 2, width)? {
            ensure!(at.is_multiple_of(4), "unaligned ARM32 PLT relocations");
            // Some linkers count JMPREL inside REL or RELA. The common
            // reader checks row boundaries and visits such rows once.
            regions.push((at, at + len));
        }
    }
    let mut add_packed = |at: u64, len: u64| -> Result<()> {
        ensure!(
            regions.iter().all(|&(lo, hi)| hi <= at || lo >= at + len),
            "overlapping ARM32 packed relocation tables"
        );
        regions.push((at, at + len));
        Ok(())
    };
    for (address, size) in crate::elf_aps2::EXTENT_TAGS {
        if let Some((at, len)) = table(tags, address, size, 1)? {
            add_packed(at, len)?;
        }
    }
    if let Some((at, len)) = relr(tags)? {
        add_packed(at, len)?;
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct ArmClassSlots {
    pub(super) only_packed: bool,
    // REL and RELR addends are already present in file-backed data.
    pub(crate) implicit: HashSet<u64>,
    pub(crate) relative: HashMap<u64, u64>,
    pub(crate) defined: HashMap<u64, u64>,
    pub(crate) bound: HashMap<u64, String>,
    seen: HashSet<u64>,
    symbols: usize,
    data: Page,
}

impl Image {
    /// The mode index has already read ordinary REL tables under its file
    /// lock. Resolve additional interworking pointers only after releasing
    /// the lock, with the same section and alignment checks. A malformed
    /// table contributes no starts, even if its first rows were valid.
    pub(in crate::image) fn read_arm_packed_pointers(&self) -> Result<ArmPackedPointers> {
        let mut result = ArmPackedPointers::default();
        if !self.is_arm32_elf()
            || self.info.format != "elf"
            || self.elf_metadata.dynamic_regions_32.is_empty()
            || self
                .arm32_mode_index()
                .map_or(true, |m| m.code_sections.is_empty())
        {
            return Ok(result);
        }
        let mut slots = ArmClassSlots {
            only_packed: true,
            ..ArmClassSlots::default()
        };
        self.read_loader_tables(&mut Imports::default(), Some(&mut slots))?;
        if slots.implicit.is_empty() && slots.relative.is_empty() {
            return Ok(result);
        }
        let segments = super::Segments::of(self).context("overlapping ARM32 segments")?;
        let mut implicit: Vec<_> = slots.implicit.into_iter().collect();
        implicit.sort_unstable();
        let stored = implicit.into_iter().filter_map(|slot| {
            let bytes = segments.read(&mut slots.data, slot, 4)?;
            Some((slot, u64::from(u32::from_le_bytes(bytes.try_into().ok()?))))
        });
        for (slot, value) in stored.chain(slots.relative) {
            let address = value & !1;
            if self.arm32_code_section(address).is_none() || !segments.has(slot, 4) {
                continue;
            }
            let pointers = if value & 1 == 1 {
                &mut result.thumb
            } else if value.is_multiple_of(4) && self.arm32_code_section(slot).is_none() {
                &mut result.arm
            } else {
                continue;
            };
            pointers
                .entry(address)
                .and_modify(|previous| *previous = slot.min(*previous))
                .or_insert(slot);
        }
        Ok(result)
    }

    pub(crate) fn arm_class_slots(&self) -> Result<ArmClassSlots> {
        ensure!(
            self.is_arm32_elf() && self.info.format == "elf" && self.info.architecture == "arm",
            "expected a linked ARM32 ELF"
        );
        let mut slots = ArmClassSlots::default();
        self.read_loader_tables(&mut Imports::default(), Some(&mut slots))?;
        Ok(slots)
    }
}

impl ArmClassSlots {
    fn claim(&mut self, at: u64) -> Result<()> {
        ensure!(
            at.is_multiple_of(4)
                && at <= 0xffff_fffc
                && self.seen.len() < MAX_WORDS
                && self.seen.insert(at),
            "invalid, overlapping or excessive ARM32 relocation words"
        );
        Ok(())
    }

    pub(super) fn record(
        &mut self,
        reader: &mut SymbolReader<'_>,
        slot: u64,
        info: u64,
        addend: Option<u64>,
    ) -> Result<()> {
        let (symbol, kind) = reader.layout.binding(info);
        let kind = elf::RelocationType(kind);
        if kind == elf::R_ARM_NONE {
            return Ok(());
        }
        self.claim(slot)?;
        match kind {
            elf::R_ARM_RELATIVE if symbol == 0 => {
                if let Some(value) = addend {
                    self.relative.insert(slot, u64::from(value as u32));
                } else {
                    self.implicit.insert(slot);
                }
            }
            elf::R_ARM_ABS32 | elf::R_ARM_GLOB_DAT if symbol != 0 => {
                self.symbols += 1;
                ensure!(
                    self.symbols <= MAX_RELOCATIONS,
                    "excessive ARM32 class symbol count"
                );
                // Ignore BSS slots and unfamiliar symbol types. An import of
                // an RTTI vtable must name its address point (two words in).
                let Some(raw) = reader.segments.read(&mut self.data, slot, 4) else {
                    return Ok(());
                };
                let offset = match addend {
                    Some(value) => value as u32,
                    None => u32::from_le_bytes(raw.try_into().expect("one word")),
                };
                let Some(row) = reader.row(symbol) else {
                    return Ok(());
                };
                let ty = row[12] & 15;
                let section = u16::from_le_bytes([row[14], row[15]]);
                if !matches!(ty, 0..=2) || section >= 0xff00 {
                    return Ok(());
                }
                let value = u32::from_le_bytes(row[4..8].try_into().expect("one word"));
                if section != 0 {
                    let thumb = if ty == 2 { value & 1 } else { 0 };
                    let target = (value & !thumb).wrapping_add(offset) | thumb;
                    self.defined.insert(slot, u64::from(target));
                }
                if let Some(name) = reader.name(symbol) {
                    let expected = if name.starts_with("_ZTV") { 8 } else { 0 };
                    if offset == expected {
                        self.bound.insert(slot, name);
                    }
                }
            }
            elf::R_ARM_TLS_DESC => self.claim(slot + 4)?,
            elf::R_ARM_JUMP_SLOT
            | elf::R_ARM_TLS_DTPMOD32
            | elf::R_ARM_TLS_DTPOFF32
            | elf::R_ARM_TLS_TPOFF32
            | elf::R_ARM_IRELATIVE => {}
            // A COPY may touch several following slots. No unverified
            // addend is used in a table with an unknown write extent.
            _ => bail!("unsupported ARM32 class relocation"),
        }
        Ok(())
    }

    pub(super) fn packed(
        &mut self,
        image: &Image,
        tags: &Tags,
        reader: &SymbolReader<'_>,
    ) -> Result<()> {
        let Some((address, size)) = relr(tags)? else {
            return Ok(());
        };
        self.mark_packed(
            reader.layout,
            &image.read_elf_metadata(address, size)?,
            reader.endian,
        )
    }

    fn mark_packed(&mut self, layout: super::Layout, bytes: &[u8], endian: u8) -> Result<()> {
        layout.bitmaps(bytes, endian, |start, _, mut marks| {
            while marks != 0 {
                let at = start
                    .checked_add(u64::from(marks.trailing_zeros()) * 4)
                    .context("ARM32 RELR address overflow")?;
                self.claim(at)?;
                self.implicit.insert(at);
                marks &= marks - 1;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_table_extents_must_be_complete_and_unambiguous() {
        let mut tags = Tags::from([(36, 0x100), (35, 8), (37, 4)]);
        assert!(has_packed(&tags));
        assert!(validate(&tags).is_ok());
        for (tag, value) in [
            (36, 0x102),
            (36, 0xffff_fffc),
            (35, 3),
            (37, 8),
            (35, MAX_PACKED_BYTES + 4),
        ] {
            let mut invalid = tags.clone();
            invalid.insert(tag, value);
            assert!(validate(&invalid).is_err());
        }
        tags.extend([(ANDROID.0, 0x100), (ANDROID.1, 8), (ANDROID.2, 4)]);
        assert!(validate(&tags).is_ok());
        tags.insert(ANDROID.0, 0x110);
        assert!(validate(&tags).is_err());
        for pairs in [
            vec![(36, 4)],
            vec![(35, 8)],
            vec![(17, 8), (18, 9)],
            vec![(17, 8), (18, 8), (19, 12)],
            vec![(23, 8), (2, 8)],
            vec![(17, 8), (18, 8), (36, 12), (35, 4)],
            vec![(17, 8), (18, 8), (7, 12), (8, 12)],
        ] {
            assert!(validate(&pairs.into_iter().collect()).is_err());
        }
        let (address, size) = crate::elf_aps2::EXTENT_TAGS[0];
        let mut aps = Tags::from([(address, 0x200), (size, 13)]);
        assert!(has_packed(&aps));
        assert!(validate(&aps).is_ok());
        aps.extend([(36, 0x20c), (35, 8)]);
        assert!(validate(&aps).is_err());
    }

    #[test]
    fn arm32_bitmaps_cover_31_words_and_reject_duplicate_writes() {
        let read = |slots: &mut ArmClassSlots, words: &[u32]| {
            let bytes: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            slots.mark_packed(super::super::Layout { word: 4 }, &bytes, 1)
        };
        let mut slots = ArmClassSlots::default();
        read(&mut slots, &[0x400, 0x8000_0003, 3]).unwrap();
        assert_eq!(slots.implicit, HashSet::from([0x400, 0x404, 0x47c, 0x480]));
        assert!(read(&mut slots, &[0x47c]).is_err());
        for words in [&[1, 3], &[0x402, 3], &[0x400, 0x400], &[0xffff_fffc, 3]] {
            assert!(read(&mut ArmClassSlots::default(), words).is_err());
        }
        let mut slots = ArmClassSlots::default();
        slots.claim(0x404).unwrap();
        assert!(read(&mut slots, &[0x400, 3]).is_err());
    }
}
