//! A function reached only by virtual dispatch can occupy the gap after
//! another function. Ask the same RTTI reader that answers a class query,
//! without depending on the function or reference indexes being built.
//! A name is a cheap negative filter. Only relocated vtable slots with
//! matching type information can provide entry addresses here.

use super::{ClassModel, Data, Image, SlotTarget, Source, Symbols, itanium};
use crate::image::MappedCodeIndex;
use std::collections::BTreeMap;

pub(crate) fn reads(format: &str, architecture: &str) -> bool {
    matches!(format, "elf" | "macho") && matches!(architecture, "aarch64" | "x86_64")
}

const MARKER: &[u8] = b"N10__cxxabiv1";

fn mentions_runtime(image: &Image) -> bool {
    if image.info.format == "macho" {
        // Static runtime names may live in __TEXT. The regular reader
        // checks its string sections and imports. Require complete fixups.
        return image
            .macho_fixups()
            .is_some_and(|f| f.is_exhaustive() && !f.fixups.is_empty());
    }
    if !matches!(image.elf_dynamic_bytes(), Ok(Some((_, 1)))) {
        return false;
    }
    let mut room = super::MAX_DATA_BYTES;
    for (index, segment) in image.info.segments.iter().enumerate() {
        if segment.executable || !segment.readable {
            continue;
        }
        let limit = segment.file_size.min(segment.memory_size);
        let mut offset = 0;
        while offset < limit && room >= MARKER.len() {
            let Ok(bytes) = image.read_data_chunk(index, offset, room.min(super::READ_WINDOW))
            else {
                break;
            };
            room -= bytes.len();
            if bytes
                .iter()
                .enumerate()
                .any(|(i, &byte)| byte == b'N' && bytes[i..].starts_with(MARKER))
            {
                return true;
            }
            if bytes.len() < MARKER.len() {
                break;
            }
            offset += (bytes.len() - MARKER.len() + 1) as u64;
        }
    }
    false
}

pub(crate) fn entries(image: &Image, limit: usize) -> (BTreeMap<u64, u64>, bool) {
    let mut found = BTreeMap::new();
    if !reads(&image.info.format, &image.info.architecture)
        || image.info.encryption.is_some()
        || image.is_laid_out_object()
        || image.is_fileset_view()
        || image.is_dyld_cache_image()
        || !mentions_runtime(image)
    {
        return (found, false);
    }
    let mut data = Data::read(image);
    if !data.complete || data.unread.is_some() {
        // A truncated import table cannot exclude a write to a control
        // word in the candidate. Leave ordinary discovery untouched.
        return (found, false);
    }
    let mut slots: Vec<_> = data
        .relative
        .keys()
        .copied()
        .chain(data.defined.keys().copied())
        .chain(
            data.fixups
                .iter()
                .flat_map(|table| table.fixups.iter().map(|f| f.location)),
        )
        .filter(|&at| at.is_multiple_of(data.word) && data.bytes(at, data.word as usize).is_some())
        .collect();
    if slots.is_empty() {
        return (found, false);
    }
    slots.sort_unstable();
    if slots.windows(2).any(|pair| pair[0] == pair[1]) {
        return (found, false);
    }
    data.pointer_slots = Some(slots);
    let names = itanium::Names::new();
    let mut model = ClassModel::empty(image);
    itanium::read(image, &data, &Symbols::default(), &mut model, &names);
    let mapped = MappedCodeIndex::new(&image.info.segments);
    for table in &model.vtables {
        let Some(class) = table.class.and_then(|n| model.classes.get(n)) else {
            continue;
        };
        let (Some(info), Some(header)) = (class.type_info, table.header) else {
            continue;
        };
        if table.source != Source::ItaniumRtti
            || !class.demangled
            || !data.relocated(info)
            || !data.relocated(info + data.word)
            || !data.relocated(header)
            || data.pointer(header) != Some(info)
        {
            continue;
        }
        for (n, slot) in table.slots.iter().enumerate() {
            let SlotTarget::Code(address) = *slot else {
                continue;
            };
            let at = table.address + n as u64 * data.word;
            if address == 0
                || (image.info.architecture == "aarch64" && !address.is_multiple_of(4))
                || !data.relocated(at)
                || !mapped.maps(address)
                || found.contains_key(&address)
            {
                continue;
            }
            if found.len() == limit {
                return (found, true);
            }
            found.insert(address, at);
        }
    }
    (found, model.partial() || names.limited())
}
