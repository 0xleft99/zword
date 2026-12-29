//! Input-dependent reader changes shared by graphs, indexes and sweeps.
//! Keep the original keys on unaffected inputs. An absent input is unknown,
//! so a detached store can still read the evidence it actually holds.

use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::{LazyLock, Mutex},
};

use anyhow::{Context, Result};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum InputPolicy {
    #[default]
    Original,
    LargePeImports,
    MachoRuntime,
    LargeGoPcln,
}

// These facts depend solely on the content digest, including the parent
// digest and ordinal in a slice descriptor. Do not remember an unknown.
static KNOWN: LazyLock<Mutex<HashMap<String, InputPolicy>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
pub(super) fn forget_large_pe_imports() {
    KNOWN
        .lock()
        .unwrap()
        .retain(|_, value| matches!(value, InputPolicy::MachoRuntime | InputPolicy::LargeGoPcln));
}

#[cfg(test)]
pub(crate) fn forget(binary_id: &str) {
    KNOWN.lock().unwrap().remove(binary_id);
}

pub(crate) fn known_input_policy(root: &Path, binary_id: &str) -> Option<InputPolicy> {
    if let Some(value) = KNOWN
        .lock()
        .ok()
        .and_then(|known| known.get(binary_id).copied())
    {
        return Some(value);
    }
    let value = super::read_stored_input(root, binary_id, |file| probe(root, file))?.ok()?;
    if let Ok(mut known) = KNOWN.lock() {
        if known.len() >= 4096 {
            known.clear();
        }
        known.insert(binary_id.to_owned(), value);
    }
    Some(value)
}

fn probe(root: &Path, file: &mut File) -> Result<InputPolicy> {
    use InputPolicy::*;
    let Some(prefix) = crate::native_view::read_prefix(file)? else {
        return Ok(Original);
    };
    if prefix.starts_with(b"\x7fELF")
        && prefix[5] == 1
        && crate::image::large_elf_go_pcln(file, prefix[4])?
    {
        return Ok(LargeGoPcln);
    }
    if prefix.starts_with(b"MZ") {
        file.rewind()?;
        return Ok(
            if crate::pe_metadata::exceeds_earlier_bounds(file.try_clone()?.into()) {
                LargePeImports
            } else {
                Original
            },
        );
    }
    if crate::macho_slice_view::has_magic(&prefix) {
        let view = crate::macho_slice_view::read_body(file)?;
        let (_, mut source) = super::open_snapshot_file(root, &view.parent_binary_id, None)?;
        source.rewind()?;
        let slice = crate::artifact::read_macho_slice(&mut source, view.index)?;
        return thin(&source, slice.offset, slice.size);
    }
    if crate::fileset_view::has_magic(&prefix) {
        let view = crate::fileset_view::read_body(file)?;
        let parent = super::open_snapshot(root, &view.parent_binary_id)?;
        let (source, member) = crate::macho_fileset::open_image(&parent, view.ordinal)?;
        let header = member.header.context("missing fileset member header")?;
        return thin(&source, header.file_offset, header.header_and_commands_size);
    }
    if crate::dyld_view::has_magic(&prefix) {
        // Slide information and outside-image references need the cache
        // set to interpret. Do not open it just to select a graph.
        return Ok(MachoRuntime);
    }
    if matches!(&prefix[..4], b"\xce\xfa\xed\xfe" | b"\xcf\xfa\xed\xfe") {
        return thin(file, 0, file.metadata()?.len());
    }
    Ok(Original)
}

fn thin(file: &File, base: u64, len: u64) -> Result<InputPolicy> {
    let read = |offset: u64, bytes: &mut [u8]| -> Result<()> {
        let mut cursor = file;
        cursor.seek(SeekFrom::Start(
            base.checked_add(offset).context("Mach-O probe offset")?,
        ))?;
        cursor.read_exact(bytes)?;
        Ok(())
    };
    match crate::macho_fixups::uses_runtime_evidence(&read, len) {
        Ok(false) => Ok(InputPolicy::Original),
        // Fail closed on malformed command areas. A truncated table
        // cannot establish that a legacy graph is unaffected.
        Ok(true) => Ok(InputPolicy::MachoRuntime),
        Err(error) if error.is::<std::io::Error>() => Err(error),
        Err(_) => Ok(InputPolicy::MachoRuntime),
    }
}

#[cfg(test)]
#[path = "../../tests/objc_builder.rs"]
mod builder;

#[cfg(test)]
pub(crate) fn fixture(tag: u32, runtime: bool, protected: bool) -> Vec<u8> {
    use builder::*;
    let mut m = MachO::new(CPU_TYPE_ARM64);
    m.section(
        "__TEXT",
        "__text",
        0x1000,
        4,
        S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
    );
    m.u32(BASE + 0x1000, 0xd65f03c0);
    if runtime {
        m.section("__DATA_CONST", "__objc_imageinfo", 0x4000, 8, 0);
    }
    m.encryption(0x4002, 1, u32::from(protected));
    m.u32(BASE + 0xf000, tag);
    m.extra_commands.push(
        [0x8000_0028_u32, 24, 0x1000, 0, 0, 0]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect(),
    );
    let mut bytes = m.finish();
    bytes[12..16].copy_from_slice(&2_u32.to_le_bytes()); // MH_EXECUTE with LC_MAIN
    bytes
}
