//! Ordered JVM handler evidence. The inline prefix stays small enough for
//! ordinary method replies. The rest lives in the same immutable pack as
//! the instruction rows and is covered by the same manifest pin.
use super::*;
use crate::jvm::JvmCode;

const INLINE_BYTES: usize = 6 * 1024;
// At most 256 UTF-16 units of class name, even with JSON escaping, and a
// fixed number of small scalar fields. Restrict both counts and lengths.
const MAX_ENTRY_BYTES: usize = 2048;
const MAX_CHUNK_BYTES: usize = MAX_PAGE * MAX_ENTRY_BYTES;

#[derive(Debug, Serialize)]
pub struct JvmHandlerPage {
    pub binary_id: String,
    pub method_index: usize,
    pub artifact_id: String,
    pub schema_version: u32,
    /// The original method outcome, including limits and decoding errors.
    pub status: String,
    pub code_length: usize,
    pub table_file_offset: Option<usize>,
    pub declared_count: usize,
    /// A legacy preview, a malformed table or a budget can leave a prefix.
    pub available_count: usize,
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
    pub entries: Vec<JvmExceptionEntry>,
}

pub(super) fn write_tail(
    output: &mut impl Write,
    meta: &mut JvmMetadata,
    payload: &mut u64,
) -> Result<Vec<Chunk>> {
    let mut inline = 0;
    let mut used = 2;
    for entry in meta.exception_table.iter().take(MAX_PAGE) {
        used += serde_json::to_vec(entry)?.len() + 1;
        if used > INLINE_BYTES {
            break;
        }
        inline += 1;
    }
    let mut chunks = Vec::new();
    let mut first = inline;
    let mut buffer = Vec::new();
    for group in meta.exception_table[inline..].chunks(MAX_PAGE) {
        buffer.clear();
        for entry in group {
            let start = buffer.len();
            serde_json::to_writer(&mut buffer, entry)?;
            buffer.push(b'\n');
            ensure!(
                buffer.len() - start <= MAX_ENTRY_BYTES,
                "oversize JVM handler evidence"
            );
        }
        chunks.push(write_chunk(output, &buffer, first, group.len(), *payload)?);
        *payload += buffer.len() as u64;
        first += group.len();
    }
    meta.exception_table.truncate(inline);
    Ok(chunks)
}

pub(super) fn validate_entry(
    meta: &JvmMetadata,
    code: &JvmCode,
    index: usize,
    entry: &JvmExceptionEntry,
) -> Result<()> {
    ensure!(
        entry.file_offset == code.exception_table_offset + 8 * index
            && entry
                .file_offset
                .checked_add(8)
                .is_some_and(|end| end as u64 <= meta.input_size)
            && (entry.catch_type_index == 0) == entry.catch_type.is_none()
            && (meta.status == "failed"
                || (entry.start_offset < entry.end_offset
                    && entry.end_offset <= code.byte_length
                    && entry.handler_offset < code.byte_length)),
        "invalid JVM exception table evidence"
    );
    if meta.schema_version >= 6 {
        ensure!(
            entry.start_offset <= u16::MAX as usize
                && entry.end_offset <= u16::MAX as usize
                && entry.handler_offset <= u16::MAX as usize
                && entry.catch_type.as_ref().is_none_or(|name| {
                    name.constant_pool_index != 0
                        && name.byte_length <= u16::MAX as usize
                        && name.value.encode_utf16().count() <= 256
                        && name
                            .file_offset
                            .checked_add(name.byte_length)
                            .is_some_and(|end| end <= code.file_offset)
                }),
            "invalid JVM exception operand or catch type"
        );
    }
    Ok(())
}

pub(super) fn validate_index(
    manifest: &Manifest,
    profile: Profile,
    extent: &mut u64,
) -> Result<()> {
    let meta = &manifest.metadata;
    let total = meta
        .method
        .as_ref()
        .and_then(|m| m.code.as_ref())
        .map_or(0, |code| usize::from(code.exception_table_count));
    let mut first = meta.exception_table.len();
    ensure!(
        manifest.exception_chunks.is_empty() || (profile.pages_handlers() && first > 0),
        "unexpected JVM handler chunks"
    );
    for (i, chunk) in manifest.exception_chunks.iter().enumerate() {
        ensure!(
            chunk.first == first
                && (1..=MAX_PAGE).contains(&chunk.count)
                && (chunk.count == MAX_PAGE || i + 1 == manifest.exception_chunks.len())
                && first + chunk.count <= total
                && chunk.offset == *extent
                && (1..=MAX_CHUNK_BYTES as u64).contains(&chunk.length),
            "invalid JVM handler chunk index"
        );
        validate_binary_id(&chunk.sha256)?;
        first += chunk.count;
        *extent = extent
            .checked_add(chunk.length)
            .context("JVM handler payload extent overflows")?;
    }
    ensure!(
        meta.status != "complete" || total == first,
        "incomplete JVM handler evidence"
    );
    Ok(())
}

/// Read an ordered range of saved exception entries without the input file.
/// The method's first matching catch has priority. End offsets are exclusive.
/// A null next offset means the recorded prefix has been exhausted. Compare
/// available_count with declared_count before treating the table as complete.
pub fn handler_page(
    root: &Path,
    binary_id: &str,
    method_index: usize,
    artifact_id: &str,
    offset: usize,
    limit: usize,
) -> Result<JvmHandlerPage> {
    validate_binary_id(binary_id)?;
    validate_binary_id(artifact_id)?;
    ensure!(
        (1..=MAX_PAGE).contains(&limit),
        "JVM handler page limit must be 1..={MAX_PAGE}"
    );
    let directory = object_directory(root, binary_id, false)?;
    let (mut file, manifest, actual_id) =
        open_pinned_pack(root, &directory, binary_id, method_index, artifact_id)?;
    let meta = manifest.metadata;
    let code = meta.method.as_ref().and_then(|method| method.code.as_ref());
    let inline = meta.exception_table.len();
    let available = manifest
        .exception_chunks
        .last()
        .map_or(inline, |c| c.first + c.count);
    ensure!(
        offset <= available,
        "JVM handler offset exceeds the recorded table"
    );
    let end = (offset + limit).min(available);
    let mut entries = Vec::with_capacity(end - offset);
    if offset < inline {
        entries.extend_from_slice(&meta.exception_table[offset..end.min(inline)]);
    }
    for chunk in &manifest.exception_chunks {
        if chunk.first >= end {
            break;
        }
        if chunk.first + chunk.count <= offset {
            continue;
        }
        let code = code.context("JVM handler has no Code attribute")?;
        let bytes = read_chunk(&mut file, chunk)?;
        let start = offset.saturating_sub(chunk.first);
        for row in bytes
            .split(|byte| *byte == b'\n')
            .skip(start)
            .take(end - chunk.first - start)
        {
            ensure!(
                (1..MAX_ENTRY_BYTES).contains(&row.len()),
                "invalid JVM handler row size"
            );
            let entry: JvmExceptionEntry = serde_json::from_slice(row)?;
            validate_entry(&meta, code, offset + entries.len(), &entry)?;
            entries.push(entry);
        }
    }
    ensure!(
        entries.len() == end - offset,
        "inconsistent JVM handler page"
    );
    Ok(JvmHandlerPage {
        binary_id: meta.binary_id,
        method_index,
        artifact_id: actual_id,
        schema_version: meta.schema_version,
        status: meta.status,
        code_length: code.map_or(0, |c| c.byte_length),
        table_file_offset: code.map(|c| c.exception_table_offset),
        declared_count: code.map_or(0, |c| usize::from(c.exception_table_count)),
        available_count: available,
        offset,
        limit,
        next_offset: (end < available).then_some(end),
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jvm::tests::class_with_method;
    use crate::store::snapshot_input;
    use std::fs;

    fn example(count: u16) -> Vec<u8> {
        let mut table = count.to_be_bytes().to_vec();
        for i in 0..count {
            let catch = if i % 2 == 0 { 2 } else { 0 };
            table.extend([0, 0, 0, 1, 0, 2, 0, catch]);
        }
        table.extend([0, 0]);
        class_with_method(b"()V", &[0, 0xb1, 0x4b, 0xb1], &table)
    }

    #[test]
    fn jvm_handlers_reopen_offline_across_prefix_and_chunk_boundaries() -> Result<()> {
        let staging = Materialization::new(&trust::tests::scratch("jvm-handlers"))?;
        let root = staging.directory();
        let source = root.join("Many.class");
        fs::write(&source, example(211))?;
        let snapshot = snapshot_input(&source, root, MAX_CLASS_BYTES)?;
        let id = &snapshot.binary_id;
        let cache = JvmInputCache::default();
        let previous = build_sweep_batch(&cache, root, id, &[0], &snapshot.path, Profile::V5)?;
        let Isolated::Built(old) = &previous[0] else {
            panic!("expected a v5 pin")
        };
        assert_eq!(old.metadata.status, "partial");
        assert_eq!(old.metadata.exception_table.len(), 64);
        let artifact = build_with_snapshot(root, id, 0, &snapshot.path)?;
        let pin = &artifact.artifact_id;
        let meta = artifact.metadata;
        assert_eq!(meta.status, "complete", "{:?}", meta.diagnostics);
        let inline = meta.exception_table.len();
        assert!((1..64).contains(&inline));
        assert!(serde_json::to_vec(&meta.exception_table)?.len() <= INLINE_BYTES);
        let code = meta.method.unwrap().code.unwrap();
        fs::remove_file(&source)?;
        fs::remove_file(&snapshot.path)?;
        let legacy = handler_page(root, id, 0, &old.artifact_id, 62, 16)?;
        assert_eq!((legacy.declared_count, legacy.available_count), (211, 64));
        assert_eq!(legacy.schema_version, 5);
        assert_eq!(legacy.next_offset, None);
        assert_eq!(legacy.entries.len(), 2);
        let read = |offset, limit| handler_page(root, id, 0, pin, offset, limit);
        let mut i = 0;
        loop {
            let page = read(i, 17)?;
            assert_eq!((page.offset, page.limit), (i, 17));
            assert_eq!(page.table_file_offset, Some(code.exception_table_offset));
            assert_eq!((page.declared_count, page.available_count), (211, 211));
            assert_eq!(page.artifact_id, *pin);
            for entry in page.entries {
                assert_eq!(entry.file_offset, code.exception_table_offset + i * 8);
                assert_eq!(
                    (entry.start_offset, entry.end_offset, entry.handler_offset),
                    (0, 1, 2)
                );
                if i % 2 == 0 {
                    assert_eq!(entry.catch_type_index, 2);
                    assert_eq!(entry.catch_type.unwrap().value, "C");
                } else {
                    assert_eq!(entry.catch_type_index, 0);
                    assert!(entry.catch_type.is_none());
                }
                i += 1;
            }
            if let Some(next) = page.next_offset {
                assert_eq!(next, i);
            } else {
                break;
            }
        }
        assert_eq!(i, 211);
        assert_eq!(read(inline - 1, 3)?.entries.len(), 3);
        assert_eq!(read(inline + 63, 3)?.entries.len(), 3);
        assert!(read(211, 1)?.entries.is_empty());
        for (offset, limit) in [(usize::MAX, 1), (212, 1), (0, 0), (0, 65)] {
            assert!(read(offset, limit).is_err());
        }
        assert!(handler_page(root, id, 0, &"0".repeat(64), 0, 16).is_err());
        assert!(handler_page(root, id, 1, pin, 0, 16).is_err());

        let path = pack_path(&object_directory(root, id, false)?, 0, Profile::CURRENT);
        let (_, mut manifest, _) = open_pack(root, &path, id, 0, Profile::CURRENT)?;
        let damaged = manifest.exception_chunks[1].offset;
        let mut end = manifest.exception_chunks[0].offset;
        manifest.exception_chunks[0].first += 1;
        assert!(validate_index(&manifest, Profile::CURRENT, &mut end).is_err());
        let mut pack = OpenOptions::new().write(true).open(&path)?;
        pack.seek(SeekFrom::Start(damaged))?;
        pack.write_all(b"!")?;
        drop(pack);
        assert!(
            read(inline + 64, 1)
                .unwrap_err()
                .to_string()
                .contains("digest mismatch")
        );
        assert_eq!(read(inline, 1)?.entries.len(), 1);
        assert_eq!(page(root, id, 0, pin, 0, 4)?.lines.len(), 4);
        Ok(())
    }

    #[test]
    fn jvm_handler_limit_supports_the_largest_declared_table() -> Result<()> {
        let staging = Materialization::new(&trust::tests::scratch("jvm-many-handlers"))?;
        let root = staging.directory();
        let source = root.join("Full.class");
        fs::write(&source, example(u16::MAX))?;
        let snapshot = snapshot_input(&source, root, MAX_CLASS_BYTES)?;
        let id = &snapshot.binary_id;
        let artifact = build_with_snapshot(root, id, 0, &snapshot.path)?;
        assert_eq!(
            artifact.metadata.status, "complete",
            "{:?}",
            artifact.metadata.diagnostics
        );
        let last = handler_page(root, id, 0, &artifact.artifact_id, 65533, 64)?;
        assert_eq!(last.next_offset, None);
        assert_eq!((last.declared_count, last.available_count), (65535, 65535));
        assert_eq!(last.entries.len(), 2);
        assert_eq!(
            last.entries[1].file_offset,
            last.table_file_offset.unwrap() + 65534 * 8
        );
        Ok(())
    }
}
