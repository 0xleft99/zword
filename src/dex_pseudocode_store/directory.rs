//! Hierarchical chunk index for long methods. A completed group is flushed
//! inline after its data. A seek verifies the selected directory block before
//! trusting its offsets, then verifies just the selected line chunks.
//! Short methods and all historical pins retain a single manifest.
use super::*;

pub(super) const GROUP: usize = 128;
pub(super) const BYTES: u64 = 32 * 1024;
pub(super) const PER_CHUNK: u64 = BYTES / GROUP as u64;

pub(super) fn flush(
    output: &mut impl Write,
    chunks: &mut Vec<Chunk>,
    groups: &mut Vec<Chunk>,
    written: &mut u64,
) -> Result<()> {
    let first_row = chunks
        .first()
        .context("empty Dalvik directory block")?
        .first_row;
    let row_count = chunks.iter().map(|chunk| chunk.row_count).sum();
    let data = serde_json::to_vec(&chunks)?;
    ensure!(
        chunks.len() <= GROUP && data.len() as u64 <= BYTES,
        "Dalvik directory block exceeds its size bound"
    );
    groups.push(write_chunk(output, &data, *written, first_row, row_count)?);
    *written += data.len() as u64;
    chunks.clear();
    Ok(())
}

fn check_chunks(
    chunks: &[Chunk],
    mut row: usize,
    mut at: u64,
    end: usize,
    limit: u64,
) -> Result<()> {
    for chunk in chunks {
        validate_binary_id(&chunk.sha256)?;
        ensure!(
            chunk.first_row == row
                && (1..=MAX_PAGE).contains(&chunk.row_count)
                && chunk.offset == at
                && (1..=MAX_PAGE_BYTES as u64).contains(&chunk.length),
            "invalid Dalvik pseudocode chunk bounds"
        );
        row = row
            .checked_add(chunk.row_count)
            .context("Dalvik row overflow")?;
        at = at
            .checked_add(chunk.length)
            .context("Dalvik payload overflow")?;
    }
    ensure!(
        row == end && at == limit,
        "invalid Dalvik pseudocode payload size"
    );
    Ok(())
}

// At most one unfinished block per level. When a block fills, its
// authenticated descriptor becomes one child of the next higher block.
// An entire DEX has fewer than 2^31 code units. Even a one-row leaf
// layout fits within four levels below the manifest.
const MAX_DEPTH: u8 = 4;

#[derive(Default)]
pub(super) struct Parents(Vec<Vec<Chunk>>);

impl Parents {
    pub(super) fn push(
        &mut self,
        out: &mut impl Write,
        groups: &mut Vec<Chunk>,
        at: &mut u64,
    ) -> Result<()> {
        if groups.len() < GROUP {
            return Ok(());
        }
        if self.0.is_empty() {
            self.0.push(Vec::new());
        }
        flush(out, groups, &mut self.0[0], at)?;
        let mut level = 0;
        while self.0[level].len() == GROUP {
            ensure!(
                level + 2 < usize::from(MAX_DEPTH),
                "Dalvik directory exceeds the DEX address space"
            );
            if level + 1 == self.0.len() {
                self.0.push(Vec::new());
            }
            let (before, after) = self.0.split_at_mut(level + 1);
            flush(out, &mut before[level], &mut after[0], at)?;
            level += 1;
        }
        Ok(())
    }

    pub(super) fn active(&self) -> bool {
        !self.0.is_empty()
    }

    pub(super) fn finish(
        mut self,
        out: &mut impl Write,
        groups: &mut Vec<Chunk>,
        at: &mut u64,
    ) -> Result<u8> {
        if self.0.is_empty() {
            return Ok(0);
        }
        if !groups.is_empty() {
            flush(out, groups, &mut self.0[0], at)?;
        }
        for i in 1..self.0.len() {
            let (before, after) = self.0.split_at_mut(i);
            if !before[i - 1].is_empty() {
                flush(out, &mut before[i - 1], &mut after[0], at)?;
            }
        }
        let levels = u8::try_from(self.0.len())?;
        *groups = self.0.pop().context("missing Dalvik directory root")?;
        Ok(levels)
    }
}

fn validate_groups(
    groups: &[Chunk],
    depth: u8,
    mut row: usize,
    mut at: u64,
    end: usize,
    limit: u64,
) -> Result<()> {
    ensure!(
        (1..=MAX_DEPTH).contains(&depth),
        "invalid Dalvik directory depth"
    );
    let mut max_rows = MAX_PAGE;
    let mut max_bytes = MAX_PAGE_BYTES as u64;
    for current in 0..depth {
        max_rows = max_rows.saturating_mul(GROUP);
        max_bytes = (max_bytes + if current == 0 { 0 } else { BYTES }) * GROUP as u64;
    }
    for group in groups {
        validate_binary_id(&group.sha256)?;
        ensure!(
            group.first_row == row
                && (1..=max_rows).contains(&group.row_count)
                && group.offset > at
                && group.offset - at <= max_bytes
                && (1..=BYTES).contains(&group.length),
            "invalid Dalvik directory block bounds"
        );
        row = row
            .checked_add(group.row_count)
            .context("Dalvik row overflow")?;
        at = group
            .offset
            .checked_add(group.length)
            .context("Dalvik directory offset overflow")?;
    }
    ensure!(row == end && at == limit, "invalid Dalvik directory extent");
    Ok(())
}

impl Manifest {
    pub(super) fn validate_directory(&self, profile: Profile, payload_bytes: u64) -> Result<()> {
        let levels = self.parents.unwrap_or(0);
        let rows = self
            .metadata
            .line_count
            .checked_add(self.metadata.handler_page_count)
            .context("Dalvik row count overflow")?;
        ensure!(
            self.parents.is_none()
                || (profile >= Profile::V8
                    && levels > 0
                    && levels < MAX_DEPTH
                    && !self.groups.is_empty()),
            "invalid Dalvik index height"
        );
        if profile >= Profile::V8 {
            ensure!(
                self.chunks.len() <= GROUP && self.groups.len() <= GROUP,
                "oversized Dalvik directory root"
            );
        }
        if self.groups.is_empty() {
            return check_chunks(&self.chunks, 0, 0, rows, payload_bytes);
        }
        ensure!(
            profile >= Profile::V7 && self.chunks.is_empty(),
            "mixed Dalvik chunk indexes"
        );
        validate_groups(&self.groups, levels + 1, 0, 0, rows, payload_bytes)
    }

    pub(super) fn select(
        &mut self,
        input: &mut segments::Reader<'_>,
        offset: usize,
        end: usize,
    ) -> Result<()> {
        if self.groups.is_empty() || offset >= end {
            return Ok(());
        }
        select_groups(
            &self.groups,
            self.parents.unwrap_or(0) + 1,
            0,
            input,
            offset..end,
            &mut self.chunks,
        )
    }
}

fn select_groups(
    groups: &[Chunk],
    depth: u8,
    start: u64,
    input: &mut segments::Reader<'_>,
    rows: std::ops::Range<usize>,
    out: &mut Vec<Chunk>,
) -> Result<()> {
    let first = groups.partition_point(|chunk| chunk.first_row + chunk.row_count <= rows.start);
    for (i, group) in groups.iter().enumerate().skip(first) {
        if group.first_row >= rows.end {
            break;
        }
        let data_start = if i == 0 {
            start
        } else {
            let previous = &groups[i - 1];
            previous.offset + previous.length
        };
        let end = group.first_row + group.row_count;
        let mut data = vec![0; group.length as usize];
        input.read(group.offset, &mut data)?;
        ensure!(
            digest(&data) == group.sha256,
            "Dalvik directory block digest mismatch"
        );
        let entries: Vec<Chunk> = serde_json::from_slice(&data)?;
        ensure!(
            (1..=GROUP).contains(&entries.len()),
            "invalid Dalvik directory block size"
        );
        if depth > 1 {
            validate_groups(
                &entries,
                depth - 1,
                group.first_row,
                data_start,
                end,
                group.offset,
            )?;
            select_groups(&entries, depth - 1, data_start, input, rows.clone(), out)?;
        } else {
            check_chunks(&entries, group.first_row, data_start, end, group.offset)?;
            out.extend(
                entries
                    .into_iter()
                    .filter(|c| c.first_row < rows.end && c.first_row + c.row_count > rows.start),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn recursive_directory_verifies_every_level_on_a_straddling_seek() -> Result<()> {
    let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-index"))?;
    let root = staging.directory();
    let id = &digest(b"directory test");
    let path = root.join("tree");
    let mut out = BufWriter::new(File::create(&path)?);
    let mut groups = Vec::new();
    let mut leaves = Vec::new();
    let mut parents = Parents::default();
    let mut at = 0;
    // One short leaf per block, so the second parent level can be
    // exercised independently of the page packing policy.
    let boundary = GROUP * GROUP;
    for row in 0..=boundary {
        leaves.push(write_chunk(&mut out, b"x", at, row, 1)?);
        at += 1;
        flush(&mut out, &mut leaves, &mut groups, &mut at)?;
        parents.push(&mut out, &mut groups, &mut at)?;
    }
    let depth = parents.finish(&mut out, &mut groups, &mut at)?;
    assert_eq!(depth, 2);
    out.flush()?;
    drop(out);
    assert_eq!(path.metadata()?.len(), at);
    let mut manifest = Manifest {
        metadata: new_metadata(id, (0, 0), Profile::V8),
        chunks: Vec::new(),
        groups,
        parents: Some(depth),
        external_bytes: None,
    };
    manifest.metadata.line_count = boundary + 1;
    manifest.validate_directory(Profile::V8, at)?;
    assert!(manifest.validate_directory(Profile::V7, at).is_err());
    assert!(manifest.validate_directory(Profile::V8, at - 1).is_err());
    let mut input = segments::Reader {
        root,
        dir: root,
        id,
        file: File::open(&path)?,
        start: 0,
        external: None,
        active: None,
    };
    manifest.select(&mut input, boundary - 1, boundary + 1)?;
    assert_eq!(manifest.chunks.len(), 2);
    for (idx, chunk) in manifest.chunks.iter().enumerate() {
        assert_eq!(chunk.first_row, boundary - 1 + idx);
        let mut single = [0];
        input.read(chunk.offset, &mut single)?;
        assert_eq!(digest(&single), chunk.sha256);
    }
    manifest.chunks.clear();
    let mut file = OpenOptions::new().write(true).open(&path)?;
    file.seek(SeekFrom::Start(manifest.groups[0].offset))?;
    file.write_all(b"!")?;
    assert!(
        manifest
            .select(&mut input, boundary - 1, boundary + 1)
            .is_err()
    );
    manifest.select(&mut input, boundary, boundary + 1)?;
    assert_eq!(manifest.chunks.len(), 1);
    Ok(())
}
