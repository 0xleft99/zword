//! Structural layout pages. Leaves contain independently compressed JSON
//! instruction arrays. An internal node contains the start, size and hash of
//! each child record. Children precede their parent in the file, so a writer
//! needs no seeks and retains at most one unfinished node at each level.
//! The manifest authenticates the root. No read depends on the DEX snapshot.
use super::*;
use flate2::{Compression, bufread::ZlibDecoder, write::ZlibEncoder};

const FANOUT: usize = 64;

/// Number of child records at the root, and directory levels below it.
/// A DEX code unit is two bytes, so even the full u32 file range fits in
/// four directory levels. Derive depth from the row count on every read.
fn shape(mut leaves: usize) -> (usize, u8) {
    let mut depth = 0;
    while leaves >= FANOUT {
        leaves = leaves.div_ceil(FANOUT);
        depth += 1;
    }
    (leaves, depth)
}

#[derive(Default)]
pub(super) struct Writer {
    levels: Vec<Vec<Chunk>>,
    position: u64,
}

impl Writer {
    pub(super) fn write(
        &mut self,
        out: &mut impl Write,
        rows: &mut Vec<DexInstruction>,
    ) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let bytes = serde_json::to_vec(&rows)?;
        ensure!(
            bytes.len() as u64 <= MAX_CHUNK_BYTES,
            "DEX instruction chunk exceeds the size limit"
        );
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&bytes)?;
        let page = encoder.finish()?;
        self.record(out, 0, &page)?;
        rows.clear();
        Ok(())
    }

    fn record(&mut self, out: &mut impl Write, level: usize, bytes: &[u8]) -> Result<()> {
        let length = bytes.len() as u64;
        ensure!(
            (1..=MAX_CHUNK_BYTES).contains(&length),
            "invalid DEX page length"
        );
        let item = Chunk {
            offset: self.position,
            length,
            sha256: digest(bytes),
        };
        out.write_all(bytes)?;
        self.position = self
            .position
            .checked_add(length)
            .context("DEX page position overflow")?;
        if level == self.levels.len() {
            self.levels.push(Vec::new());
        }
        self.levels[level].push(item);
        if self.levels[level].len() == FANOUT {
            self.flush(out, level)?;
        }
        Ok(())
    }

    fn flush(&mut self, out: &mut impl Write, level: usize) -> Result<()> {
        let bytes = serde_json::to_vec(&self.levels[level])?;
        self.levels[level].clear();
        self.record(out, level + 1, &bytes)
    }

    pub(super) fn finish(mut self, out: &mut impl Write, manifest: &mut Manifest) -> Result<()> {
        let mut level = 0;
        while level + 1 < self.levels.len() {
            if !self.levels[level].is_empty() {
                self.flush(out, level)?;
            }
            level += 1;
        }
        manifest.depth = level as u8;
        manifest.chunks = self.levels.pop().unwrap_or_default();
        validate(manifest, self.position)
    }
}

pub(super) fn validate(manifest: &Manifest, end: u64) -> Result<()> {
    let m = &manifest.metadata;
    let leaves = m.instruction_count.div_ceil(CHUNK_ROWS);
    let (count, depth) = match m.schema_version {
        LEGACY_SCHEMA => {
            ensure!(
                m.instruction_count <= LEGACY_ROWS,
                "invalid legacy DEX instruction count"
            );
            (leaves, 0)
        }
        SCHEMA_VERSION => {
            ensure!(
                m.instruction_count <= m.decoded_code_units
                    && m.decoded_code_units as u64 <= m.input_size.min(FORMAT_BYTES) / 2
                    && m.code_item
                        .as_ref()
                        .map_or(m.decoded_code_units == 0, |c| m.decoded_code_units
                            <= c.instruction_code_units),
                "invalid DEX instruction count"
            );
            shape(leaves)
        }
        _ => anyhow::bail!("invalid DEX layout schema"),
    };
    ensure!(manifest.depth == depth, "invalid DEX page index depth");
    validate_node(&manifest.chunks, count, depth, 0, end)
}

fn validate_node(
    chunks: &[Chunk],
    count: usize,
    depth: u8,
    mut start: u64,
    end: u64,
) -> Result<()> {
    ensure!(chunks.len() == count, "invalid DEX page index count");
    for chunk in chunks {
        ensure!(
            if depth == 0 {
                chunk.offset == start
            } else {
                chunk.offset > start
            } && (1..=MAX_CHUNK_BYTES).contains(&chunk.length)
                && chunk.sha256.len() == 64
                && chunk.sha256.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid DEX artifact chunk bounds"
        );
        start = chunk
            .offset
            .checked_add(chunk.length)
            .context("DEX artifact chunk offset overflow")?;
    }
    ensure!(start == end, "invalid DEX artifact payload size");
    Ok(())
}

fn read_record(input: &mut (impl Read + Seek), chunk: &Chunk) -> Result<Vec<u8>> {
    input.seek(SeekFrom::Start(chunk.offset))?;
    let mut bytes = vec![0; chunk.length as usize];
    input.read_exact(&mut bytes)?;
    ensure!(
        digest(&bytes) == chunk.sha256,
        "DEX instruction chunk digest mismatch"
    );
    Ok(bytes)
}

pub(super) fn load(
    input: &mut (impl Read + Seek),
    manifest: &Manifest,
    mut index: usize,
) -> Result<Vec<DexInstruction>> {
    let mut leaves = manifest.metadata.instruction_count.div_ceil(CHUNK_ROWS);
    let mut depth = manifest.depth;
    let mut base = 0;
    let mut current;
    let mut children = &manifest.chunks;
    while depth != 0 {
        let stride = FANOUT.pow(u32::from(depth));
        let position = index / stride;
        let dir = children.get(position).context("invalid DEX page ordinal")?;
        if position > 0 {
            let prev = &children[position - 1];
            // Already checked by validate_node.
            base = prev.offset + prev.length;
        }
        let end = dir.offset;
        let data = read_record(input, dir)?;
        leaves = (leaves - position * stride).min(stride);
        index %= stride;
        depth -= 1;
        current = serde_json::from_slice::<Vec<Chunk>>(&data)?;
        validate_node(&current, leaves.div_ceil(stride / FANOUT), depth, base, end)?;
        children = &current;
    }
    let bytes = read_record(
        input,
        children.get(index).context("invalid DEX leaf ordinal")?,
    )?;
    if manifest.metadata.schema_version == LEGACY_SCHEMA {
        return Ok(serde_json::from_slice(&bytes)?);
    }
    let mut decoder = ZlibDecoder::new(&bytes[..]);
    let mut plain = Vec::new();
    decoder
        .by_ref()
        .take(MAX_CHUNK_BYTES + 1)
        .read_to_end(&mut plain)?;
    ensure!(
        plain.len() as u64 <= MAX_CHUNK_BYTES && decoder.total_in() == bytes.len() as u64,
        "invalid compressed DEX instruction chunk"
    );
    Ok(serde_json::from_slice(&plain)?)
}
