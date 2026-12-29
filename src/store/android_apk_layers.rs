//! One bounded pass per container. Only whole, independently recognizable
//! inputs are eligible. There is no offset search or fallback to raw bytes.

use super::{Kind, MAX_ENTRIES, MAX_NODES, Node, Scan, prefix};
use crate::{
    android_resources::xml,
    store::{
        android_apk::{MAX_DIRECTORY_BYTES, MAX_JNI_MEMBER_NAME_BYTES, coverage::ComponentIndex},
        package::{Publication, unsupported},
        save_child_origin, snapshot_reader,
    },
};
use anyhow::{Result, ensure};
use flate2::{Decompress, FlushDecompress, Status};
use std::{
    fs::{File, Metadata},
    io::{self, BufRead, BufReader, Read},
    path::Path,
};
use zip::{ZipReadOptions, read::OwnedZipFileEntry, unstable::read::ZipIterable};

impl Scan<'_> {
    pub(super) fn zip(
        &mut self,
        parent: usize,
        path: &Path,
        file: &mut File,
        start: &Metadata,
    ) -> Result<()> {
        let entries = {
            let mut source = ZipIterable::try_new(&mut *file, zip::read::Config::default())?
                .enforce_header_consistency(true);
            if source.len() > MAX_ENTRIES - self.report.archive_entries {
                return Err(unsupported("cumulative ZIP entry limit reached"));
            }
            self.report.archive_entries += source.len();
            let mut entries: Vec<OwnedZipFileEntry> = Vec::with_capacity(source.len());
            for item in source.files()? {
                let entry = item?;
                if entries.is_empty()
                    && start.len().saturating_sub(entry.central_header_start())
                        > MAX_DIRECTORY_BYTES
                {
                    return Err(unsupported("ZIP directory exceeds 32 MiB"));
                }
                entries.push(entry.into());
            }
            entries
        };
        for (index, entry) in entries.iter().enumerate() {
            if entry.is_dir() {
                continue;
            }
            if self.report.nodes.len() >= MAX_NODES {
                return Err(unsupported("container node limit reached"));
            }
            if let Err(error) = self.member(parent, path, file, start, entry, index) {
                self.issue(parent, Some(index), error);
            }
        }
        Ok(())
    }

    fn member(
        &mut self,
        parent: usize,
        path: &Path,
        file: &mut File,
        start: &Metadata,
        entry: &OwnedZipFileEntry,
        index: usize,
    ) -> Result<()> {
        let name = entry.name()?;
        ensure!(
            name.len() <= MAX_JNI_MEMBER_NAME_BYTES
                && !name.contains(['\0', '\\', ':'])
                && !name.split('/').any(|part| matches!(part, "" | "." | "..")),
            "invalid ZIP member name"
        );
        let manifest = parent == 0 && name == "AndroidManifest.xml";
        if manifest {
            self.manifests += 1;
            if self.manifests > 1 {
                self.components = None;
                return Err(unsupported("ambiguous root manifest"));
            }
        }
        if entry.encrypted() {
            return Err(unsupported("encrypted ZIP entry"));
        }
        if !entry.is_file() {
            return Err(unsupported("non-file ZIP entry"));
        }
        let opt = self.report.options;
        // Charge before decompression, even for malformed or ignored members.
        let cost = entry.size().max(entry.compressed_size());
        if cost > opt.max_input_bytes || cost > opt.max_expanded_bytes - self.report.charged_bytes {
            return Err(unsupported(
                "ZIP member exceeds input or cumulative expansion limit",
            ));
        }
        self.report.charged_bytes += cost;
        let kind = {
            let mut input = entry
                .as_ref()
                .with_reader(file, ZipReadOptions::default())?;
            if manifest {
                if entry.size() > xml::MAX_INPUT_BYTES as u64 {
                    return Err(unsupported("manifest size limit reached"));
                }
                let mut bytes = Vec::new();
                input.take(entry.size() + 1).read_to_end(&mut bytes)?;
                ensure!(bytes.len() as u64 == entry.size(), "manifest size mismatch");
                let (summary, names) = xml::component_summary(&bytes)?;
                self.components = ComponentIndex::from_manifest(&summary, names);
                ensure!(self.components.is_some(), "cannot resolve root manifest");
                return Ok(());
            }
            prefix(&mut input, entry.size())?
        };
        if kind == Kind::Unknown {
            if name.ends_with(".dex") || name.ends_with(".cdex") {
                return Err(unsupported("DEX name without a recognized file header"));
            }
            self.report.ignored_files += 1;
            return Ok(());
        }
        // Reopen only recognized entries. Publication requires the exact
        // decoded size and ZIP CRC, including for repeated bytes.
        let (child, publication) = Publication::read_zip(
            self.root,
            path,
            file,
            entry.as_ref(),
            index,
            opt.max_input_bytes,
        )?;
        let end = file.metadata()?;
        ensure!(
            end.len() == start.len() && end.modified()? == start.modified()?,
            "ZIP changed during member read"
        );
        let parent_node = &self.report.nodes[parent];
        let (snapshot, origin_id) =
            publication.publish(self.root, &child, &parent_node.binary_id)?;
        self.add(Node {
            parent: Some(parent),
            depth: parent_node.depth + 1,
            zip_index: Some(index),
            name: Some(name.into_owned()),
            origin_id,
            binary_id: snapshot.binary_id,
            size: snapshot.size,
            kind,
            duplicate_of: None,
        });
        Ok(())
    }

    pub(super) fn inflate(&mut self, parent: usize, file: &mut File) -> Result<()> {
        let opt = self.report.options;
        let cap = opt
            .max_input_bytes
            .min(opt.max_expanded_bytes - self.report.charged_bytes);
        if cap == 0 {
            return Err(unsupported("no expansion budget for compressed stream"));
        }
        let node = &self.report.nodes[parent];
        let mut input = StrictStream {
            source: BufReader::new(file),
            engine: if node.kind == Kind::Gzip {
                Decompress::new_gzip(15)
            } else {
                Decompress::new(true)
            },
            finished: false,
        };
        let staged = snapshot_reader(&mut input, self.root, cap);
        let consumed = input.engine.total_out();
        self.report.charged_bytes += consumed.min(cap);
        if consumed > cap {
            return Err(unsupported("inflated stream exceeds byte limit"));
        }
        let snapshot = staged?;
        ensure!(
            input.finished && snapshot.size == consumed,
            "compressed stream incomplete"
        );
        let kind = prefix(File::open(&snapshot.path)?, snapshot.size)?;
        let origin_id = save_child_origin(
            self.root,
            &serde_json::json!({
                "schema_version":1, "selection":"compressed_stream", "compression":node.kind,
                "binary_id":snapshot.binary_id,"size":snapshot.size,"parent_binary_id":node.binary_id
            }),
        )?;
        self.add(Node {
            parent: Some(parent),
            depth: node.depth + 1,
            zip_index: None,
            name: None,
            origin_id: Some(origin_id),
            binary_id: snapshot.binary_id,
            size: snapshot.size,
            kind,
            duplicate_of: None,
        });
        Ok(())
    }
}

/// Require a single intact stream, including its trailer. A truncated stream
/// can already have emitted every byte of an otherwise valid DEX.
struct StrictStream<R> {
    source: R,
    engine: Decompress,
    finished: bool,
}

impl<R: BufRead> Read for StrictStream<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.finished || out.is_empty() {
            return Ok(0);
        }
        loop {
            let input = self.source.fill_buf()?;
            let before_in = self.engine.total_in();
            let before_out = self.engine.total_out();
            let state = self.engine.decompress(input, out, FlushDecompress::None)?;
            let read = (self.engine.total_in() - before_in) as usize;
            let produced = (self.engine.total_out() - before_out) as usize;
            self.source.consume(read);
            if state == Status::StreamEnd {
                if !self.source.fill_buf()?.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing compressed data",
                    ));
                }
                self.finished = true;
                return Ok(produced);
            }
            if produced != 0 {
                return Ok(produced);
            }
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated compressed stream",
                ));
            }
        }
    }
}
