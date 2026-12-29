//! Static discovery of whole DEX files in standard, unencrypted containers.
//! An archive name is evidence only. It never becomes a filesystem path.
//! Each distinct payload uses the same verified DEX store as apk-analyze.

use super::{
    DEFAULT_EXPANDED_BYTES, DexDefinitions, DexInputCache, MAX_JNI_APK_BYTES, Status, Totals,
    artifact, coverage::ComponentIndex, dex, dex_pseudocode_store, dex_sweep, error_status,
    message, unsupported, validate_binary_id,
};
use crate::store::{open_snapshot_with_max_bytes, verified_container};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{Read, Seek},
    path::Path,
};

#[path = "android_apk_layers.rs"]
mod layers;

pub const DEFAULT_DEPTH: usize = 6;
const MAX_DEPTH: usize = 12;
const MAX_NODES: usize = 1024;
const MAX_ISSUES: usize = 64;
const MAX_ENTRIES: usize = 100_000;

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Options {
    pub workers: usize,
    pub max_input_bytes: u64,
    pub max_expanded_bytes: u64,
    pub max_depth: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            workers: 1,
            max_input_bytes: MAX_JNI_APK_BYTES,
            max_expanded_bytes: DEFAULT_EXPANDED_BYTES,
            max_depth: DEFAULT_DEPTH,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Zip,
    Gzip,
    Zlib,
    Dex,
    CompactDex,
    Unknown,
}

impl Kind {
    fn detect(bytes: &[u8]) -> Self {
        match bytes {
            [b'd', b'e', b'x', b'\n', ..] => Self::Dex,
            [b'c', b'd', b'e', b'x', ..] => Self::CompactDex,
            [b'P', b'K', 3, 4, ..] | [b'P', b'K', 5, 6, ..] => Self::Zip,
            [0x1f, 0x8b, 8, ..] => Self::Gzip,
            [a, b, ..]
                if a & 15 == 8
                    && a >> 4 <= 7
                    && u16::from_be_bytes([*a, *b]).is_multiple_of(31) =>
            {
                Self::Zlib
            }
            _ => Self::Unknown,
        }
    }

    fn dex(self) -> bool {
        matches!(self, Self::Dex | Self::CompactDex)
    }
}

/// Node indices refer to the report's breadth-first nodes array. Duplicates
/// keep their own parent and ZIP index but share the original analysis.
#[derive(Debug, Serialize)]
pub struct Node {
    pub parent: Option<usize>,
    pub depth: usize,
    pub zip_index: Option<usize>,
    pub name: Option<String>,
    pub origin_id: Option<String>,
    pub binary_id: String,
    pub size: u64,
    pub kind: Kind,
    pub duplicate_of: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct Issue {
    pub node: usize,
    pub zip_index: Option<usize>,
    pub status: Status,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct DexResult {
    pub node: usize,
    pub root_dex: bool,
    pub version: String,
    pub logical_files: usize,
    pub classes: usize,
    pub definitions: DexDefinitions,
    pub sweep: dex_sweep::Progress,
}

/// Only the root APK's binary manifest is used. Seeing a class in a child
/// container does not establish that Android loads it.
#[derive(Debug, Serialize)]
pub struct Matches {
    pub distinct_classes: usize,
    pub unresolved_declarations: usize,
    pub unreadable_class_names: usize,
    pub in_root_dex: usize,
    pub in_all_dex: usize,
    pub additional: usize,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub binary_id: String,
    pub coverage: &'static str,
    pub options: Options,
    pub archive_entries: usize,
    pub ignored_files: usize,
    pub charged_bytes: u64,
    pub nodes: Vec<Node>,
    pub dex: Vec<DexResult>,
    pub root_methods: Totals,
    pub non_root_methods: Totals,
    pub dex_definitions: DexDefinitions,
    pub component_matches: Option<Matches>,
    pub problem_count: usize,
    pub issues: Vec<Issue>,
    pub status: Status,
}

struct Scan<'a> {
    root: &'a Path,
    report: Report,
    first: HashMap<String, usize>,
    root_dex: HashSet<String>,
    components: Option<ComponentIndex>,
    manifests: usize,
}

impl Options {
    pub fn validate(self) -> Result<()> {
        ensure!(
            (1..=dex_sweep::MAX_SWEEP_WORKERS).contains(&self.workers),
            "workers must be 1 to {}",
            dex_sweep::MAX_SWEEP_WORKERS
        );
        ensure!(
            (1..=MAX_DEPTH).contains(&self.max_depth),
            "max_depth must be 1 to {MAX_DEPTH}"
        );
        ensure!(
            self.max_input_bytes > 0 && self.max_expanded_bytes > 0,
            "unpack byte limits must be positive"
        );
        Ok(())
    }

    /// Traverse an imported APK, APK set, ordinary archive, compressed stream
    /// or standalone DEX. A repeated run reuses verified method results.
    pub fn analyze(mut self, root: &Path, binary_id: &str) -> Result<Report> {
        self.validate()?;
        validate_binary_id(binary_id)?;
        self.max_input_bytes = self.max_input_bytes.min(MAX_JNI_APK_BYTES);
        let id = binary_id.to_ascii_lowercase();
        let path = open_snapshot_with_max_bytes(root, &id, Some(self.max_input_bytes))?;
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        let kind = prefix(&mut file, size)?;
        let mut scan = Scan {
            root,
            report: Report {
                schema_version: 1,
                binary_id: id.clone(),
                options: self,
                coverage: "Static DEX analysis only. Counts are per distinct binary. Root DEX means a standalone input or outer classes*.dex. Non-root code may be unrelated. No runtime execution or protected-code recovery.",
                archive_entries: 0,
                ignored_files: 0,
                charged_bytes: 0,
                nodes: Vec::new(),
                dex: Vec::new(),
                root_methods: Totals::default(),
                non_root_methods: Totals::default(),
                dex_definitions: DexDefinitions::default(),
                component_matches: None,
                problem_count: 0,
                issues: Vec::new(),
                status: Status::Unsupported,
            },
            first: HashMap::new(),
            root_dex: HashSet::new(),
            components: None,
            manifests: 0,
        };
        scan.add(Node {
            parent: None,
            depth: 0,
            zip_index: None,
            name: None,
            origin_id: None,
            binary_id: id,
            size,
            kind,
            duplicate_of: None,
        });
        // Breadth first, so a deep alias never pre-empts a shallower path.
        let mut cursor = 0;
        while cursor < scan.report.nodes.len() {
            let n = &scan.report.nodes[cursor];
            if !n.kind.dex()
                && n.duplicate_of.is_none()
                && let Err(error) = scan.expand(cursor)
            {
                scan.issue(cursor, None, error);
            }
            cursor += 1;
        }
        scan.decompile();
        Ok(scan.report)
    }
}

fn prefix(mut reader: impl Read, size: u64) -> Result<Kind> {
    let mut bytes = [0u8; 8];
    let head = &mut bytes[..size.min(8) as usize];
    reader.read_exact(head)?;
    Ok(Kind::detect(head))
}

impl Scan<'_> {
    fn add(&mut self, mut node: Node) {
        let index = self.report.nodes.len();
        if node.kind.dex()
            && (node.parent.is_none()
                || (node.parent == Some(0)
                    && node
                        .name
                        .as_deref()
                        .and_then(artifact::apk_dex_ordinal)
                        .is_some()))
        {
            self.root_dex.insert(node.binary_id.clone());
        }
        let first = *self.first.entry(node.binary_id.clone()).or_insert(index);
        if first != index {
            node.duplicate_of = Some(first);
        }
        self.report.nodes.push(node);
    }

    fn issue(&mut self, node: usize, zip_index: Option<usize>, error: anyhow::Error) {
        self.report.problem_count += 1;
        let status = error_status(&error);
        if status == Status::Failed {
            self.report.status = Status::Failed;
        }
        if self.report.issues.len() < MAX_ISSUES {
            self.report.issues.push(Issue {
                node,
                zip_index,
                status,
                message: message(&error),
            });
        }
    }

    fn expand(&mut self, index: usize) -> Result<()> {
        let node = &self.report.nodes[index];
        if node.kind == Kind::Unknown {
            return Err(unsupported("unrecognized input or decoded stream"));
        }
        if node.depth >= self.report.options.max_depth {
            return Err(unsupported("container depth limit reached"));
        }
        if self.report.nodes.len() >= MAX_NODES {
            return Err(unsupported("container node limit reached"));
        }
        let limit = self.report.options.max_input_bytes;
        let path = open_snapshot_with_max_bytes(self.root, &node.binary_id, Some(limit))?;
        let (mut file, start) = verified_container(&path, &node.binary_id, limit)?;
        file.rewind()?;
        ensure!(
            start.len() == node.size && prefix(&mut file, node.size)? == node.kind,
            "container header changed"
        );
        file.rewind()?;
        if node.kind == Kind::Zip {
            self.zip(index, &path, &mut file, &start)?;
        } else {
            self.inflate(index, &mut file)?;
        }
        let end = file.metadata()?;
        ensure!(
            end.len() == start.len() && end.modified()? == start.modified()?,
            "container changed during analysis"
        );
        Ok(())
    }

    fn decompile(&mut self) {
        let cache = DexInputCache::default();
        let mut root_matches = 0;
        // Inventory outer definitions first, regardless of ZIP order.
        for direct in [true, false] {
            for i in 0..self.report.nodes.len() {
                let node = &self.report.nodes[i];
                if !node.kind.dex()
                    || node.duplicate_of.is_some()
                    || self.root_dex.contains(&node.binary_id) != direct
                {
                    continue;
                }
                let result = match self.dex_result(&cache, i, direct) {
                    Ok(result) => result,
                    Err(error) => {
                        self.issue(i, None, error);
                        continue;
                    }
                };
                let p = &result.sweep;
                let counts = Totals {
                    complete: p.complete,
                    partial: p.partial,
                    failed: p.failed,
                    pending: p.pending,
                    unsupported: p.unsupported,
                };
                if direct {
                    self.report.root_methods.merge(counts);
                } else {
                    self.report.non_root_methods.merge(counts);
                }
                self.report.dex_definitions.merge(result.definitions);
                self.report.dex.push(result);
            }
            if direct && let Some(index) = &self.components {
                root_matches = index.matched();
            }
        }
        if let Some(index) = self.components.take() {
            let report = index.counts();
            self.report.component_matches = Some(Matches {
                distinct_classes: report.distinct_classes,
                unresolved_declarations: report.unresolved_declarations,
                unreadable_class_names: report.unreadable_class_names,
                in_root_dex: root_matches,
                in_all_dex: report.matched_classes,
                additional: report.matched_classes - root_matches,
            });
        }
        if !self.report.dex.is_empty() {
            // Even a complete sweep does not imply whole-application coverage.
            self.report.status = Status::Partial;
        }
    }

    fn dex_result(
        &mut self,
        cache: &DexInputCache,
        node: usize,
        root_dex: bool,
    ) -> Result<DexResult> {
        let id = &self.report.nodes[node].binary_id;
        let path =
            open_snapshot_with_max_bytes(self.root, id, Some(self.report.options.max_input_bytes))?;
        let mut sweep = dex_sweep::prepare_with_snapshot(cache, self.root, id, &path)?;
        if sweep.pending != 0 {
            let runner = dex_sweep::Runner::open(self.root, id, &sweep.sweep_id)?;
            sweep = runner.run_to_completion_with_snapshot(
                cache,
                self.report.options.workers,
                || Ok(path.clone()),
            )?;
        }
        let (headers, definitions) = dex_pseudocode_store::with_snapshot_inventory(
            cache,
            self.root,
            id,
            &path,
            |bytes, inventory| {
                let headers = match &mut self.components {
                    Some(index) => index.scan(bytes, false),
                    None => dex::file_headers(bytes, None),
                }
                .map_err(|(_, issue)| anyhow::anyhow!(issue.message))?;
                let mut definitions = DexDefinitions::default();
                for m in inventory {
                    definitions.count(m);
                }
                Ok((headers, definitions))
            },
        )?;
        ensure!(
            sweep.method_count == definitions.total(),
            "DEX sweep and definitions disagree"
        );
        Ok(DexResult {
            node,
            root_dex,
            version: headers[0].version.clone(),
            logical_files: headers.len(),
            classes: headers.iter().map(|h| h.class_defs.count).sum(),
            definitions,
            sweep,
        })
    }
}

#[cfg(test)]
#[path = "android_apk_unpack_tests.rs"]
mod tests;
