//! Bounded interactive windows and a streaming whole-package pass use
//! the same verified inputs, dependency resolver and native sweep keys.

use super::*;
use crate::{
    discovery::{DiscoveryLimits, DiscoveryStatus},
    macho_meta_query,
    native_view::ImageSource,
    sweep,
};
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Debug, Serialize)]
pub struct ImageReport {
    pub index: usize,
    pub member: Arc<Member>,
    pub slice: Option<Slice>,
    pub binary_id: Option<String>,
    pub architecture: Option<&'static str>,
    pub cpu_type: Option<u32>,
    pub cpu_subtype: Option<u32>,
    pub platform: Option<u32>,
    pub file_type: Option<u32>,
    pub entry: Option<u64>,
    pub encryption: Option<ImageEncryption>,
    pub install_name: Option<String>,
    pub run_paths: Vec<String>,
    pub status: Status,
    pub issues: Vec<String>,
    pub metadata: Value,
    pub link_offset: usize,
    pub link_total: usize,
    pub next_link_offset: Option<usize>,
    pub dependencies: Vec<Dependency>,
    pub unscoped_imports: usize,
    pub sweep: Option<sweep::SweepProgress>,
    pub run: Option<NativeRun>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub binary_id: String,
    pub status: Status,
    pub scope: &'static str,
    pub resolution: &'static str,
    pub inventory: Inventory,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub images: Vec<ImageReport>,
}

#[derive(Debug, Clone, Copy)]
pub struct FullOptions {
    pub workers: usize,
    pub candidate_deadline: Duration,
    pub max_input_bytes: u64,
    pub max_expanded_bytes: u64,
    /// Skip native sweeps only when explicitly requesting metadata.
    pub metadata_only: bool,
}

impl Default for FullOptions {
    fn default() -> Self {
        Self {
            workers: 1,
            candidate_deadline: sweep::DEFAULT_CANDIDATE_DEADLINE,
            max_input_bytes: MAX_INPUT_BYTES,
            max_expanded_bytes: DEFAULT_EXPANDED_BYTES,
            metadata_only: false,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub schema_version: u32,
    pub binary_id: String,
    pub status: Status,
    pub scope: &'static str,
    pub resolution: &'static str,
    pub inventory: Inventory,
    pub images: Totals,
    pub dependencies: usize,
    pub package_candidates: usize,
    pub external_system: usize,
    pub unresolved: usize,
    pub unscoped_imports: usize,
    pub matched_exports: usize,
    pub unique_sweeps: usize,
    pub repeated_sweeps: usize,
    pub native_candidates: Totals,
}

#[derive(Debug, Serialize)]
#[serde(tag = "record", rename_all = "snake_case")]
pub enum FullRecord<'a> {
    Inventory {
        schema_version: u32,
        binary_id: &'a str,
        inventory: &'a Inventory,
    },
    Image {
        image: &'a ImageReport,
    },
    Summary {
        summary: &'a Summary,
    },
}

const RESOLUTION: &str = "Observed paths and library ordinals. Package targets and export matches are static candidates. Runtime resolution is unknown.";

#[derive(Clone)]
struct Evidence {
    entry: Option<u64>,
    encryption: Option<ImageEncryption>,
    metadata: Value,
    issues: Vec<String>,
}

fn runtime(root: &Path, path: &Path, id: &str) -> Result<Evidence> {
    let image = ImageSource::resolve_in_store(root, path)?.open()?;
    let mut issues = Vec::new();
    if let Some(encryption) = &image.info.encryption {
        issues.push(short(&encryption.reason));
    }
    let metadata = match macho_meta_query::read_image(&image) {
        Ok(Some(md)) => {
            if let Some(issue) = md.incomplete_note() {
                issues.push(short(&issue));
            }
            let query = macho_meta_query::Request {
                kind: "summary".into(),
                limit: 1,
                ..Default::default()
            };
            let summary = macho_meta_query::answer(id, &md, &query)?;
            let mut classes = Vec::new();
            for c in md.objc.classes.iter().take(3) {
                classes.push(json!({"name": c.name.as_deref().map(short), "address": c.address}));
            }
            let mut types = Vec::new();
            for t in md.swift.types.iter().take(3) {
                let name = t.qualified_name.as_ref().or(t.name.as_ref());
                types.push(json!({"name": name.map(|n|short(n)), "descriptor":t.address, "generic":t.generic}));
            }
            json!({
                "status":summary["status"], "objc_status":summary["objc_status"], "swift_status":summary["swift_status"],
                "objc": {
                    "classes":summary["objc"]["classes"], "categories":summary["objc"]["categories"],
                    "methods":summary["objc"]["methods"], "protocols":summary["objc"]["protocols"],
                    "selector_references":summary["objc"]["selector_references"], "class_sample":classes,
                },
                "swift": {
                    "types":summary["swift"]["types"], "protocols":summary["swift"]["protocols"],
                    "conformances":summary["swift"]["conformances"], "type_sample":types,
                }
            })
        }
        Ok(None) => {
            issues.push("unsupported runtime metadata source".into());
            json!({"status":"unsupported"})
        }
        Err(message) => {
            issues.push(short(&message));
            json!({"status":"partial"})
        }
    };
    Ok(Evidence {
        entry: image.info.entry,
        encryption: image.info.encryption.clone(),
        metadata,
        issues,
    })
}

struct Pass<'a> {
    root: &'a Path,
    request: Request,
    full: Option<FullOptions>,
    functions_left: usize,
    exports: links::ExportCache,
    runtime: HashMap<String, Evidence>,
    sweeps: HashMap<String, sweep::SweepProgress>,
}

impl<'a> Pass<'a> {
    fn new(root: &'a Path, request: Request, full: Option<FullOptions>) -> Self {
        Self {
            root,
            request,
            full,
            functions_left: request.max_functions.unwrap_or(0),
            exports: Default::default(),
            runtime: HashMap::new(),
            sweeps: HashMap::new(),
        }
    }

    fn native(&mut self, id: &str, path: &Path, row: &mut ImageReport) -> Result<()> {
        if self
            .full
            .map_or(self.request.max_functions.is_none(), |options| {
                options.metadata_only
            })
        {
            return Ok(());
        }
        let progress = if let Some(ready) = self.sweeps.get(id) {
            ready.clone()
        } else {
            let mut progress = sweep::prepare_sweep_with_snapshot(
                self.root,
                id,
                DiscoveryLimits::default(),
                path,
            )?;
            let complete = self
                .full
                .map(|opts| (opts.workers, opts.candidate_deadline));
            row.sweep = Some(progress.clone());
            row.run = advance_native(
                self.root,
                path,
                &mut progress,
                &mut self.functions_left,
                complete,
            )?;
            self.sweeps.insert(id.into(), progress.clone());
            progress
        };
        if progress.status != sweep::SweepStatus::Complete
            || progress.candidate_count == 0
            || progress.discovery_status != DiscoveryStatus::Complete
        {
            row.issues.push(format!(
                "native sweep is {:?}, discovery is {:?}, {} candidates",
                progress.status, progress.discovery_status, progress.candidate_count
            ));
        }
        row.sweep = Some(progress);
        Ok(())
    }

    fn image(&mut self, catalog: &Catalog, index: usize) -> ImageReport {
        let node = &catalog.nodes[index];
        let view = &node.view;
        let header = view.header.as_ref();
        let cpu = view.cpu();
        let mut row = ImageReport {
            index,
            member: Arc::clone(&node.member),
            slice: view.slice.clone(),
            binary_id: view.binary_id.clone(),
            architecture: view.architecture(),
            cpu_type: cpu.map(|c| c.0),
            cpu_subtype: cpu.map(|c| c.1),
            platform: header.and_then(|h| h.platform),
            file_type: header.map(|h| h.file_type),
            entry: None,
            encryption: None,
            install_name: header.and_then(|h| h.install_name.clone()),
            run_paths: header.map(|h| h.rpaths.clone()).unwrap_or_default(),
            status: Status::Complete,
            issues: Vec::new(),
            metadata: Value::Null,
            link_offset: self.request.link_offset,
            link_total: header.map_or(0, |h| h.loads.len()),
            next_link_offset: None,
            dependencies: Vec::new(),
            unscoped_imports: 0,
            sweep: None,
            run: None,
        };
        if node.member.duplicate_name {
            row.issues.push("duplicate ZIP member name".into());
        }
        if let Some((status, message)) = &view.failure {
            row.issues.push(message.clone());
            row.status = *status;
            return row;
        }
        let (Some(id), Some(path), Some(header)) = (&view.binary_id, &view.path, header) else {
            row.status = Status::Failed;
            row.issues.push("missing verified image view".into());
            return row;
        };
        if (node.member.role.executable() && header.file_type != 2)
            || (matches!(node.member.role, Role::Framework | Role::Dylib) && header.file_type != 6)
        {
            row.issues
                .push("bundle role and Mach-O file type differ".into());
        }
        if header.malformed || header.loads.iter().any(|load| load.name.is_none()) {
            row.issues
                .push("malformed or conflicting load commands".into());
        }
        let metadata = if let Some(existing) = self.runtime.get(id) {
            Ok(existing.clone())
        } else {
            runtime(self.root, path, id).inspect(|value| {
                if self.runtime.len() < 512 {
                    self.runtime.insert(id.clone(), value.clone());
                }
            })
        };
        match metadata {
            Ok(value) => {
                row.entry = value.entry;
                row.encryption = value.encryption;
                row.metadata = value.metadata;
                row.issues.extend(value.issues);
            }
            Err(error) => row
                .issues
                .push(short(&format!("runtime metadata: {error:#}"))),
        }
        let limit = if self.full.is_some() {
            usize::MAX
        } else {
            self.request.link_limit
        };
        match links::page(
            self.root,
            catalog,
            index,
            &mut self.exports,
            self.request.link_offset,
            limit,
            self.full.is_some(),
        ) {
            Ok(page) => {
                row.dependencies = page.rows;
                row.next_link_offset = page.next;
                row.unscoped_imports = page.unresolved_imports;
                if row
                    .dependencies
                    .iter()
                    .any(|d| d.resolution == Resolution::BudgetExceeded)
                {
                    row.issues
                        .push("package path resolution work budget reached".into());
                }
                if page.partial {
                    row.issues
                        .push("some library or symbol references could not be resolved".into());
                }
                if page.unresolved_imports != 0 {
                    row.issues
                        .push("some imports have no ordinary library ordinal".into());
                }
            }
            Err(error) => row.issues.push(short(&format!("dependencies: {error:#}"))),
        }
        if let Err(error) = self.native(id, path, &mut row) {
            row.issues.push(short(&format!("native sweep: {error:#}")));
        }
        if !row.issues.is_empty() {
            row.status = Status::Partial;
        }
        row
    }
}

fn outcome(inventory: &Inventory, totals: Totals) -> Status {
    if inventory.images == 0 {
        return if inventory.plist_entries != 0 {
            Status::Failed
        } else {
            Status::Unsupported
        };
    }
    if totals.complete == totals.total() && inventory.issue_count == 0 && inventory.unavailable == 0
    {
        Status::Complete
    } else if totals.total() == 0 {
        // An empty final window is still subject to inventory-level gaps.
        Status::Partial
    } else {
        totals.package_status()
    }
}

impl Request {
    /// Inspect one image window. Resume with the returned binary ID and
    /// next_offset, or use link_offset on this same window.
    pub fn analyze(self, root: &Path, binary_id: &str) -> Result<Report> {
        let catalog = Catalog::open(root, binary_id, self)?;
        ensure!(
            self.offset <= catalog.nodes.len(),
            "Apple image offset exceeds image count"
        );
        let end = (self.offset + self.limit).min(catalog.nodes.len());
        let mut pass = Pass::new(root, self, None);
        let mut totals = Totals::default();
        let mut images = Vec::new();
        for index in self.offset..end {
            let image = pass.image(&catalog, index);
            totals.count(image.status);
            images.push(image);
        }
        Ok(Report {
            schema_version: 1,
            binary_id: binary_id.to_ascii_lowercase(),
            status: outcome(&catalog.inventory, totals),
            scope: if self.max_functions.is_none() {
                "runtime_and_dependencies_page"
            } else {
                "native_sweep_page"
            },
            resolution: RESOLUTION,
            inventory: catalog.inventory,
            offset: self.offset,
            next_offset: (end < catalog.nodes.len()).then_some(end),
            images,
        })
    }
}

impl FullOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=sweep::MAX_SWEEP_WORKERS).contains(&self.workers),
            "invalid Apple sweep worker count"
        );
        ensure!(
            (1..=u128::from(u64::MAX)).contains(&self.candidate_deadline.as_millis())
                && self
                    .candidate_deadline
                    .subsec_nanos()
                    .is_multiple_of(1_000_000),
            "candidate deadline must be a positive whole number of milliseconds fitting u64"
        );
        self.request().validate()
    }

    fn request(&self) -> Request {
        Request {
            max_input_bytes: self.max_input_bytes,
            max_expanded_bytes: self.max_expanded_bytes,
            ..Default::default()
        }
    }

    /// Stream every image, including unavailable members. Failed readers
    /// do not consume the next member. Consumer errors stop the stream.
    pub fn analyze(
        self,
        root: &Path,
        binary_id: &str,
        mut emit: impl FnMut(FullRecord<'_>) -> Result<()>,
    ) -> Result<Summary> {
        self.validate()?;
        let id = binary_id.to_ascii_lowercase();
        let request = self.request();
        let catalog = Catalog::open(root, &id, request)?;
        let mut pass = Pass::new(root, request, Some(self));
        emit(FullRecord::Inventory {
            schema_version: 1,
            binary_id: &id,
            inventory: &catalog.inventory,
        })?;
        let mut images = Totals::default();
        let mut candidates = Totals::default();
        let mut sweeps = HashSet::new();
        let mut repeated = 0;
        let (mut dependencies, mut local, mut external, mut matched, mut unscoped) =
            (0, 0, 0, 0, 0);
        for index in 0..catalog.nodes.len() {
            let row = pass.image(&catalog, index);
            images.count(row.status);
            dependencies += row.link_total;
            unscoped += row.unscoped_imports;
            for link in &row.dependencies {
                local += usize::from(link.resolution == Resolution::PackageCandidate);
                external += usize::from(link.resolution == Resolution::ExternalSystem);
                matched += link.matched_exports;
            }
            if let Some(p) = &row.sweep {
                if sweeps.insert((p.binary_id.clone(), p.sweep_id.clone())) {
                    let counts = Totals {
                        complete: p.complete,
                        partial: p.partial,
                        unsupported: p.unsupported,
                        failed: p.failed,
                        pending: p.pending,
                    };
                    ensure!(
                        counts.total() == p.candidate_count,
                        "inconsistent native sweep counts"
                    );
                    candidates.merge(counts);
                } else {
                    repeated += 1;
                }
            }
            emit(FullRecord::Image { image: &row })?;
        }
        let summary = Summary {
            schema_version: 1,
            binary_id: id,
            status: outcome(&catalog.inventory, images),
            scope: if self.metadata_only {
                "runtime_and_dependencies"
            } else {
                "runtime_dependencies_and_native_sweeps"
            },
            resolution: RESOLUTION,
            inventory: catalog.inventory,
            images,
            dependencies,
            package_candidates: local,
            external_system: external,
            unresolved: dependencies - local - external,
            unscoped_imports: unscoped,
            matched_exports: matched,
            unique_sweeps: sweeps.len(),
            repeated_sweeps: repeated,
            native_candidates: candidates,
        };
        emit(FullRecord::Summary { summary: &summary })?;
        Ok(summary)
    }
}
