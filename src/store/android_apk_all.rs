//! Whole-APK traversal. The caller can stream each record as soon as it
//! is checked. Member failures are data. A failed consumer stops the run.

use super::*;
use anyhow::Context;

pub const DEFAULT_EXPANDED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Bound the cumulative declared size of selected entries. Re-reading an
/// accepted entry for a JNI match does not admit any new member. All reads
/// retain their individual size and integrity checks.
#[derive(Debug, Clone, Copy)]
pub struct FullOptions {
    pub workers: usize,
    /// Positive time limit for each native sweep candidate.
    pub candidate_deadline: std::time::Duration,
    pub max_input_bytes: u64,
    pub max_expanded_bytes: u64,
}

impl Default for FullOptions {
    fn default() -> Self {
        Self {
            workers: 1,
            candidate_deadline: sweep::DEFAULT_CANDIDATE_DEADLINE,
            max_input_bytes: MAX_JNI_APK_BYTES,
            max_expanded_bytes: DEFAULT_EXPANDED_BYTES,
        }
    }
}

pub(super) struct Admission {
    pub(super) workers: usize,
    pub(super) candidate_deadline: std::time::Duration,
    pub(super) excluded: HashSet<usize>,
    pub(super) components: Option<coverage::ComponentIndex>,
}

#[derive(Debug, Serialize)]
pub struct FullSummary {
    pub schema_version: u32,
    pub binary_id: String,
    pub status: Status,
    pub coverage: &'static str,
    pub inventory: Inventory,
    pub max_expanded_bytes: u64,
    pub admitted_bytes: u64,
    pub budget_exclusions: usize,
    pub members: Totals,
    pub unique_sweeps: usize,
    pub repeated_sweeps: usize,
    pub dex_methods: Totals,
    pub dex_definitions: DexDefinitions,
    pub component_visibility: Option<ComponentVisibility>,
    pub native_candidates: Totals,
    pub jni_declarations: Totals,
    pub static_bindings: usize,
}

#[derive(Debug, Serialize)]
#[serde(tag = "record", rename_all = "snake_case")]
pub enum FullRecord<'a> {
    Inventory {
        schema_version: u32,
        binary_id: &'a str,
        inventory: &'a Inventory,
    },
    Member {
        member: &'a Member,
    },
    /// Offsets and totals in a full stream are local to this physical DEX.
    Jni {
        dex_member_index: usize,
        page: &'a JniPage,
    },
    JniError {
        dex_member_index: usize,
        pending: usize,
        status: Status,
        message: String,
    },
    Summary {
        summary: &'a FullSummary,
    },
}

impl FullOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=dex_sweep::MAX_SWEEP_WORKERS.min(sweep::MAX_SWEEP_WORKERS))
                .contains(&self.workers),
            "APK workers must be 1 to {}",
            dex_sweep::MAX_SWEEP_WORKERS.min(sweep::MAX_SWEEP_WORKERS)
        );
        ensure!(
            (1..=u128::from(u64::MAX)).contains(&self.candidate_deadline.as_millis())
                && self
                    .candidate_deadline
                    .subsec_nanos()
                    .is_multiple_of(1_000_000),
            "native candidate deadline must be a positive whole number of milliseconds fitting u64"
        );
        ensure!(
            self.max_input_bytes > 0 && self.max_expanded_bytes > 0,
            "APK byte limits must be positive"
        );
        Ok(())
    }

    /// Analyze all admitted members using current sweep plans. The end of
    /// the stream is a summary, including outstanding work if another process
    /// holds claims. An interrupted stream can be run again on the same store.
    pub fn analyze(
        self,
        root: &Path,
        binary_id: &str,
        mut emit: impl FnMut(FullRecord<'_>) -> Result<()>,
    ) -> Result<FullSummary> {
        self.validate()?;
        let request = Request {
            max_input_bytes: self.max_input_bytes,
            max_methods: 0,
            max_functions: 0,
            jni_limit: 0,
            ..Default::default()
        };
        request.with_package(root, binary_id, |package| self.traverse(package, &mut emit))
    }

    fn traverse(
        self,
        mut package: Package<'_>,
        emit: &mut dyn FnMut(FullRecord<'_>) -> Result<()>,
    ) -> Result<FullSummary> {
        let directory = package.directory;
        let inventory = directory.inventory;
        let mut remaining = self.max_expanded_bytes;
        let mut excluded = HashSet::new();
        for item in &directory.entries {
            let cost = item.entry.size().max(item.entry.compressed_size());
            if item.entry.encrypted() || cost > package.member_limit(item.role) {
                continue;
            }
            if cost > remaining {
                excluded.insert(item.index);
            } else {
                remaining -= cost;
            }
        }
        let mut summary = FullSummary {
            schema_version: 1,
            binary_id: package.id.to_owned(),
            status: Status::Unsupported,
            coverage: concat!(
                "Static APK analysis. Member counts use physical ZIP entries. ",
                "Code counts use distinct (binary_id, sweep_id) pairs under the reported limits. ",
                "JNI counts use declarations by DEX member. Runtime binding, resource configuration ",
                "and other assets are unverified."
            ),
            inventory,
            max_expanded_bytes: self.max_expanded_bytes,
            admitted_bytes: self.max_expanded_bytes - remaining,
            budget_exclusions: excluded.len(),
            members: Totals::default(),
            unique_sweeps: 0,
            repeated_sweeps: 0,
            dex_methods: Totals::default(),
            dex_definitions: DexDefinitions::default(),
            component_visibility: None,
            native_candidates: Totals::default(),
            jni_declarations: Totals::default(),
            static_bindings: 0,
        };
        package.full = Some(Admission {
            workers: self.workers,
            candidate_deadline: self.candidate_deadline,
            excluded,
            components: None,
        });
        emit(FullRecord::Inventory {
            schema_version: 1,
            binary_id: package.id,
            inventory: &inventory,
        })?;
        // A manifest can come last. Read it once, after admission, to bound
        // the name index by manifest size. Keep stream order and ZIP origins.
        let mut manifest = if inventory.manifests == 1 {
            directory
                .entries
                .iter()
                .find(|m| m.role == Role::Manifest)
                .map(|m| package.member(m))
        } else {
            None
        };
        let mut sweeps = HashMap::new();
        for selected in &directory.entries {
            let row = if selected.role == Role::Manifest && inventory.manifests == 1 {
                manifest.take().context("missing APK manifest record")?
            } else {
                package.member(selected)
            };
            package.unchanged()?;
            summary.members.count(row.status);
            if let Some(plan) = row.detail["sweep"]["sweep_id"].as_str() {
                // Native sweep IDs identify a profile within one binary. Two
                // different libraries commonly have the same profile.
                let binary = row
                    .binary_id
                    .as_deref()
                    .context("APK sweep has no binary")?;
                ensure!(
                    row.detail["sweep"]["binary_id"].as_str() == Some(binary),
                    "APK sweep belongs to a different binary"
                );
                let counts: Totals = serde_json::from_value(row.detail["sweep"].clone())?;
                let expected = match row.role {
                    Role::Dex => &row.detail["sweep"]["method_count"],
                    Role::NativeLibrary => &row.detail["sweep"]["candidate_count"],
                    _ => bail!("unexpected Android sweep on a metadata member"),
                };
                ensure!(
                    expected.as_u64() == Some(counts.total() as u64),
                    "APK sweep counts do not agree with the plan"
                );
                if sweeps
                    .insert((binary.to_owned(), plan.to_owned()), (row.role, counts))
                    .is_some()
                {
                    summary.repeated_sweeps += 1;
                } else if row.role == Role::Dex {
                    let definitions: DexDefinitions =
                        serde_json::from_value(row.detail["definitions"].clone())?;
                    ensure!(
                        definitions.total() == counts.total(),
                        "APK method inventory disagrees with its plan"
                    );
                    summary.dex_definitions.merge(definitions);
                }
            }
            emit(FullRecord::Member { member: &row })?;
            if let Some(pending) = package.pending_jni.take() {
                let (snapshot, child) = *pending;
                let total = row.detail["native_declarations"]
                    .as_u64()
                    .unwrap_or_default() as usize;
                package.emit_declarations(&snapshot, &child, total, &mut summary, emit)?;
            }
        }
        package.unchanged()?;
        summary.unique_sweeps = sweeps.len();
        for (role, counts) in sweeps.into_values() {
            match role {
                Role::Dex => summary.dex_methods.merge(counts),
                Role::NativeLibrary => summary.native_candidates.merge(counts),
                _ => unreachable!(),
            }
        }
        summary.component_visibility = package
            .full
            .and_then(|admission| admission.components)
            .map(|index| index.finish(inventory));
        summary.status = summary.members.package_status();
        emit(FullRecord::Summary { summary: &summary })?;
        Ok(summary)
    }
}

impl Package<'_> {
    fn emit_declarations(
        &mut self,
        snapshot: &Snapshot,
        child: &MaterializedEntry,
        total: usize,
        summary: &mut FullSummary,
        emit: &mut dyn FnMut(FullRecord<'_>) -> Result<()>,
    ) -> Result<()> {
        let mut started = false;
        let visit = dex_pseudocode_store::with_snapshot_inventory(
            self.cache,
            self.root,
            &snapshot.binary_id,
            &snapshot.path,
            |bytes, inventory| {
                started = true;
                let mut page = JniPage {
                    offset: 0,
                    total,
                    next_offset: None,
                    rows: Vec::with_capacity(MAX_JNI_DECLARATIONS),
                    runtime_resolution: "unknown",
                };
                for method in inventory.iter().filter(|m| m.is_native()) {
                    let (class, index) = method.selector();
                    let row = self.declaration(child, bytes, class as usize, index);
                    let status = match row["status"].as_str() {
                        Some("complete") => Status::Complete,
                        Some("partial") => Status::Partial,
                        Some("unsupported") => Status::Unsupported,
                        Some("failed") => Status::Failed,
                        _ => bail!("missing JNI declaration status"),
                    };
                    summary.jni_declarations.count(status);
                    if let Some(candidates) = row["candidates"].as_array() {
                        summary.static_bindings += candidates
                            .iter()
                            .filter(|c| c["binding_id"].is_string())
                            .count();
                    }
                    page.rows.push(row);
                    let end = page.offset + page.rows.len();
                    if page.rows.len() == MAX_JNI_DECLARATIONS || end == total {
                        self.unchanged()?;
                        page.next_offset = (end < total).then_some(end);
                        emit(FullRecord::Jni {
                            dex_member_index: child.entry_index,
                            page: &page,
                        })?;
                        page.rows.clear();
                        page.offset = end;
                    }
                }
                ensure!(
                    page.offset == total && page.rows.is_empty(),
                    "APK native inventory changed during traversal"
                );
                Ok(())
            },
        );
        match visit {
            Err(error) if !started => {
                // The child snapshot could not be re-opened. Keep the member
                // and its sweep IDs and continue to independent siblings.
                summary.jni_declarations.pending += total;
                emit(FullRecord::JniError {
                    dex_member_index: child.entry_index,
                    pending: total,
                    status: error_status(&error),
                    message: message(&error),
                })
            }
            other => other,
        }
    }
}
