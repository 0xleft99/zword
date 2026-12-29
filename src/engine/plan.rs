//! Resumable whole-file analysis. The runners and on-disk formats here are
//! shared with the CLI and MCP interfaces.

use std::ops::ControlFlow;

#[cfg(any(not(feature = "native"), feature = "jvm"))]
use anyhow::bail;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use super::{ArtifactKind, Binary, CodeId, Engine, Function, Page};
#[cfg(feature = "cil")]
use crate::cil_sweep as cil;
#[cfg(feature = "dex")]
use crate::dex_sweep as dex;
#[cfg(feature = "jvm")]
use crate::jvm_sweep as jvm;
#[cfg(feature = "wasm")]
use crate::wasm_sweep as wasm;
#[cfg(feature = "native")]
use crate::{
    discovery::DiscoveryLimits,
    native_view::{ImageSource, SweepImageInput},
    sweep,
};
use crate::{store, sweep::SweepStatus};

/// A PE with a CLI directory defaults to CIL. Select Native explicitly
/// for native code in mixed images. A ZIP sweep selects JVM class members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Analyzer {
    #[cfg(feature = "native")]
    Native,
    #[cfg(feature = "dex")]
    Dex,
    #[cfg(feature = "jvm")]
    Jvm,
    #[cfg(feature = "cil")]
    Cil,
    #[cfg(feature = "wasm")]
    Wasm,
}

/// A recognized input needs another Cargo feature. Hosts can use
/// `error.downcast_ref::<MissingFeature>()` without parsing error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MissingFeature {
    pub kind: ArtifactKind,
    pub feature: &'static str,
}

impl std::fmt::Display for MissingFeature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} analysis requires the '{}' Cargo feature",
            self.kind, self.feature
        )
    }
}

impl std::error::Error for MissingFeature {}

/// Save this entire value to resume a plan in the same store after restart.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SweepId {
    pub binary_id: String,
    pub analyzer: Analyzer,
    pub sweep_id: String,
}

/// Common progress counters. Completion of the run (pending == 0) does
/// not imply that all results were successfully modeled.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Counts {
    pub status: SweepStatus,
    pub total: usize,
    pub pending: usize,
    pub complete: usize,
    pub partial: usize,
    pub unsupported: usize,
    pub failed: usize,
}

/// Complete per-analyzer progress, including inventory and discovery details.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", content = "progress", rename_all = "snake_case")]
pub enum Progress {
    #[cfg(feature = "native")]
    Native(Box<sweep::SweepProgress>),
    #[cfg(feature = "dex")]
    Dex(dex::Progress),
    #[cfg(feature = "jvm")]
    Jvm(jvm::Progress),
    #[cfg(feature = "cil")]
    Cil(cil::Progress),
    #[cfg(feature = "wasm")]
    Wasm(wasm::Progress),
}

impl Progress {
    pub fn counts(&self) -> Counts {
        macro_rules! counts {
            ($p:ident, $total:ident) => {
                Counts {
                    status: $p.status,
                    total: $p.$total,
                    pending: $p.pending,
                    complete: $p.complete,
                    partial: $p.partial,
                    unsupported: $p.unsupported,
                    failed: $p.failed,
                }
            };
        }
        match self {
            #[cfg(feature = "native")]
            Self::Native(p) => counts!(p, candidate_count),
            #[cfg(feature = "dex")]
            Self::Dex(p) => counts!(p, method_count),
            #[cfg(feature = "jvm")]
            Self::Jvm(p) => counts!(p, method_count),
            #[cfg(feature = "cil")]
            Self::Cil(p) => counts!(p, method_count),
            #[cfg(feature = "wasm")]
            Self::Wasm(p) => counts!(p, function_count),
        }
    }

    pub fn status(&self) -> SweepStatus {
        self.counts().status
    }

    pub fn total(&self) -> usize {
        self.counts().total
    }

    pub fn pending(&self) -> usize {
        self.counts().pending
    }

    pub fn is_finished(&self) -> bool {
        self.pending() == 0
    }
}

/// A page includes pending rows and diagnostics. [Self::pins] filters it
/// to rows that actually published a readable decompilation.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", content = "page", rename_all = "snake_case")]
pub enum SweepPage {
    #[cfg(feature = "native")]
    Native(sweep::SweepPage),
    #[cfg(feature = "dex")]
    Dex(dex::Page),
    #[cfg(feature = "jvm")]
    Jvm(jvm::Page),
    #[cfg(feature = "cil")]
    Cil(cil::Page),
    #[cfg(feature = "wasm")]
    Wasm(wasm::Page),
}

/// The outcome of a single inventory item. A method without a body
/// remains distinguishable even when the aggregate counts it as unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowStatus {
    Pending,
    Complete,
    Partial,
    Unsupported,
    Failed,
    Absent,
}

#[cfg(any(feature = "native", feature = "wasm"))]
impl From<crate::sweep::SweepResultStatus> for RowStatus {
    fn from(value: crate::sweep::SweepResultStatus) -> Self {
        use crate::sweep::SweepResultStatus as Status;
        match value {
            Status::Complete => Self::Complete,
            Status::Partial => Self::Partial,
            Status::Unsupported => Self::Unsupported,
            Status::Failed => Self::Failed,
        }
    }
}

#[cfg(any(feature = "dex", feature = "jvm", feature = "cil"))]
macro_rules! method_status {
    ($backend:ident) => {
        impl From<$backend::MethodStatus> for RowStatus {
            fn from(value: $backend::MethodStatus) -> Self {
                use $backend::MethodStatus as Status;
                match value {
                    Status::Complete => Self::Complete,
                    Status::Partial => Self::Partial,
                    Status::Unsupported => Self::Unsupported,
                    Status::Failed => Self::Failed,
                    Status::Absent => Self::Absent,
                }
            }
        }
    };
}

#[cfg(feature = "dex")]
method_status!(dex);
#[cfg(feature = "jvm")]
method_status!(jvm);
#[cfg(feature = "cil")]
method_status!(cil);

/// A row's function can be used before analysis. After analysis, [Self::pin]
/// identifies its exact result when one exists.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct SweepRow<'a> {
    pub binary_id: &'a str,
    pub function: Function,
    pub status: RowStatus,
    /// A stored failure can have a diagnostic without a readable artifact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<&'a str>,
    pub artifact_id: Option<&'a str>,
}

impl SweepRow<'_> {
    pub fn pin(&self) -> Option<CodeId> {
        Some(CodeId {
            binary_id: self.binary_id.to_owned(),
            function: self.function,
            artifact_id: self.artifact_id?.to_owned(),
        })
    }
}

impl SweepPage {
    pub fn next_offset(&self) -> Option<usize> {
        match self {
            #[cfg(feature = "native")]
            Self::Native(p) => p.next_offset,
            #[cfg(feature = "dex")]
            Self::Dex(p) => p.next_offset,
            #[cfg(feature = "jvm")]
            Self::Jvm(p) => p.next_offset,
            #[cfg(feature = "cil")]
            Self::Cil(p) => p.next_offset,
            #[cfg(feature = "wasm")]
            Self::Wasm(p) => p.next_offset,
        }
    }

    /// Retains class identity inside archives, including duplicate names.
    pub fn rows(&self) -> impl ExactSizeIterator<Item = SweepRow<'_>> {
        let len = match self {
            #[cfg(feature = "native")]
            Self::Native(p) => p.entries.len(),
            #[cfg(feature = "dex")]
            Self::Dex(p) => p.entries.len(),
            #[cfg(feature = "jvm")]
            Self::Jvm(p) => p.entries.len(),
            #[cfg(feature = "cil")]
            Self::Cil(p) => p.entries.len(),
            #[cfg(feature = "wasm")]
            Self::Wasm(p) => p.entries.len(),
        };
        (0..len).map(|i| match self {
            #[cfg(feature = "native")]
            Self::Native(p) => {
                let entry = &p.entries[i];
                let result = entry.result.as_ref();
                SweepRow {
                    status: result.map_or(RowStatus::Pending, |r| r.status.into()),
                    diagnostic: result.and_then(|r| r.error.as_deref()),
                    binary_id: &p.binary_id,
                    function: Function::Native {
                        address: entry.candidate.address,
                    },
                    artifact_id: result.and_then(|r| r.decompilation_artifact_id.as_deref()),
                }
            }
            #[cfg(feature = "dex")]
            Self::Dex(p) => {
                let entry = &p.entries[i];
                let result = entry.result.as_ref();
                SweepRow {
                    status: result.map_or(RowStatus::Pending, |r| r.status.into()),
                    diagnostic: result.and_then(|r| r.error.as_deref()),
                    binary_id: &p.binary_id,
                    function: Function::Dex {
                        class_index: entry.class_index as usize,
                        method_index: entry.method_index,
                    },
                    artifact_id: result.and_then(|r| r.artifact_id.as_deref()),
                }
            }
            #[cfg(feature = "jvm")]
            Self::Jvm(p) => {
                let entry = &p.entries[i];
                let result = entry.result.as_ref();
                SweepRow {
                    status: result.map_or(RowStatus::Pending, |r| r.status.into()),
                    diagnostic: result.and_then(|r| r.diagnostic.as_deref()),
                    binary_id: &entry.class_binary_id,
                    function: Function::Jvm {
                        method_index: entry.method_index,
                    },
                    artifact_id: result.and_then(|r| r.artifact_id.as_deref()),
                }
            }
            #[cfg(feature = "cil")]
            Self::Cil(p) => {
                let entry = &p.entries[i];
                let result = entry.result.as_ref();
                SweepRow {
                    status: result.map_or(RowStatus::Pending, |r| r.status.into()),
                    diagnostic: result.and_then(|r| r.error.as_deref()),
                    binary_id: &p.binary_id,
                    function: Function::Cil { token: entry.token },
                    artifact_id: result.and_then(|r| r.artifact_id.as_deref()),
                }
            }
            #[cfg(feature = "wasm")]
            Self::Wasm(p) => {
                let entry = &p.entries[i];
                let result = entry.result.as_ref();
                SweepRow {
                    status: result.map_or(RowStatus::Pending, |r| r.status.into()),
                    diagnostic: result.and_then(|r| r.error.as_deref()),
                    binary_id: &p.binary_id,
                    function: Function::Wasm {
                        index: entry.function_index,
                    },
                    artifact_id: result.and_then(|r| r.artifact_id.as_deref()),
                }
            }
        })
    }

    pub fn pins(&self) -> impl Iterator<Item = CodeId> + '_ {
        self.rows().filter_map(|row| row.pin())
    }
}

enum Runner {
    #[cfg(feature = "native")]
    Native(Box<sweep::SweepRunner>),
    #[cfg(feature = "dex")]
    Dex(Box<dex::Runner>),
    #[cfg(feature = "jvm")]
    Jvm(Box<jvm::Runner>),
    #[cfg(feature = "cil")]
    Cil(Box<cil::Runner>),
    #[cfg(feature = "wasm")]
    Wasm(Box<wasm::Runner>),
}

/// Durable plan and its in-process runner. No background work is started.
/// Pause by returning between slices, then call [Engine::resume] with [Self::id].
pub struct Sweep {
    engine: Engine,
    id: SweepId,
    runner: Runner,
}

impl Binary {
    /// Choose the backend that [Self::sweep] would use, without starting a plan.
    /// Mixed-mode PE files prefer CIL when that backend is available.
    /// ZIP inputs are swept for JVM classes. For other containers, select
    /// a member explicitly or use the full package APIs.
    pub fn analyzer(&self) -> Result<Analyzer> {
        #[cfg(not(all(
            feature = "native",
            feature = "wasm",
            feature = "dex",
            feature = "jvm",
            feature = "archive"
        )))]
        let missing = |feature| MissingFeature {
            kind: self.kind,
            feature,
        };
        Ok(match self.kind {
            #[cfg(feature = "dex")]
            ArtifactKind::Dex => Analyzer::Dex,
            #[cfg(not(feature = "dex"))]
            ArtifactKind::Dex => return Err(missing("dex").into()),
            #[cfg(feature = "jvm")]
            ArtifactKind::JavaClass => Analyzer::Jvm,
            #[cfg(not(feature = "jvm"))]
            ArtifactKind::JavaClass => return Err(missing("jvm").into()),
            #[cfg(all(feature = "jvm", feature = "archive"))]
            ArtifactKind::Zip => Analyzer::Jvm,
            #[cfg(not(feature = "archive"))]
            ArtifactKind::Zip => return Err(missing("archive").into()),
            #[cfg(all(feature = "archive", not(feature = "jvm")))]
            ArtifactKind::Zip => {
                anyhow::bail!("select a ZIP member first, or enable 'jvm' to sweep classes")
            }
            #[cfg(feature = "wasm")]
            ArtifactKind::Wasm => Analyzer::Wasm,
            #[cfg(not(feature = "wasm"))]
            ArtifactKind::Wasm => return Err(missing("wasm").into()),
            #[cfg(feature = "cil")]
            ArtifactKind::Pe
                if crate::clr::is_managed_file(&mut std::fs::File::open(self.snapshot()?)?)? =>
            {
                Analyzer::Cil
            }
            #[cfg(feature = "native")]
            _ => Analyzer::Native,
            #[cfg(not(feature = "native"))]
            ArtifactKind::Elf
            | ArtifactKind::MachO
            | ArtifactKind::CoffObject
            | ArtifactKind::Pe => return Err(missing("native").into()),
            #[cfg(not(feature = "native"))]
            other => bail!("no enabled sweep analyzer for {other:?}"),
        })
    }

    /// Prepare or reuse a durable inventory. Full builds can analyze APKs
    /// and Apple bundles using `apk_all` and `apple_bundle_all`.
    pub fn sweep(&self) -> Result<Sweep> {
        self.sweep_as(self.analyzer()?)
    }

    pub fn sweep_as(&self, analyzer: Analyzer) -> Result<Sweep> {
        #[cfg(any(feature = "dex", feature = "jvm", feature = "wasm", feature = "cil"))]
        let resume = |sweep_id| {
            self.engine.resume(&SweepId {
                analyzer,
                binary_id: self.id.clone(),
                sweep_id,
            })
        };
        match analyzer {
            #[cfg(feature = "native")]
            Analyzer::Native => self.native_sweep(DiscoveryLimits::default()),
            #[cfg(feature = "dex")]
            Analyzer::Dex => {
                self.require_kind(ArtifactKind::Dex)?;
                resume(
                    dex::prepare_with_snapshot(
                        &self.engine.shared.dex,
                        self.engine.store(),
                        self.id(),
                        &self.snapshot()?,
                    )?
                    .sweep_id,
                )
            }
            #[cfg(feature = "jvm")]
            Analyzer::Jvm => {
                #[cfg(not(feature = "archive"))]
                self.require_kind(ArtifactKind::JavaClass)?;
                #[cfg(feature = "archive")]
                ensure!(
                    matches!(self.kind, ArtifactKind::JavaClass | ArtifactKind::Zip),
                    "expected a class or JVM archive"
                );
                resume(
                    jvm::prepare_with_snapshot(
                        &self.engine.shared.jvm,
                        self.engine.store(),
                        self.id(),
                        &self.snapshot()?,
                    )?
                    .sweep_id,
                )
            }
            #[cfg(feature = "cil")]
            Analyzer::Cil => {
                self.require_kind(ArtifactKind::Pe)?;
                resume(
                    cil::prepare_with_snapshot(self.engine.store(), self.id(), &self.snapshot()?)?
                        .sweep_id,
                )
            }
            #[cfg(feature = "wasm")]
            Analyzer::Wasm => {
                self.require_kind(ArtifactKind::Wasm)?;
                resume(
                    wasm::prepare_with_snapshot(self.engine.store(), self.id(), &self.snapshot()?)?
                        .sweep_id,
                )
            }
        }
    }

    #[cfg(feature = "native")]
    pub fn native_sweep(&self, limits: DiscoveryLimits) -> Result<Sweep> {
        let (runner, progress) = sweep::SweepRunner::prepare_with_snapshot(
            self.engine.store(),
            self.id(),
            limits,
            &self.snapshot()?,
        )?;
        Ok(Sweep {
            engine: self.engine.clone(),
            id: SweepId {
                binary_id: self.id.clone(),
                analyzer: Analyzer::Native,
                sweep_id: progress.sweep_id,
            },
            runner: Runner::Native(Box::new(runner)),
        })
    }

    /// Run a whole input with a single worker. Returns the durable result
    /// handle so the host can stream the rows without buffering them all.
    pub fn decompile_all(&self) -> Result<Sweep> {
        let plan = self.sweep()?;
        ensure!(
            plan.run_all(1)?.is_finished(),
            "sweep still has pending work"
        );
        Ok(plan)
    }
}

impl Engine {
    /// Only the backends compiled into this copy of the library.
    pub const fn analyzers() -> &'static [Analyzer] {
        &[
            #[cfg(feature = "native")]
            Analyzer::Native,
            #[cfg(feature = "wasm")]
            Analyzer::Wasm,
            #[cfg(feature = "dex")]
            Analyzer::Dex,
            #[cfg(feature = "jvm")]
            Analyzer::Jvm,
            #[cfg(feature = "cil")]
            Analyzer::Cil,
        ]
    }

    /// Open exactly the requested plan. Never replans or imports by path.
    pub fn resume(&self, id: &SweepId) -> Result<Sweep> {
        store::validate_binary_id(&id.binary_id)?;
        store::validate_binary_id(&id.sweep_id).context("invalid sweep ID")?;
        let (root, binary, key) = (self.store(), &id.binary_id, &id.sweep_id);
        let runner = match id.analyzer {
            #[cfg(feature = "native")]
            Analyzer::Native => {
                Runner::Native(Box::new(sweep::SweepRunner::open(root, binary, key)?))
            }
            #[cfg(feature = "dex")]
            Analyzer::Dex => Runner::Dex(Box::new(dex::Runner::open(root, binary, key)?)),
            #[cfg(feature = "jvm")]
            Analyzer::Jvm => Runner::Jvm(Box::new(jvm::Runner::open(root, binary, key)?)),
            #[cfg(feature = "cil")]
            Analyzer::Cil => Runner::Cil(Box::new(cil::Runner::open(root, binary, key)?)),
            #[cfg(feature = "wasm")]
            Analyzer::Wasm => Runner::Wasm(Box::new(wasm::Runner::open(root, binary, key)?)),
        };
        Ok(Sweep {
            engine: self.clone(),
            id: id.clone(),
            runner,
        })
    }
}

impl Sweep {
    pub fn id(&self) -> &SweepId {
        &self.id
    }

    pub fn progress(&self) -> Result<Progress> {
        Ok(match &self.runner {
            #[cfg(feature = "native")]
            Runner::Native(r) => Progress::Native(Box::new(r.progress()?)),
            #[cfg(feature = "dex")]
            Runner::Dex(r) => Progress::Dex(r.progress()?),
            #[cfg(feature = "jvm")]
            Runner::Jvm(r) => Progress::Jvm(r.progress()?),
            #[cfg(feature = "cil")]
            Runner::Cil(r) => Progress::Cil(r.progress()?),
            #[cfg(feature = "wasm")]
            Runner::Wasm(r) => Progress::Wasm(r.progress()?),
        })
    }

    /// Advance by at most this many entries. Values from 1 to 32 work
    /// on every backend. Already published rows are reused.
    pub fn run_slice(&self, limit: usize) -> Result<Progress> {
        ensure!(limit > 0, "slice limit must be positive");
        #[cfg(any(feature = "dex", feature = "wasm", feature = "cil", feature = "native"))]
        let snapshot = || self.engine.snapshot(&self.id.binary_id);
        Ok(match &self.runner {
            #[cfg(feature = "native")]
            Runner::Native(r) => Progress::Native(Box::new(r.run(limit, || {
                ImageSource::resolve_in_store(self.engine.store(), &snapshot()?)?.open()
            })?)),
            #[cfg(feature = "dex")]
            Runner::Dex(r) => {
                Progress::Dex(r.run_with_snapshot(&self.engine.shared.dex, limit, snapshot)?)
            }
            #[cfg(feature = "jvm")]
            Runner::Jvm(r) => Progress::Jvm(r.run(&self.engine.shared.jvm, limit, |id| {
                self.engine.snapshot(id)
            })?),
            #[cfg(feature = "cil")]
            Runner::Cil(r) => Progress::Cil(r.run_with_snapshot(limit, snapshot)?),
            #[cfg(feature = "wasm")]
            Runner::Wasm(r) => Progress::Wasm(r.run_with_snapshot(limit, snapshot)?),
        })
    }

    /// Run bounded slices on the calling thread, reporting the initial
    /// state and the result of each slice. Return `ControlFlow::Break(())`
    /// to pause without discarding published work. Resume with [Engine::resume].
    ///
    /// If another worker holds the remaining claims, or a transient error
    /// prevents publication, one unchanged slice returns control to the host
    /// instead of spinning. Check [Progress::pending] before reporting completion.
    pub fn run_with_progress(
        &self,
        slice_size: usize,
        mut update: impl FnMut(&Progress) -> ControlFlow<()>,
    ) -> Result<Progress> {
        ensure!(
            (1..=32).contains(&slice_size),
            "slice size must be in 1..=32"
        );
        let mut current = self.progress()?;
        loop {
            if update(&current).is_break() || current.is_finished() {
                return Ok(current);
            }
            let next = self.run_slice(slice_size)?;
            if next.pending() >= current.pending() {
                let _ = update(&next);
                return Ok(next);
            }
            current = next;
        }
    }

    /// Run the remaining inventory. 1 through 4 workers are supported
    /// everywhere. Check [Progress::counts] for incomplete or failed rows.
    pub fn run_all(&self, workers: usize) -> Result<Progress> {
        ensure!(workers > 0, "worker count must be positive");
        #[cfg(any(feature = "dex", feature = "wasm", feature = "cil"))]
        let snapshot = || self.engine.snapshot(&self.id.binary_id);
        Ok(match &self.runner {
            #[cfg(feature = "native")]
            Runner::Native(_) => {
                let options = sweep::SweepRunOptions {
                    workers: Some(workers),
                    ..Default::default()
                };
                let report = self.run_native(&options, |_| {})?;
                ensure!(
                    report.progress.pending == 0,
                    "native sweep stopped with pending work: {:?}",
                    report.stop_reason
                );
                Progress::Native(Box::new(report.progress))
            }
            #[cfg(feature = "dex")]
            Runner::Dex(r) => Progress::Dex(r.run_to_completion_with_snapshot(
                &self.engine.shared.dex,
                workers,
                snapshot,
            )?),
            #[cfg(feature = "jvm")]
            Runner::Jvm(r) => {
                Progress::Jvm(r.run_to_completion(&self.engine.shared.jvm, workers, |id| {
                    self.engine.snapshot(id)
                })?)
            }
            #[cfg(feature = "cil")]
            Runner::Cil(r) => Progress::Cil(r.run_to_completion(workers, snapshot)?),
            #[cfg(feature = "wasm")]
            Runner::Wasm(r) => Progress::Wasm(r.run_to_completion(workers, snapshot)?),
        })
    }

    /// Native progress, cancellation, deadlines and worker controls.
    #[cfg(feature = "native")]
    pub fn run_native(
        &self,
        options: &sweep::SweepRunOptions,
        mut update: impl FnMut(&sweep::SweepRunUpdate),
    ) -> Result<sweep::SweepRunReport> {
        #[allow(irrefutable_let_patterns)]
        let Runner::Native(runner) = &self.runner else {
            anyhow::bail!("expected a native sweep");
        };
        let engine = self.engine.clone();
        let id = self.id.binary_id.clone();
        let input = SweepImageInput::for_workers(options.pool_workers());
        runner.run_to_completion(
            options,
            move || input.open(engine.store(), &id, || engine.snapshot(&id)),
            &mut update,
        )
    }

    pub fn page(&self, page: Page) -> Result<SweepPage> {
        page.check()?;
        #[cfg(any(feature = "native", feature = "wasm", feature = "cil"))]
        let (root, id, key) = (self.engine.store(), &self.id.binary_id, &self.id.sweep_id);
        let Page { offset, limit } = page;
        Ok(match &self.runner {
            #[cfg(feature = "native")]
            Runner::Native(_) => {
                SweepPage::Native(sweep::read_sweep_page(root, id, key, offset, limit)?)
            }
            #[cfg(feature = "dex")]
            Runner::Dex(r) => SweepPage::Dex(r.read_page(offset, limit)?),
            #[cfg(feature = "jvm")]
            Runner::Jvm(r) => SweepPage::Jvm(r.read_page(offset, limit)?),
            #[cfg(feature = "cil")]
            Runner::Cil(_) => SweepPage::Cil(cil::read_page(root, id, key, offset, limit)?),
            #[cfg(feature = "wasm")]
            Runner::Wasm(_) => SweepPage::Wasm(wasm::read_page(root, id, key, offset, limit)?),
        })
    }

    /// Lazily read all result pages from an offset. Stops at the first error.
    pub fn pages(&self, start: Page) -> impl Iterator<Item = Result<SweepPage>> + '_ {
        let mut next = Some(start);
        std::iter::from_fn(move || {
            let page = next.take()?;
            Some(self.page(page).and_then(|result| {
                if let Some(offset) = result.next_offset() {
                    ensure!(offset > page.offset, "non-advancing sweep page");
                    next = Some(Page::new(offset, page.limit));
                }
                Ok(result)
            }))
        })
    }

    /// Check stored rows independently. Pending, missing bodies and damaged
    /// data remain distinguishable. This operation never reruns the analyzer.
    pub fn integrity(&self, page: Page) -> Result<super::IntegrityPage> {
        page.check()?;
        ensure!(
            page.limit <= 128,
            "integrity page limit must be at most 128"
        );
        let (root, id, key) = (self.engine.store(), &self.id.binary_id, &self.id.sweep_id);
        let Page { offset, limit } = page;
        match self.id.analyzer {
            #[cfg(feature = "native")]
            Analyzer::Native => {
                sweep::read_sweep_integrity(root, id, key, sweep::SweepKind::Native, offset, limit)
            }
            #[cfg(feature = "dex")]
            Analyzer::Dex => dex::read_integrity(root, id, key, offset, limit),
            #[cfg(feature = "jvm")]
            Analyzer::Jvm => jvm::read_integrity(root, id, key, offset, limit),
            #[cfg(feature = "cil")]
            Analyzer::Cil => cil::read_integrity(root, id, key, offset, limit),
            #[cfg(feature = "wasm")]
            Analyzer::Wasm => wasm::read_integrity(root, id, key, offset, limit),
        }
    }

    /// Archive members, including class-level errors that have no method row.
    #[cfg(feature = "jvm")]
    pub fn classes(&self, page: Page) -> Result<jvm::ClassPage<'_>> {
        page.check()?;
        match &self.runner {
            Runner::Jvm(runner) => runner.read_classes(page.offset, page.limit),
            #[cfg(any(feature = "native", feature = "dex", feature = "wasm", feature = "cil"))]
            _ => bail!("expected a JVM sweep"),
        }
    }
}
