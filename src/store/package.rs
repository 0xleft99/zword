//! Shared package-level outcomes and native sweep execution.
//! ZIP selection and language-specific evidence stay with the container.

#[cfg(feature = "full")]
use super::pin_zip_child;
use super::{Materialization, Snapshot, adopt_materialized, open_snapshot_with_max_bytes};
use crate::artifact;
#[cfg(feature = "full")]
use crate::artifact::MaterializedEntry;
#[cfg(feature = "full")]
use crate::sweep::{self, SweepProgress, SweepStatus};
use anyhow::{Result, ensure};
#[cfg(feature = "full")]
use serde::Serialize;
#[cfg(feature = "full")]
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(feature = "full")]
use std::{fs::File, io, time::Duration};
use std::{
    io::Read,
    path::{Path, PathBuf},
};

/// The package must still check the parent's identity after reading the
/// member and before publishing an origin. No name or CRC lookup is used
/// as a substitute for verifying the decoded child.
pub(super) enum Publication {
    Staged(Materialization),
    Existing(Snapshot),
}

impl Publication {
    #[cfg(feature = "full")]
    pub(super) fn read_zip(
        root: &Path,
        parent: &Path,
        file: &mut File,
        entry: zip::read::ZipFileEntry<'_>,
        index: usize,
        limit: u64,
    ) -> Result<(MaterializedEntry, Self)> {
        artifact::materialize_selected_zip_with(parent, file, entry, index, limit, |input, size| {
            Self::read(root, input, size)
        })
    }

    fn read(root: &Path, input: &mut dyn Read, size: u64) -> Result<(PathBuf, u64, String, Self)> {
        // Keep small ZIP entries for the duration of this read only. The
        // large-file path streams once to disk without an input-sized buffer.
        const REUSE_LIMIT: u64 = 1 << 20;
        let stage = |reader: &mut dyn Read| -> Result<_> {
            let staging = Materialization::new(root)?;
            let (path, len, sha) = artifact::persist_stream(reader, staging.directory(), size)?;
            Ok((path, len, sha, Self::Staged(staging)))
        };
        if size > REUSE_LIMIT {
            return stage(input);
        }
        let mut bytes = Vec::with_capacity(size as usize + 1);
        // Reading one extra byte both detects expansion past the declared
        // bound and forces the ZIP reader's end-of-stream CRC check.
        input.take(size + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == size,
            "decoded ZIP member size mismatch"
        );
        let id = format!("{:x}", Sha256::digest(&bytes));
        if let Ok(path) = open_snapshot_with_max_bytes(root, &id, Some(size))
            && path.metadata()?.len() == size
        {
            let previous = Snapshot {
                path: path.clone(),
                binary_id: id.clone(),
                size,
                source: format!("materialized:{id}"),
            };
            return Ok((path, size, id, Self::Existing(previous)));
        }
        stage(&mut bytes.as_slice())
    }

    #[cfg(feature = "full")]
    pub(super) fn publish(
        self,
        root: &Path,
        child: &MaterializedEntry,
        parent_id: &str,
    ) -> Result<(Snapshot, Option<String>)> {
        let snapshot = self.snapshot(&child.sha256, child.size)?;
        pin_zip_child(root, snapshot, child, Some(parent_id))
    }

    fn snapshot(self, digest: &str, size: u64) -> Result<Snapshot> {
        match self {
            Self::Staged(staging) => adopt_materialized(staging, digest, size),
            Self::Existing(snapshot) => Ok(snapshot),
        }
    }
}

/// For verified archives whose sweep plans retain the parent, member
/// ordinal and child digest themselves. Consume the entire decoder even
/// for duplicates so a bad CRC can never yield another member's bytes.
pub(crate) fn snapshot_zip_stream(
    root: &Path,
    reader: &mut dyn Read,
    expected: u64,
) -> Result<Snapshot> {
    let (_, size, digest, publication) = Publication::read(root, reader, expected)?;
    ensure!(size == expected, "decoded ZIP member size mismatch");
    publication.snapshot(&digest, size)
}

#[cfg(feature = "full")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[cfg(feature = "full")]
#[derive(Default, Debug, Clone, Copy, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Totals {
    pub complete: usize,
    pub partial: usize,
    pub unsupported: usize,
    pub failed: usize,
    pub pending: usize,
}

#[cfg(feature = "full")]
impl Totals {
    pub(super) fn count(&mut self, status: Status) {
        match status {
            Status::Complete => self.complete += 1,
            Status::Partial => self.partial += 1,
            Status::Unsupported => self.unsupported += 1,
            Status::Failed => self.failed += 1,
        }
    }

    pub fn total(&self) -> usize {
        self.complete + self.partial + self.unsupported + self.failed + self.pending
    }

    pub(super) fn merge(&mut self, other: Self) {
        self.complete += other.complete;
        self.partial += other.partial;
        self.unsupported += other.unsupported;
        self.failed += other.failed;
        self.pending += other.pending;
    }

    pub(super) fn package_status(self) -> Status {
        if self.complete + self.partial != 0 || self.pending != 0 {
            Status::Partial
        } else if self.failed != 0 {
            Status::Failed
        } else {
            Status::Unsupported
        }
    }
}

#[cfg(feature = "full")]
pub(super) fn unsupported(reason: impl Into<String>) -> anyhow::Error {
    io::Error::new(io::ErrorKind::Unsupported, reason.into()).into()
}

#[cfg(feature = "full")]
pub(super) fn error_status(error: &anyhow::Error) -> Status {
    if error
        .downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::Unsupported)
        || matches!(
            error.downcast_ref::<zip::result::ZipError>(),
            Some(zip::result::ZipError::UnsupportedArchive(_))
        )
    {
        Status::Unsupported
    } else {
        Status::Failed
    }
}

#[cfg(feature = "full")]
pub(super) fn sweep_status(status: SweepStatus, count: usize) -> Status {
    match status {
        SweepStatus::Complete if count != 0 => Status::Complete,
        SweepStatus::Failed => Status::Failed,
        SweepStatus::Unsupported => Status::Unsupported,
        _ => Status::Partial,
    }
}

#[cfg(feature = "full")]
#[derive(Debug, Clone, Serialize)]
pub struct NativeRun {
    pub stop_reason: sweep::SweepStopReason,
    pub published: usize,
    pub native_run: Value,
}

#[cfg(feature = "full")]
pub(super) fn advance_native(
    root: &Path,
    snapshot: &Path,
    progress: &mut SweepProgress,
    remaining: &mut usize,
    complete: Option<(usize, Duration)>,
) -> Result<Option<NativeRun>> {
    if progress.pending == 0 {
        return Ok(None);
    }
    let id = &progress.binary_id;
    if let Some((workers, deadline)) = complete {
        let options = sweep::SweepRunOptions {
            workers: Some(workers),
            candidate_deadline: Some(deadline),
            ..Default::default()
        };
        let run = sweep::run_sweep_to_completion_with_snapshot(
            root,
            id,
            &progress.sweep_id,
            snapshot,
            &options,
            &mut |_| {},
        )?;
        let info = NativeRun {
            stop_reason: run.stop_reason,
            published: run.published,
            native_run: json!({
                "candidate_deadline_ms":deadline.as_millis(),
                "workers":run.workers, "panicked":run.panicked,
                "deadline_expired":run.deadline_expired, "abandoned_workers":run.abandoned_workers,
                "transient_retries":run.transient_retries, "retries_exhausted":run.retries_exhausted,
            }),
        };
        *progress = run.progress;
        return Ok(Some(info));
    }
    if *remaining != 0 {
        *progress = sweep::run_sweep_slice_with_snapshot(
            root,
            id,
            &progress.sweep_id,
            *remaining,
            snapshot,
        )?;
        *remaining = remaining.saturating_sub(progress.processed_this_call.unwrap_or(0));
    }
    Ok(None)
}
