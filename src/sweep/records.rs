//! Shared sweep statuses, claims and durable JSON publication.

use crate::{
    io_stats::{self, Op},
    sweep_results,
};
use anyhow::{Context, Result, ensure};
#[cfg(any(feature = "native", feature = "dex", feature = "wasm", feature = "cil"))]
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
#[cfg(any(feature = "native", feature = "dex", feature = "wasm", feature = "cil"))]
use std::io::Read;
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SweepStatus {
    Pending,
    InProgress,
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SweepResultStatus {
    Complete,
    Partial,
    Unsupported,
    Failed,
}

pub(crate) fn open_lock(path: &Path) -> Result<File> {
    let open = || {
        io_stats::timed(Op::Create, || {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)
        })
    };
    // The claim file of a published candidate is removed by its publisher.
    // On Windows a name whose file is being deleted cannot be opened until
    // the deletion completes, which takes a moment. Wait up to 100 ms for
    // the name before reporting that it cannot be opened.
    let mut attempts = 0;
    loop {
        match open() {
            Err(error)
                if cfg!(windows)
                    && error.kind() == std::io::ErrorKind::PermissionDenied
                    && attempts < 50 =>
            {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            result => {
                let file = result?;
                #[cfg(windows)]
                crate::windows_path_trust::windows_profile::verify_private_file(&file)?;
                return Ok(file);
            }
        }
    }
}

#[cfg(any(feature = "native", feature = "dex", feature = "wasm", feature = "cil"))]
pub(crate) fn read_json_for_store<T: DeserializeOwned>(
    root: &Path,
    path: &Path,
    limit: u64,
) -> Result<T> {
    let bytes = read_record_for_store(root, path, limit)?;
    serde_json::from_slice(&bytes).with_context(|| format!("reading {}", path.display()))
}

#[cfg(any(feature = "native", feature = "dex", feature = "wasm", feature = "cil"))]
pub(super) fn read_record_for_store(root: &Path, path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    crate::store::trust::admit_local_cached_file(root, path, &file)?;
    read_opened_record(file, limit)
}

#[cfg(any(feature = "native", feature = "dex", feature = "wasm", feature = "cil"))]
pub(super) fn read_opened_record(file: File, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "sweep record exceeds {limit} bytes"
    );
    Ok(bytes)
}

#[cfg(any(
    feature = "wasm",
    feature = "cil",
    feature = "jvm",
    feature = "dex",
    all(test, feature = "native")
))]
pub(crate) fn publish_json(path: &Path, value: &impl Serialize, limit: u64) -> Result<()> {
    link_json_record(path, value, limit)?;
    if let Some(directory) = path.parent()
        && let Ok(directory) = File::open(directory)
    {
        let _ = directory.sync_all();
    }
    Ok(())
}

pub(super) fn link_json_record(path: &Path, value: &impl Serialize, limit: u64) -> Result<()> {
    link_record(path, &serde_json::to_vec(value)?, limit)
}

pub(super) fn temporary_path(directory: &Path) -> Result<PathBuf> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    Ok(directory.join(format!(".sweep-{}-{now}-{serial}.tmp", std::process::id())))
}

fn link_record(path: &Path, bytes: &[u8], limit: u64) -> Result<()> {
    let record = stage_record(path, bytes, limit)?;
    record.sync()?;
    record.publish()
}

pub(super) struct StagedRecord<'a> {
    file: Option<File>,
    temporary: PathBuf,
    destination: &'a Path,
    synced: AtomicBool,
}

impl StagedRecord<'_> {
    pub(super) fn sync(&self) -> Result<()> {
        if !crate::store::may_skip_sync(&self.temporary) {
            let file = self.file.as_ref().expect("staged sweep record is open");
            io_stats::timed(Op::FileSync, || file.sync_all())?;
        }
        self.synced.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn publish(mut self) -> Result<()> {
        ensure!(
            self.synced.load(Ordering::Relaxed),
            "staged sweep record must be synced before publication"
        );
        drop(self.file.take());
        io_stats::timed(Op::Link, || {
            crate::store::publish_new(&self.temporary, self.destination)
        })?;
        Ok(())
    }
}

impl Drop for StagedRecord<'_> {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = io_stats::timed(Op::Remove, || fs::remove_file(&self.temporary));
    }
}

pub(super) fn stage_record<'a>(
    path: &'a Path,
    bytes: &[u8],
    limit: u64,
) -> Result<StagedRecord<'a>> {
    ensure!(
        bytes.len() as u64 <= limit,
        "sweep record exceeds {limit} bytes"
    );
    let directory = path.parent().context("sweep record has no parent")?;
    sweep_results::admit_private_write_directory(directory)?;
    let temporary = temporary_path(directory)?;
    let file = io_stats::timed(Op::Create, || {
        sweep_results::create_private_sweep_file(&temporary)
    })?;
    let mut staged = StagedRecord {
        file: Some(file),
        temporary,
        destination: path,
        synced: AtomicBool::new(false),
    };
    staged
        .file
        .as_mut()
        .expect("staged sweep record is open")
        .write_all(bytes)?;
    Ok(staged)
}
