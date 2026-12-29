//! One lazy scratch directory per bounded group of immutable packs.
//! Locks, durability and publication remain per artifact.

use super::{
    File, Materialization, Path, PathBuf, Result, ensure, fs, private_file_options,
    store_directory, trust,
};

#[derive(Default)]
pub(crate) struct PackStaging {
    directory: Option<Materialization>,
    next: usize,
}

impl PackStaging {
    /// Each attempt needs its own name. An isolated panic, an I/O failure or
    /// a successful hard-link publication can leave the previous name live.
    pub(crate) fn create(&mut self, root: &Path) -> Result<(PathBuf, File)> {
        let staging = if let Some(staging) = &self.directory {
            // Repeat the admission checks made by Materialization::new.
            // In particular, a writable scratch directory does not imply
            // that the store root still accepts native writes.
            trust::prepare_store_root(root)?;
            ensure!(
                root.canonicalize()? == staging.root,
                "pack staging store changed"
            );
            store_directory(&staging.root, &["staging"], true)?;
            let resolved = staging.checked_directory()?;
            ensure!(
                trust::owned_private(&fs::symlink_metadata(resolved)?, true),
                "pack staging directory is no longer private"
            );
            staging
        } else {
            self.directory.insert(Materialization::new(root)?)
        };
        let path = staging.directory().join(format!("pack-{}", self.next));
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("too many staged packs"))?;
        let file = private_file_options().open(&path)?;
        Ok((path, file))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn staged_packs_reuse_only_a_private_directory_and_never_a_file() -> Result<()> {
        let root = trust::tests::scratch("staged-packs");
        let mut batch = PackStaging::default();
        assert!(!root.exists());
        let (first, mut file) = batch.create(&root)?;
        file.write_all(b"first")?;
        drop(file);
        let published = root.join("published");
        fs::hard_link(&first, &published)?;
        let (second, mut file) = batch.create(&root)?;
        assert_eq!(first.parent(), second.parent());
        assert_ne!(first, second);
        file.write_all(b"other")?;
        drop(file);
        assert_eq!(fs::read(&published)?, b"first");
        let mut independent = PackStaging::default();
        let (third, file) = independent.create(&root)?;
        drop(file);
        assert_ne!(first.parent(), third.parent());
        drop(batch);
        assert!(!first.parent().unwrap().exists());
        assert!(third.is_file());
        assert_eq!(fs::read(published)?, b"first");
        Ok(())
    }

    #[test]
    fn an_admitted_pack_batch_cannot_move_stores_or_ignore_a_read_only_store() -> Result<()> {
        let a = trust::tests::scratch("pack-store-a");
        let b = trust::tests::scratch("pack-store-b");
        let mut batch = PackStaging::default();
        drop(batch.create(&a)?);
        assert!(batch.create(&b).is_err());
        fs::write(a.join(".zword-capsule-authority"), b"marker")?;
        let error = batch.create(&a).unwrap_err();
        assert!(error.to_string().contains("read-only"), "{error:#}");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_redirected_or_shared_scratch_directory_refuses_new_packs() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = trust::tests::scratch("pack-staging-changed");
        let mut batch = PackStaging::default();
        let (path, file) = batch.create(&root)?;
        drop(file);
        let directory = path.parent().unwrap();
        fs::set_permissions(directory, fs::Permissions::from_mode(0o755))?;
        assert!(batch.create(&root).is_err());
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
        let moved = root.join("original");
        fs::rename(directory, &moved)?;
        symlink(&moved, directory)?;
        assert!(batch.create(&root).is_err());
        drop(batch);
        assert_eq!(fs::read_dir(moved)?.count(), 1);
        Ok(())
    }
}
