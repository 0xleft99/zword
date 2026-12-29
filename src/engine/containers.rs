//! Container traversal and mixed managed/native package analysis.

#[cfg(feature = "archive")]
use anyhow::Context;
use anyhow::Result;
#[cfg(feature = "native")]
use anyhow::ensure;
use serde_json::Value;

#[cfg(feature = "archive")]
use super::{ArtifactKind, Page};
use super::{Binary, Engine};
#[cfg(feature = "archive")]
use crate::artifact::{self, ArchiveInfo};
use crate::store;
#[cfg(feature = "full")]
use crate::store::{android_apk, apple_bundle};
#[cfg(feature = "native")]
use crate::{dyld_view, fileset_view, macho_slice_view};

#[cfg(feature = "archive")]
impl Binary {
    /// Search the physical ZIP directory, retaining member indices.
    pub fn zip_entries(&self, contains: &str, page: Page) -> Result<ArchiveInfo> {
        page.check()?;
        self.require_kind(ArtifactKind::Zip)?;
        artifact::archive_members_containing(&self.snapshot()?, contains, page.offset, page.limit)
    }

    /// Select by physical index so duplicate file names remain distinct.
    pub fn zip_member(&self, index: usize) -> Result<Binary> {
        self.zip_member_with_origin(index).map(|(child, _)| child)
    }

    /// Return the child and a separate origin pin. Identical child bytes
    /// can have several different origins.
    pub fn zip_member_with_origin(&self, index: usize) -> Result<(Binary, String)> {
        self.require_kind(ArtifactKind::Zip)?;
        let root = self.engine.store();
        let staging = store::Materialization::new(root)?;
        let child = artifact::materialize_entry(
            &self.snapshot()?,
            index,
            staging.directory(),
            self.engine
                .max_input_bytes
                .min(artifact::MAX_MATERIALIZED_BYTES),
        )?;
        let (snapshot, origin) = store::adopt_zip_child(root, staging, &child, Some(self.id()))?;
        Ok((
            self.engine.imported(snapshot)?,
            origin.context("missing ZIP origin ID")?,
        ))
    }
}

#[cfg(feature = "native")]
impl Binary {
    /// Select a firmware view for native analysis. Without `full` this
    /// accepts a plain image with its architecture and load address.
    pub fn firmware(
        &self,
        options: &crate::raw_firmware::SelectOptions,
    ) -> Result<(Binary, Value)> {
        let (view, _, report) = crate::raw_firmware::select(
            self.engine.store(),
            &self.snapshot()?,
            self.id(),
            options,
        )?;
        Ok((self.engine.imported(view)?, report))
    }

    /// A view shares verified bytes with the parent in the store.
    pub fn macho_slice(&self, index: usize) -> Result<Binary> {
        let (view, _) =
            macho_slice_view::select(self.engine.store(), &self.snapshot()?, self.id(), index)?;
        self.engine.imported(view)
    }

    pub fn fileset_image(&self, ordinal: usize) -> Result<Binary> {
        let (view, _) =
            fileset_view::select(self.engine.store(), &self.snapshot()?, self.id(), ordinal)?;
        self.engine.imported(view)
    }

    /// Open a dyld cache image, resolving companion IDs in this same store.
    pub fn dyld_image(&self, index: u64, companions: &[Binary]) -> Result<(Binary, Vec<String>)> {
        let companions = companions
            .iter()
            .map(|child| {
                ensure!(
                    child.engine.store() == self.engine.store(),
                    "dyld companions must share the parent store"
                );
                Ok((child.id.clone(), self.engine.snapshot(child.id())?))
            })
            .collect::<Result<Vec<_>>>()?;
        let (view, _, warnings) = dyld_view::select(
            self.engine.store(),
            &self.snapshot()?,
            self.id(),
            index,
            &companions,
        )?;
        Ok((self.engine.imported(view)?, warnings))
    }

    /// Bounded DEX, native library and JNI analysis with continuation cursors.
    #[cfg(feature = "full")]
    pub fn apk(&self, mut request: android_apk::Request) -> Result<android_apk::Report> {
        request.max_input_bytes = request.max_input_bytes.min(self.engine.max_input_bytes);
        request.analyze(self.engine.store(), self.id())
    }

    /// Stream the package inventory and per-member results to the caller.
    #[cfg(feature = "full")]
    pub fn apk_all(
        &self,
        mut options: android_apk::FullOptions,
        visit: impl FnMut(android_apk::FullRecord<'_>) -> Result<()>,
    ) -> Result<android_apk::FullSummary> {
        options.max_input_bytes = options.max_input_bytes.min(self.engine.max_input_bytes);
        options.analyze(self.engine.store(), self.id(), visit)
    }

    /// Bounded Apple bundle image and dependency analysis.
    #[cfg(feature = "full")]
    pub fn apple_bundle(&self, mut request: apple_bundle::Request) -> Result<apple_bundle::Report> {
        request.max_input_bytes = request.max_input_bytes.min(self.engine.max_input_bytes);
        request.analyze(self.engine.store(), self.id())
    }

    #[cfg(feature = "full")]
    pub fn apple_bundle_all(
        &self,
        mut options: apple_bundle::FullOptions,
        visit: impl FnMut(apple_bundle::FullRecord<'_>) -> Result<()>,
    ) -> Result<apple_bundle::Summary> {
        options.max_input_bytes = options.max_input_bytes.min(self.engine.max_input_bytes);
        options.analyze(self.engine.store(), self.id(), visit)
    }
}

impl Engine {
    /// Store only the verified ranges needed by a dyld cache image. The
    /// optional import root confines the main file and its companions.
    #[cfg(feature = "native")]
    pub fn open_sparse_dyld(
        &self,
        cache: impl AsRef<std::path::Path>,
        selector: &str,
        max_cache_bytes: Option<u64>,
        import_root: Option<&store::ImportRootAnchor>,
    ) -> Result<(Binary, dyld_view::OpenedSparseCacheImage)> {
        let policy = import_root
            .map(|root| crate::dyld_reader::ImportRoot::anchored_outside_store(root, self.store()));
        let image = dyld_view::open_cache_image_sparse_with_limit(
            self.store(),
            cache.as_ref(),
            selector,
            self.max_input_bytes,
            max_cache_bytes,
            policy,
        )?;
        Ok((self.open_id(&image.binary_id)?, image))
    }

    /// Read a stored child origin independently of the original archive path.
    pub fn read_origin(&self, origin_id: &str) -> Result<Value> {
        store::read_child_origin(self.store(), origin_id)
    }
}
