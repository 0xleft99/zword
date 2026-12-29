//! Typed function selectors and stable, independently readable results.

#[cfg(feature = "native")]
use anyhow::bail;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

#[cfg(any(feature = "dex", feature = "jvm", feature = "cil", feature = "wasm"))]
use super::ArtifactKind;
use super::{Binary, Engine, Page};
#[cfg(feature = "cil")]
use crate::cil_pseudocode_store as cil;
#[cfg(feature = "dex")]
use crate::dex_pseudocode_store as dex;
#[cfg(feature = "jvm")]
use crate::jvm_store as jvm;
use crate::store;
#[cfg(feature = "native")]
use crate::{decomp_store as native, decompile::DecompilationStatus, lookup};
#[cfg(feature = "wasm")]
use crate::{wasm::WasmStatus, wasm_store as wasm};

/// A selector always belongs to one binary. A native address is a function
/// entry VA. A DEX method index is global within the selected DEX. A JVM
/// index is local to a single class. A CIL token is a MethodDef token.
/// A WebAssembly function index includes imported functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Function {
    #[cfg(feature = "native")]
    Native { address: u64 },
    #[cfg(feature = "dex")]
    Dex {
        class_index: usize,
        method_index: u32,
    },
    #[cfg(feature = "jvm")]
    Jvm { method_index: usize },
    #[cfg(feature = "cil")]
    Cil { token: u32 },
    #[cfg(feature = "wasm")]
    Wasm { index: u32 },
}

#[cfg(feature = "native")]
impl From<u64> for Function {
    fn from(address: u64) -> Self {
        Self::Native { address }
    }
}

/// A portable reference to one exact saved result. Persist the entire value,
/// including the child binary ID for a function inside a container.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeId {
    pub binary_id: String,
    pub function: Function,
    pub artifact_id: String,
}

impl CodeId {
    pub(super) fn check(&self) -> Result<()> {
        store::validate_binary_id(&self.binary_id)?;
        store::validate_binary_id(&self.artifact_id).context("invalid code artifact ID")
    }
}

/// A bounded page with the original metadata, source spans and diagnostics.
/// Match the variant for format-specific evidence. Use [Self::text] for a
/// quick preview and [Self::pin] to continue without repeating analysis.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", content = "page", rename_all = "snake_case")]
pub enum CodePage {
    #[cfg(feature = "native")]
    Native(Box<native::DecompilationPage>),
    #[cfg(feature = "dex")]
    Dex(Box<dex::DexPseudocodePage>),
    #[cfg(feature = "jvm")]
    Jvm(Box<jvm::JvmPseudocodePage>),
    #[cfg(feature = "cil")]
    Cil(Box<cil::CilPseudocodePage>),
    #[cfg(feature = "wasm")]
    Wasm(Box<wasm::WasmPseudocodePage>),
}

impl CodePage {
    /// Stable lowercase status, preserving format-specific outcomes.
    /// A successful Rust call can return partial or unsupported analysis.
    pub fn status(&self) -> &str {
        match self {
            #[cfg(feature = "native")]
            Self::Native(p) => match p.artifact.status {
                DecompilationStatus::Complete => "complete",
                DecompilationStatus::Partial => "partial",
                DecompilationStatus::Unsupported => "unsupported",
                DecompilationStatus::Failed => "failed",
            },
            #[cfg(feature = "wasm")]
            Self::Wasm(p) => match p.artifact.metadata.status {
                WasmStatus::Complete => "complete",
                WasmStatus::Partial => "partial",
                WasmStatus::Unsupported => "unsupported",
                WasmStatus::Failed => "failed",
            },
            #[cfg(feature = "dex")]
            Self::Dex(p) => &p.artifact.metadata.status,
            #[cfg(feature = "jvm")]
            Self::Jvm(p) => &p.artifact.metadata.status,
            #[cfg(feature = "cil")]
            Self::Cil(p) => &p.artifact.metadata.status,
        }
    }

    pub fn pin(&self) -> CodeId {
        let (binary_id, function, artifact_id) = match self {
            #[cfg(feature = "native")]
            Self::Native(p) => {
                let a = &p.artifact;
                (
                    &a.binary_id,
                    Function::Native { address: a.address },
                    &a.artifact_id,
                )
            }
            #[cfg(feature = "dex")]
            Self::Dex(p) => {
                let m = &p.artifact.metadata;
                (
                    &m.binary_id,
                    Function::Dex {
                        class_index: m.class_index,
                        method_index: m.method_index,
                    },
                    &p.artifact.artifact_id,
                )
            }
            #[cfg(feature = "jvm")]
            Self::Jvm(p) => {
                let m = &p.artifact.metadata;
                (
                    &m.binary_id,
                    Function::Jvm {
                        method_index: m.method_index,
                    },
                    &p.artifact.artifact_id,
                )
            }
            #[cfg(feature = "cil")]
            Self::Cil(p) => {
                let m = &p.artifact.metadata;
                (
                    &m.binary_id,
                    Function::Cil { token: m.token },
                    &p.artifact.artifact_id,
                )
            }
            #[cfg(feature = "wasm")]
            Self::Wasm(p) => {
                let m = &p.artifact.metadata;
                (
                    &m.binary_id,
                    Function::Wasm { index: m.index },
                    &p.artifact.artifact_id,
                )
            }
        };
        CodeId {
            binary_id: binary_id.clone(),
            function,
            artifact_id: artifact_id.clone(),
        }
    }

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

    /// Rendered lines of this page, borrowing the stored strings.
    pub fn lines(&self) -> impl ExactSizeIterator<Item = &str> + '_ {
        let count = match self {
            #[cfg(feature = "native")]
            Self::Native(p) => p.lines.len(),
            #[cfg(feature = "dex")]
            Self::Dex(p) => p.lines.len(),
            #[cfg(feature = "jvm")]
            Self::Jvm(p) => p.lines.len(),
            #[cfg(feature = "cil")]
            Self::Cil(p) => p.lines.len(),
            #[cfg(feature = "wasm")]
            Self::Wasm(p) => p.lines.len(),
        };
        (0..count).map(|i| match self {
            #[cfg(feature = "native")]
            Self::Native(p) => p.lines[i].text.as_str(),
            #[cfg(feature = "dex")]
            Self::Dex(p) => p.lines[i].text.as_str(),
            #[cfg(feature = "jvm")]
            Self::Jvm(p) => p.lines[i].text.as_str(),
            #[cfg(feature = "cil")]
            Self::Cil(p) => p.lines[i].text.as_str(),
            #[cfg(feature = "wasm")]
            Self::Wasm(p) => p.lines[i].text.as_str(),
        })
    }

    /// Only this page. See [Binary::decompile_text] for every line.
    pub fn text(&self) -> String {
        self.lines().collect::<Vec<_>>().join("\n")
    }
}

impl Binary {
    /// Decompile a function, returning a bounded first page with evidence.
    /// Passing a u64 selects a native entry address directly.
    pub fn decompile(&self, function: impl Into<Function>) -> Result<CodePage> {
        self.decompile_page(function, Page::default())
    }

    /// Build or reuse a saved result. For subsequent pages use
    /// [Engine::read_code] and the returned pin to stay on the same result.
    pub fn decompile_page(&self, function: impl Into<Function>, page: Page) -> Result<CodePage> {
        page.check()?;
        let function = function.into();
        let root = self.engine.store();
        let id = self.id();
        let artifact_id = match function {
            #[cfg(feature = "native")]
            Function::Native { address } => {
                let outcome =
                    lookup::decompile_at(root, id, address, page.limit, || self.open_image())?;
                match outcome {
                    lookup::QuickOutcome::Decompiled(result) => {
                        if page.offset == 0 {
                            return Ok(CodePage::Native(Box::new(result.decompilation)));
                        }
                        result.decompilation.artifact.artifact_id
                    }
                    lookup::QuickOutcome::Unsupported { message, .. } => bail!("{message}"),
                }
            }
            #[cfg(feature = "dex")]
            Function::Dex {
                class_index,
                method_index,
            } => {
                self.require_kind(ArtifactKind::Dex)?;
                self.engine
                    .shared
                    .dex
                    .build_with_snapshot(root, id, class_index, method_index, &self.snapshot()?)?
                    .artifact_id
            }
            #[cfg(feature = "jvm")]
            Function::Jvm { method_index } => {
                self.require_kind(ArtifactKind::JavaClass)?;
                self.engine
                    .shared
                    .jvm
                    .build_with_snapshot(root, id, method_index, &self.snapshot()?)?
                    .artifact_id
            }
            #[cfg(feature = "cil")]
            Function::Cil { token } => {
                self.require_kind(ArtifactKind::Pe)?;
                cil::build_with_snapshot(root, id, token, &self.snapshot()?)?.artifact_id
            }
            #[cfg(feature = "wasm")]
            Function::Wasm { index } => {
                self.require_kind(ArtifactKind::Wasm)?;
                wasm::build_pseudocode_with_snapshot(root, id, index, &self.snapshot()?)?
                    .artifact_id
            }
        };
        self.engine.read_code(
            &CodeId {
                binary_id: id.to_owned(),
                function,
                artifact_id,
            },
            page,
        )
    }

    /// Lazily process selected functions in request order. Each item keeps
    /// its own error, so a missing function need not stop the batch.
    pub fn decompile_many<'a, I>(
        &'a self,
        functions: I,
    ) -> impl Iterator<Item = Result<CodePage>> + 'a
    where
        I: IntoIterator,
        I::Item: Into<Function>,
        I::IntoIter: 'a,
    {
        functions
            .into_iter()
            .map(|function| self.decompile(function))
    }

    /// Collect every rendered line of one result. For large inputs or for
    /// diagnostics, prefer [Self::decompile] and [Engine::read_code].
    pub fn decompile_text(&self, function: impl Into<Function>) -> Result<String> {
        let first = self.decompile(function)?;
        let mut text = first.text();
        let mut has_lines = first.lines().len() > 0;
        if let Some(offset) = first.next_offset() {
            let pin = first.pin();
            for page in self
                .engine
                .code_pages(&pin, Page::new(offset, Page::default().limit))
            {
                for line in page?.lines() {
                    if has_lines {
                        text.push('\n');
                    }
                    text.push_str(line);
                    has_lines = true;
                }
            }
        }
        Ok(text)
    }
}

impl Engine {
    /// Read a specific saved result. Never silently substitutes a newly
    /// generated result when the requested artifact is absent.
    pub fn read_code(&self, pin: &CodeId, page: Page) -> Result<CodePage> {
        page.check()?;
        let root = self.store();
        let id = &pin.binary_id;
        let artifact = &pin.artifact_id;
        pin.check()?;
        let Page { offset, limit } = page;
        Ok(match pin.function {
            #[cfg(feature = "native")]
            Function::Native { address } => CodePage::Native(Box::new(
                native::read_decompilation_page(root, id, address, artifact, offset, limit)?,
            )),
            #[cfg(feature = "dex")]
            Function::Dex {
                class_index,
                method_index,
            } => CodePage::Dex(Box::new(dex::page(
                root,
                id,
                class_index,
                method_index,
                artifact,
                offset,
                limit,
            )?)),
            #[cfg(feature = "jvm")]
            Function::Jvm { method_index } => CodePage::Jvm(Box::new(jvm::page(
                root,
                id,
                method_index,
                artifact,
                offset,
                limit,
            )?)),
            #[cfg(feature = "cil")]
            Function::Cil { token } => CodePage::Cil(Box::new(cil::page(
                root, id, token, artifact, offset, limit,
            )?)),
            #[cfg(feature = "wasm")]
            Function::Wasm { index } => CodePage::Wasm(Box::new(wasm::pseudocode_page(
                root, id, index, artifact, offset, limit,
            )?)),
        })
    }

    /// Write all lines of a pinned result in order, with the same newline
    /// convention as [Binary::decompile_text]. Only one page is kept in
    /// memory. Errors are returned immediately and the sink can contain a prefix.
    pub fn write_code(&self, pin: &CodeId, mut sink: impl std::io::Write) -> Result<()> {
        let mut first = true;
        for page in self.code_pages(pin, Page::default()) {
            for line in page?.lines() {
                if !first {
                    sink.write_all(b"\n")?;
                }
                sink.write_all(line.as_bytes())?;
                first = false;
            }
        }
        Ok(())
    }

    /// Stream pinned pages from the supplied window. Stops on the first
    /// read error. Dropping the iterator stops all further work.
    pub fn code_pages<'a>(
        &'a self,
        pin: &'a CodeId,
        start: Page,
    ) -> impl Iterator<Item = Result<CodePage>> + 'a {
        let mut next = Some(start);
        std::iter::from_fn(move || {
            let page = next.take()?;
            Some(self.read_code(pin, page).and_then(|code| {
                if let Some(offset) = code.next_offset() {
                    ensure!(offset > page.offset, "non-advancing code page");
                    next = Some(Page::new(offset, page.limit));
                }
                Ok(code)
            }))
        })
    }
}
