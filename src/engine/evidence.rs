//! Machine-level evidence and bytecode-specific queries.

use anyhow::Result;
use serde::Serialize;

#[cfg(any(feature = "dex", feature = "jvm", feature = "cil", feature = "wasm"))]
use super::ArtifactKind;
use super::{Binary, Function, Page};
#[cfg(feature = "dex")]
use super::{CodeId, Engine};
#[cfg(any(feature = "jvm", feature = "cil"))]
use crate::artifact;
#[cfg(feature = "dex")]
use crate::{dex_pseudocode_store, store::dex_search};

/// Native blocks with instruction evidence, Dalvik instructions, JVM
/// bytecode, CIL instructions or WebAssembly operators. Each backend owns
/// the unit of its cursor. Continue only with [Self::next_offset].
#[derive(Serialize)]
#[serde(tag = "kind", content = "page", rename_all = "snake_case")]
pub enum EvidencePage {
    #[cfg(feature = "native")]
    Native(Box<crate::store::FunctionPage>),
    #[cfg(feature = "dex")]
    Dex(Box<crate::dex_store::DexArtifactPage>),
    #[cfg(feature = "jvm")]
    Jvm(Box<artifact::JvmReport<crate::jvm::JvmInstructionPage>>),
    #[cfg(feature = "cil")]
    Cil(Box<artifact::ClrReport<crate::clr::ClrInstructionPage>>),
    #[cfg(feature = "wasm")]
    Wasm(Box<crate::wasm_store::WasmArtifactPage>),
}

impl EvidencePage {
    pub fn next_offset(&self) -> Option<usize> {
        match self {
            #[cfg(feature = "native")]
            Self::Native(p) => p.next_offset,
            #[cfg(feature = "dex")]
            Self::Dex(p) => p.next_offset,
            #[cfg(feature = "jvm")]
            Self::Jvm(p) => p.data.as_ref().and_then(|data| data.next_offset),
            #[cfg(feature = "cil")]
            Self::Cil(p) => p.page.as_ref().and_then(|data| data.next),
            #[cfg(feature = "wasm")]
            Self::Wasm(p) => p.next_offset,
        }
    }
}

impl Binary {
    /// Read a bounded window of evidence using the same function selector
    /// as [Self::decompile]. Native graphs use the selected code artifact.
    pub fn evidence(&self, function: impl Into<Function>, page: Page) -> Result<EvidencePage> {
        page.check()?;
        let function = function.into();
        Ok(match function {
            #[cfg(feature = "native")]
            Function::Native { .. } => {
                let pin = self.decompile_page(function, Page::new(0, 1))?.pin();
                EvidencePage::Native(Box::new(self.engine.read_graph(&pin, page)?))
            }
            #[cfg(feature = "dex")]
            Function::Dex {
                class_index,
                method_index,
            } => {
                self.require_kind(ArtifactKind::Dex)?;
                let root = self.engine.store();
                let artifact = crate::dex_store::build_with_snapshot(
                    root,
                    self.id(),
                    class_index,
                    method_index,
                    &self.snapshot()?,
                )?;
                EvidencePage::Dex(Box::new(crate::dex_store::page(
                    root,
                    self.id(),
                    class_index,
                    method_index,
                    &artifact.artifact_id,
                    page.offset,
                    page.limit,
                )?))
            }
            #[cfg(feature = "jvm")]
            Function::Jvm { method_index } => {
                self.require_kind(ArtifactKind::JavaClass)?;
                EvidencePage::Jvm(Box::new(artifact::read_jvm_method(
                    &self.snapshot()?,
                    method_index,
                    page.offset,
                    page.limit,
                )?))
            }
            #[cfg(feature = "cil")]
            Function::Cil { token } => {
                self.require_kind(ArtifactKind::Pe)?;
                EvidencePage::Cil(Box::new(artifact::read_cil_instructions(
                    &self.snapshot()?,
                    token,
                    page.offset,
                    page.limit,
                )?))
            }
            #[cfg(feature = "wasm")]
            Function::Wasm { index } => {
                self.require_kind(ArtifactKind::Wasm)?;
                let root = self.engine.store();
                let artifact = crate::wasm_store::build_with_snapshot(
                    root,
                    self.id(),
                    index,
                    &self.snapshot()?,
                )?;
                EvidencePage::Wasm(Box::new(crate::wasm_store::page(
                    root,
                    self.id(),
                    index,
                    &artifact.artifact_id,
                    page.offset,
                    page.limit,
                )?))
            }
        })
    }

    /// Read control-flow edges and exception boundaries for a MethodDef.
    #[cfg(feature = "cil")]
    pub fn cil_graph(&self, token: u32, page: Page) -> Result<crate::cil_store::CilArtifactPage> {
        page.check()?;
        self.require_kind(ArtifactKind::Pe)?;
        let root = self.engine.store();
        let artifact =
            crate::cil_store::build_with_snapshot(root, self.id(), token, &self.snapshot()?)?;
        crate::cil_store::page(
            root,
            self.id(),
            token,
            &artifact.artifact_id,
            page.offset,
            page.limit,
        )
    }

    /// Read the cases of a switch at a specific JVM bytecode offset.
    #[cfg(feature = "jvm")]
    pub fn jvm_switch(
        &self,
        method_index: usize,
        offset: usize,
        page: Page,
    ) -> Result<artifact::JvmReport<crate::jvm::JvmSwitchPage>> {
        page.check()?;
        self.require_kind(ArtifactKind::JavaClass)?;
        artifact::read_jvm_switch_cases(
            &self.snapshot()?,
            method_index,
            offset,
            page.offset,
            page.limit,
        )
    }

    /// Exact method lookup in one DEX, or across an APK with the archive feature.
    #[cfg(feature = "dex")]
    pub fn find_dex_method(&self, name: &str) -> Result<serde_json::Value> {
        self.search_dex(dex_search::Query {
            name,
            class_descriptor: None,
            offset: 0,
            member_offset: None,
            limit: Page::default().limit,
        })
    }

    #[cfg(feature = "dex")]
    pub fn search_dex(&self, query: dex_search::Query<'_>) -> Result<serde_json::Value> {
        #[cfg(feature = "archive")]
        if self.kind == ArtifactKind::Zip {
            return query.search(
                self.engine.store(),
                self.id(),
                &self.snapshot()?,
                self.engine.max_input_bytes,
                |_| {},
            );
        }
        self.require_kind(ArtifactKind::Dex)?;
        query.standalone(self.id(), &self.snapshot()?)
    }
}

#[cfg(feature = "dex")]
impl Engine {
    /// Read saved DEX exception-handler pages without reopening the input.
    pub fn read_dex_handlers(
        &self,
        pin: &CodeId,
        page: Page,
    ) -> Result<dex_pseudocode_store::DexPseudocodePage<dex_pseudocode_store::DalvikHandlerPage>>
    {
        pin.check()?;
        page.check()?;
        match pin.function {
            Function::Dex {
                class_index,
                method_index,
            } => dex_pseudocode_store::handler_pages(
                self.store(),
                &pin.binary_id,
                class_index,
                method_index,
                &pin.artifact_id,
                page.offset,
                page.limit,
            ),
            #[cfg(any(feature = "native", feature = "jvm", feature = "cil", feature = "wasm"))]
            _ => anyhow::bail!("expected a DEX code ID"),
        }
    }
}
