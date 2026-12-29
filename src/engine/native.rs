//! Native inspection, queries and access to verified graph and IR pages.

use std::{path::Path, sync::Arc};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde_json::Value;

use super::{ArtifactKind, Binary, CodeId, CodePage, Engine, Function, Page};
use crate::{
    decomp_store::{self, SemanticDocument, SemanticDocumentPage},
    discovery,
    function_index::{FunctionIndex, NameQuery},
    image::Image,
    instruction_window::{self, InstructionWindow},
    lookup::{self, OpenedImage, QuickOutcome},
    native_view::ImageSource,
    onecall::{self, Session, Subject},
    pe_metadata::{self, PeExportPage, PeImportPage},
    store, strings,
    symbols::{self, SymbolOutcome, SymbolQuery, SymbolView},
};

/// Explanations for one page of pinned native pseudocode. Line numbers
/// and argument positions start at zero. Types describe the entire
/// function, including conflicts and the evidence for inferred names.
/// Each string and switch belongs to a line in this particular page.
#[derive(Debug, Serialize)]
pub struct NativeAnnotations {
    pub offset: usize,
    pub lines_read: usize,
    pub next_offset: Option<usize>,
    pub types: Option<crate::decompile::library_types::LibraryTypes>,
    pub strings: Vec<crate::decompile::provenance::StringUse>,
    pub switches: Vec<crate::decompile::provenance::SwitchUse>,
    /// Each rendered call in this page, associated by instruction VA and
    /// routine. A structured copy retains the same call address.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<crate::decompile::provenance::CallUse>,
    /// Function-wide load witnesses, once on the first page.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub memory: Vec<crate::decompile::provenance::ValueFlow>,
    /// Separately lifted PE routines that intersect this page.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub routines: Vec<crate::decompile::provenance::RoutineAnnotations>,
}

/// One page of text, tokens and associated native evidence from one pin.
/// See [Engine::annotated_native_pages] for streaming.
#[derive(Debug, Serialize)]
pub struct NativePage {
    pub lines: Vec<crate::decompile::SourceLine>,
    pub annotations: NativeAnnotations,
}

const MAX_NATIVE_EVIDENCE: u64 = 8 * 1024 * 1024;

fn needs_annotations(line: &crate::decompile::SourceLine) -> bool {
    !line.call_sites.is_empty()
        || line.string_tokens().next().is_some()
        || line.switch_tokens().next().is_some()
}

fn has_routine(code: &decomp_store::DecompilationPage) -> bool {
    code.artifact.library_types.as_ref().is_some_and(|t| {
        t.routines
            .iter()
            .any(|s| s.intersects(code.offset, code.lines.len()))
    })
}

impl NativePage {
    fn from_code(
        code: decomp_store::DecompilationPage,
        doc: Option<&crate::decompile::provenance::Provenance>,
    ) -> Self {
        use crate::decompile::provenance::{StringUsePage, SwitchUsePage};
        let strings = StringUsePage::from_lines(code.offset, &code.lines, code.next_offset, doc);
        let switches = SwitchUsePage::from_lines(code.offset, &code.lines, code.next_offset, doc);
        let calls = crate::decompile::provenance::CallUse::from_lines(
            code.offset,
            &code.lines,
            code.artifact.library_types.as_ref(),
            doc,
        );
        let annotations = NativeAnnotations {
            offset: code.offset,
            lines_read: code.lines.len(),
            next_offset: code.next_offset,
            types: code.artifact.library_types,
            strings: strings.uses,
            switches: switches.uses,
            calls,
            memory: doc
                .filter(|_| code.offset == 0)
                .map(|d| d.memory.clone())
                .unwrap_or_default(),
            routines: doc
                .into_iter()
                .flat_map(|d| d.routines_on(code.offset, code.lines.len()))
                .map(|r| r.annotations.clone())
                .collect(),
        };
        Self {
            lines: code.lines,
            annotations,
        }
    }
}

/// PE uses separate import/export directories. ELF and Mach-O use their
/// symbol tables. Preserve the original types, including partial coverage.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", content = "page", rename_all = "snake_case")]
pub enum Symbols {
    PeImports(Box<PeImportPage>),
    PeExports(Box<PeExportPage>),
    Table(SymbolOutcome),
}

impl From<u64> for Subject {
    fn from(address: u64) -> Self {
        Self::Address(address)
    }
}

impl From<&str> for Subject {
    fn from(name: &str) -> Self {
        Self::Name(name.to_owned())
    }
}

impl From<String> for Subject {
    fn from(name: String) -> Self {
        Self::Name(name)
    }
}

impl Binary {
    fn open_at(&self, snapshot: &Path) -> Result<OpenedImage> {
        lookup::open_image(snapshot, |path| {
            ImageSource::resolve_in_store(self.engine.store(), path)
        })
    }

    pub(super) fn open_image(&self) -> Result<OpenedImage> {
        self.open_at(&self.snapshot()?)
    }

    /// Open a native image with its selected slice, fileset or cache view.
    pub fn image(&self) -> Result<Box<Image>> {
        match self.open_image()? {
            OpenedImage::Image(image) => Ok(image),
            OpenedImage::Unsupported(reason) => bail!("{reason}"),
        }
    }

    /// Run several low-level queries with one lazily opened image. Override
    /// the session budget inside the closure for cooperative time slicing.
    pub fn with_session<T>(&self, run: impl FnOnce(&mut Session<'_>) -> Result<T>) -> Result<T> {
        let open = || {
            let path = self.snapshot()?;
            let image = self.open_at(&path)?;
            Ok((path, image))
        };
        let mut session = Session::new(self.engine.store(), self.id(), &open);
        session.cache = Some(&self.engine.shared.native);
        session.budget = onecall::Budget::unbounded();
        run(&mut session)
    }

    /// Inspect or build the reusable function, reference and optional
    /// string indexes ahead of a group of agent queries.
    pub fn prepare(&self, with_strings: bool) -> Result<Value> {
        self.with_session(|s| s.prepare(with_strings))
    }

    pub fn function_index(&self) -> Result<Arc<FunctionIndex>> {
        self.with_session(|s| {
            s.function_index()?
                .map_err(|reply| anyhow::anyhow!("function index unavailable: {reply}"))
        })
    }

    /// Resolve one unambiguous function by name. Never choose arbitrarily
    /// among overloads or duplicate local symbols.
    pub fn resolve_function(&self, name: &str) -> Result<crate::function_index::Function> {
        ensure!(!name.is_empty(), "empty function name");
        let index = self.function_index()?;
        let matches = index.search(&NameQuery {
            text: name.to_owned(),
            ..Default::default()
        });
        let mut functions = matches
            .into_iter()
            .filter_map(|ordinal| index.name(ordinal).function)
            .map(|ordinal| index.function(ordinal));
        let first = functions
            .next()
            .with_context(|| format!("no indexed function named {name:?}"))?;
        ensure!(
            functions.all(|f| f.address == first.address),
            "ambiguous function name {name:?}, select an address"
        );
        Ok(first)
    }

    /// Decompile by the exact symbol or its demangled name.
    pub fn decompile_named(&self, name: &str) -> Result<CodePage> {
        let function = self.resolve_function(name)?;
        let (result, _) = lookup::decompile_at_keeping_in_mode(
            self.engine.store(),
            self.id(),
            function.address,
            Page::default().limit,
            function.arm_mode(),
            false,
            || Ok(Ok(Arc::from(self.image()?))),
        )?;
        native_code(result)
    }

    /// Resolve the executable header entry, retaining ARM mode evidence.
    pub fn decompile_entry(&self) -> Result<CodePage> {
        let image = self.image()?;
        let entry = discovery::native_entry_candidate(&image)?
            .context("no supported file-backed executable entry")?;
        let (result, _) = lookup::decompile_entry_at_keeping_in_mode(
            self.engine.store(),
            self.id(),
            entry.address,
            Page::default().limit,
            entry.arm_mode,
            false,
            || Ok(Ok(Arc::from(image))),
        )?;
        native_code(result)
    }

    /// First page of native functions using the existing structured agent schema.
    pub fn functions(&self) -> Result<Value> {
        self.functions_page(Page::default())
    }

    pub fn functions_page(&self, page: Page) -> Result<Value> {
        page.check()?;
        self.with_session(|s| {
            onecall::list_functions(
                s,
                &onecall::FunctionListing {
                    offset: page.offset,
                    limit: page.limit,
                    named_only: false,
                    from: None,
                },
            )
        })
    }

    pub fn function_at(&self, address: u64) -> Result<Value> {
        self.with_session(|s| onecall::function_at(s, address))
    }

    pub fn function_coverage(&self) -> Result<Value> {
        self.with_session(|s| onecall::function_coverage(s))
    }

    /// Case-insensitive substring search, including demangled names.
    pub fn find_function(&self, text: &str) -> Result<Value> {
        self.search_functions(
            &NameQuery {
                text: text.to_owned(),
                contains: true,
                ignore_case: true,
            },
            Page::default(),
        )
    }

    pub fn search_functions(&self, query: &NameQuery, page: Page) -> Result<Value> {
        page.check()?;
        self.with_session(|s| onecall::find_function(s, query, page.offset, page.limit))
    }

    /// Return references to an address or a symbol, with provenance.
    pub fn xrefs(&self, target: impl Into<Subject>) -> Result<Value> {
        self.xrefs_page(target, Page::default())
    }

    pub fn xrefs_page(&self, target: impl Into<Subject>, page: Page) -> Result<Value> {
        page.check()?;
        self.with_session(|s| onecall::xrefs(s, &target.into(), page.offset, page.limit))
    }

    pub fn callers(&self, target: impl Into<Subject>) -> Result<Value> {
        self.callers_page(target, Page::default())
    }

    pub fn callers_page(&self, target: impl Into<Subject>, page: Page) -> Result<Value> {
        page.check()?;
        self.with_session(|s| {
            onecall::call_graph(s, &target.into(), false, page.offset, page.limit)
        })
    }

    pub fn callees(&self, target: impl Into<Subject>) -> Result<Value> {
        self.callees_page(target, Page::default())
    }

    pub fn callees_page(&self, target: impl Into<Subject>, page: Page) -> Result<Value> {
        page.check()?;
        self.with_session(|s| onecall::call_graph(s, &target.into(), true, page.offset, page.limit))
    }

    /// Search for embedded strings and the code referencing them.
    pub fn find_string(&self, text: &str) -> Result<Value> {
        self.search_strings(
            &onecall::StringSearch {
                text: text.to_owned(),
                ignore_case: true,
                exact: false,
            },
            Page::default(),
            8,
        )
    }

    pub fn search_strings(
        &self,
        query: &onecall::StringSearch,
        page: Page,
        max_references: usize,
    ) -> Result<Value> {
        page.check()?;
        self.with_session(|s| {
            onecall::find_string_with_substrings(s, query, page.offset, page.limit, max_references)
        })
    }

    /// Read the native string inventory, without computing references.
    pub fn strings(&self, page: Page) -> Result<strings::StringPage> {
        self.string_page(&strings::StringQuery::default(), page)
    }

    pub fn string_page(
        &self,
        query: &strings::StringQuery,
        page: Page,
    ) -> Result<strings::StringPage> {
        page.check()?;
        let root = self.engine.store();
        let index = match strings::build_with_snapshot(root, self.id(), &self.snapshot()?)? {
            strings::StringBuild::Built(index) => index,
            strings::StringBuild::Unsupported(reason) => bail!("{}", reason.message),
        };
        strings::page(
            root,
            self.id(),
            &index.index_id,
            query,
            page.offset,
            page.limit,
        )
    }

    pub fn symbols(&self, query: &SymbolQuery, page: Page) -> Result<SymbolOutcome> {
        page.check()?;
        symbols::page_with_snapshot(
            self.engine.store(),
            self.id(),
            &self.snapshot()?,
            query,
            page.offset,
            page.limit,
        )
    }

    pub fn imports(&self, page: Page) -> Result<Symbols> {
        page.check()?;
        if self.kind == ArtifactKind::Pe {
            return Ok(Symbols::PeImports(Box::new(pe_metadata::read_imports(
                &self.snapshot()?,
                page.offset,
                page.limit,
            )?)));
        }
        Ok(Symbols::Table(self.symbols(
            &SymbolQuery {
                view: SymbolView::Imports,
                ..Default::default()
            },
            page,
        )?))
    }

    pub fn exports(&self, page: Page) -> Result<Symbols> {
        page.check()?;
        if self.kind == ArtifactKind::Pe {
            return Ok(Symbols::PeExports(Box::new(pe_metadata::read_exports(
                &self.snapshot()?,
                page.offset,
                page.limit,
            )?)));
        }
        Ok(Symbols::Table(self.symbols(
            &SymbolQuery {
                view: SymbolView::Exports,
                ..Default::default()
            },
            page,
        )?))
    }

    /// Recover the C++ class and vtable model from the image and its function index.
    pub fn classes(&self) -> Result<Arc<crate::classes::ClassModel>> {
        let image = self.image()?;
        let index = self.function_index()?;
        Ok(crate::classes::model_for(self.id(), &image, &index, None))
    }

    /// Trace an operand, for example "return" or "target", at an instruction.
    pub fn value_origin(&self, address: u64, what: &str) -> Result<Value> {
        let what = onecall::dataflow::OriginWhat::parse(what)?;
        self.with_session(|s| {
            onecall::dataflow::value_origin(s, address, &what, onecall::Detail::Full)
        })
    }

    /// Trace uses of a result or function parameter.
    pub fn value_uses(&self, address: u64, what: &str, page: Page) -> Result<Value> {
        page.check()?;
        let what = onecall::dataflow::UsesWhat::parse(what)?;
        self.with_session(|s| {
            onecall::dataflow::value_uses(
                s,
                address,
                what,
                page.offset,
                page.limit,
                onecall::Detail::Full,
            )
        })
    }

    pub fn caller_arguments(
        &self,
        target: impl Into<Subject>,
        number: u32,
        page: Page,
    ) -> Result<Value> {
        page.check()?;
        self.with_session(|s| {
            onecall::dataflow::caller_args(
                s,
                &target.into(),
                number,
                page.offset,
                page.limit,
                onecall::Detail::Full,
            )
        })
    }

    /// Disassemble a window without assuming a function boundary.
    pub fn instructions(&self, address: u64, count: usize) -> Result<InstructionWindow> {
        instruction_window::instructions_at(self.image()?.as_ref(), address, count)
    }
}

fn native_code(outcome: QuickOutcome) -> Result<CodePage> {
    match outcome {
        QuickOutcome::Decompiled(result) => Ok(CodePage::Native(Box::new(result.decompilation))),
        QuickOutcome::Unsupported { message, .. } => bail!("{message}"),
    }
}

impl CodeId {
    fn native_address(&self) -> Result<u64> {
        self.check()?;
        match self.function {
            Function::Native { address } => Ok(address),
            #[cfg(any(feature = "dex", feature = "jvm", feature = "cil", feature = "wasm"))]
            _ => bail!("expected a native code ID"),
        }
    }
}

impl Engine {
    /// Read the causes of incomplete native analysis from the saved artifact.
    pub fn read_diagnostics(
        &self,
        pin: &CodeId,
        page: Page,
    ) -> Result<decomp_store::DiagnosticPage> {
        page.check()?;
        decomp_store::read_diagnostic_page(
            self.store(),
            &pin.binary_id,
            pin.native_address()?,
            &pin.artifact_id,
            page.offset,
            page.limit,
        )
    }

    /// Read blocks and instructions from the exact graph used by this code.
    pub fn read_graph(&self, pin: &CodeId, page: Page) -> Result<store::FunctionPage> {
        page.check()?;
        let address = pin.native_address()?;
        let code = decomp_store::read_decompilation_page(
            self.store(),
            &pin.binary_id,
            address,
            &pin.artifact_id,
            0,
            1,
        )?;
        store::read_function_page_artifact(
            self.store(),
            &pin.binary_id,
            code.artifact.address,
            page.offset,
            page.limit,
            Some(&code.artifact.graph_artifact_id),
        )
    }

    /// Read inferred types, calls, literal links and switches together. One
    /// verified provenance document serves the page. Details can be absent on
    /// older, ambiguous or over-budget records. Advance by next_offset
    /// even on a page with no annotations.
    pub fn read_native_annotations(&self, pin: &CodeId, page: Page) -> Result<NativeAnnotations> {
        let (code, doc) = self.native_evidence_lines(pin, page, true, needs_annotations)?;
        Ok(NativePage::from_code(code, doc.as_ref()).annotations)
    }

    /// Stream code and evidence together from a single pin. This is lazy.
    /// The first request opens the verified manifest. Pages share the same
    /// handle and load the origin document at most once, on demand.
    /// A read failure ends the stream after yielding the error.
    pub fn annotated_native_pages<'a>(
        &'a self,
        pin: &'a CodeId,
        start: Page,
    ) -> impl Iterator<Item = Result<NativePage>> + 'a {
        let mut next = Some(start);
        let mut document = None;
        // Distinguish a negative answer from a document not requested yet.
        let mut provenance = None;
        std::iter::from_fn(move || {
            let page = next.take()?;
            let mut read = || -> Result<NativePage> {
                page.check()?;
                let reader = match document.as_mut() {
                    Some(reader) => reader,
                    None => document.insert(decomp_store::PinnedDocument::open(
                        self.store(),
                        &pin.binary_id,
                        pin.native_address()?,
                        &pin.artifact_id,
                    )?),
                };
                let code = reader.page(page.offset, page.limit, true)?;
                if provenance.is_none()
                    && (code.lines.iter().any(needs_annotations)
                        || has_routine(&code)
                        || code.offset == 0 && reader.may_have_memory_flows())
                {
                    provenance = Some(reader.provenance(MAX_NATIVE_EVIDENCE)?);
                }
                if let Some(offset) = code.next_offset {
                    ensure!(offset > page.offset, "non-advancing native page");
                    next = Some(Page::new(offset, page.limit));
                }
                Ok(NativePage::from_code(
                    code,
                    provenance.as_ref().and_then(Option::as_ref),
                ))
            };
            Some(read())
        })
    }

    /// Read literal references on a page of native code lines. This uses
    /// the pinned tokens and, for pages containing strings, the verified
    /// provenance document. Typed details are optional on older profiles,
    /// ambiguous sites and documents exceeding the 8 MiB evidence budget.
    /// Use the returned line offset even when the page has no matches.
    pub fn read_string_uses(
        &self,
        pin: &CodeId,
        page: Page,
    ) -> Result<crate::decompile::provenance::StringUsePage> {
        let (code, evidence) =
            self.native_evidence_lines(pin, page, false, |l| l.string_tokens().next().is_some())?;
        Ok(crate::decompile::provenance::StringUsePage::from_lines(
            code.offset,
            &code.lines,
            code.next_offset,
            evidence.as_ref(),
        ))
    }

    /// Table dispatches whose address expression simplified to a fixed
    /// row. Each record is a direct transfer. None indicates that the
    /// pinned provenance document could not supply this view.
    pub fn read_fixed_table_jumps(
        &self,
        pin: &CodeId,
    ) -> Result<Option<Vec<crate::decompile::switch::FixedTableJump>>> {
        let (_, doc) = self.native_evidence_lines(pin, Page::new(0, 1), false, |_| true)?;
        Ok(doc.map(|d| d.fixed_table_jumps))
    }

    /// Read native switch headers and their grouped case values from one
    /// page. Offsets follow the code lines. The default records whether
    /// values outside the recovered set keep an indirect exit. Details
    /// are optional for earlier profiles, ambiguous or over-budget sites.
    pub fn read_switches(
        &self,
        pin: &CodeId,
        page: Page,
    ) -> Result<crate::decompile::provenance::SwitchUsePage> {
        let (code, evidence) =
            self.native_evidence_lines(pin, page, false, |l| l.switch_tokens().next().is_some())?;
        Ok(crate::decompile::provenance::SwitchUsePage::from_lines(
            code.offset,
            &code.lines,
            code.next_offset,
            evidence.as_ref(),
        ))
    }

    fn native_evidence_lines(
        &self,
        pin: &CodeId,
        page: Page,
        include_memory: bool,
        needed: impl Fn(&crate::decompile::SourceLine) -> bool,
    ) -> Result<(
        decomp_store::DecompilationPage,
        Option<crate::decompile::provenance::Provenance>,
    )> {
        page.check()?;
        let mut reader = decomp_store::PinnedDocument::open(
            self.store(),
            &pin.binary_id,
            pin.native_address()?,
            &pin.artifact_id,
        )?;
        let code = reader.page(page.offset, page.limit, true)?;
        let evidence = if code.lines.iter().any(needed)
            || has_routine(&code)
            || include_memory && code.offset == 0 && reader.may_have_memory_flows()
        {
            reader.provenance(MAX_NATIVE_EVIDENCE)?
        } else {
            None
        };
        Ok((code, evidence))
    }

    /// Read Win64 C scope rows, filters and termination callbacks from
    /// the graph that produced this code. An unavailable table gives None.
    pub fn read_pe_c_scope(
        &self,
        pin: &CodeId,
    ) -> Result<Option<crate::analysis::PeCScopeEvidence>> {
        let graph = self.read_graph(pin, Page::new(0, 1))?;
        Ok(graph
            .exception_cleanup
            .as_ref()
            .and_then(|e| e.pe_c_scope()))
    }

    /// Read PE x64 FH3 unwind states from the same graph as the pinned
    /// pseudocode. Missing, incomplete or unsupported records give None.
    pub fn read_pe_fh3(&self, pin: &CodeId) -> Result<Option<crate::analysis::PeFh3Evidence>> {
        let graph = self.read_graph(pin, Page::new(0, 1))?;
        Ok(graph.exception_cleanup.as_ref().and_then(|e| e.pe_fh3()))
    }

    /// Read an authenticated byte range of an IR, SSA or HIR document.
    pub fn read_semantics(
        &self,
        pin: &CodeId,
        document: SemanticDocument,
        offset: u64,
        limit: usize,
    ) -> Result<SemanticDocumentPage> {
        let address = pin.native_address()?;
        decomp_store::read_semantic_document_page(
            self.store(),
            &pin.binary_id,
            address,
            &pin.artifact_id,
            document,
            offset,
            limit,
        )
    }
}
