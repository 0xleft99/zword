//! Bounded analysis of Android APK members. The report keeps the original
//! central-directory coordinates. Child snapshots, origins, sweep plans,
//! resource packs and JNI evidence use their existing public identities.
use super::{
    ANDROID_JNI_BINDING_SCHEMA, AndroidJniBinding, AndroidJniBindingMember, MAX_JNI_APK_BYTES,
    MAX_JNI_ARCHIVE_ENTRIES, MAX_JNI_MEMBER_BYTES, MAX_JNI_MEMBER_NAME_BYTES, Snapshot,
    open_snapshot_with_max_bytes, publish_jni_evidence, read_jni_member, validate_binary_id,
    verified_apk,
};
use crate::{
    android_jni::{self, BindingStatus},
    android_resource_store, android_resources,
    artifact::{self, ArtifactKind, MaterializedEntry},
    dex,
    dex_pseudocode_store::{self, DexInputCache},
    dex_sweep,
    discovery::DiscoveryLimits,
    image::Image,
    sweep,
};
use anyhow::{Result, bail, ensure};
use object::{LittleEndian, elf, read::elf::FileHeader};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    path::Path,
};
use zip::{read::OwnedZipFileEntry, unstable::read::ZipIterable};

#[path = "android_apk_all.rs"]
mod all;
#[path = "android_apk_coverage.rs"]
mod coverage;
#[path = "android_apk_unpack.rs"]
pub mod unpack;
use super::package::{Publication, advance_native, error_status, sweep_status, unsupported};
pub use super::package::{Status, Totals};
pub use all::{DEFAULT_EXPANDED_BYTES, FullOptions, FullRecord, FullSummary};
pub use coverage::{ComponentVisibility, DexDefinitions};

pub const MAX_MEMBERS: usize = 16;
pub const MAX_JNI_DECLARATIONS: usize = 16;
const MAX_WINDOW_BYTES: u64 = 256 * 1024 * 1024;
const MAX_LIBRARY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_DIRECTORY_BYTES: u64 = 32 * 1024 * 1024;
const MAX_SELECTED: usize = 16_384;
const MAX_METHODS: usize = 32;
const MAX_FUNCTIONS: usize = 32;

#[derive(Debug, Clone, Copy)]
pub struct Request {
    /// Cursor in the filtered inventory, in original ZIP order.
    pub offset: usize,
    pub limit: usize,
    /// Global slice limits across all members in this window.
    pub max_methods: usize,
    pub max_functions: usize,
    /// Cursor in native declarations of this member window.
    pub jni_offset: usize,
    pub jni_limit: usize,
    pub max_input_bytes: u64,
}

impl Default for Request {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: 8,
            max_methods: 16,
            max_functions: 8,
            jni_offset: 0,
            jni_limit: 12,
            max_input_bytes: MAX_JNI_APK_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Manifest,
    ResourceTable,
    Dex,
    NativeLibrary,
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct Inventory {
    pub archive_entries: usize,
    pub selected: usize,
    pub manifests: usize,
    pub resource_tables: usize,
    pub dex: usize,
    pub root_dex: usize,
    pub native_libraries: usize,
    pub resource_xml: usize,
    pub duplicate_names: usize,
    pub invalid_names: usize,
}

#[derive(Debug, Serialize)]
pub struct Member {
    pub index: usize,
    pub name: String,
    pub role: Role,
    pub size: u64,
    pub compressed_size: u64,
    pub duplicate_name: bool,
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<ArtifactKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_id: Option<String>,
    pub detail: Value,
}

#[derive(Debug, Serialize)]
pub struct JniPage {
    pub offset: usize,
    pub total: usize,
    pub next_offset: Option<usize>,
    pub rows: Vec<Value>,
    pub runtime_resolution: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub binary_id: String,
    pub status: Status,
    pub coverage: &'static str,
    pub inventory: Inventory,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub members: Vec<Member>,
    pub jni: JniPage,
}

struct Selected {
    index: usize,
    name: String,
    role: Role,
    entry: OwnedZipFileEntry,
}

struct Directory {
    inventory: Inventory,
    entries: Vec<Selected>,
    duplicates: HashSet<String>,
    libraries: HashMap<String, Vec<usize>>,
    jni_blocker: Option<&'static str>,
}

/// Authenticate the descriptor that supplied the header, but only retain
/// the first 64 bytes. The ordinary image reader validates all ELF segments.
fn native_header(snapshot: &Snapshot, limit: u64) -> Result<Vec<u8>> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = crate::dex_store::checked_file(&snapshot.path, fs::OpenOptions::new().read(true))?;
    let len = f.metadata()?.len();
    ensure!(
        len == snapshot.size && len <= limit,
        "ELF snapshot size changed or exceeds the byte limit"
    );
    let mut bytes = vec![0; len.min(64) as usize];
    f.read_exact(&mut bytes)?;
    let mut hash = Sha256::new();
    hash.update(&bytes);
    let rest = len - bytes.len() as u64;
    let consumed = std::io::copy(&mut f.take(rest + 1), &mut hash)?;
    ensure!(
        consumed == rest && format!("{:x}", hash.finalize()) == snapshot.binary_id,
        "ELF snapshot changed during read"
    );
    Ok(bytes)
}

/// Some otherwise readable shared objects omit EI_VERSION. Accept only
/// an explicit current e_version and the correct header width in that
/// case. Keep the original content and flag the nonstandard identification.
fn native_identity(bytes: &[u8]) -> Result<(elf::Machine, elf::FileType, u8)> {
    let (bits, header_size) = match bytes.get(..6) {
        Some(b"\x7fELF\x01\x01") => (32, 52),
        Some(b"\x7fELF\x02\x01") => (64, 64),
        Some(b"\x7fELF\x01\x02" | b"\x7fELF\x02\x02") => {
            return Err(unsupported("big-endian Android library"));
        }
        _ => bail!("invalid ELF identification"),
    };
    ensure!(bytes.len() >= header_size, "truncated ELF header");
    if bytes[6] == 0 {
        let field = |pos: usize| u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
        ensure!(
            crate::image::elf_without_ident_version(bytes),
            "inconsistent ELF identification or header dimensions"
        );
        return Ok((elf::Machine(field(18)), elf::FileType(field(16)), bits));
    }
    if bits == 32 {
        let elf = elf::FileHeader32::<LittleEndian>::parse(bytes)?;
        Ok((elf.e_machine(LittleEndian), elf.e_type(LittleEndian), bits))
    } else {
        let elf = elf::FileHeader64::<LittleEndian>::parse(bytes)?;
        Ok((elf.e_machine(LittleEndian), elf.e_type(LittleEndian), bits))
    }
}

fn abi_and_name(name: &str) -> Option<(&str, &str)> {
    let (abi, file) = name.strip_prefix("lib/")?.split_once('/')?;
    (!abi.is_empty() && !file.contains('/') && !file.contains('\\')).then_some((abi, file))
}

fn message(error: &anyhow::Error) -> String {
    format!("{error:#}").chars().take(300).collect()
}

impl Directory {
    fn read(parent: &mut File, parent_size: u64) -> Result<Self> {
        let mut zip = ZipIterable::try_new(parent, zip::read::Config::default())?
            .enforce_header_consistency(true);
        if zip.len() > artifact::MAX_APK_ARCHIVE_ENTRIES {
            return Err(unsupported("APK directory exceeds its entry limit"));
        }
        let mut inventory = Inventory {
            archive_entries: zip.len(),
            ..Default::default()
        };
        let mut entries = Vec::new();
        let mut names = HashSet::new();
        let mut duplicates = HashSet::new();
        let mut libraries = HashMap::<String, Vec<usize>>::new();
        let mut valid_manifest = false;
        for (index, entry) in zip.files()?.enumerate() {
            let entry = entry?;
            if index == 0
                && parent_size.saturating_sub(entry.central_header_start()) > MAX_DIRECTORY_BYTES
            {
                return Err(unsupported("APK central directory exceeds 32 MiB"));
            }
            let Ok(name) = entry.name() else {
                inventory.invalid_names += 1;
                continue;
            };
            if name.len() > MAX_JNI_MEMBER_NAME_BYTES || name.contains('\0') {
                inventory.invalid_names += 1;
                continue;
            }
            let role = match name.as_ref() {
                "AndroidManifest.xml" => {
                    inventory.manifests += 1;
                    valid_manifest = !entry.is_dir() && entry.size() > 0;
                    Role::Manifest
                }
                "resources.arsc" => {
                    inventory.resource_tables += 1;
                    Role::ResourceTable
                }
                name if name.ends_with(".dex") => {
                    inventory.dex += 1;
                    inventory.root_dex += usize::from(artifact::apk_dex_ordinal(name).is_some());
                    Role::Dex
                }
                name if name.ends_with(".so") => {
                    inventory.native_libraries += 1;
                    if let Some((_, file)) = abi_and_name(name) {
                        libraries
                            .entry(file.to_owned())
                            .or_default()
                            .push(entries.len());
                    }
                    Role::NativeLibrary
                }
                name => {
                    inventory.resource_xml +=
                        usize::from(name.starts_with("res/") && name.ends_with(".xml"));
                    continue;
                }
            };
            if entries.len() >= MAX_SELECTED {
                return Err(unsupported("too many Android code and metadata entries"));
            }
            let name = name.into_owned();
            if !names.insert(name.clone()) {
                duplicates.insert(name.clone());
            }
            entries.push(Selected {
                index,
                name,
                role,
                entry: entry.into(),
            });
        }
        inventory.selected = entries.len();
        inventory.duplicate_names = duplicates.len();
        let jni_blocker = if inventory.archive_entries > MAX_JNI_ARCHIVE_ENTRIES {
            Some("archive exceeds the selected JNI directory budget")
        } else if inventory.invalid_names != 0 {
            Some("incomplete APK name inventory prevents exact JNI selection")
        } else if inventory.manifests != 1 || !valid_manifest {
            Some("JNI requires one nonempty root AndroidManifest.xml")
        } else {
            None
        };
        Ok(Self {
            inventory,
            entries,
            duplicates,
            libraries,
            jni_blocker,
        })
    }
}

type Library = Result<(AndroidJniBindingMember, Vec<u8>), (Status, String)>;

struct Package<'a> {
    root: &'a Path,
    path: &'a Path,
    id: &'a str,
    parent: File,
    starting: fs::Metadata,
    directory: &'a Directory,
    request: Request,
    cache: &'a DexInputCache,
    methods_left: usize,
    functions_left: usize,
    library_bytes_left: u64,
    libraries: HashMap<usize, Library>,
    jni: JniPage,
    full: Option<all::Admission>,
    pending_jni: Option<Box<(Snapshot, MaterializedEntry)>>,
}

impl Request {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_MEMBERS).contains(&self.limit),
            "APK member limit must be 1 to {MAX_MEMBERS}"
        );
        ensure!(
            self.max_methods <= MAX_METHODS,
            "APK method slice must be 0 to {MAX_METHODS}"
        );
        ensure!(
            self.max_functions <= MAX_FUNCTIONS,
            "APK function slice must be 0 to {MAX_FUNCTIONS}"
        );
        ensure!(
            self.jni_limit <= MAX_JNI_DECLARATIONS,
            "APK JNI limit must be 0 to {MAX_JNI_DECLARATIONS}"
        );
        ensure!(
            self.max_input_bytes != 0,
            "APK input limit must be positive"
        );
        Ok(())
    }

    pub fn analyze(self, root: &Path, binary_id: &str) -> Result<Report> {
        self.with_package(root, binary_id, |package| package.window())
    }

    fn with_package<T>(
        self,
        root: &Path,
        binary_id: &str,
        visit: impl FnOnce(Package<'_>) -> Result<T>,
    ) -> Result<T> {
        self.validate()?;
        validate_binary_id(binary_id)?;
        let id = binary_id.to_ascii_lowercase();
        let max_bytes = self.max_input_bytes.min(MAX_JNI_APK_BYTES);
        let path = open_snapshot_with_max_bytes(root, &id, Some(max_bytes))?;
        let (mut parent, starting) = verified_apk(&path, &id)?;
        let directory = Directory::read(&mut parent, starting.len())?;
        ensure!(
            self.offset <= directory.entries.len(),
            "APK offset exceeds selected member count"
        );
        let cache = DexInputCache::default();
        visit(Package {
            full: None,
            pending_jni: None,
            root,
            path: &path,
            id: &id,
            parent,
            starting,
            directory: &directory,
            request: self,
            cache: &cache,
            methods_left: self.max_methods,
            functions_left: self.max_functions,
            library_bytes_left: MAX_LIBRARY_BYTES,
            libraries: HashMap::new(),
            jni: JniPage {
                offset: self.jni_offset,
                total: 0,
                next_offset: None,
                rows: Vec::new(),
                runtime_resolution: "unknown",
            },
        })
    }
}

impl Package<'_> {
    fn window(mut self) -> Result<Report> {
        let request = self.request;
        let directory = self.directory;
        let mut members = Vec::new();
        let mut bytes_left = MAX_WINDOW_BYTES;
        for item in directory
            .entries
            .iter()
            .skip(request.offset)
            .take(request.limit)
        {
            let cost = item.entry.size().max(item.entry.compressed_size());
            if cost <= self.member_limit(item.role) {
                // A paged DEX may be larger than a scheduling window.
                // Admit it once, alone, subject to the caller's input limit.
                if cost > bytes_left && !members.is_empty() {
                    break;
                }
                bytes_left = bytes_left.saturating_sub(cost);
            }
            members.push(self.member(item));
        }
        self.unchanged()?;
        let mut jni = self.jni;
        ensure!(
            request.jni_offset <= jni.total,
            "JNI offset exceeds native declaration count in this APK window"
        );
        let end = request.jni_offset + jni.rows.len();
        jni.next_offset = (request.jni_limit > 0 && end < jni.total).then_some(end);
        let end = request.offset + members.len();
        let next_offset = (end < directory.entries.len()).then_some(end);
        // A static window never claims runtime behavior, merged splits,
        // device configuration or full coverage of non-code archive assets.
        let mut totals = Totals::default();
        for member in &members {
            totals.count(member.status);
        }
        let status = totals.package_status();
        Ok(Report {
            schema_version: 1,
            binary_id: self.id.to_owned(),
            status,
            coverage: "Static APK window in original ZIP order. Root manifest, resource table, .dex and .so members only. JNI covers selected native declarations and named exports in this APK. Runtime linking, configuration selection and other assets are unverified.",
            inventory: directory.inventory,
            offset: request.offset,
            next_offset,
            members,
            jni,
        })
    }
    fn unchanged(&self) -> Result<()> {
        let end = self.parent.metadata()?;
        ensure!(
            end.len() == self.starting.len() && end.modified()? == self.starting.modified()?,
            "APK changed during analysis"
        );
        Ok(())
    }

    fn member_limit(&self, role: Role) -> u64 {
        let maximum = match role {
            Role::Dex => dex::FORMAT_BYTES,
            Role::Manifest | Role::ResourceTable | Role::NativeLibrary => MAX_JNI_MEMBER_BYTES,
        };
        self.request.max_input_bytes.min(maximum)
    }

    fn member(&mut self, item: &Selected) -> Member {
        let mut row = Member {
            index: item.index,
            name: item.name.clone(),
            role: item.role,
            size: item.entry.size(),
            compressed_size: item.entry.compressed_size(),
            duplicate_name: self.directory.duplicates.contains(&item.name),
            status: Status::Partial,
            message: None,
            kind: None,
            binary_id: None,
            origin_id: None,
            stored_offset: None,
            detail: Value::Null,
        };
        match self.analyze_member(item, &mut row) {
            Ok(status) if row.duplicate_name => {
                row.status = if status == Status::Complete {
                    Status::Partial
                } else {
                    status
                };
                row.message =
                    Some("Duplicate member name. Use only this physical ZIP index.".into());
            }
            Ok(status) => row.status = status,
            Err(error) => {
                row.status = error_status(&error);
                row.message = Some(message(&error));
            }
        }
        row
    }

    fn analyze_member(&mut self, item: &Selected, row: &mut Member) -> Result<Status> {
        let limit = self.member_limit(item.role);
        if row.size.max(row.compressed_size) > limit {
            return Err(unsupported(format!(
                "member exceeds the {limit}-byte input limit"
            )));
        }
        if item.entry.encrypted() {
            return Err(unsupported("encrypted ZIP member"));
        }
        if self
            .full
            .as_ref()
            .is_some_and(|budget| budget.excluded.contains(&item.index))
        {
            return Err(unsupported(
                "member exceeds the remaining APK expansion budget",
            ));
        }
        let (child, publication) = Publication::read_zip(
            self.root,
            self.path,
            &mut self.parent,
            item.entry.as_ref(),
            item.index,
            limit,
        )?;
        self.unchanged()?;
        ensure!(
            child.entry_name == item.name && child.size == row.size,
            "APK member identity changed"
        );
        let (snapshot, origin) = publication.publish(self.root, &child, self.id)?;
        row.binary_id = Some(snapshot.binary_id.clone());
        row.origin_id = origin;
        row.kind = Some(child.kind);
        row.stored_offset = child.source.as_ref().map(|s| s.stored_offset);
        match item.role {
            Role::Manifest => {
                if row.size > android_resources::xml::MAX_INPUT_BYTES as u64 {
                    return Err(unsupported("binary manifest exceeds 16 MiB"));
                }
                let bytes = android_resource_store::read_verified(
                    self.root,
                    &snapshot.binary_id,
                    android_resources::xml::MAX_INPUT_BYTES,
                )?;
                if !bytes.starts_with(&[3, 0]) {
                    return Err(unsupported("expected compiled Android binary XML"));
                }
                let summary = if let Some(full) = &mut self.full
                    && self.directory.inventory.manifests == 1
                {
                    let (summary, names) = android_resources::xml::component_summary(&bytes)?;
                    full.components = coverage::ComponentIndex::from_manifest(&summary, names);
                    summary
                } else {
                    android_resources::xml::summary(&bytes)?
                };
                ensure!(
                    summary.manifest.is_some(),
                    "AndroidManifest.xml has a different root element"
                );
                let status = resource_status(summary.status);
                row.detail = serde_json::to_value(summary)?;
                Ok(status)
            }
            Role::ResourceTable => {
                let summary = android_resource_store::summary(
                    self.root,
                    &snapshot.binary_id,
                    None,
                    row.origin_id.as_deref(),
                )?;
                let status = resource_status(summary.summary.status);
                row.detail = serde_json::to_value(summary)?;
                Ok(status)
            }
            Role::Dex => {
                let result = self.dex_member(&snapshot, &child, row);
                if self.full.is_some()
                    && row.detail["native_declarations"]
                        .as_u64()
                        .unwrap_or_default()
                        != 0
                {
                    // The inventory is still in the one-entry DEX cache. Visit
                    // it outside the member error boundary so an output error
                    // stops the stream instead of marking a member malformed.
                    self.pending_jni = Some(Box::new((snapshot, child)));
                }
                result
            }
            Role::NativeLibrary => self.native_member(&snapshot, row),
        }
    }

    fn dex_member(
        &mut self,
        snapshot: &Snapshot,
        child: &MaterializedEntry,
        row: &mut Member,
    ) -> Result<Status> {
        ensure!(
            child.kind == ArtifactKind::Dex,
            "member lacks DEX or Compact DEX magic"
        );
        let cache = self.cache;
        let id = &snapshot.binary_id;
        let mut progress = dex_sweep::prepare_with_snapshot(cache, self.root, id, &snapshot.path)?;
        dex_pseudocode_store::with_snapshot_inventory(
            cache,
            self.root,
            id,
            &snapshot.path,
            |bytes, inventory| {
                let ordinal = artifact::apk_dex_ordinal(&row.name);
                let components = self.full.as_mut().and_then(|a| a.components.as_mut());
                let headers = match (ordinal, components) {
                    (Some(_), Some(index)) => index.scan(bytes, row.duplicate_name),
                    _ => dex::file_headers(bytes, None),
                }
                .map_err(|(_, issue)| anyhow::anyhow!(issue.message))?;
                let sum =
                    |field: fn(&dex::DexHeader) -> usize| headers.iter().map(field).sum::<usize>();
                let mut native = 0;
                let mut definitions = DexDefinitions::default();
                for method in inventory {
                    definitions.count(method);
                    if !method.is_native() {
                        continue;
                    }
                    let ordinal = self.jni.total;
                    self.jni.total += 1;
                    native += 1;
                    if ordinal >= self.jni.offset && self.jni.rows.len() < self.request.jni_limit {
                        let (class, index) = method.selector();
                        let evidence = self.declaration(child, bytes, class as usize, index);
                        self.jni.rows.push(evidence);
                    }
                }
                row.detail = json!({
                    "ordinal": ordinal,
                    "version": headers[0].version, "compact": headers[0].compact.is_some(),
                    "logical_files": headers.len(),
                    "classes":sum(|h| h.class_defs.count),
                    "string_ids":sum(|h| h.string_ids.count),
                    "method_ids":sum(|h| h.method_ids.count),
                    "definitions":definitions,
                    "native_declarations":native,
                    "sweep":progress,
                });
                Ok(())
            },
        )?;
        if (self.full.is_some() || self.methods_left != 0) && progress.pending != 0 {
            let runner = dex_sweep::Runner::open(self.root, id, &progress.sweep_id)?;
            let open = || Ok(snapshot.path.clone());
            progress = if let Some(budget) = &self.full {
                runner.run_to_completion_with_snapshot(cache, budget.workers, open)?
            } else {
                runner.run_with_snapshot(cache, self.methods_left, open)?
            };
            self.methods_left = self
                .methods_left
                .saturating_sub(progress.processed_this_call.unwrap_or(0));
            row.detail["sweep"] = serde_json::to_value(&progress)?;
        }
        Ok(sweep_status(progress.status, progress.method_count))
    }

    fn native_member(&mut self, snapshot: &Snapshot, row: &mut Member) -> Result<Status> {
        let abi = abi_and_name(&row.name).map(|(abi, _)| abi);
        row.detail = json!({"declared_abi":abi});
        ensure!(
            row.kind == Some(ArtifactKind::Elf),
            "SO member lacks ELF magic"
        );
        let bytes = native_header(snapshot, self.member_limit(Role::NativeLibrary))?;
        let (machine, file_type, bits) = native_identity(&bytes)?;
        row.detail["elf_class"] = json!(bits);
        row.detail["elf_machine"] = json!(machine.0);
        let nonstandard = bytes[6] == 0;
        if nonstandard {
            row.detail["elf_ident_version"] = json!(0);
            row.message=Some("ELF identification has no version. Analysis uses the file header version and verified segments.".into());
        }
        if file_type != elf::ET_DYN {
            return Err(unsupported("expected a shared ELF object"));
        }
        let declared = abi.and_then(android_jni::abi_machine);
        let width_ok = matches!(
            (machine, bits),
            (elf::EM_386 | elf::EM_ARM, 32) | (elf::EM_X86_64 | elf::EM_AARCH64, 64)
        );
        if let Some(expected) = declared {
            let matches = machine == expected && width_ok;
            row.detail["abi_matches"] = json!(matches);
            if !matches {
                return Err(unsupported(
                    "declared ABI conflicts with ELF machine or class",
                ));
            }
        }
        if !width_ok {
            return Err(unsupported(
                "ELF machine or class outside Android analysis coverage",
            ));
        }
        let image = Image::open(&snapshot.path)?;
        row.detail["architecture"] = json!(image.info.architecture);
        drop(image);
        let limits = DiscoveryLimits {
            max_candidates: 4096,
            max_instructions: 131072,
            max_scan_bytes: 2 * 1024 * 1024,
        };
        let id = &snapshot.binary_id;
        let mut progress =
            sweep::prepare_sweep_with_snapshot(self.root, id, limits, &snapshot.path)?;
        row.detail["sweep"] = serde_json::to_value(&progress)?;
        let full = self
            .full
            .as_ref()
            .map(|b| (b.workers, b.candidate_deadline));
        if let Some(run) = advance_native(
            self.root,
            &snapshot.path,
            &mut progress,
            &mut self.functions_left,
            full,
        )? {
            row.detail["stop_reason"] = json!(run.stop_reason);
            row.detail["published"] = json!(run.published);
            row.detail["native_run"] = run.native_run;
        }
        row.detail["sweep"] = serde_json::to_value(&progress)?;
        let status = sweep_status(progress.status, progress.candidate_count);
        if status == Status::Complete
            && (nonstandard
                || declared.is_none()
                || progress.discovery_status != crate::discovery::DiscoveryStatus::Complete)
        {
            return Ok(Status::Partial);
        }
        Ok(status)
    }

    fn declaration(
        &mut self,
        child: &MaterializedEntry,
        bytes: dex::DexBytes<'_>,
        class: usize,
        method: u32,
    ) -> Value {
        let mut row = json!({
            "dex_member_index": child.entry_index, "class_index": class, "method_index": method,
            "status": Status::Unsupported, "candidates": [],
        });
        if let Some(reason) = self.directory.jni_blocker {
            row["message"] = json!(reason);
            return row;
        }
        if self.directory.duplicates.contains(&child.entry_name) {
            row["message"] = json!("duplicate selected DEX name");
            return row;
        }
        let declaration = android_jni::prepare(bytes, &child.entry_name, class, method);
        if let Some(signature) = &declaration.evidence.declaration {
            row["method"] = json!(signature.method.method.name.value);
            row["class"] = json!(signature.method.method.class_descriptor.value);
        }
        let Some(loader) = &declaration.evidence.loader else {
            row["status"] = json!(declaration.evidence.status);
            row["message"] = json!(declaration.evidence.diagnostic);
            return row;
        };
        row["library"] = json!(loader.library);
        let filename = format!("lib{}.so", loader.library);
        let directory = self.directory;
        let Some(indices) = directory.libraries.get(&filename) else {
            row["message"] = json!("no lib/<ABI> member matches the loader literal");
            return row;
        };
        let mut matches = Vec::new();
        let mut skipped = 0;
        let mut complete = 0;
        let mut failed = 0;
        for &position in indices {
            let item = &directory.entries[position];
            let Some((abi, _)) = abi_and_name(&item.name) else {
                continue;
            };
            // At most one unique library for each of the four supported
            // ABIs. Ambiguous paths never select an arbitrary first match.
            if directory.duplicates.contains(&item.name) || android_jni::abi_machine(abi).is_none()
            {
                skipped += 1;
                continue;
            }
            let mut candidate = json!({"elf_member_index":item.index, "abi":abi});
            match self.bind(child, item, class, method, &declaration) {
                Ok(binding) => {
                    candidate["status"] = json!(binding.evidence.status);
                    candidate["binary_id"] = json!(binding.elf_member.binary_id);
                    if let (Some(pin), Some(found)) =
                        (binding.binding_id, binding.evidence.candidate)
                    {
                        complete += 1;
                        candidate["binding_id"] = json!(pin);
                        candidate["address"] = json!(found.address);
                        candidate["symbol"] = json!(found.symbol);
                    } else {
                        failed += usize::from(binding.evidence.status == BindingStatus::Failed);
                        candidate["message"] = json!(binding.evidence.diagnostic);
                    }
                }
                Err((status, reason)) => {
                    failed += usize::from(status == Status::Failed);
                    candidate["status"] = json!(status);
                    candidate["message"] = json!(reason);
                }
            }
            matches.push(candidate);
        }
        row["status"] = json!(if complete == indices.len() {
            Status::Complete
        } else if complete > 0 {
            Status::Partial
        } else if failed > 0 {
            Status::Failed
        } else {
            Status::Unsupported
        });
        row["candidates"] = Value::Array(matches);
        if skipped > 0 {
            row["skipped_members"] = json!(skipped);
            row["message"] = json!("skipped duplicate paths or unsupported ABIs");
        }
        row
    }

    fn bind(
        &mut self,
        child: &MaterializedEntry,
        item: &Selected,
        class_index: usize,
        method_index: u32,
        declaration: &android_jni::Prepared,
    ) -> Result<AndroidJniBinding, (Status, String)> {
        let parent_size = self.starting.len();
        if self
            .full
            .as_ref()
            .is_some_and(|budget| budget.excluded.contains(&item.index))
        {
            return Err((
                Status::Unsupported,
                "library exceeds the remaining APK expansion budget".into(),
            ));
        }
        if !self.libraries.contains_key(&item.index) {
            let cost = item.entry.size().max(item.entry.compressed_size());
            let library_limit = self.member_limit(Role::NativeLibrary);
            if self.full.is_some() && cost <= library_limit && cost > self.library_bytes_left {
                self.libraries.clear();
                self.library_bytes_left = MAX_LIBRARY_BYTES;
            }
            let result =
                if cost > library_limit || cost > self.library_bytes_left || item.entry.encrypted()
                {
                    Err((
                        Status::Unsupported,
                        "encrypted library or JNI byte budget exhausted".into(),
                    ))
                } else {
                    self.library_bytes_left -= cost;
                    read_jni_member(
                        &mut self.parent,
                        parent_size,
                        item.index,
                        item.entry.as_ref(),
                        library_limit,
                    )
                    .map_err(|e| (error_status(&e), message(&e)))
                };
            self.libraries.insert(item.index, result);
        }
        self.unchanged()
            .map_err(|e| (Status::Failed, message(&e)))?;
        let (elf_member, bytes) = self.libraries[&item.index].as_ref().map_err(Clone::clone)?;
        let source = child
            .source
            .as_ref()
            .ok_or_else(|| (Status::Failed, "missing ZIP source".to_owned()))?;
        let h = &source.headers;
        let dex_member = AndroidJniBindingMember {
            index: child.entry_index,
            name: child.entry_name.clone(),
            binary_id: child.sha256.clone(),
            size: child.size,
            local_header_offset: h.local_header_offset,
            central_directory_offset: h.central_directory_offset,
            stored_offset: source.stored_offset,
            compressed_size: source.stored_size,
            declared_crc32: h.declared_crc32,
            flags: h.flags,
            compression_method: h.compression_method,
        };
        let evidence = declaration.bind(bytes, &item.name);
        publish_jni_evidence(
            self.root,
            AndroidJniBinding {
                schema_version: ANDROID_JNI_BINDING_SCHEMA,
                binding_id: None,
                parent_binary_id: self.id.to_owned(),
                parent_size,
                dex_member,
                elf_member: elf_member.clone(),
                class_index,
                method_index,
                evidence,
            },
        )
        .map_err(|e| (Status::Failed, message(&e)))
    }
}

fn resource_status(status: android_resources::ResourceStatus) -> Status {
    match status {
        android_resources::ResourceStatus::Complete => Status::Complete,
        android_resources::ResourceStatus::Partial => Status::Partial,
    }
}

#[cfg(test)]
#[path = "android_apk_tests.rs"]
mod tests;
