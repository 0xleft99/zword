//! ZIP paths are virtual names only. The host filesystem never resolves
//! a CFBundleExecutable, symlink, run path or archive member name.

use super::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use zip::{read::OwnedZipFileEntry, unstable::read::ZipIterable};

const MAX_DIRECTORY_BYTES: u64 = 32 << 20;
const MAX_ENTRIES: usize = 131_072;
const MAX_INFO_TOTAL: u64 = 16 << 20;
const MAX_PROBES: usize = 16_384;
const MAX_PROBE_SOURCE: u64 = 512 << 20;

struct Entry {
    index: usize,
    name: String,
    raw: OwnedZipFileEntry,
}

struct Archive<'a> {
    root: &'a Path,
    path: &'a Path,
    id: &'a str,
    file: &'a mut File,
    starting: &'a fs::Metadata,
    request: Request,
    inventory: &'a mut Inventory,
}

fn safe(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_PATH
        && !name.contains(['\\', ':'])
        && !name.chars().any(char::is_control)
        && name.split('/').count() <= 64
        && name.split('/').all(|s| !matches!(s, "" | "." | ".."))
}

fn role(root: &str) -> Option<Role> {
    let leaf = root.rsplit('/').next()?;
    if leaf.ends_with(".app") {
        return Some(if root.contains(".app/") {
            Role::EmbeddedApplication
        } else {
            Role::Application
        });
    }
    if leaf.ends_with(".appex") {
        return Some(Role::Extension);
    }
    if leaf.ends_with(".framework") {
        return Some(Role::Framework);
    }
    if leaf.ends_with(".xpc") {
        return Some(Role::XpcService);
    }
    if leaf.ends_with(".bundle") || leaf.ends_with(".plugin") {
        return Some(Role::Plugin);
    }
    None
}

fn enclosing(path: &str) -> Option<&str> {
    let mut current = path;
    while let Some((parent, _)) = current.rsplit_once('/') {
        if role(parent).is_some() {
            return Some(parent);
        }
        current = parent;
    }
    None
}

/// iOS flat bundles, macOS Contents bundles and framework versions.
fn location(path: &str) -> Option<(&str, String)> {
    let root = enclosing(path)?;
    let relative = path.strip_prefix(root)?;
    let base = match relative {
        "/Info.plist" => root.to_owned(),
        "/Contents/Info.plist" => format!("{root}/Contents/MacOS"),
        "/Resources/Info.plist" if role(root) == Some(Role::Framework) => root.to_owned(),
        _ if role(root) == Some(Role::Framework) => {
            let version = relative
                .strip_prefix("/Versions/")?
                .strip_suffix("/Resources/Info.plist")?;
            if version.is_empty() || version.contains('/') {
                return None;
            }
            format!("{root}/Versions/{version}")
        }
        _ => return None,
    };
    Some((root, base))
}

pub(super) fn macho_magic(prefix: &[u8]) -> bool {
    matches!(
        prefix,
        b"\xcf\xfa\xed\xfe" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xfe\xed\xfa\xce"
    ) || universal(prefix)
}

pub(super) fn universal(prefix: &[u8]) -> bool {
    matches!(
        prefix,
        b"\xca\xfe\xba\xbe" | b"\xbe\xba\xfe\xca" | b"\xca\xfe\xba\xbf" | b"\xbf\xba\xfe\xca"
    )
}

fn checked_entry(entry: &Entry) -> Result<()> {
    ensure!(entry.raw.is_file(), "member is not a regular file");
    if entry.raw.encrypted() {
        return Err(unsupported("encrypted ZIP member"));
    }
    Ok(())
}

fn member(name: String, role: Role, declaration: Option<Declaration>) -> Member {
    Member {
        zip_index: None,
        name,
        role,
        size: 0,
        compressed_size: None,
        stored_offset: None,
        member_binary_id: None,
        origin_id: None,
        duplicate_name: false,
        declaration,
    }
}

impl Archive<'_> {
    fn unchanged(&self) -> Result<()> {
        let now = self.file.metadata()?;
        ensure!(
            now.len() == self.starting.len() && now.modified()? == self.starting.modified()?,
            "Apple archive changed during analysis"
        );
        Ok(())
    }

    fn entries(&mut self, duplicates: &mut HashSet<String>) -> Result<Vec<Entry>> {
        let mut zip = ZipIterable::try_new(&mut *self.file, zip::read::Config::default())?
            .enforce_header_consistency(true);
        self.inventory.archive_entries = zip.len();
        if zip.len() > MAX_ENTRIES {
            return Err(unsupported("Apple archive exceeds the entry limit"));
        }
        let mut names = HashSet::new();
        let mut entries = Vec::new();
        let mut directory_bytes = 0_u64;
        for (index, entry) in zip.files()?.enumerate() {
            let entry = entry?;
            if index == 0
                && self
                    .starting
                    .len()
                    .saturating_sub(entry.central_header_start())
                    > MAX_DIRECTORY_BYTES
            {
                return Err(unsupported("Apple central directory exceeds 32 MiB"));
            }
            let Ok(name) = entry.name() else {
                self.inventory.unsafe_paths += 1;
                continue;
            };
            let path = if entry.is_dir() {
                name.strip_suffix('/').unwrap_or(&name)
            } else {
                &name
            };
            if !safe(path) {
                self.inventory.unsafe_paths += 1;
                continue;
            }
            if entry.is_dir() || name.starts_with("__MACOSX/") {
                continue;
            }
            if enclosing(&name).is_none() && !name.ends_with(".dylib") {
                continue;
            }
            directory_bytes += name.len() as u64;
            if directory_bytes > MAX_DIRECTORY_BYTES {
                return Err(unsupported("decoded Apple member names exceed 32 MiB"));
            }
            let name = name.into_owned();
            if !names.insert(name.clone()) {
                duplicates.insert(name.clone());
            }
            if entry.is_symlink()
                || entry
                    .unix_mode()
                    .is_some_and(|mode| !matches!(mode & 0o170000, 0 | 0o100000))
            {
                self.inventory.skipped_links += 1;
                continue;
            }
            entries.push(Entry {
                index,
                name,
                raw: entry.into(),
            });
        }
        self.inventory.duplicate_names = duplicates.len();
        if !duplicates.is_empty() {
            self.inventory
                .warn("duplicate ZIP paths cannot identify a unique dependency");
        }
        if self.inventory.skipped_links > 0 {
            self.inventory
                .warn("symbolic links and special files were not followed");
        }
        if self.inventory.unsafe_paths > 0 {
            self.inventory
                .warn("unsafe or undecodable archive names omitted");
        }
        Ok(entries)
    }

    fn charge(&mut self, entry: &Entry, limit: u64) -> Result<()> {
        checked_entry(entry)?;
        let size = entry.raw.size();
        if size.max(entry.raw.compressed_size()) > limit.min(self.request.max_input_bytes) {
            return Err(unsupported("ZIP member exceeds the input limit"));
        }
        let expanded = self.inventory.expanded_bytes;
        if size > self.request.max_expanded_bytes.saturating_sub(expanded) {
            return Err(unsupported(
                "ZIP member exceeds the remaining expansion budget",
            ));
        }
        // A member that fails decoding can still consume its full budget.
        self.inventory.expanded_bytes += size;
        Ok(())
    }

    fn declaration(&mut self, entry: &Entry, directory: &str) -> Result<Declaration> {
        let size = entry.raw.size();
        if size > MAX_INFO_TOTAL.saturating_sub(self.inventory.plist_bytes) {
            return Err(unsupported("combined Info.plist size exceeds 16 MiB"));
        }
        self.charge(entry, build_manifest_plist::MAX_BUNDLE_INFO_BYTES as u64)?;
        self.inventory.plist_bytes += size;
        let reader = entry
            .raw
            .as_ref()
            .with_reader(&mut *self.file, zip::ZipReadOptions::default())?;
        let mut bytes = Vec::with_capacity(size as usize);
        reader.take(size + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == size,
            "decoded Info.plist size mismatch"
        );
        Ok(Declaration {
            directory: directory.to_owned(),
            info_index: entry.index,
            info_sha256: format!("{:x}", Sha256::digest(&bytes)),
            info: build_manifest_plist::parse_bundle_info(&bytes)?,
        })
    }

    fn materialize(&mut self, entry: &Entry, row: &mut Member) -> Result<Option<Snapshot>> {
        self.charge(entry, MAX_MEMBER_BYTES)?;
        let (child, publication) = Publication::read_zip(
            self.root,
            self.path,
            self.file,
            entry.raw.as_ref(),
            entry.index,
            MAX_MEMBER_BYTES.min(self.request.max_input_bytes),
        )?;
        self.unchanged()?;
        ensure!(
            child.entry_name == entry.name && child.size == row.size,
            "Apple ZIP member identity changed"
        );
        // CAFEBABE also starts JVM classes. The full classifier checks the
        // fat table before choosing Java, regardless of filename extension.
        if row.role == Role::Undeclared && child.kind == ArtifactKind::JavaClass {
            self.inventory.java_class_resources += 1;
            return Ok(None);
        }
        let (snapshot, origin_id) = publication.publish(self.root, &child, self.id)?;
        row.member_binary_id = Some(snapshot.binary_id.clone());
        row.origin_id = origin_id;
        row.stored_offset = child.source.as_ref().map(|s| s.stored_offset);
        ensure!(
            child.kind == ArtifactKind::MachO,
            "expected a Mach-O executable"
        );
        Ok(Some(snapshot))
    }

    fn probe(&mut self, entry: &Entry) -> Result<bool> {
        // A prefix is a discovery hint only. Full CRC, content and layout
        // validation precede admitting the candidate as an image.
        checked_entry(entry)?;
        let mut reader = entry
            .raw
            .as_ref()
            .with_reader(&mut *self.file, zip::ZipReadOptions::default())?;
        let mut magic = [0; 4];
        reader.read_exact(&mut magic)?;
        Ok(macho_magic(&magic))
    }

    fn collect(&mut self) -> Result<Vec<Input>> {
        let mut duplicates = HashSet::new();
        let entries = self.entries(&mut duplicates)?;
        let mut declarations = BTreeMap::<String, (Role, Declaration)>::new();
        let mut ambiguous = HashSet::new();
        let mut expected = BTreeSet::new();
        let mut found = HashSet::new();
        for entry in &entries {
            if let Some(root) = enclosing(&entry.name)
                && role(root) != Some(Role::Plugin)
            {
                expected.insert(root);
            }
            let Some((directory, base)) = location(&entry.name) else {
                continue;
            };
            self.inventory.plist_entries += 1;
            let Some(kind) = role(directory) else {
                continue;
            };
            if duplicates.contains(&entry.name) {
                self.inventory
                    .warn(format!("duplicate Info.plist at ZIP entry {}", entry.index));
                continue;
            }
            if self.inventory.plist_entries > MAX_IMAGES {
                self.inventory.unexamined += 1;
                continue;
            }
            let info = match self.declaration(entry, directory) {
                Ok(info) => info,
                Err(error) => {
                    self.inventory.warn(format!(
                        "Info.plist at ZIP entry {}: {error:#}",
                        entry.index
                    ));
                    continue;
                }
            };
            let Some(executable) = info.info.executable.as_deref() else {
                continue;
            };
            let path = format!("{base}/{executable}");
            if !safe(&path) {
                self.inventory.warn(format!(
                    "invalid executable path at ZIP entry {}",
                    entry.index
                ));
                continue;
            }
            found.insert(directory);
            if declarations.insert(path.clone(), (kind, info)).is_some() {
                ambiguous.insert(path);
            }
        }
        for path in ambiguous {
            declarations.remove(&path);
            self.inventory
                .warn(format!("ambiguous executable declaration for {path}"));
        }
        for directory in expected {
            if !found.contains(directory) {
                self.inventory
                    .warn(format!("no verified executable declaration in {directory}"));
            }
        }
        self.inventory.declarations = declarations.len();
        let mut rows = Vec::new();
        let mut seen = HashSet::new();
        let mut probes = 0;
        let mut probe_bytes = 0;
        for entry in &entries {
            if location(&entry.name).is_some() {
                continue;
            }
            let (kind, declaration) =
                if let Some((kind, declaration)) = declarations.get(&entry.name) {
                    seen.insert(entry.name.as_str());
                    (*kind, Some(declaration.clone()))
                } else if entry.name.ends_with(".dylib") {
                    (Role::Dylib, None)
                } else {
                    if entry.raw.size() < 4 {
                        continue;
                    }
                    if probes >= MAX_PROBES
                        || entry.raw.compressed_size() > MAX_PROBE_SOURCE - probe_bytes
                    {
                        self.inventory.unexamined += 1;
                        continue;
                    }
                    probes += 1;
                    probe_bytes += entry.raw.compressed_size();
                    match self.probe(entry) {
                        Ok(false) => continue,
                        Ok(true) => (Role::Undeclared, None),
                        Err(error) => {
                            self.inventory.unexamined += 1;
                            self.inventory.warn(format!(
                                "cannot inspect ZIP entry {}: {error:#}",
                                entry.index
                            ));
                            continue;
                        }
                    }
                };
            if rows.len() >= MAX_IMAGES {
                self.inventory.unexamined += 1;
                continue;
            }
            let mut row = member(entry.name.clone(), kind, declaration);
            row.duplicate_name = duplicates.contains(&entry.name);
            row.zip_index = Some(entry.index);
            row.size = entry.raw.size();
            row.compressed_size = Some(entry.raw.compressed_size());
            let Some(snapshot) = self.materialize(entry, &mut row).transpose() else {
                continue;
            };
            rows.push(Input {
                member: row,
                snapshot,
            });
        }
        for (name, (role, declaration)) in declarations {
            if seen.contains(name.as_str()) {
                continue;
            }
            if rows.len() >= MAX_IMAGES {
                self.inventory.unexamined += 1;
                continue;
            }
            let row = member(name, role, Some(declaration));
            rows.push(Input {
                member: row,
                snapshot: Err(anyhow::anyhow!(
                    "declared executable is missing or not a regular ZIP member"
                )),
            });
        }
        self.unchanged()?;
        if self.inventory.unexamined > 0 {
            self.inventory
                .warn("some ZIP entries could not be examined within the scan limits");
        }
        for row in &rows {
            match row.member.role {
                Role::Application => self.inventory.applications += 1,
                Role::Extension => self.inventory.extensions += 1,
                Role::Framework => self.inventory.frameworks += 1,
                Role::Dylib => self.inventory.dylibs += 1,
                Role::Undeclared => self.inventory.undeclared_images += 1,
                _ => {}
            }
        }
        if self.inventory.applications > 1 {
            self.inventory
                .warn("multiple root applications, no unique main executable");
        }
        Ok(rows)
    }
}

pub(super) fn inputs(
    root: &Path,
    id: &str,
    request: Request,
    inventory: &mut Inventory,
) -> Result<Vec<Input>> {
    let max = request.max_input_bytes.min(MAX_INPUT_BYTES);
    let path = open_snapshot_with_max_bytes(root, id, Some(max))?;
    let (mut file, starting) = verified_container(&path, id, max)?;
    file.rewind()?;
    let kind = artifact::kind(&path)?;
    if kind == ArtifactKind::JavaClass {
        return Err(unsupported("Java class file, expected a Mach-O image"));
    }
    if kind == ArtifactKind::Zip {
        inventory.container = "apple_zip";
        return Archive {
            root,
            path: &path,
            id,
            file: &mut file,
            starting: &starting,
            request,
            inventory,
        }
        .collect();
    }
    let mut magic = [0; 4];
    if file.read_exact(&mut magic).is_err() || !macho_magic(&magic) {
        return Err(unsupported("expected an Apple ZIP package or Mach-O image"));
    }
    inventory.container = if universal(&magic) {
        "universal_macho"
    } else {
        "thin_macho"
    };
    let mut row = member(String::new(), Role::Standalone, None);
    row.member_binary_id = Some(id.to_owned());
    row.size = starting.len();
    Ok(vec![Input {
        member: row,
        snapshot: Ok(Snapshot {
            path,
            binary_id: id.into(),
            size: starting.len(),
            source: String::new(),
        }),
    }])
}
