//! Analyze Apple application bundles and Universal binaries without
//! installing them. ZIP entries and slices keep separate origin identities.
//! Package edges are static candidates. No runtime loading takes place.

use super::{Snapshot, open_snapshot_with_max_bytes, validate_binary_id, verified_container};
use crate::{
    artifact::{self, ArtifactKind},
    build_manifest_plist::{self, BundleInfo},
    image::{Image, ImageEncryption, UnsupportedMachoArchitecture},
    macho_fixups::bundle::{self as commands, Header},
    macho_slice_view,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File},
    io::{self, Read, Seek},
    path::{Path, PathBuf},
    sync::Arc,
};

mod analysis;
mod directory;
mod links;
pub use analysis::{FullOptions, FullRecord, ImageReport, Report, Summary};
pub use links::{Binding, Dependency, Resolution};

pub const MAX_INPUT_BYTES: u64 = 8 << 30;
pub const DEFAULT_EXPANDED_BYTES: u64 = 1 << 30;
pub const MAX_EXPANDED_BYTES: u64 = 4 << 30;
pub const MAX_MEMBER_BYTES: u64 = 512 << 20;
pub const MAX_PAGE: usize = 8;
pub const MAX_LINK_PAGE: usize = 32;
const MAX_IMAGES: usize = 4096;
const MAX_LINKS: usize = 65_536;
const MAX_LINK_TEXT: usize = 16 << 20;
const MAX_ISSUES: usize = 32;
const MAX_PATH: usize = 4096;

#[derive(Clone, Copy, Debug)]
pub struct Request {
    /// Position in the flattened list of images, including bad members.
    pub offset: usize,
    pub limit: usize,
    /// Page the libraries of each image in this window.
    pub link_offset: usize,
    pub link_limit: usize,
    /// None reads runtime and linkage evidence only. Zero prepares native
    /// plans. A positive value also visits up to that many candidates.
    pub max_functions: Option<usize>,
    pub max_input_bytes: u64,
    pub max_expanded_bytes: u64,
}

impl Default for Request {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: 4,
            link_offset: 0,
            link_limit: 8,
            max_functions: None,
            max_input_bytes: MAX_INPUT_BYTES,
            max_expanded_bytes: DEFAULT_EXPANDED_BYTES,
        }
    }
}

impl Request {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_PAGE).contains(&self.limit),
            "image limit must be 1..={MAX_PAGE}"
        );
        ensure!(
            (1..=MAX_LINK_PAGE).contains(&self.link_limit),
            "link limit must be 1..={MAX_LINK_PAGE}"
        );
        ensure!(
            self.max_functions.is_none_or(|n| n <= 32),
            "max_functions must be 0..=32"
        );
        ensure!(
            self.max_input_bytes != 0,
            "max_input_bytes must be positive"
        );
        ensure!(
            (1..=MAX_EXPANDED_BYTES).contains(&self.max_expanded_bytes),
            "max_expanded_bytes must be 1..={MAX_EXPANDED_BYTES}"
        );
        Ok(())
    }
}

pub use super::package::{NativeRun, Status, Totals};
use super::package::{Publication, advance_native, error_status, unsupported};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Application,
    EmbeddedApplication,
    Extension,
    Framework,
    XpcService,
    Plugin,
    Dylib,
    Undeclared,
    Standalone,
}

impl Role {
    fn executable(self) -> bool {
        matches!(
            self,
            Self::Application | Self::EmbeddedApplication | Self::Extension | Self::XpcService
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Declaration {
    pub directory: String,
    pub info_index: usize,
    pub info_sha256: String,
    #[serde(flatten)]
    pub info: BundleInfo,
}

#[derive(Debug, Clone, Serialize)]
pub struct Member {
    /// ZIP central-directory position. None for a standalone input or
    /// a missing executable declared by an otherwise readable bundle.
    pub zip_index: Option<usize>,
    pub name: String,
    pub role: Role,
    pub size: u64,
    pub compressed_size: Option<u64>,
    pub stored_offset: Option<u64>,
    pub member_binary_id: Option<String>,
    pub origin_id: Option<String>,
    pub duplicate_name: bool,
    pub declaration: Option<Declaration>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Slice {
    pub index: usize,
    /// Offset relative to the complete decompressed member.
    pub offset: u64,
    pub size: u64,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Inventory {
    pub container: &'static str,
    pub archive_entries: usize,
    pub plist_entries: usize,
    pub plist_bytes: u64,
    pub declarations: usize,
    pub applications: usize,
    pub extensions: usize,
    pub frameworks: usize,
    pub dylibs: usize,
    pub undeclared_images: usize,
    pub java_class_resources: usize,
    pub skipped_links: usize,
    pub unsafe_paths: usize,
    pub duplicate_names: usize,
    pub unexamined: usize,
    pub selected_members: usize,
    pub expanded_bytes: u64,
    pub max_expanded_bytes: u64,
    pub universal_members: usize,
    pub images: usize,
    pub unique_images: usize,
    pub unavailable: usize,
    pub issue_count: usize,
    pub issues: Vec<String>,
}

impl Inventory {
    fn warn(&mut self, message: impl AsRef<str>) {
        self.issue_count += 1;
        if self.issues.len() < MAX_ISSUES {
            self.issues.push(short(message.as_ref()));
        }
    }
}

fn short(message: &str) -> String {
    message
        .chars()
        .filter(|ch| !ch.is_control())
        .take(320)
        .collect()
}

fn status(error: &anyhow::Error) -> Status {
    if error.is::<UnsupportedMachoArchitecture>() {
        Status::Unsupported
    } else {
        error_status(error)
    }
}

struct Input {
    member: Member,
    snapshot: Result<Snapshot>,
}

struct View {
    slice: Option<Slice>,
    binary_id: Option<String>,
    path: Option<PathBuf>,
    header: Option<Header>,
    failure: Option<(Status, String)>,
}

struct Node {
    member: Arc<Member>,
    view: Arc<View>,
}

struct Catalog {
    inventory: Inventory,
    nodes: Vec<Node>,
    /// One path may have many fat slices or several physical members.
    paths: HashMap<String, Vec<usize>>,
}

impl View {
    fn failed(slice: Option<Slice>, error: anyhow::Error) -> Self {
        Self {
            slice,
            binary_id: None,
            path: None,
            header: None,
            failure: Some((status(&error), short(&format!("{error:#}")))),
        }
    }

    fn open(root: &Path, snapshot: &Snapshot, file: &File, slice: Option<Slice>) -> Self {
        let (base, size) = slice
            .as_ref()
            .map_or((0, snapshot.size), |s| (s.offset, s.size));
        let mut view = Self {
            slice,
            binary_id: None,
            path: None,
            header: None,
            failure: None,
        };
        let result = (|| -> Result<()> {
            let mut cursor = file;
            cursor.seek(io::SeekFrom::Start(base))?;
            let mut prefix = [0; 4];
            ensure!(size >= 4, "truncated thin image");
            cursor.read_exact(&mut prefix)?;
            if matches!(&prefix, b"\xfe\xed\xfa\xce" | b"\xfe\xed\xfa\xcf") {
                return Err(unsupported("big-endian Mach-O analysis is unavailable"));
            }
            let header = commands::read(file, base, size)?;
            if let Some(slice) = &view.slice {
                ensure!(
                    slice.cpu_type == header.cpu
                        && slice.cpu_subtype & 0xff_ffff == header.subtype & 0xff_ffff,
                    "Universal CPU type or subtype disagrees with the thin image"
                );
            }
            let supported = matches!(header.cpu, 0x100_0007 | 0x100_000c)
                || (header.cpu == 12
                    && header.subtype & 0xff_ffff == object::macho::CPU_SUBTYPE_ARM_V7.0);
            view.header = Some(header);
            if !supported {
                return Err(unsupported("no native reader for this Mach-O architecture"));
            }
            let (id, path) = if let Some(slice) = &view.slice {
                let (selected, _) = macho_slice_view::select(
                    root,
                    &snapshot.path,
                    &snapshot.binary_id,
                    slice.index,
                )?;
                (selected.binary_id, selected.path)
            } else {
                let image = Image::open(&snapshot.path)?;
                ensure!(image.info.format == "macho", "invalid thin Mach-O image");
                (snapshot.binary_id.clone(), snapshot.path.clone())
            };
            view.binary_id = Some(id);
            view.path = Some(path);
            Ok(())
        })();
        if let Err(error) = result {
            view.failure = Some((status(&error), short(&format!("{error:#}"))));
        }
        view
    }

    fn cpu(&self) -> Option<(u32, u32)> {
        self.header
            .as_ref()
            .map(|h| (h.cpu, h.subtype))
            .or_else(|| self.slice.as_ref().map(|s| (s.cpu_type, s.cpu_subtype)))
    }

    fn architecture(&self) -> Option<&'static str> {
        let (cpu, subtype) = self.cpu()?;
        macho_slice_view::architecture_name(cpu, subtype)
    }
}

impl Catalog {
    fn open(root: &Path, binary_id: &str, request: Request) -> Result<Self> {
        request.validate()?;
        validate_binary_id(binary_id)?;
        let id = binary_id.to_ascii_lowercase();
        let mut inventory = Inventory {
            max_expanded_bytes: request.max_expanded_bytes,
            ..Inventory::default()
        };
        let inputs = directory::inputs(root, &id, request, &mut inventory)?;
        inventory.selected_members = inputs.len();
        let mut nodes = Vec::new();
        let mut paths = HashMap::<String, Vec<usize>>::new();
        let mut views = HashMap::<String, Vec<Arc<View>>>::new();
        let mut ids = HashSet::new();
        let (mut links, mut text) = (0_usize, 0_usize);
        for Input { member, snapshot } in inputs {
            if nodes.len() >= MAX_IMAGES {
                inventory.unexamined += 1;
                continue;
            }
            let member = Arc::new(member);
            let result = (|| -> Result<Vec<Arc<View>>> {
                let snapshot = snapshot?;
                if let Some(previous) = views.get(&snapshot.binary_id) {
                    return Ok(previous.clone());
                }
                let mut file = File::open(&snapshot.path)?;
                let mut prefix = [0; 4];
                file.read_exact(&mut prefix)?;
                let mut examined = Vec::new();
                let mut visit = |slice: Option<Slice>| {
                    let mut view = View::open(root, &snapshot, &file, slice);
                    if let Some(h) = &view.header {
                        let add = h.loads.len() + h.rpaths.len();
                        if links + add > MAX_LINKS || text + h.text_bytes > MAX_LINK_TEXT {
                            view = View::failed(
                                view.slice,
                                unsupported("package load-command budget reached"),
                            );
                        } else {
                            links += add;
                            text += h.text_bytes;
                        }
                    }
                    examined.push(Arc::new(view));
                };
                if directory::universal(&prefix) {
                    let slices = artifact::read_macho_slices(&mut file.try_clone()?)?;
                    ensure!(!slices.is_empty(), "empty Universal table");
                    let available = MAX_IMAGES - nodes.len();
                    inventory.unexamined += slices.len().saturating_sub(available);
                    for s in slices.into_iter().take(available) {
                        visit(Some(Slice {
                            index: s.index,
                            offset: s.offset,
                            size: s.size,
                            cpu_type: s.cpu_type,
                            cpu_subtype: s.cpu_subtype,
                        }));
                    }
                } else {
                    visit(None);
                }
                views.insert(snapshot.binary_id, examined.clone());
                Ok(examined)
            })();
            let listed = result.unwrap_or_else(|e| vec![Arc::new(View::failed(None, e))]);
            if listed.first().is_some_and(|v| v.slice.is_some()) {
                inventory.universal_members += 1;
            }
            for view in listed {
                if nodes.len() >= MAX_IMAGES {
                    inventory.unexamined += 1;
                    break;
                }
                paths
                    .entry(member.name.clone())
                    .or_default()
                    .push(nodes.len());
                if let Some(value) = &view.binary_id {
                    ids.insert(value.clone());
                }
                if view.failure.is_some() {
                    inventory.unavailable += 1;
                }
                nodes.push(Node {
                    member: Arc::clone(&member),
                    view,
                });
            }
        }
        if inventory.unexamined != 0 {
            inventory.warn("the package inventory is incomplete");
        }
        inventory.images = nodes.len();
        inventory.unique_images = ids.len();
        if inventory.images == 0 {
            inventory.warn("no executable Apple images found");
        }
        Ok(Self {
            inventory,
            nodes,
            paths,
        })
    }
}
