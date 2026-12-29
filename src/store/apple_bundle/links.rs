//! Match only virtual package paths. An ordinal and an exact exported
//! name support a static candidate, never a claim about a running loader.

use super::*;
use crate::symbols::{self, SymbolRole, SymbolStatus, SymbolView};

const MAX_EXPORT_BYTES: usize = 16 << 20;
const MAX_EXPORT_ROWS: usize = 65_536;
const MAX_TABLES: usize = 128;
const MAX_BINDINGS_SHOWN: usize = 4;
// Charge both the text traversed during expansion and visits to a
// candidate. A small set of LC_RPATHs may serve thousands of loads.
const MAX_PATH_WORK: usize = 128 << 20;

#[derive(Default)]
struct Work {
    links: usize,
    text: usize,
    paths: usize,
}

impl Work {
    fn admit(&mut self, count: usize, text: usize) -> bool {
        if count > MAX_LINKS - self.links || text > MAX_LINK_TEXT - self.text {
            return false;
        }
        self.links += count;
        self.text += text;
        true
    }

    fn visit(&mut self, bytes: usize) -> bool {
        let cost = bytes.saturating_add(64);
        if cost > MAX_PATH_WORK - self.paths {
            return false;
        }
        self.paths += cost;
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    PackageCandidate,
    ExternalSystem,
    Unresolved,
    Incompatible,
    Ambiguous,
    Unavailable,
    Invalid,
    BudgetExceeded,
}

#[derive(Debug, Clone, Serialize)]
pub struct Binding {
    pub symbol: String,
    pub import_file_offset: u64,
    pub slots: Vec<u64>,
    pub slots_total: usize,
    pub export_address: Option<u64>,
    pub export_file_offset: Option<u64>,
    pub issue: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Dependency {
    pub ordinal: usize,
    pub install_name: Option<String>,
    pub load: &'static str,
    pub flags: u32,
    pub resolution: Resolution,
    pub target_index: Option<usize>,
    pub target_binary_id: Option<String>,
    /// How the candidate was reached, relative to the package root.
    pub target_path: Option<String>,
    pub imports: usize,
    pub matched_exports: usize,
    pub bindings: Vec<Binding>,
    pub more_bindings: bool,
    pub symbols_partial: bool,
}

impl Dependency {
    pub(super) fn incomplete(&self) -> bool {
        match self.resolution {
            Resolution::PackageCandidate => {
                self.symbols_partial || self.imports != self.matched_exports
            }
            Resolution::ExternalSystem => false,
            _ => true,
        }
    }
}

fn compatible(left: &Header, right: &Header) -> bool {
    left.cpu == right.cpu
        && left.subtype == right.subtype
        && !matches!((left.platform,right.platform),(Some(a),Some(b)) if a != b)
}

fn directory(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

fn at<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let suffix = text.strip_prefix(prefix)?;
    if suffix.is_empty() {
        Some("")
    } else {
        suffix.strip_prefix('/')
    }
}

fn join(base: &str, relative: &str) -> Option<String> {
    if relative.starts_with('/')
        || relative.contains(['\\', ':'])
        || relative.chars().any(char::is_control)
    {
        return None;
    }
    let mut parts = base
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    // An extension may reach its containing app's Frameworks directory.
    // It cannot traverse out of the outermost application, even briefly.
    let floor = parts
        .iter()
        .position(|p| p.ends_with(".app"))
        .map_or(0, |i| i + 1);
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.len() <= floor {
                    return None;
                }
                parts.pop()?;
            }
            _ => parts.push(part),
        }
        if parts.len() > 64 {
            return None;
        }
    }
    let path = parts.join("/");
    (path.len() <= MAX_PATH).then_some(path)
}

fn expand(path: &str, loader: &str, executable: Option<&str>) -> Option<String> {
    if let Some(suffix) = at(path, "@loader_path") {
        return join(directory(loader), suffix);
    }
    join(directory(executable?), at(path, "@executable_path")?)
}

fn system(path: &str) -> bool {
    (path.starts_with("/usr/lib/") || path.starts_with("/System/Library/"))
        && !path.split('/').any(|part| matches!(part, "." | ".."))
}

impl Catalog {
    fn context(&self, index: usize, header: &Header) -> Option<usize> {
        let source = &self.nodes[index];
        if source.member.role.executable() {
            return (header.file_type == 2 && !header.malformed && !source.member.duplicate_name)
                .then_some(index);
        }
        let mut candidates =
            self.nodes
                .iter()
                .enumerate()
                .filter_map(|(i, n)| {
                    let declaration = n.member.declaration.as_ref()?;
                    if n.member.role.executable()
                        && !n.member.duplicate_name
                        && n.view.failure.is_none()
                        && n.view.header.as_ref().is_some_and(|h| {
                            h.file_type == 2 && !h.malformed && compatible(header, h)
                        })
                        && source
                            .member
                            .name
                            .strip_prefix(&declaration.directory)
                            .is_some_and(|tail| tail.starts_with('/'))
                    {
                        Some((declaration.directory.len(), i))
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>();
        candidates.sort_unstable();
        let (depth, chosen) = candidates.pop()?;
        if candidates.last().is_some_and(|(size, _)| *size == depth) {
            None
        } else {
            Some(chosen)
        }
    }

    fn resolve(
        &self,
        index: usize,
        header: &Header,
        context: Option<usize>,
        name: &str,
        work: &mut Work,
    ) -> (Resolution, Option<usize>) {
        if system(name) {
            return (Resolution::ExternalSystem, None);
        }
        let source = &self.nodes[index];
        let loader = source.member.name.as_str();
        let executable = context.map(|i| self.nodes[i].member.name.as_str());
        let owner_len = loader.len().max(executable.map_or(0, str::len));
        if !work.visit(owner_len + name.len()) {
            return (Resolution::BudgetExceeded, None);
        }
        let mut paths = BTreeMap::new();
        let mut add = |path: String| {
            if let Some(matches) = self.paths.get(&path) {
                paths.insert(path, matches);
            }
        };
        if let Some(suffix) = at(name, "@rpath") {
            let inherited = context.filter(|&i| i != index).into_iter();
            for owner in std::iter::once(index).chain(inherited) {
                let provider = &self.nodes[owner];
                if let Some(info) = &provider.view.header {
                    for run in &info.rpaths {
                        if !work.visit(owner_len + run.len() + suffix.len()) {
                            return (Resolution::BudgetExceeded, None);
                        }
                        if let Some(base) = expand(run, &provider.member.name, executable)
                            && let Some(path) = join(&base, suffix)
                        {
                            add(path);
                        }
                    }
                }
            }
        } else if let Some(path) = expand(name, loader, executable) {
            add(path);
        } else if name.starts_with("@loader_path")
            || (executable.is_some() && name.starts_with("@executable_path"))
        {
            return (Resolution::Invalid, None);
        }
        let mut target = None;
        let mut state = Resolution::Unresolved;
        for entries in paths.into_values() {
            if !work.visit(entries.len() * 32) {
                return (Resolution::BudgetExceeded, None);
            }
            for &i in entries {
                let candidate = &self.nodes[i];
                if candidate.member.duplicate_name {
                    return (Resolution::Ambiguous, None);
                }
                let Some(other) = &candidate.view.header else {
                    state = Resolution::Unavailable;
                    continue;
                };
                if !compatible(header, other) || other.file_type != 6 {
                    if state != Resolution::Unavailable {
                        state = Resolution::Incompatible;
                    }
                    continue;
                }
                if candidate.view.failure.is_some() || other.malformed {
                    state = Resolution::Unavailable;
                    continue;
                }
                if target.replace(i).is_some() {
                    return (Resolution::Ambiguous, None);
                }
            }
        }
        if state == Resolution::Unavailable {
            return (state, None);
        }
        if target.is_some() {
            (Resolution::PackageCandidate, target)
        } else {
            (state, None)
        }
    }
}

#[derive(Clone, Copy)]
struct Export {
    address: u64,
    offset: u64,
}

#[derive(Default)]
struct Exports {
    names: HashMap<String, Option<Export>>,
    partial: bool,
}

/// Share only small, verified name maps within one package request.
#[derive(Default)]
pub(super) struct ExportCache {
    work: Work,
    tables: HashMap<String, Exports>,
    rows: usize,
    text: usize,
}

impl ExportCache {
    fn table(&mut self, root: &Path, node: &Node) -> Option<&Exports> {
        let id = node.view.binary_id.as_ref()?;
        if !self.tables.contains_key(id) {
            if self.tables.len() >= MAX_TABLES
                || self.text >= MAX_EXPORT_BYTES
                || self.rows >= MAX_EXPORT_ROWS
            {
                return None;
            }
            let path = node.view.path.as_ref()?;
            let mut out = Exports::default();
            if node.view.header.as_ref()?.encrypted {
                return None;
            }
            match symbols::bundle_symbols(root, path, SymbolView::Exports) {
                Ok(page) => {
                    out.partial =
                        page.status != SymbolStatus::Complete || page.next_offset.is_some();
                    for row in page.symbols {
                        if self.rows >= MAX_EXPORT_ROWS
                            || self.text + row.name.len() > MAX_EXPORT_BYTES
                        {
                            out.partial = true;
                            break;
                        }
                        self.rows += 1;
                        self.text += row.name.len();
                        let clean = row.role == SymbolRole::Export
                            && row.linkage.as_deref().is_some_and(|l| {
                                l.issues.is_empty()
                                    && l.reexport.is_none()
                                    && l.resolver_address.is_none()
                                    && l.absolute_value.is_none()
                                    && !l
                                        .flags
                                        .iter()
                                        .any(|f| matches!(*f, "thread_local" | "weak_definition"))
                            });
                        let entry = row.address.filter(|_| clean).map(|address| Export {
                            address,
                            offset: row.entry_file_offset,
                        });
                        out.names
                            .entry(row.name)
                            .and_modify(|value| *value = None)
                            .or_insert(entry);
                    }
                }
                Err(_) => out.partial = true,
            }
            self.tables.insert(id.clone(), out);
        }
        self.tables.get(id)
    }
}

pub(super) struct Page {
    pub rows: Vec<Dependency>,
    pub next: Option<usize>,
    pub partial: bool,
    pub unresolved_imports: usize,
}

pub(super) fn page(
    root: &Path,
    catalog: &Catalog,
    index: usize,
    cache: &mut ExportCache,
    offset: usize,
    limit: usize,
    all: bool,
) -> Result<Page> {
    let node = &catalog.nodes[index];
    let header = node.view.header.as_ref().context("missing Mach-O header")?;
    let end = offset.saturating_add(limit).min(header.loads.len());
    let start = offset.min(end);
    // Duplicate images can share a parsed header but have different
    // virtual loader paths. Charge every occurrence for resolution.
    ensure!(
        cache.work.admit(end - start, header.text_bytes),
        "package dependency work budget reached"
    );
    let context = (start != end)
        .then(|| catalog.context(index, header))
        .flatten();
    let mut resolved_names = HashMap::new();
    let mut rows = Vec::new();
    for (i, load) in header.loads[start..end].iter().enumerate() {
        let (resolution, target) = match &load.name {
            Some(name) if !header.malformed => *resolved_names
                .entry(name.as_str())
                .or_insert_with(|| catalog.resolve(index, header, context, name, &mut cache.work)),
            _ => (Resolution::Invalid, None),
        };
        let resolved = target.map(|i| &catalog.nodes[i]);
        rows.push(Dependency {
            ordinal: start + i + 1,
            install_name: load.name.clone(),
            load: load.kind,
            flags: load.flags,
            resolution,
            target_index: target,
            target_binary_id: resolved.and_then(|n| n.view.binary_id.clone()),
            target_path: resolved.map(|n| n.member.name.clone()),
            imports: 0,
            matched_exports: 0,
            bindings: Vec::new(),
            more_bindings: false,
            symbols_partial: false,
        });
    }
    let mut partial = header.malformed || header.loads.iter().any(|load| load.name.is_none());
    let mut unresolved_imports = 0;
    let path = node
        .view
        .path
        .as_ref()
        .context("missing verified Mach-O view")?;
    if header.encrypted {
        partial = true;
        for row in &mut rows {
            row.symbols_partial = true;
        }
    } else {
        // Flat namespace and dynamic-lookup imports exist even in images
        // without LC_LOAD_* or on a page past the last dependency.
        match symbols::bundle_symbols(root, path, SymbolView::Imports) {
            Ok(imports) => {
                let cut = imports.status != SymbolStatus::Complete || imports.next_offset.is_some();
                partial |= cut;
                for row in &mut rows {
                    row.symbols_partial = cut;
                }
                for symbol in imports.symbols {
                    let Some(ordinal) = symbol
                        .library_ordinal
                        .map(usize::from)
                        .filter(|n| *n > 0 && *n <= header.loads.len())
                    else {
                        unresolved_imports += 1;
                        continue;
                    };
                    if ordinal <= start || ordinal > end {
                        continue;
                    }
                    let row = &mut rows[ordinal - 1 - start];
                    row.imports += 1;
                    let Some(target) = row.target_index else {
                        continue;
                    };
                    let link = symbol.linkage.as_deref();
                    let mut binding = Binding {
                        symbol: symbol.name,
                        import_file_offset: symbol.entry_file_offset,
                        slots: link.map_or_else(Vec::new, |l| {
                            l.bindings.iter().map(|b| b.address).collect()
                        }),
                        slots_total: link.map_or(0, |l| l.bindings_total),
                        export_address: None,
                        export_file_offset: None,
                        issue: None,
                    };
                    if symbol.role != SymbolRole::Import
                        || symbol.library != row.install_name
                        || link.is_none_or(|l| {
                            !l.issues.is_empty() || l.flags.contains(&"weak_import")
                        })
                    {
                        binding.issue = Some("ambiguous_import");
                    } else if let Some(exports) = cache.table(root, &catalog.nodes[target]) {
                        row.symbols_partial |= exports.partial;
                        if exports.partial {
                            binding.issue = Some("incomplete_export_table");
                        } else {
                            match exports.names.get(&binding.symbol) {
                                Some(Some(def)) => {
                                    binding.export_address = Some(def.address);
                                    binding.export_file_offset = Some(def.offset);
                                    row.matched_exports += 1;
                                }
                                Some(None) => binding.issue = Some("ambiguous_or_indirect_export"),
                                None => binding.issue = Some("no_export_by_name"),
                            }
                        }
                    } else {
                        row.symbols_partial = true;
                        binding.issue = Some("export_table_unavailable");
                    }
                    if all || row.bindings.len() < MAX_BINDINGS_SHOWN {
                        row.bindings.push(binding);
                    } else {
                        row.more_bindings = true;
                    }
                }
            }
            Err(_) => {
                partial = true;
                for row in &mut rows {
                    row.symbols_partial = true;
                }
            }
        }
    }
    partial |= rows.iter().any(Dependency::incomplete);
    Ok(Page {
        rows,
        next: (end < header.loads.len()).then_some(end),
        partial,
        unresolved_imports,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_do_not_wrap_or_spend_a_rejected_reservation() {
        let mut work = Work::default();
        assert!(!work.admit(usize::MAX, 0));
        assert!(!work.admit(MAX_LINKS, usize::MAX));
        assert!(work.admit(MAX_LINKS - 1, MAX_LINK_TEXT));
        assert!(!work.admit(1, 1));
        assert!(work.admit(1, 0));
        assert!(!work.admit(1, 0));
        assert!(!work.visit(usize::MAX));
        assert!(work.visit(MAX_PATH_WORK - 64));
        assert!(!work.visit(0));
    }
}
