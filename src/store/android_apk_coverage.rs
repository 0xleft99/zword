//! Compare only class definitions in root DEX members to explicit component
//! declarations. This does not establish runtime reachability or packing.

use super::{Inventory, android_resources, dex};
use android_resources::xml;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, hash_map::Entry},
    sync::Arc,
};

/// Mutually exclusive counts of encoded method definitions. An offset
/// indicates a declared body, not a successful decode of that body.
#[derive(Debug, Default, Copy, Clone, Serialize, Deserialize)]
pub struct DexDefinitions {
    pub with_code: usize,
    pub native: usize,
    pub abstract_methods: usize,
    pub other_without_code: usize,
}

impl DexDefinitions {
    pub(super) fn count(&mut self, method: &dex::DexMethodLocator) {
        if method.has_code() {
            self.with_code += 1;
        } else if method.is_native() && !method.is_abstract() {
            self.native += 1;
        } else if method.is_abstract() && !method.is_native() {
            self.abstract_methods += 1;
        } else {
            self.other_without_code += 1;
        }
    }

    pub(super) fn total(self) -> usize {
        self.with_code + self.native + self.abstract_methods + self.other_without_code
    }

    pub(super) fn merge(&mut self, other: Self) {
        self.with_code += other.with_code;
        self.native += other.native;
        self.abstract_methods += other.abstract_methods;
        self.other_without_code += other.other_without_code;
    }
}

/// Counts concern this APK only. Names not seen here may be provided by
/// another split, by the platform, or at runtime.
#[derive(Debug, Serialize)]
pub struct ComponentVisibility {
    pub comparison_complete: bool,
    pub declarations: usize,
    pub unresolved_declarations: usize,
    pub distinct_classes: usize,
    pub matched_classes: usize,
    pub classes_not_seen: usize,
    pub application_class_found: Option<bool>,
    pub root_dex_scanned: usize,
    pub unreadable_class_names: usize,
}

pub(super) struct ComponentIndex {
    components: HashMap<String, bool>,
    application: Option<String>,
    report: ComponentVisibility,
}

fn literal(value: Option<&xml::TypedValue>) -> Option<&str> {
    value?.string.as_ref()?.text.as_deref()
}

fn descriptor(package: Option<&str>, name: &str) -> Option<String> {
    // Follow Android's PackageParser.buildClassName for short names. Bound
    // prefix expansion even when every attribute reuses the same string.
    let relative = name.starts_with('.') || !name.contains('.');
    let prefix = if relative {
        package.filter(|p| !p.is_empty())?
    } else {
        ""
    };
    if name.is_empty() || name.len() + prefix.len() > 1024 {
        return None;
    }
    let dot = if relative && !name.starts_with('.') {
        "."
    } else {
        ""
    };
    let qualified = format!("{prefix}{dot}{name}");
    if qualified.contains(['/', ';', '[', '\0']) || qualified.split('.').any(str::is_empty) {
        return None;
    }
    Some(format!("L{};", qualified.replace('.', "/")))
}

impl ComponentIndex {
    pub(super) fn from_manifest(doc: &xml::Summary, names: Vec<Arc<str>>) -> Option<Self> {
        let manifest = doc.manifest.as_ref()?;
        if manifest.application_count > 1 {
            return None;
        }
        let package = literal(manifest.package.as_ref());
        let application =
            literal(manifest.application.as_ref()).and_then(|n| descriptor(package, n));
        let mut components = HashMap::new();
        let mut unresolved = manifest.component_count;
        // The APK can contain many more classes than manifest entries.
        // Retain only bounded, distinct names requested by the manifest.
        let mut remaining = 4 * 1024 * 1024;
        for name in names {
            let Some(key) = descriptor(package, &name) else {
                continue;
            };
            let full = components.len() >= 65_536;
            if let Entry::Vacant(slot) = components.entry(key) {
                if slot.key().len() > remaining || full {
                    continue;
                }
                remaining -= slot.key().len();
                slot.insert(false);
            }
            unresolved = unresolved.checked_sub(1)?;
        }
        let report = ComponentVisibility {
            comparison_complete: doc.status == android_resources::ResourceStatus::Complete
                && unresolved == 0
                && (manifest.application.is_none() || application.is_some()),
            declarations: manifest.component_count,
            unresolved_declarations: unresolved,
            distinct_classes: components.len(),
            matched_classes: 0,
            classes_not_seen: components.len(),
            application_class_found: application.as_ref().map(|_| false),
            root_dex_scanned: 0,
            unreadable_class_names: 0,
        };
        Some(Self {
            components,
            application,
            report,
        })
    }

    pub(super) fn scan(
        &mut self,
        bytes: dex::DexBytes<'_>,
        duplicate: bool,
    ) -> dex::ReadResult<Vec<dex::DexHeader>> {
        let headers = dex::file_headers(
            bytes,
            Some(&mut |name| {
                let Some(name) = name else {
                    self.report.unreadable_class_names += 1;
                    return;
                };
                if let Some(found) = self.components.get_mut(name) {
                    *found = true;
                }
                if self.application.as_deref() == Some(name) {
                    self.report.application_class_found = Some(true);
                }
            }),
        )?;
        self.report.root_dex_scanned += 1;
        self.report.comparison_complete &= !duplicate;
        Ok(headers)
    }

    pub(super) fn matched(&self) -> usize {
        self.components.values().filter(|&&seen| seen).count()
    }

    pub(super) fn counts(mut self) -> ComponentVisibility {
        self.report.matched_classes = self.matched();
        self.report.classes_not_seen = self.report.distinct_classes - self.report.matched_classes;
        self.report
    }

    pub(super) fn finish(self, inventory: Inventory) -> ComponentVisibility {
        let mut report = self.counts();
        report.comparison_complete &= inventory.invalid_names == 0
            && inventory.root_dex != 0
            && report.root_dex_scanned == inventory.root_dex
            && report.unreadable_class_names == 0;
        if !report.comparison_complete && report.application_class_found == Some(false) {
            report.application_class_found = None;
        }
        report
    }
}
