//! Bounded, exact-name DEX lookups on caller-verified snapshots.
//! APK pages retain physical ZIP origins for the matches that were published.
use std::io;
use std::path::Path;

use anyhow::{Result, ensure};
use serde_json::{Value, json};

#[cfg(feature = "archive")]
use crate::artifact;
use crate::{dex, store};

#[derive(Debug, Clone, Copy)]
pub struct Query<'a> {
    pub name: &'a str,
    pub class_descriptor: Option<&'a str>,
    pub offset: usize,
    pub member_offset: Option<usize>,
    pub limit: usize,
}

impl Query<'_> {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.is_empty() && self.name.encode_utf16().take(257).count() <= 256,
            "name must be 1 to 256 UTF-16 units"
        );
        ensure!(
            self.class_descriptor.is_none_or(|descriptor| {
                descriptor.starts_with('L')
                    && descriptor.ends_with(';')
                    && descriptor.encode_utf16().take(257).count() <= 256
            }),
            "class_descriptor must be a DEX descriptor such as Lpackage/Class;, at most 256 UTF-16 units"
        );
        ensure!(
            (1..=dex::MAX_ROWS).contains(&self.limit),
            "limit must be 1 to 64"
        );
        Ok(())
    }

    /// The caller has verified the path against the supplied snapshot ID.
    /// Pass a callback to make adopted children visible to a session cache.
    #[cfg(feature = "archive")]
    pub fn search(
        self,
        root: &Path,
        binary_id: &str,
        path: &Path,
        max_input_bytes: u64,
        remember: impl FnMut(&store::Snapshot),
    ) -> Result<Value> {
        self.validate()?;
        store::validate_binary_id(binary_id)?;
        if artifact::kind(path)? == artifact::ArtifactKind::Zip {
            return archive(self, root, path, binary_id, max_input_bytes, remember);
        }
        if path.metadata()?.len() > max_input_bytes {
            return Ok(
                json!({"status":"unsupported","binary_id":binary_id,"message":"DEX exceeds the input byte limit"}),
            );
        }
        self.standalone(binary_id, path)
    }

    /// Search exactly one DEX, including a specifically selected APK member.
    pub fn standalone(self, binary_id: &str, path: &Path) -> Result<Value> {
        self.validate()?;
        store::validate_binary_id(binary_id)?;
        ensure!(
            self.member_offset.is_none(),
            "member_offset is only for an APK-wide search without image"
        );
        let bytes = match dex::DexFile::open(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                return Ok(
                    json!({"status": "unsupported", "binary_id": binary_id, "message": error.to_string()}),
                );
            }
            Err(error) => return Err(error.into()),
        };
        let report = dex::find_defined_methods(
            &bytes,
            self.name,
            self.class_descriptor,
            self.offset,
            self.limit,
        );
        let mut result = serde_json::to_value(report)?;
        result["binary_id"] = json!(binary_id);
        if let Some(page) = result.get_mut("methods").filter(|page| page.is_object()) {
            let items = page["items"].take();
            let total = page["total"].take();
            let next = page["next_start"].take();
            result["methods"] = items;
            result["total"] = total;
            result["offset"] = json!(self.offset);
            result["next_offset"] = next;
        }
        Ok(result)
    }
}

#[cfg(feature = "archive")]
const MEMBER_WINDOW: usize = 32;
#[cfg(feature = "archive")]
const BYTE_WINDOW: u64 = 256 * 1024 * 1024;
#[cfg(feature = "archive")]
const ISSUE_PREVIEW: usize = 4;

#[cfg(feature = "archive")]
fn archive(
    request: Query<'_>,
    root: &Path,
    path: &Path,
    container_id: &str,
    max_input_bytes: u64,
    mut remember: impl FnMut(&store::Snapshot),
) -> Result<Value> {
    let offset = request.offset;
    let limit = request.limit;
    let member_offset = request.member_offset.unwrap_or(0);
    let members = match artifact::apk_dex_members(path, member_offset, MEMBER_WINDOW) {
        Ok(members) => members,
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::Unsupported) =>
        {
            return Ok(json!({"status": "unsupported", "message": error.to_string()}));
        }
        Err(error) => return Err(error),
    };
    if members.total_entries == 0 {
        return Ok(json!({
            "status": "unsupported",
            "message": "This archive has no standard root DEX members. Materialize a nonstandard member by index or select it with the MCP image parameter.",
        }));
    }
    ensure!(
        member_offset < members.total_entries,
        "member_offset is outside the APK's DEX member inventory"
    );

    let mut rows = Vec::new();
    let mut issues = Vec::new();
    let mut total = 0;
    let mut visited = 0;
    let mut skipped = 0;
    let mut unsupported = 0;
    let mut expanded = 0u64;
    let member_limit = dex::FORMAT_BYTES.min(max_input_bytes);
    for entry in &members.entries {
        let result = if entry.size > member_limit {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DEX member exceeds the input byte limit",
            )
            .into())
        } else {
            // One large member can occupy its own page. Never return
            // the same member cursor merely because it exceeds the window.
            if visited != 0 && expanded + entry.size > BYTE_WINDOW {
                break;
            }
            expanded += entry.size;

            // Keep only snapshots that back returned matches.
            let staging = store::Materialization::new(root)?;
            let remaining = limit - rows.len();
            let start = if remaining == 0 {
                usize::MAX
            } else {
                offset.saturating_sub(total)
            };
            inspect_member(
                &request,
                path,
                entry,
                staging.directory(),
                member_limit,
                start,
                remaining.max(1),
            )
            .map(|(child, matches)| (staging, child, matches))
        };
        visited += 1;
        let (staging, child, matches) = match result {
            Ok(result) => result,
            Err(error) => {
                skipped += 1;
                let limited = error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::Unsupported);
                unsupported += usize::from(limited);
                if issues.len() < ISSUE_PREVIEW {
                    issues.push(json!({
                        "index": entry.index,
                        "name": entry.name,
                        "status": if limited { "unsupported" } else { "failed" },
                        "message": error.to_string().chars().take(256).collect::<String>(),
                    }));
                }
                continue;
            }
        };
        total += matches.total;
        if !matches.items.is_empty() {
            let (snapshot, origin_id) =
                store::adopt_zip_child(root, staging, &child, Some(container_id))?;
            remember(&snapshot);
            let member = json!({"index": entry.index, "name": entry.name, "origin_id": origin_id});
            for item in matches.items {
                let mut row = serde_json::to_value(item)?;
                row["binary_id"] = json!(snapshot.binary_id);
                row["member"] = member.clone();
                rows.push(row);
            }
        }
    }
    let next_member_offset = if visited < members.entries.len() {
        Some(member_offset + visited)
    } else {
        members.next_offset
    };
    let scan_complete = member_offset == 0 && next_member_offset.is_none() && skipped == 0;
    let next = offset.saturating_add(rows.len());
    let next_offset = (next < total).then_some(next);
    let status = if scan_complete {
        "complete"
    } else if skipped == members.total_entries {
        if unsupported == skipped {
            "unsupported"
        } else {
            "failed"
        }
    } else {
        "partial"
    };
    Ok(json!({
        "status": status,
        "apk_search": {
            "container_binary_id": container_id,
            "member_offset": member_offset,
            "members_total": members.total_entries,
            "members_searched": visited - skipped,
            "members_skipped": skipped,
            "members_failed": skipped - unsupported,
            "members_unsupported": unsupported,
            "expanded_bytes_budgeted": expanded,
            "issues": issues,
            "scan_complete": scan_complete,
        },
        "total": total,
        "offset": offset,
        "methods": rows,
        "next_offset": next_offset,
        "next_member_offset": next_member_offset,
    }))
}

#[cfg(feature = "archive")]
fn inspect_member(
    request: &Query<'_>,
    path: &Path,
    entry: &artifact::ArchiveEntry,
    staging: &Path,
    byte_limit: u64,
    offset: usize,
    limit: usize,
) -> Result<(
    artifact::MaterializedEntry,
    dex::DexPage<dex::DexDefinedMethodMatch>,
)> {
    let child = artifact::materialize_zip_entry(path, entry.index, staging, byte_limit)?;
    ensure!(
        child.entry_name == entry.name && child.size == entry.size,
        "APK changed since its DEX members were listed"
    );
    let bytes = dex::DexFile::open(Path::new(&child.path))?;
    let report = dex::find_defined_methods(
        &bytes,
        request.name,
        request.class_descriptor,
        offset,
        limit,
    );
    let matches = report.methods.ok_or_else(|| {
        let message = report
            .issue
            .map_or("DEX lookup did not report matches", |issue| issue.message);
        if report.status == dex::DexStatus::Unsupported {
            anyhow::Error::from(io::Error::new(io::ErrorKind::Unsupported, message))
        } else {
            anyhow::anyhow!(message)
        }
    })?;
    Ok((child, matches))
}

#[cfg(feature = "archive")]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn search(root: &Path, members: &[(&str, &[u8])], query: Query<'_>, max: u64) -> Result<Value> {
        let path = root.join("test.apk");
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&path)?);
        for (name, data) in members {
            zip.start_file(*name, zip::write::SimpleFileOptions::default())?;
            zip.write_all(data)?;
        }
        zip.finish()?;
        let snapshot = store::snapshot_input(&path, root, store::default_max_input_bytes())?;
        query.search(root, &snapshot.binary_id, &snapshot.path, max, |_| {})
    }

    fn query() -> Query<'static> {
        Query {
            name: "a",
            class_descriptor: None,
            offset: 0,
            member_offset: None,
            limit: 2,
        }
    }

    #[test]
    fn mixed_apk_keeps_qualified_selectors_and_verified_child_origins() -> Result<()> {
        let staging = store::Materialization::new(&store::trust::tests::scratch("apk-lookup"))?;
        let root = staging.directory();
        let standard = dex::tests::fixture();
        let split = dex::tests::container_fixture();
        let compact = dex::tests::compact_fixture();
        let members: &[(&str, &[u8])] = &[
            ("classes5.dex", &compact[..220]),
            ("classes4.dex", &compact),
            ("classes3.dex", &split),
            ("classes2.dex", b"dex\n035\0"),
            ("classes.dex", &standard),
        ];
        let first = search(root, members, query(), u64::MAX)?;
        assert_eq!(first["status"], "partial");
        let stats = &first["apk_search"];
        assert_eq!(stats["members_searched"], 3);
        assert_eq!(stats["members_skipped"], 2);
        assert_eq!(stats["members_unsupported"], 1);
        assert_eq!(stats["members_failed"], 1);
        assert_eq!(stats["issues"][0]["status"], "failed");
        assert_eq!(stats["issues"][1]["status"], "unsupported");
        assert_eq!(first["total"], 4);
        assert_eq!(first["next_offset"], 2);
        assert_eq!(first["methods"][0]["member"]["index"], 4);
        assert_eq!(first["methods"][1]["member"]["index"], 2);
        let parent = stats["container_binary_id"].as_str().unwrap();
        let saved = store::open_snapshot(root, parent)?;
        let second = Query {
            offset: 2,
            ..query()
        }
        .search(root, parent, &saved, u64::MAX, |_| {})?;
        assert!(second["next_offset"].is_null());
        assert_eq!(second["methods"][0]["class_index"], 1);
        assert_eq!(second["methods"][0]["method_index"], 0);
        assert_eq!(second["methods"][0]["method"]["dex_header_offset"], 384);
        assert_eq!(second["methods"][1]["method"]["compact_data_offset"], 220);
        assert_eq!(
            first["methods"][1]["binary_id"],
            second["methods"][0]["binary_id"]
        );
        for page in [&first, &second] {
            for row in page["methods"].as_array().unwrap() {
                let origin =
                    store::read_child_origin(root, row["member"]["origin_id"].as_str().unwrap())?;
                assert_eq!(origin["parent_binary_id"], parent);
                assert_eq!(origin["binary_id"], row["binary_id"]);
                assert_eq!(origin["index"], row["member"]["index"]);
                assert_eq!(origin["zip_member"]["name"], row["member"]["name"]);
                assert_eq!(origin["selection"], "zip_member");
                let child = store::open_snapshot(root, row["binary_id"].as_str().unwrap())?;
                assert_eq!(store::hash_file(&child)?, row["binary_id"]);
            }
        }
        Ok(())
    }

    #[test]
    fn all_skipped_is_distinct_from_a_search_without_matches() -> Result<()> {
        let staging = store::Materialization::new(&store::trust::tests::scratch("apk-empty"))?;
        let root = staging.directory();
        let bytes = dex::tests::fixture();
        let good: &[(&str, &[u8])] = &[("classes.dex", &bytes)];
        let failed = search(root, &[("classes.dex", b"dex\n")], query(), u64::MAX)?;
        assert_eq!(failed["status"], "failed");
        let unsupported = search(root, good, query(), 10)?;
        assert_eq!(unsupported["status"], "unsupported");
        let none = search(
            root,
            good,
            Query {
                name: "notPresent",
                ..query()
            },
            u64::MAX,
        )?;
        assert_eq!(none["status"], "complete");
        assert_eq!(none["total"], 0);
        assert!(none["apk_search"]["scan_complete"].as_bool().unwrap());
        assert!(
            Query {
                limit: 0,
                ..query()
            }
            .validate()
            .is_err()
        );
        assert!(
            Query {
                limit: 65,
                ..query()
            }
            .validate()
            .is_err()
        );
        assert!(
            Query {
                name: "",
                ..query()
            }
            .validate()
            .is_err()
        );
        Ok(())
    }
}
