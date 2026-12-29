use super::*;
use crate::{
    dex::tests::{compact_fixture, container_fixture, fixture},
    store,
    strings::fixtures::Scratch,
};
use flate2::{
    Compression,
    write::{GzEncoder, ZlibEncoder},
};
use std::io::{Cursor, Write};

fn archive(files: &[(&str, &[u8])]) -> Result<Vec<u8>> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for &(name, bytes) in files {
        writer.start_file(
            name,
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored),
        )?;
        writer.write_all(bytes)?;
    }
    Ok(writer.finish()?.into_inner())
}
fn gzip(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = GzEncoder::new(Vec::new(), Compression::default());
    out.write_all(bytes)?;
    Ok(out.finish()?)
}
fn zlib(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = ZlibEncoder::new(Vec::new(), Compression::default());
    out.write_all(bytes)?;
    Ok(out.finish()?)
}
fn scan(root: &Path, bytes: &[u8], opt: Options) -> Result<Report> {
    let snapshot = store::snapshot_reader(bytes, root, 16 * 1024 * 1024)?;
    opt.analyze(root, &snapshot.binary_id)
}
fn named(name: &[u8; 8]) -> Vec<u8> {
    let mut out = fixture();
    out[197..205].copy_from_slice(name);
    out
}

#[test]
fn nested_streams_preserve_bytes_origins_and_saved_method_pins() -> Result<()> {
    let scratch = Scratch::new("unpack-verified");
    let root = scratch.0.join("store");
    let input = fixture();
    let nested = archive(&[("assets/no_extension", &zlib(&input)?)])?;
    let apk = archive(&[("assets/payload.data", &gzip(&nested)?)])?;
    let first = scan(&root, &apk, Options::default())?;
    assert_eq!(first.problem_count, 0, "{:?}", first.issues);
    assert_eq!(
        first.nodes.iter().map(|n| n.kind).collect::<Vec<_>>(),
        [Kind::Zip, Kind::Gzip, Kind::Zip, Kind::Zlib, Kind::Dex]
    );
    for (i, node) in first.nodes.iter().enumerate().skip(1) {
        let origin = store::read_child_origin(&root, node.origin_id.as_ref().unwrap())?;
        assert_eq!(node.parent, Some(i - 1));
        assert_eq!(origin["parent_binary_id"], first.nodes[i - 1].binary_id);
        assert_eq!(origin["binary_id"], node.binary_id);
    }
    let hit = &first.dex[0].sweep;
    assert_eq!(
        std::fs::read(store::open_snapshot(&root, &hit.binary_id)?)?,
        input
    );
    assert_eq!(first.non_root_methods.complete, 1);
    assert_eq!(first.dex_definitions.native, 1);
    let runner = dex_sweep::Runner::open(&root, &hit.binary_id, &hit.sweep_id)?;
    let page = runner.read_page(0, 2)?;
    let method = &page.entries[0];
    let pin = method
        .result
        .as_ref()
        .unwrap()
        .artifact_id
        .as_ref()
        .unwrap();
    let rows = dex_pseudocode_store::page(
        &root,
        &hit.binary_id,
        method.class_index as usize,
        method.method_index,
        pin,
        0,
        8,
    )?;
    assert_eq!(rows.artifact.metadata.status, "complete");
    assert!(!rows.lines.is_empty());
    let second = scan(&root, &apk, Options::default())?;
    assert_eq!(
        second.dex[0].sweep.processed_this_call.unwrap_or_default(),
        0
    );
    assert_eq!(second.dex[0].sweep.sweep_id, hit.sweep_id);
    assert_eq!(second.nodes[4].origin_id, first.nodes[4].origin_id);
    Ok(())
}

#[test]
fn outer_and_nested_class_matches_are_counted_separately() -> Result<()> {
    let scratch = Scratch::new("unpack-visibility");
    let manifest = crate::android_resources::xml::tests::visibility_manifest(false);
    let a = named(b"Lx/ABCD;");
    let b = named(b"Ly/EFGH;");
    let c = named(b"Lx/Only;");
    let inner = archive(&[("classes.dex", &b), ("classes2.dex", &c)])?;
    let apk = archive(&[
        ("assets/base.dat", &a),
        ("assets/feature.jar", &inner),
        ("classes.dex", &a),
        ("assets/copy.zip", &inner),
        ("AndroidManifest.xml", &manifest),
    ])?;
    let report = scan(&scratch.0, &apk, Options::default())?;
    assert_eq!(report.problem_count, 0, "{:?}", report.issues);
    assert_eq!(report.dex.len(), 3);
    assert_eq!(
        report
            .nodes
            .iter()
            .filter(|n| n.duplicate_of.is_some())
            .count(),
        2
    );
    assert_eq!(report.root_methods.complete, 1);
    assert_eq!(report.non_root_methods.complete, 2);
    let visible = report.component_matches.unwrap();
    assert_eq!(
        (
            visible.distinct_classes,
            visible.in_root_dex,
            visible.in_all_dex,
            visible.additional
        ),
        (3, 1, 3, 2)
    );
    Ok(())
}

#[test]
fn zip_set_and_compact_dex_keep_distinct_logical_files() -> Result<()> {
    let scratch = Scratch::new("unpack-split");
    let apk = archive(&[("classes.dex", &container_fixture())])?;
    let input = archive(&[
        ("splits/base.apk", &apk),
        ("feature/dex/part.bin", &compact_fixture()),
    ])?;
    let rep = scan(&scratch.0, &input, Options::default())?;
    assert_eq!(rep.problem_count, 0, "{:?}", rep.issues);
    assert_eq!(rep.dex.len(), 2);
    assert!(
        rep.dex
            .iter()
            .any(|d| d.logical_files == 2 && d.version == "041")
    );
    assert!(
        rep.dex
            .iter()
            .any(|d| rep.nodes[d.node].kind == Kind::CompactDex)
    );
    assert_eq!(rep.non_root_methods.pending, 0);
    assert!(rep.non_root_methods.complete >= 3);
    Ok(())
}

#[test]
fn no_recovery_credit_for_duplicates_invalid_dex_or_opaque_data() -> Result<()> {
    let scratch = Scratch::new("unpack-control");
    let dex = fixture();
    let apk = archive(&[
        ("classes.dex", &dex),
        ("copy", &gzip(&dex)?),
        ("assets/opaque.bin", b"not-an-archive"),
        ("bad.dex", b"dex\n039\0"),
    ])?;
    let rep = scan(&scratch.0, &apk, Options::default())?;
    assert_eq!(rep.dex.len(), 1);
    assert_eq!(rep.root_methods.complete, 1);
    assert_eq!(rep.non_root_methods.total(), 0);
    assert_eq!(rep.ignored_files, 1);
    assert_eq!(rep.problem_count, 1);
    let no = scan(&scratch.0, b"opaque data", Options::default())?;
    assert_eq!(no.status, Status::Unsupported);
    assert!(no.dex.is_empty());
    Ok(())
}

#[test]
fn corrupt_streams_and_crc_never_reuse_valid_sibling_bytes() -> Result<()> {
    let scratch = Scratch::new("unpack-corrupt");
    let dex = fixture();
    let mut files = Vec::new();
    for buf in [gzip(&dex)?, zlib(&dex)?] {
        let mut cut = buf.clone();
        cut.pop();
        files.push(cut);
        let mut bad = buf.clone();
        *bad.last_mut().unwrap() ^= 1;
        files.push(bad);
        let mut tail = buf;
        tail.push(0);
        files.push(tail);
    }
    let mut broken = archive(&[("classes.dex", &dex)])?;
    let start = broken.windows(dex.len()).position(|f| f == dex).unwrap();
    broken[start + 200] ^= 1;
    files.push(broken);
    for body in files {
        let data = archive(&[("classes.dex", &dex), ("assets/broken", &body)])?;
        let rep = scan(&scratch.0, &data, Options::default())?;
        assert_eq!(rep.dex.len(), 1);
        assert_eq!(rep.problem_count, 1, "{rep:?}");
        assert_eq!(rep.non_root_methods.total(), 0);
        assert!(!rep.nodes.iter().any(|n| n.duplicate_of.is_some()));
    }
    Ok(())
}

#[test]
fn encrypted_entries_and_unsafe_names_do_not_publish_code() -> Result<()> {
    let scratch = Scratch::new("unpack-refuse");
    let mut flagged = archive(&[("assets/private", &fixture())])?;
    // The encryption flag alone must prevent reading the payload.
    let central = flagged.windows(4).position(|s| s == b"PK\x01\x02").unwrap();
    flagged[6] |= 1;
    flagged[central + 8] |= 1;
    let denied = scan(&scratch.0, &flagged, Options::default())?;
    assert!(denied.dex.is_empty() && denied.nodes.len() == 1);
    assert_eq!(denied.issues[0].status, Status::Unsupported);
    let escaped = archive(&[
        ("../outside.dex", &fixture()),
        ("classes.dex", &named(b"Lx/ABCD;")),
    ])?;
    let report = scan(&scratch.0, &escaped, Options::default())?;
    assert_eq!(report.problem_count, 1);
    assert_eq!(report.issues[0].zip_index, Some(0));
    assert_eq!(report.root_methods.complete, 1);
    assert_eq!(report.non_root_methods.total(), 0);
    Ok(())
}

#[test]
fn budget_and_depth_exclusions_preserve_independent_siblings() -> Result<()> {
    let scratch = Scratch::new("unpack-budget");
    let good = fixture();
    let zipped = gzip(&named(b"Ly/EFGH;"))?;
    let data = archive(&[("assets/feature", &zipped), ("classes.dex", &good)])?;
    let bytes = (good.len() + zipped.len()) as u64;
    for options in [
        Options {
            max_depth: 1,
            ..Default::default()
        },
        Options {
            max_expanded_bytes: bytes + good.len() as u64 - 1,
            ..Default::default()
        },
    ] {
        let rep = scan(&scratch.0, &data, options)?;
        assert!(rep.charged_bytes <= options.max_expanded_bytes);
        assert_eq!(rep.root_methods.complete, 1);
        assert!(rep.non_root_methods.total() == 0 && rep.problem_count == 1);
        assert_eq!(rep.issues[0].status, Status::Unsupported);
    }
    let exact = scan(
        &scratch.0,
        &data,
        Options {
            max_expanded_bytes: bytes + good.len() as u64,
            ..Default::default()
        },
    )?;
    assert_eq!(exact.non_root_methods.complete, 1, "{:?}", exact.issues);
    assert!(
        Options {
            workers: 0,
            ..Default::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        Options {
            max_depth: MAX_DEPTH + 1,
            ..Default::default()
        }
        .validate()
        .is_err()
    );
    Ok(())
}
