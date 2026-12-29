use super::*;
use crate::strings::fixtures::Scratch;
use std::{io::Write, path::PathBuf};

fn create(
    scratch: &Scratch,
    entries: &[(&str, &[u8])],
) -> Result<(PathBuf, super::super::Snapshot)> {
    let root = scratch.0.join("store");
    let apk = scratch.0.join("input.apk");
    let mut writer = zip::ZipWriter::new(File::create(&apk)?);
    for &(name, data) in entries {
        writer.start_file(name, zip::write::SimpleFileOptions::default())?;
        writer.write_all(data)?;
    }
    writer.finish()?;
    let snapshot = super::super::snapshot_input(&apk, &root, 1024 * 1024)?;
    Ok((root, snapshot))
}

#[test]
fn unrelated_members_and_a_damaged_middle_dex_do_not_break_origins_or_resume() -> Result<()> {
    let scratch = Scratch::new("apk-partial-resume");
    let dex = crate::dex::tests::fixture();
    let (root, parent) = create(
        &scratch,
        &[
            ("assets/unused.bin", b"hello"),
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", &dex),
            ("classes2.dex", b"dex\n039\0"),
            ("classes3.dex", &dex),
            ("lib/x86/libprobe.so", b"not ELF"),
            ("res/layout/main.xml", b"xml"),
        ],
    )?;
    let q = Request {
        limit: 2,
        max_methods: 1,
        ..Request::default()
    };
    let first = q.analyze(&root, &parent.binary_id)?;
    assert_eq!(first.inventory.archive_entries, 7);
    assert_eq!(first.inventory.selected, 5);
    assert_eq!(first.inventory.dex, 3);
    assert_eq!(first.inventory.native_libraries, 1);
    assert_eq!(first.inventory.resource_xml, 1);
    assert_eq!(first.status, Status::Partial);
    assert_eq!(first.next_offset, Some(2));
    assert_eq!(first.members[0].index, 1);
    assert_eq!(first.members[0].status, Status::Unsupported);
    let first_dex = &first.members[1];
    assert_eq!(first_dex.detail["sweep"]["pending"], 1);
    assert_eq!(first_dex.detail["native_declarations"], 1);
    assert_eq!(first.jni.total, 1);
    assert_eq!(first.jni.rows[0]["status"], "unsupported");
    let second = Request { offset: 2, ..q }.analyze(&root, &parent.binary_id)?;
    assert_eq!(second.members[0].status, Status::Failed);
    let copy = &second.members[1];
    assert_eq!(copy.index, 4);
    assert_eq!(copy.binary_id, first_dex.binary_id);
    assert_ne!(copy.origin_id, first_dex.origin_id);
    let origin = super::super::read_child_origin(&root, copy.origin_id.as_deref().unwrap())?;
    assert_eq!(origin["index"], 4);
    assert_eq!(origin["parent_binary_id"], parent.binary_id);
    assert_eq!(
        copy.detail["sweep"]["sweep_id"],
        first_dex.detail["sweep"]["sweep_id"]
    );
    assert_eq!(copy.detail["sweep"]["pending"], 0);
    let last = Request { offset: 4, ..q }.analyze(&root, &parent.binary_id)?;
    assert_eq!(last.next_offset, None);
    assert_eq!(last.members[0].status, Status::Failed);
    assert_eq!(last.members[0].index, 5);
    assert!(
        Request { offset: 6, ..q }
            .analyze(&root, &parent.binary_id)
            .is_err()
    );
    Ok(())
}

#[test]
fn directory_without_android_members_and_invalid_limits_are_explicit() -> Result<()> {
    let scratch = Scratch::new("apk-empty");
    let (root, parent) = create(&scratch, &[("doc.txt", b"hello")])?;
    let q = Request::default();
    let page = q.analyze(&root, &parent.binary_id)?;
    assert_eq!(page.status, Status::Unsupported);
    assert_eq!(page.inventory.selected, 0);
    assert_eq!(page.next_offset, None);
    assert!(Request { limit: 0, ..q }.validate().is_err());
    assert!(
        Request {
            limit: MAX_MEMBERS + 1,
            ..q
        }
        .validate()
        .is_err()
    );
    assert!(
        Request {
            jni_limit: MAX_JNI_DECLARATIONS + 1,
            ..q
        }
        .validate()
        .is_err()
    );
    assert!(
        Request {
            max_methods: usize::MAX,
            ..q
        }
        .validate()
        .is_err()
    );
    assert!(
        Request {
            max_functions: usize::MAX,
            ..q
        }
        .validate()
        .is_err()
    );
    Ok(())
}

#[test]
fn full_traversal_counts_physical_origins_and_unique_code_separately() -> Result<()> {
    let scratch = Scratch::new("apk-all-unique");
    let dex = crate::dex::tests::fixture();
    let (root, parent) = create(
        &scratch,
        &[
            ("unrelated", b"asset"),
            ("classes.dex", &dex),
            ("classes2.dex", b"dex\n039\0"),
            ("assets/extra.dex", &dex),
            ("lib/arm64-v8a/stub.so", b"broken"),
        ],
    )?;
    let options = FullOptions {
        workers: 2,
        ..Default::default()
    };
    let run = || -> Result<_> {
        let mut stream = Vec::new();
        let summary = options.analyze(&root, &parent.binary_id, |event| {
            stream.push(serde_json::to_value(event)?);
            Ok(())
        })?;
        assert_eq!(summary.status, Status::Partial);
        assert_eq!(summary.members.total(), 4);
        assert_eq!(summary.members.failed, 2);
        assert_eq!(summary.unique_sweeps, 1);
        assert_eq!(summary.repeated_sweeps, 1);
        assert_eq!(summary.dex_methods.total(), 2);
        assert_eq!(summary.dex_methods.pending, 0);
        assert_eq!(summary.jni_declarations.unsupported, 2);
        assert_eq!(stream.first().unwrap()["record"], "inventory");
        assert_eq!(
            stream.last().unwrap()["summary"],
            serde_json::to_value(&summary)?
        );
        let jni: Vec<_> = stream.iter().filter(|r| r["record"] == "jni").collect();
        assert_eq!(jni.len(), 2);
        assert_eq!(jni[0]["dex_member_index"], 1);
        assert_eq!(jni[1]["dex_member_index"], 3);
        let members: Vec<_> = stream
            .iter()
            .filter(|r| r["record"] == "member")
            .map(|r| &r["member"])
            .collect();
        assert_ne!(members[0]["origin_id"], members[2]["origin_id"]);
        assert_eq!(members[0]["binary_id"], members[2]["binary_id"]);
        Ok((
            serde_json::to_value(summary)?,
            members[0]["detail"]["sweep"]["sweep_id"].clone(),
        ))
    };
    assert_eq!(run()?, run()?);
    Ok(())
}

#[test]
fn a_full_consumer_can_stop_and_resume_without_losing_completed_work() -> Result<()> {
    let scratch = Scratch::new("apk-all-stop");
    let dex = crate::dex::tests::fixture();
    let (root, parent) = create(&scratch, &[("classes.dex", &dex), ("second.dex", &dex)])?;
    let mut seen = 0;
    let stopped = FullOptions::default().analyze(&root, &parent.binary_id, |record| {
        seen += 1;
        if matches!(record, FullRecord::Jni { .. }) {
            bail!("output closed");
        }
        Ok(())
    });
    assert_eq!(stopped.unwrap_err().to_string(), "output closed");
    assert_eq!(seen, 3);
    let mut resumed = false;
    let full = FullOptions::default().analyze(&root, &parent.binary_id, |record| {
        if let FullRecord::Member { member } = record {
            resumed = true;
            assert_eq!(member.detail["sweep"]["pending"], 0);
            assert!(member.detail["sweep"]["processed_this_call"].is_null());
        }
        Ok(())
    })?;
    assert!(resumed);
    assert_eq!(full.members.total(), 2);
    assert_eq!(full.jni_declarations.total(), 2);
    Ok(())
}

#[test]
fn expansion_exclusions_are_visible_and_do_not_block_smaller_siblings() -> Result<()> {
    let scratch = Scratch::new("apk-all-limits");
    let dex = crate::dex::tests::fixture();
    let size = dex.len() as u64;
    let (root, parent) = create(
        &scratch,
        &[
            ("assets/big.dex", &vec![0_u8; dex.len() + 10]),
            ("classes.dex", &dex),
        ],
    )?;
    let q = FullOptions {
        max_expanded_bytes: size,
        ..Default::default()
    };
    let full = q.analyze(&root, &parent.binary_id, |record| {
        if let FullRecord::Member { member } = record
            && member.index == 0
        {
            assert_eq!(member.status, Status::Unsupported);
            assert!(member.binary_id.is_none());
            assert!(
                member
                    .message
                    .as_ref()
                    .unwrap()
                    .contains("expansion budget")
            );
        }
        Ok(())
    })?;
    assert_eq!(full.admitted_bytes, size);
    assert_eq!(full.budget_exclusions, 1);
    assert_eq!(full.dex_methods.total(), 2);
    assert_eq!(q.candidate_deadline, sweep::DEFAULT_CANDIDATE_DEADLINE);
    for deadline in [
        std::time::Duration::ZERO,
        std::time::Duration::MAX,
        std::time::Duration::from_nanos(1),
    ] {
        assert!(
            FullOptions {
                candidate_deadline: deadline,
                ..q
            }
            .validate()
            .is_err()
        );
    }
    assert!(FullOptions { workers: 0, ..q }.validate().is_err());
    assert!(FullOptions { workers: 17, ..q }.validate().is_err());
    assert!(
        FullOptions {
            max_expanded_bytes: 0,
            ..q
        }
        .validate()
        .is_err()
    );
    Ok(())
}

fn arm64_library() -> Vec<u8> {
    let mut so = vec![0u8; 0x1008];
    so[..6].copy_from_slice(b"\x7fELF\x02\x01");
    for (at, value) in [(16, 3u16), (18, 183), (52, 64), (54, 56), (56, 1)] {
        so[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (at, value) in [
        (20, 1u32),
        (64, 1),
        (68, 5),
        (0x1000, 0xd53b_d040),
        (0x1004, 0xd65f_03c0),
    ] {
        so[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (at, value) in [
        (24, 0x1000u64),
        (32, 64),
        (72, 0x1000),
        (80, 0x1000),
        (88, 0x1000),
        (96, 8),
        (104, 8),
        (112, 0x1000),
    ] {
        so[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    so
}

#[test]
fn different_libraries_can_share_a_profile_without_sharing_results() -> Result<()> {
    let scratch = Scratch::new("apk-profile-scope");
    let a = arm64_library();
    let mut b = a.clone();
    b[0x1000..0x1004].copy_from_slice(&0xd503_201fu32.to_le_bytes());
    let (root, parent) = create(
        &scratch,
        &[
            ("lib/arm64-v8a/one.so", &a),
            ("lib/arm64-v8a/two.so", &b),
            ("assets/another-copy.so", &a),
        ],
    )?;
    for _ in 0..2 {
        let mut plans = Vec::new();
        let report = FullOptions::default().analyze(&root, &parent.binary_id, |event| {
            if let FullRecord::Member { member } = event {
                plans.push(member.detail["sweep"].clone());
            }
            Ok(())
        })?;
        assert_eq!(plans[0]["sweep_id"], plans[1]["sweep_id"]);
        assert_ne!(plans[0]["binary_id"], plans[1]["binary_id"]);
        assert_eq!(plans[0]["binary_id"], plans[2]["binary_id"]);
        assert_eq!((report.unique_sweeps, report.repeated_sweeps), (2, 1));
        assert_eq!(report.native_candidates.total(), 2);
        assert_eq!(report.native_candidates.pending, 0);
        assert!(report.component_visibility.is_none());
    }
    Ok(())
}

#[test]
fn component_visibility_uses_root_definitions_and_resolves_activity_aliases() -> Result<()> {
    let dex = |name: &[u8]| {
        let mut bytes = crate::dex::tests::fixture();
        bytes[197..205].copy_from_slice(name);
        bytes
    };
    let first = dex(b"Lx/ABCD;");
    let mut second = dex(b"Ly/EFGH;");
    second[226] = 8; // abstract, not native
    let asset = dex(b"Lx/Only;");
    for unresolved in [false, true] {
        let scratch = Scratch::new("apk-class-visibility");
        let manifest = android_resources::xml::tests::visibility_manifest(unresolved);
        let (root, parent) = create(
            &scratch,
            &[
                ("classes.dex", &first),
                ("assets/extra.dex", &asset),
                ("classes2.dex", &second),
                ("assets/copy.dex", &first),
                ("AndroidManifest.xml", &manifest),
            ],
        )?;
        let mut order = Vec::new();
        let full = FullOptions::default().analyze(&root, &parent.binary_id, |event| {
            if let FullRecord::Member { member } = event {
                order.push(member.index);
            }
            Ok(())
        })?;
        assert_eq!(order, [0, 1, 2, 3, 4]);
        assert_eq!(full.dex_definitions.with_code, 3);
        assert_eq!(full.dex_definitions.abstract_methods, 1);
        assert_eq!(full.dex_definitions.native, 2);
        assert_eq!(full.dex_definitions.total(), full.dex_methods.total());
        let v = full.component_visibility.unwrap();
        assert_eq!(v.application_class_found, Some(true));
        assert_eq!(v.comparison_complete, !unresolved);
        assert_eq!(v.declarations, 4 + usize::from(unresolved));
        assert_eq!(v.unresolved_declarations, usize::from(unresolved));
        assert_eq!(v.distinct_classes, 3);
        assert_eq!(v.matched_classes, 2);
        assert_eq!(v.classes_not_seen, 1);
        assert_eq!(v.root_dex_scanned, 2);
    }
    Ok(())
}

#[test]
fn component_comparison_reports_budget_exclusions_and_invalid_inputs() -> Result<()> {
    let scratch = Scratch::new("apk-visibility-excluded");
    let manifest = android_resources::xml::tests::visibility_manifest(false);
    let dex = crate::dex::tests::fixture();
    let (root, parent) = create(
        &scratch,
        &[
            ("AndroidManifest.xml", &manifest),
            ("classes.dex", &dex),
            ("classes2.dex", b"bad DEX"),
        ],
    )?;
    for (max_expanded_bytes, scanned) in [(manifest.len() as u64, 0), (DEFAULT_EXPANDED_BYTES, 1)] {
        let full = FullOptions {
            max_expanded_bytes,
            ..Default::default()
        }
        .analyze(&root, &parent.binary_id, |_| Ok(()))?;
        let visibility = full.component_visibility.unwrap();
        assert!(!visibility.comparison_complete);
        assert_eq!(visibility.application_class_found, None);
        assert_eq!(visibility.root_dex_scanned, scanned);
    }
    Ok(())
}

#[test]
fn library_header_matches_the_image_reader_without_changing_member_bytes() -> Result<()> {
    let so = arm64_library();
    let scratch = Scratch::new("apk-header-evidence");
    let mut malformed = so.clone();
    malformed[96..104].copy_from_slice(&0x1000u64.to_le_bytes());
    let (root, parent) = create(
        &scratch,
        &[
            ("lib/arm64-v8a/libsample.so", &so),
            ("lib/x86/libwrong.so", &so),
            ("lib/arm64-v8a/libbad.so", &malformed),
        ],
    )?;
    let output = Request {
        max_functions: 1,
        jni_limit: 0,
        ..Request::default()
    }
    .analyze(&root, &parent.binary_id)?;
    let ok = &output.members[0];
    assert_eq!(ok.status, Status::Partial, "{:?}", ok.message);
    assert_eq!(ok.detail["elf_ident_version"], 0);
    assert_eq!(ok.detail["sweep"]["candidate_count"], 1);
    // MRS X0, TPIDR_EL0 needs the Linux AArch64 profile even if EI_VERSION is zero.
    assert_eq!(ok.detail["sweep"]["complete"], 1, "{:?}", ok.detail);
    let original = super::super::open_snapshot(&root, ok.binary_id.as_deref().unwrap())?;
    assert_eq!(fs::read(original)?, so);
    assert_eq!(output.members[1].status, Status::Unsupported);
    assert_eq!(output.members[1].detail["abi_matches"], false);
    assert_eq!(output.members[2].status, Status::Failed);
    for at in [6, 20, 52, 54, 56] {
        let mut bad = so.clone();
        bad[at] = 2;
        if at == 56 {
            bad[at] = 0;
        }
        assert!(native_identity(&bad).is_err(), "bad header offset {at}");
    }
    assert!(native_identity(&so[..63]).is_err());
    Ok(())
}
