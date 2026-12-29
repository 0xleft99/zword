use super::*;
use crate::{dex_store::tests::fixture, store::snapshot_input};

fn method(units: &[u16]) -> Vec<u8> {
    let mut bytes = fixture(units.len());
    bytes[228..230].copy_from_slice(&1u16.to_le_bytes());
    for (dst, unit) in bytes[244..].as_chunks_mut::<2>().0.iter_mut().zip(units) {
        dst.copy_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn run(bytes: &[u8]) -> Result<(DexPseudocodeMetadata, Vec<DalvikPseudocodeLine>)> {
    let mut metadata = new_metadata(&digest(bytes), (0, 0), Profile::CURRENT);
    let lines = render(bytes, &mut metadata, None, Profile::CURRENT)?;
    Ok((metadata, lines))
}

fn check_bytes(lines: &[DalvikPseudocodeLine], units: &[u16]) {
    let mut cursor = 0;
    for line in lines {
        assert_eq!(line.unit_offset, cursor);
        assert_eq!(line.file_offset, 244 + 2 * cursor);
        assert_eq!(line.opcode_unit, units[cursor]);
        let original = &units[cursor..cursor + line.code_units];
        let hex: String = original
            .iter()
            .flat_map(|u| u.to_le_bytes())
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(line.bytes_hex, hex);
        cursor += line.code_units;
    }
    assert_eq!(cursor, units.len());
}

#[test]
fn very_long_method_reaches_the_end_and_keeps_old_prefix_pins() -> Result<()> {
    let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-stream"))?;
    let root = staging.directory();
    let path = root.join("long.dex");
    let mut code = vec![0; 70004];
    // Enter at zero, jump to the end, then jump back to the return at 3.
    code[..4].copy_from_slice(&[0x2a, 70000u32 as u16, 1, 0x0e]);
    let back = (-69997_i32) as u32;
    code[70000..].copy_from_slice(&[0x2a, back as u16, (back >> 16) as u16, 0x0e]);
    fs::write(&path, method(&code))?;
    let snap = snapshot_input(&path, root, default_max_input_bytes())?;
    let id = &snap.binary_id;
    let old = build_sweep_batch_with_snapshot(
        &DexInputCache::default(),
        root,
        id,
        &[(0, 0)],
        &snap.path,
        Profile::V6,
        None,
    )?
    .pop()
    .context("old method")??;
    assert_eq!(old.metadata.status, "partial");
    assert_eq!(old.metadata.line_count, LEGACY_MAX_LINES);
    let new = build_with_snapshot(root, id, 0, 0, &snap.path)?;
    assert_eq!(
        new.metadata.status, "complete",
        "{:?}",
        new.metadata.diagnostics
    );
    assert_eq!(new.metadata.decoded_code_units, code.len());
    assert_eq!(new.metadata.line_count, code.len() - 4);
    assert_ne!(old.artifact_id, new.artifact_id);
    let v7 = build_sweep_batch_with_snapshot(
        &DexInputCache::default(),
        root,
        id,
        &[(0, 0)],
        &snap.path,
        Profile::V7,
        None,
    )?
    .pop()
    .context("v7 method")??;
    assert_eq!(v7.metadata.status, "complete");
    assert_eq!(v7.metadata.line_count, new.metadata.line_count);
    assert_ne!(v7.artifact_id, new.artifact_id);
    let reopened = page(
        root,
        id,
        0,
        0,
        &v7.artifact_id,
        v7.metadata.line_count - 1,
        1,
    )?;
    assert_eq!(reopened.lines[0].text, "return;");
    assert_eq!(reopened.next_offset, None);
    let first = page(root, id, 0, 0, &new.artifact_id, 0, 3)?;
    assert_eq!(first.lines[0].text, "goto L70000;");
    assert!(first.lines[1].reachable);
    assert!(!first.lines[2].reachable);
    // An index-group boundary, the old prefix, and the previous trial cap.
    for offset in [8191, 16383, 65535] {
        let chunk = page(root, id, 0, 0, &new.artifact_id, offset, 4)?;
        assert_eq!(chunk.lines.len(), 4);
        assert_eq!(chunk.next_offset, Some(offset + 4));
        for (k, line) in chunk.lines.iter().enumerate() {
            assert_eq!(line.unit_offset, offset + k + 2);
            assert!(!line.reachable);
        }
    }
    let last = page(
        root,
        id,
        0,
        0,
        &new.artifact_id,
        new.metadata.line_count - 2,
        64,
    )?;
    assert_eq!(last.lines[0].text, "goto L3;");
    assert!(last.lines[0].reachable);
    assert!(!last.lines[1].reachable);
    assert_eq!(last.lines[1].text, "return;");
    assert_eq!(last.next_offset, None);
    assert_eq!(
        page(root, id, 0, 0, &old.artifact_id, LEGACY_MAX_LINES - 1, 64)?
            .lines
            .len(),
        1
    );

    // Force a second publication via a batch writer in a different store.
    let separate = Materialization::new(&crate::store::trust::tests::scratch("dex-stream-batch"))?;
    let store = separate.directory();
    let snap2 = snapshot_input(&path, store, default_max_input_bytes())?;
    let packed = build_sweep_batch_with_snapshot(
        &DexInputCache::default(),
        store,
        id,
        &[(0, 0)],
        &snap2.path,
        Profile::CURRENT,
        None,
    )?
    .pop()
    .context("packed method")??;
    assert_eq!(packed.artifact_id, new.artifact_id);
    assert_eq!(
        page(
            store,
            id,
            0,
            0,
            &packed.artifact_id,
            packed.metadata.line_count - 1,
            1
        )?
        .lines[0]
            .unit_offset,
        70003
    );
    // An altered interior index must reject the affected page (and a
    // straddling request), without making a distant verified leaf unreadable.
    let directory = object_directory(root, id, false)?;
    let (_, manifest, start) = open_artifact(
        root,
        &directory,
        id,
        0,
        0,
        &new.artifact_id,
        Profile::CURRENT,
    )?;
    assert!(manifest.groups.len() > 2);
    let mut file = OpenOptions::new().write(true).open(artifact_path(
        &directory,
        0,
        0,
        &new.artifact_id,
        Profile::CURRENT,
    ))?;
    let block = &manifest.groups[1];
    file.seek(SeekFrom::Start(start + block.offset))?;
    file.write_all(b"!")?;
    for offset in [block.first_row - 1, block.first_row] {
        assert!(page(root, id, 0, 0, &new.artifact_id, offset, 3).is_err());
    }
    assert_eq!(
        page(root, id, 0, 0, &new.artifact_id, 0, 1)?.lines[0].text,
        "goto L70000;"
    );
    assert_eq!(
        page(
            root,
            id,
            0,
            0,
            &new.artifact_id,
            new.metadata.line_count - 1,
            1
        )?
        .lines[0]
            .text,
        "return;"
    );
    Ok(())
}

#[test]
fn later_branch_into_prior_move_result_is_not_hidden_by_a_page_boundary() -> Result<()> {
    let mut code = vec![0; 16383];
    code.extend([0x0071, 0, 0, 0x000a, 0x000f]);
    let mut bytes = method(&code);
    bytes[207] = b'I';
    let (ok, lines) = run(&bytes)?;
    assert_eq!(ok.status, "complete", "{:?}", ok.diagnostics);
    assert!(lines[16383].text.contains("invoke"));
    assert!(lines[16384].text.contains("result"));
    check_bytes(&lines, &code);
    let target = 16386;
    code.resize(70000, 0);
    let delta = (target - code.len() as i32) as u32;
    code.extend([0x2a, delta as u16, (delta >> 16) as u16]);
    let mut bytes = method(&code);
    bytes[207] = b'I';
    let (bad, lines) = run(&bytes)?;
    assert_eq!(bad.status, "failed");
    assert!(
        bad.diagnostics
            .iter()
            .any(|d| d.contains("move-result is the target"))
    );
    assert!(lines[16384].text.starts_with("invalid"));
    Ok(())
}

#[test]
fn forward_and_backward_targets_inside_instructions_still_fail() -> Result<()> {
    for bad in [1usize, 20001] {
        let mut code = vec![0; 20003];
        code[..3].copy_from_slice(&[0x2a, bad as u16, 0]);
        code[20000..].copy_from_slice(&[0x0013, 123, 0x0e]);
        let (metadata, lines) = run(&method(&code))?;
        assert_eq!(metadata.status, "failed");
        assert!(
            metadata
                .diagnostics
                .iter()
                .any(|d| d.contains("inside an instruction"))
        );
        assert!(!lines.last().unwrap().reachable);
    }
    Ok(())
}

#[test]
fn exception_after_a_long_protected_range_keeps_handler_reachability_distinct() -> Result<()> {
    let mut code = vec![0; 20000];
    code[19997..].copy_from_slice(&[0x0e, 0x0d, 0x0e]);
    let mut bytes = method(&code);
    let old = 244 + code.len() * 2;
    let mut map = bytes.split_off(old);
    bytes[234..236].copy_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&19998u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    let entry = 19998usize;
    bytes.extend_from_slice(&[
        1,
        0,
        entry as u8 | 0x80,
        (entry >> 7) as u8 | 0x80,
        (entry >> 14) as u8,
    ]);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    let map_at = bytes.len() as u32;
    let tail = map.len() - 4;
    map[tail..].copy_from_slice(&map_at.to_le_bytes());
    bytes.extend_from_slice(&map);
    let size = bytes.len() as u32;
    for (at, value) in [(32, size), (52, map_at), (104, size - 196)] {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    let (metadata, lines) = run(&bytes)?;
    assert_eq!(metadata.status, "complete", "{:?}", metadata.diagnostics);
    assert_eq!(
        lines[0]
            .exception_region
            .as_ref()
            .unwrap()
            .end_unit_exclusive,
        entry
    );
    assert!(lines[entry - 1].reachable);
    assert!(!lines[entry].reachable);
    assert!(lines[entry].handler_reachable && lines[entry + 1].handler_reachable);
    assert!(lines[entry].text.contains("caught_exception"));
    Ok(())
}

fn table(sparse: bool) -> Vec<u16> {
    let count = 211;
    let mut code = vec![
        0x0012,
        if sparse { 0x002c } else { 0x002b },
        5,
        0,
        0x000e,
        0x000e,
        if sparse { 0x0200 } else { 0x0100 },
        count,
    ];
    if sparse {
        for i in 0..count {
            code.extend([i * 2, 0]);
        }
    } else {
        code.extend([17, 0]);
    }
    for i in 0..count {
        code.extend([if i + 1 == count { 4 } else { 3 }, 0]);
    }
    code
}
#[test]
fn complete_switch_tables_validate_cases_past_the_old_preview() -> Result<()> {
    for sparse in [false, true] {
        let mut code = table(sparse);
        let (metadata, lines) = run(&method(&code))?;
        assert_eq!(metadata.status, "complete", "{:?}", metadata.diagnostics);
        check_bytes(&lines, &code);
        assert!(lines[1].text.contains("base=L1, default=L4"));
        assert!(lines[3].reachable);
        let key = if sparse { 420 } else { 227 };
        assert!(
            lines
                .last()
                .unwrap()
                .text
                .contains(&format!("case {key}: goto base+4;"))
        );
        let end = code.len();
        code[end - 2] = 1; // Middle of the switch instruction.
        let (bad, _) = run(&method(&code))?;
        assert_eq!(bad.status, "failed");
        if sparse {
            code[end - 2] = 4;
            code[8 + 210 * 2] = 5;
            let (bad, _) = run(&method(&code))?;
            assert_eq!(bad.status, "failed");
            assert!(
                bad.diagnostics
                    .iter()
                    .any(|d| d.contains("strictly increasing"))
            );
        }
    }
    Ok(())
}

fn uleb(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let b = (n & 127) as u8;
        n >>= 7;
        out.push(if n == 0 { b } else { b | 128 });
        if n == 0 {
            break;
        }
    }
}

// Arrange a wide handler after a long list of short catch-alls. Many
// disjoint try items refer to the same final multi-page handler.
fn catch_fixture(short: usize, shared: usize, bad_tail: bool) -> Vec<u8> {
    let count = short + shared;
    let entry = count + 1;
    let mut code = vec![0; entry];
    code[count] = 0x0e;
    for _ in 0..19 {
        code.extend_from_slice(&[0x0d, 0x0e]);
    }
    let mut bytes = method(&code);
    let mut map = bytes.split_off((244 + code.len() * 2).next_multiple_of(4));
    bytes[234..236].copy_from_slice(&(count as u16).to_le_bytes());
    let mut list = Vec::new();
    uleb(short + 1, &mut list);
    let mut last = 0;
    for i in 0..count {
        if i <= short {
            last = list.len();
        }
        bytes.extend_from_slice(&(i as u32).to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&(last as u16).to_le_bytes());
        if i < short {
            list.push(0);
            uleb(entry, &mut list);
        } else if i == short {
            list.push(0x6e); // -18 typed entries, then a catch-all
            for n in 0..18 {
                list.push(0);
                uleb(entry + n * 2, &mut list);
            }
            uleb(if bad_tail { code.len() } else { entry + 36 }, &mut list);
        }
    }
    bytes.extend_from_slice(&list);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    let map_at = bytes.len() as u32;
    let tail = map.len() - 4;
    map[tail..].copy_from_slice(&map_at.to_le_bytes());
    bytes.extend_from_slice(&map);
    let size = bytes.len() as u32;
    for (at, value) in [(32, size), (52, map_at), (104, size - 196)] {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

#[test]
fn indexed_exceptions_share_long_handler_pages_and_keep_code_ordinals() -> Result<()> {
    for (short, shared) in [(0usize, 2usize), (530, 650)] {
        let staging =
            Materialization::new(&crate::store::trust::tests::scratch("dex-handler-pages"))?;
        let root = staging.directory();
        let path = root.join("handlers.dex");
        let bytes = catch_fixture(short, shared, false);
        fs::write(&path, &bytes)?;
        let snapshot = snapshot_input(&path, root, default_max_input_bytes())?;
        let id = &snapshot.binary_id;
        let batch = |profile| -> Result<_> {
            build_sweep_batch_with_snapshot(
                &DexInputCache::default(),
                root,
                id,
                &[(0, 0)],
                &snapshot.path,
                profile,
                None,
            )?
            .pop()
            .context("handler result")?
        };
        let old = batch(Profile::V7)?;
        assert_ne!(old.metadata.status, "complete");
        let saved = batch(Profile::CURRENT)?;
        let pin = &saved.artifact_id;
        let count = short + shared;
        let entry = count + 1;
        assert_eq!(
            saved.metadata.status, "complete",
            "{:?}",
            saved.metadata.diagnostics
        );
        assert_eq!(saved.metadata.line_count, entry + 38);
        assert_eq!(saved.metadata.handler_page_count, 3);
        assert_eq!(
            build_with_snapshot(root, id, 0, 0, &snapshot.path)?.artifact_id,
            *pin
        );
        let code = page(root, id, 0, 0, pin, 0, 1)?;
        assert_eq!(code.lines[0].unit_offset, 0);
        assert_eq!(code.next_offset, Some(1));
        if short > 0 {
            let before = page(root, id, 0, 0, pin, short - 1, 1)?;
            let region = before.lines[0].exception_region.as_ref().unwrap();
            assert!(region.target_pages.is_none());
            assert_eq!(region.targets.len(), 1);
        }
        for row in [short, count - 1] {
            let code = page(root, id, 0, 0, pin, row, 1)?;
            let region = code.lines[0].exception_region.as_ref().unwrap();
            assert_eq!(
                (region.start_unit, region.end_unit_exclusive),
                (row, row + 1)
            );
            assert!(region.targets.is_empty());
            let range = region.target_pages.as_ref().unwrap();
            assert_eq!(
                (range.first_page, range.page_count, range.target_count),
                (0, 3, 19)
            );
            assert_eq!(region.handler_bytes_hex, "6e");
        }
        let code = page(root, id, 0, 0, pin, entry, 64)?;
        assert_eq!(code.lines.len(), 38);
        assert!(
            code.lines
                .iter()
                .all(|line| line.handler_reachable && !line.reachable)
        );
        assert!(code.next_offset.is_none());
        let mut file_offset = None;
        let mut n = 0;
        for ordinal in 0..3 {
            let mut part = handler_pages(root, id, 0, 0, pin, ordinal, 1)?;
            assert!(part.handler_pages);
            assert_eq!(part.next_offset, (ordinal < 2).then_some(ordinal + 1));
            let mut value = part.lines.pop().unwrap();
            assert_eq!(value.first_target, n);
            assert_eq!(value.target_count, 19);
            assert_eq!(
                value.file_offset,
                file_offset.unwrap_or(value.handler_file_offset + 1)
            );
            let len = value.bytes_hex.len() / 2;
            file_offset = Some(value.file_offset + len);
            assert_eq!(
                value.bytes_hex,
                bytes[value.file_offset..value.file_offset + len]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            for target in &value.targets {
                let expected = entry + 2 * n;
                match target {
                    DalvikExceptionTarget::Typed {
                        target_unit,
                        descriptor_preview,
                        ..
                    } => {
                        assert!(n < 18);
                        assert_eq!(descriptor_preview, "LWidget;");
                        assert_eq!(*target_unit, expected);
                    }
                    DalvikExceptionTarget::CatchAll { target_unit } => {
                        assert_eq!(n, 18);
                        assert_eq!(*target_unit, expected);
                    }
                }
                n += 1;
            }
            value.bytes_hex.pop();
            assert!(
                value
                    .verify(Profile::CURRENT, &saved.metadata, ordinal)
                    .is_err()
            );
        }
        assert_eq!(n, 19);
        assert!(
            handler_pages(root, id, 0, 0, pin, usize::MAX, 1)?
                .lines
                .is_empty()
        );
        assert!(
            handler_pages(root, id, 0, 0, &old.artifact_id, 0, 1)?
                .lines
                .is_empty()
        );
        assert!(page(root, id, 0, 0, pin, usize::MAX, 4)?.lines.is_empty());
    }
    Ok(())
}

#[test]
fn a_bad_final_catch_target_cannot_publish_a_valid_prefix() -> Result<()> {
    let (meta, lines) = run(&catch_fixture(0, 2, true))?;
    assert_eq!(meta.status, "failed", "{:?}", meta.diagnostics);
    assert!(lines[0].exception_region.is_none());
    assert!(
        meta.diagnostics
            .iter()
            .any(|d| d.contains("outside the method"))
    );
    Ok(())
}

fn repeated_switches(sparse: bool) -> Vec<u16> {
    const USES: usize = 512;
    const SIZE: u16 = 211;
    let table = 2 + 5 * USES;
    let mut code = vec![0x0012];
    for _ in 0..USES {
        let delta = (table - code.len()) as u16;
        code.extend([if sparse { 0x2c } else { 0x2b }, delta, 0, 0x0228, 0xe]);
    }
    code.push(0xe);
    assert_eq!(code.len(), table);
    code.extend([if sparse { 0x200 } else { 0x100 }, SIZE]);
    if sparse {
        for k in 0..SIZE {
            code.extend([k * 2, 0]);
        }
    } else {
        code.extend([17, 0]);
    }
    for _ in 0..SIZE - 2 {
        code.extend([3, 0]);
    }
    // Include both a backward target and a final distinct forward target.
    code.extend([0xffff, 0xffff, 4, 0]);
    code
}

#[test]
fn shared_tables_keep_all_keys_and_rebase_every_branch() -> Result<()> {
    for sparse in [false, true] {
        let mut code = repeated_switches(sparse);
        let bytes = method(&code);
        let (ok, lines) = run(&bytes)?;
        assert_eq!(ok.status, "complete", "{:?}", ok.diagnostics);
        check_bytes(&lines, &code);
        for i in 0..512 {
            let base = 1 + 5 * i;
            let first = &lines[1 + 3 * i];
            assert!(first.reachable);
            assert!(
                first
                    .text
                    .contains(&format!("base=L{base}, default=L{}", base + 3))
            );
            let ret = &lines[3 + 3 * i];
            assert!(ret.reachable);
            assert_eq!(ret.unit_offset, base + 4);
        }
        let tail = &lines.last().unwrap().text;
        assert!(tail.contains("goto base-1;"));
        assert!(tail.contains(if sparse {
            "case 420: goto base+4;"
        } else {
            "case 227: goto base+4;"
        }));
        // The last base alone would point into the middle of a goto/16.
        // Sharing an absolute target or checking only the first base is unsound.
        let last = 1 + 511 * 5;
        code[last + 3..last + 5].copy_from_slice(&[0x29, 2]);
        let (bad, _) = run(&method(&code))?;
        assert_eq!(bad.status, "failed");
        assert!(
            bad.diagnostics
                .iter()
                .any(|d| d.contains("inside an instruction"))
        );
        if sparse {
            let mut code = repeated_switches(true);
            let last_key = 2 + 5 * 512 + 2 + 2 * 210;
            code[last_key] = 2;
            let (bad, _) = run(&method(&code))?;
            assert_eq!(bad.status, "failed");
            assert!(
                bad.diagnostics
                    .iter()
                    .any(|d| d.contains("strictly increasing"))
            );
        }
    }
    Ok(())
}

#[test]
fn prior_shared_table_prefix_and_new_complete_method_reopen_independently() -> Result<()> {
    let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-shared-tables"))?;
    let root = staging.directory();
    let path = root.join("table.dex");
    fs::write(&path, method(&repeated_switches(true)))?;
    let snap = snapshot_input(&path, root, default_max_input_bytes())?;
    let id = &snap.binary_id;
    let prior = build_sweep_batch_with_snapshot(
        &DexInputCache::default(),
        root,
        id,
        &[(0, 0)],
        &snap.path,
        Profile::V8,
        None,
    )?
    .pop()
    .context("v8")??;
    assert_eq!(prior.metadata.status, "partial");
    assert!(
        prior
            .metadata
            .diagnostics
            .iter()
            .any(|d| d.contains("shared switch tables"))
    );
    let current = build_with_snapshot(root, id, 0, 0, &snap.path)?;
    assert_eq!(current.metadata.status, "complete");
    assert_ne!(prior.artifact_id, current.artifact_id);
    fs::remove_file(&snap.path)?;
    for artifact in [prior, current] {
        let saved = page(root, id, 0, 0, &artifact.artifact_id, 1 + 3 * 511, 1)?;
        assert_eq!(
            saved.artifact.metadata.schema_version,
            artifact.metadata.schema_version
        );
        assert_eq!(saved.artifact.metadata.status, artifact.metadata.status);
        assert_eq!(
            saved.lines[0].text.contains("base=L2556"),
            artifact.metadata.status == "complete"
        );
    }
    Ok(())
}

#[test]
fn violating_the_streaming_row_contract_cannot_publish_a_prefix() -> Result<()> {
    let bytes = method(&[0x12, 0x0e]);
    let (meta, mut lines) = run(&bytes)?;
    assert_eq!(meta.status, "complete");
    lines[1].text = "x".repeat(Profile::CURRENT.max_row_bytes());
    let mut output = Vec::new();
    let error = encode(
        &mut output,
        meta,
        Profile::CURRENT,
        &mut EncodeScratch::default(),
        |_, emit| {
            for line in &lines {
                emit(Record::Line(line))?;
            }
            Ok(())
        },
    )
    .unwrap_err();
    assert!(error.to_string().contains("oversized Dalvik record"));
    assert!(output.is_empty());
    Ok(())
}
