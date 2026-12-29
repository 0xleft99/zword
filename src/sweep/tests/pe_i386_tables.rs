//! Discovery of PE32 indirect targets is versioned independently of
//! an image's own direct calls and exports.
use super::*;
use crate::discovery::{CandidateConfidence, CandidateEvidence};
use crate::sweep::pe32_fixture as pe;

fn image(bytes: Vec<u8>) -> Image {
    Image::open_snapshot_bytes("tables.exe".as_ref(), bytes.into()).unwrap()
}

#[test]
fn pe_i386_handler_rows_are_checked_as_a_whole_before_limiting() {
    let mut valid = pe::Pe32::new();
    valid.safe_seh(&[0x1010, 0x1068, 0x1078]);
    let bytes = valid.finish(true);
    let handlers = image(bytes.clone());
    let (entries, cut) = handlers.pe32_safe_seh(1).unwrap();
    assert!(cut);
    assert_eq!(
        entries,
        [(
            u64::from(pe::function(2)),
            pe::Pe32::file_offset(0x2600) as u64
        )]
    );
    assert_eq!(handlers.pe32_safe_seh(3).unwrap().0.len(), 3);
    for (at, bad) in [
        (0x2540, 0x2600),         // the table takes a VA
        (0x2540, pe::va(0x27fc)), // section ends before the last row
        (0x2544, u32::MAX),
        (0x2608, 0x1068),           // duplicate
        (0x2608, 0x1040),           // out of order
        (0x2608, 0x2600),           // non-executable
        (0x2608, 0x1200),           // end of .text
        (0x2608, pe::function(15)), // each entry takes an RVA
        (0x2608, u32::MAX),
    ] {
        let mut data = bytes.clone();
        let i = pe::Pe32::file_offset(at);
        data[i..i + 4].copy_from_slice(&bad.to_le_bytes());
        assert!(image(data).pe32_safe_seh(1).is_err(), "{at:#x} {bad:#x}");
    }
    const OPT: usize = 0x80 + 24;
    for index in [
        pe::Pe32::file_offset(0x2500),
        OPT + 96 + 10 * 8 + 4,
        OPT + 70,
    ] {
        let mut data = bytes.clone();
        let value = if index == OPT + 70 { 0x400u16 } else { 68 };
        data[index..index + 2].copy_from_slice(&value.to_le_bytes());
        assert_eq!(image(data).pe32_safe_seh(3).unwrap(), (Vec::new(), false));
    }
}

#[test]
fn pe_i386_runtime_tables_seed_distinct_entries_and_leave_the_previous_plan_alone() -> Result<()> {
    let mut input = pe::msvc_rtti();
    input.safe_seh(&[0x1010, 0x1068, 0x1078]);
    let fixture = Fixture::build_with_bytes(&input.finish(true));
    let root = &fixture.root;
    let binary = &fixture.binary_id;
    let snapshot = open_snapshot(root, binary)?;
    let before = SnapshotCpu::I386.own_rendering_key(PE_I386_CALLER_CLEANUP_SWEEP_PROFILE);
    let old = prepare_sweep_profile(
        root,
        binary,
        DiscoveryLimits::default(),
        before,
        Some(&snapshot),
        || ImageSource::resolve_in_store(root, &snapshot).map(SweepPlanImage::Stored),
    )?;
    let current = fixture.prepare();
    assert_ne!(old.sweep_id, current.sweep_id);
    for (progress, revised) in [(&old, false), (&current, true), (&old, false)] {
        let page = read_sweep_page(root, binary, &progress.sweep_id, 0, 64)?;
        let mut methods = Vec::new();
        let mut handlers = Vec::new();
        for row in page.entries {
            let candidate = row.candidate;
            for proof in candidate.evidence {
                match proof {
                    CandidateEvidence::PeMsvcVtable { slot } => {
                        assert!(candidate.confidence >= CandidateConfidence::RuntimeTable);
                        if candidate.address == u64::from(pe::function(2)) {
                            assert_eq!(slot, u64::from(pe::va(0x230c)));
                        }
                        methods.push(candidate.address);
                    }
                    CandidateEvidence::PeSafeSeh {
                        table_entry_file_offset,
                    } => {
                        assert_eq!(
                            table_entry_file_offset,
                            pe::Pe32::file_offset(0x2600) as u64 + 4 * handlers.len() as u64
                        );
                        handlers.push(candidate.address);
                    }
                    _ => {}
                }
            }
        }
        if revised {
            assert_eq!(
                methods,
                (0..=10)
                    .map(|n| u64::from(pe::function(n)))
                    .collect::<Vec<_>>()
            );
            assert_eq!(handlers, [2, 13, 15].map(|n| u64::from(pe::function(n))));
        } else {
            assert!(methods.is_empty() && handlers.is_empty());
        }
    }
    assert_eq!(fixture.prepare().sweep_id, current.sweep_id);
    let done = run_sweep_slice(root, binary, &current.sweep_id, 32)?;
    assert_eq!(done.pending, 0);
    let page = read_sweep_page(root, binary, &current.sweep_id, 0, 64)?;
    for n in (0..=10).chain([13, 15]) {
        let address = u64::from(pe::function(n));
        let mut matching = page
            .entries
            .iter()
            .filter(|e| e.candidate.address == address);
        assert!(
            matching
                .next()
                .unwrap()
                .result
                .as_ref()
                .unwrap()
                .decompilation_artifact_id
                .is_some()
        );
        assert!(matching.next().is_none());
    }
    Ok(())
}

#[test]
fn pe_i386_vftables_follow_relocations_and_never_seed_plain_data() {
    for merged in [false, true] {
        for relocated in [false, true] {
            let mut input = pe::msvc_rtti();
            if merged {
                input.rdata_is_executable();
            }
            // A word just past the final genuine slot, with no relocation.
            input.u32(0x2350, pe::function(14));
            let input = image(input.finish(relocated));
            let (entries, _) = crate::classes::pe32_virtual_entries(&input, 64);
            assert_eq!(
                entries.contains_key(&u64::from(pe::function(14))),
                !relocated
            );
            assert!(entries.contains_key(&u64::from(pe::function(10))));
            // type_info's own slot list has no complete object locator.
            assert!(!entries.contains_key(&u64::from(pe::function(11))));
            let (limited, cut) = crate::classes::pe32_virtual_entries(&input, 2);
            assert!(cut);
            assert_eq!(limited.len(), 2);
        }
    }
}
