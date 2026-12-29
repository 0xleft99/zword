use super::*;

// DEX 039 pool fixture. The erased MethodHandle method returns Object,
// while proto@2 takes a long and an int and returns a long.
fn fixture(code: &[u16]) -> Vec<u8> {
    let strings = [
        "LCaller;",
        "V",
        "Ljava/lang/invoke/MethodHandle;",
        "[Ljava/lang/Object;",
        "Ljava/lang/Object;",
        "J",
        "I",
        "sample",
        "invokeExact",
        "LL",
        "JJI",
    ];
    let mut bytes = vec![0; 804];
    bytes[..8].copy_from_slice(b"dex\n039\0");
    let mut word = |offset: usize, value: u32| {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    for (at, value) in [
        (32, 804),
        (36, 112),
        (40, 0x1234_5678),
        (52, 800),
        (56, 11),
        (60, 112),
        (64, 7),
        (68, 156),
        (72, 3),
        (76, 184),
        (88, 2),
        (92, 220),
        (96, 1),
        (100, 236),
        (104, 536),
        (108, 268),
        (184, 1),
        (188, 1),
        (196, 9),
        (200, 4),
        (204, 268),
        (208, 10),
        (212, 5),
        (216, 276),
        (224, 7),
        (228, 0x0001_0002),
        (232, 8),
        (240, 1),
        (244, u32::MAX),
        (252, u32::MAX),
        (260, 288),
        (268, 1),
        (272, 3),
        (276, 2),
        (280, 0x0006_0005),
        (300, 20),
        (304, 5),
        (312, code.len() as u32),
    ] {
        word(at, value);
    }
    for index in 0..7 {
        word(156 + index * 4, index as u32);
    }
    bytes[288..296].copy_from_slice(&[0, 0, 1, 0, 0, 9, 0xac, 2]);
    for (dest, value) in bytes[316..400].as_chunks_mut::<2>().0.iter_mut().zip(code) {
        *dest = value.to_le_bytes();
    }
    let mut cursor = 400usize;
    for (index, text) in strings.iter().enumerate() {
        let at = 112 + index * 4;
        bytes[at..at + 4].copy_from_slice(&(cursor as u32).to_le_bytes());
        bytes[cursor] = text.len() as u8;
        bytes[cursor + 1..cursor + 1 + text.len()].copy_from_slice(text.as_bytes());
        cursor += text.len() + 2;
    }
    bytes
}

fn check(bytes: &[u8], profile: Profile, expected: &str) -> Vec<String> {
    let inventory = method_inventory(bytes).unwrap();
    let mut actual = Vec::new();
    for locator in [None, Some(&inventory[0])] {
        let mut meta = new_metadata(&digest(bytes), (0, 0), profile);
        let lines = render(bytes, &mut meta, locator, profile).unwrap();
        assert_eq!(meta.status, expected, "{:?}", meta.diagnostics);
        let text: Vec<_> = lines
            .into_iter()
            .map(|line| {
                let start = line.file_offset;
                assert_eq!(line.bytes_hex.len(), 4 * line.code_units);
                assert_eq!(start, 316 + 2 * line.unit_offset);
                line.text
            })
            .collect();
        if locator.is_some() {
            assert_eq!(text, actual);
        }
        actual = text;
    }
    actual
}

#[test]
fn call_site_prototype_controls_both_register_formats_and_moves() {
    let bytes = fixture(&[
        0x06ff, 2, 0x40fa, 1, 0x3210, 2, 0x050b, 0x04fb, 1, 16, 2, 0x030b, 0x0e,
    ]);
    let lines = check(&bytes, Profile::CURRENT, "complete");
    assert_eq!(lines[0], r#"ref(v6) = method_type(proto@2="(JI)J");"#);
    assert!(lines[1].contains(
        r#"name="invokeExact" proto@2="(JI)J" (receiver=ref(v0), wide_le(v1, v2), scalar(v3))"#
    ));
    assert_eq!(lines[2], "wide_le(v5, v6) = result_L2;");
    assert!(lines[3].contains("receiver=ref(v16), wide_le(v17, v18), scalar(v19)"));
    assert_eq!(lines[4], "wide_le(v3, v4) = result_L7;");
    let old = check(&bytes, Profile::V9, "partial");
    assert!(old[..5].iter().all(|s| s.starts_with("opaque ")));
}

#[test]
fn standard_invokes_show_the_prototype_only_for_new_profiles() {
    let bytes = fixture(&[0x0071, 0, 0, 0x0e]);
    let lines = check(&bytes, Profile::CURRENT, "complete");
    assert!(lines[0].contains(r#"proto@0="()V""#));
    assert!(!check(&bytes, Profile::V9, "complete")[0].contains("proto@"));
}

#[test]
fn rejects_wrong_site_slots_bad_prototypes_and_wrong_result_kinds() {
    for code in [
        &[0x40fa, 1, 0x3310, 2, 0x0e][..],   // split wide register pair
        &[0x04fb, 1, 17, 2, 0x0e],           // register range outside the frame
        &[0x40fa, 1, 0x3210, 2, 0x0c, 0x0e], // object move for long
        &[0x40fa, 1, 0x3210, 9, 0x0e],       // bad call-site prototype
        &[0xff, 3, 0x0e],
        &[0x14ff, 0, 0x0e],
    ] {
        check(&fixture(code), Profile::CURRENT, "failed");
    }
    let mut bad = fixture(&[0x40fa, 1, 0x3210, 2, 0x0e]);
    bad[208] = 9; // shorty disagrees with the descriptors
    check(&bad, Profile::CURRENT, "failed");
    let mut other = fixture(&[0x40fa, 1, 0x3210, 2, 0x0b, 0x0e]);
    other[228] = 0; // not a MethodHandle, keep the call and consumer opaque
    check(&other, Profile::CURRENT, "partial");
}
