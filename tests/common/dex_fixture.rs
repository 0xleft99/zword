//! Shared synthetic inputs for DEX reader, store and mutation tests.
//! These exercise item layouts. They do not claim a valid APK or signature.

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

pub(crate) fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// One class with a static void method and a native virtual declaration.
pub(crate) fn fixture() -> Vec<u8> {
    let mut bytes = vec![0; 376];
    bytes[..8].copy_from_slice(b"dex\n039\0");
    for (offset, value) in [
        (32, 376),
        (36, 112),
        (40, 0x1234_5678),
        (52, 252),
        (56, 4),
        (60, 112),
        (64, 2),
        (68, 128),
        (72, 1),
        (76, 136),
        (88, 2),
        (92, 148),
        (96, 1),
        (100, 164),
        (104, 180),
        (108, 196),
        (112, 196),
        (116, 206),
        (120, 209),
        (124, 212),
        (132, 1),
        (136, 1),
        (140, 1),
        (152, 2),
        (160, 3),
        (168, 1),
        (172, u32::MAX),
        (180, u32::MAX),
        (188, 216),
        (240, 3),
        (252, 10),
    ] {
        write_u32(&mut bytes, offset, value);
    }
    bytes[196..215].copy_from_slice(b"\x08LWidget;\0\x01V\0\x01a\0\x01b\0");
    bytes[216..228].copy_from_slice(&[0, 0, 1, 1, 0, 9, 0xe4, 1, 1, 0x81, 2, 0]);
    bytes[244..250].copy_from_slice(&[0, 0, 0, 0, 0x0e, 0]);
    for (i, (kind, count, offset)) in [
        (0x0000, 1, 0),
        (0x0001, 4, 112),
        (0x0002, 2, 128),
        (0x0003, 1, 136),
        (0x0005, 2, 148),
        (0x0006, 1, 164),
        (0x2002, 4, 196),
        (0x2000, 1, 216),
        (0x2001, 1, 228),
        (0x1000, 1, 252),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 256 + i * 12;
        write_u32(&mut bytes, at, kind);
        write_u32(&mut bytes, at + 4, count);
        write_u32(&mut bytes, at + 8, offset);
    }
    bytes
}

/// The two logical files have distinct local pools, reuse method ID zero,
/// and the first points forward to the second's name string. Offsets are
/// physical. The map, checksums and signatures are outside this fixture.
pub(crate) fn container_fixture() -> Vec<u8> {
    let mut bytes = vec![0; 768];
    for base in [0, 384] {
        let source = fixture();
        bytes[base..base + 112].copy_from_slice(&source[..112]);
        bytes[base + 120..base + 384].copy_from_slice(&source[112..]);
        bytes[base + 4..base + 7].copy_from_slice(b"041");
        for (at, value) in [
            (32, 384),
            (36, 120),
            (104, 0),
            (108, 0),
            (112, 768),
            (116, base),
        ] {
            write_u32(&mut bytes, base + at, value as u32);
        }
        for at in [52, 60, 68, 76, 92, 100, 120, 124, 128, 132, 196] {
            let value = read_u32(&bytes, base + at);
            write_u32(&mut bytes, base + at, value + base as u32 + 8);
        }
        let code = base + 236;
        bytes[base + 230] = (code as u8 & 0x7f) | 0x80;
        bytes[base + 231] = (code >> 7) as u8;
        // Each method resolves its own class name at string ID zero.
        bytes[code] = 1;
        bytes[base + 252..base + 256].copy_from_slice(&[0x1a, 0, 0, 0]);
    }
    bytes[384 + 206] = b'G';
    write_u32(&mut bytes, 128, 384 + 217);
    bytes[218] = b'z';
    bytes
}

// Compact DEX 001 main section and an attached data area. The code
// begins on a 2-byte boundary, and method zero has a debug-info entry.
pub(crate) fn compact_fixture() -> Vec<u8> {
    let mut bytes = vec![0; 220 + 224];
    let source = fixture();
    bytes[..112].copy_from_slice(&source[..112]);
    bytes[136..220].copy_from_slice(&source[112..196]);
    bytes[..8].copy_from_slice(b"cdex001\0");
    for at in [60, 68, 76, 92, 100] {
        let value = read_u32(&bytes, at);
        write_u32(&mut bytes, at, value + 24);
    }
    for (at, value) in [
        (32, 220),
        (36, 136),
        (52, 84),
        (104, 224),
        (108, 220),
        (112, 1),
        (116, 208),
        (120, 4),
        (124, 80),
        (128, 4),
        (132, 224),
        (136, 4),
        (140, 14),
        (144, 17),
        (148, 20),
        (212, 24),
    ] {
        write_u32(&mut bytes, at, value);
    }
    let data = &mut bytes[220..];
    data[4..23].copy_from_slice(&source[196..215]);
    data[24..35].copy_from_slice(&[0, 0, 1, 1, 0, 9, 50, 1, 0x81, 2, 0]);
    data[50..60].copy_from_slice(&[0, 0x10, 96, 0, 0x1a, 0, 0, 0, 0x0e, 0]);
    data[208..212].copy_from_slice(&[0, 1, 5, 0]);
    bytes
}
