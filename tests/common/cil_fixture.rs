/// Build a minimal valid PE32 managed assembly with `method_count` tiny
/// methods (`ldc.i4.1; ret`) so full parallel sweep, `.cilpack` batching,
/// offline reads, and integrity checks run without any external fixture.
pub(crate) fn synthetic_managed_pe(method_count: usize) -> Vec<u8> {
    const TEXT_RVA: u32 = 0x2000;
    const TEXT_OFF: usize = 0x200;
    // Tiny method body at RVA 0x2080: header = (2 << 2) | 2 = 0x0a, ldc.i4.1 (0x17), ret (0x2a).
    const BODY_REL: usize = 0x80;
    const META_REL: usize = 0x100;

    let strings = b"\0Test\0Demo\0Run\0";
    let blobs = [0u8, 3, 0x00, 0x00, 0x08]; // static int32 ()
    // #~ stream: valid tables TypeDef (bit 2) and MethodDef (bit 6).
    let mut tables = Vec::new();
    tables.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    tables.push(2); // MajorVersion
    tables.push(0); // MinorVersion
    tables.push(0); // HeapSizes (all 2-byte indices)
    tables.push(1); // Reserved
    let valid_mask: u64 = (1 << 2) | (1 << 6);
    tables.extend_from_slice(&valid_mask.to_le_bytes());
    tables.extend_from_slice(&0u64.to_le_bytes()); // Sorted
    tables.extend_from_slice(&1u32.to_le_bytes()); // TypeDef rows = 1
    tables.extend_from_slice(&(method_count as u32).to_le_bytes()); // MethodDef rows
    // TypeDef #1 (14 bytes): flags=0, name=6("Demo"), ns=1("Test"), extends=0, field_list=1, method_list=1
    tables.extend_from_slice(&[0, 0, 0, 0, 6, 0, 1, 0, 0, 0, 1, 0, 1, 0]);
    // MethodDef rows (14 bytes each): rva, impl=0, flags=0x10(static), name=11("Run"), sig=1, param=1
    let body_rva = TEXT_RVA + BODY_REL as u32;
    for _ in 0..method_count {
        tables.extend_from_slice(&body_rva.to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes());
        tables.extend_from_slice(&0x0010u16.to_le_bytes());
        tables.extend_from_slice(&11u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
        tables.extend_from_slice(&1u16.to_le_bytes());
    }
    while !tables.len().is_multiple_of(4) {
        tables.push(0);
    }
    let mut strings_padded = strings.to_vec();
    while !strings_padded.len().is_multiple_of(4) {
        strings_padded.push(0);
    }
    let mut blobs_padded = blobs.to_vec();
    while !blobs_padded.len().is_multiple_of(4) {
        blobs_padded.push(0);
    }

    // BSJB metadata root
    let version = b"v4.0.30319\0\0"; // 12 bytes
    let mut meta = Vec::new();
    meta.extend_from_slice(&0x424a_5342u32.to_le_bytes()); // BSJB
    meta.extend_from_slice(&1u16.to_le_bytes());
    meta.extend_from_slice(&1u16.to_le_bytes());
    meta.extend_from_slice(&0u32.to_le_bytes());
    meta.extend_from_slice(&(version.len() as u32).to_le_bytes());
    meta.extend_from_slice(version);
    meta.extend_from_slice(&0u16.to_le_bytes()); // Flags
    meta.extend_from_slice(&3u16.to_le_bytes()); // 3 streams: #~, #Strings, #Blob
    let hdr_tables = meta.len();
    meta.extend_from_slice(&[0u8; 8]);
    meta.extend_from_slice(b"#~\0\0");
    let hdr_strings = meta.len();
    meta.extend_from_slice(&[0u8; 8]);
    meta.extend_from_slice(b"#Strings\0\0\0\0");
    let hdr_blobs = meta.len();
    meta.extend_from_slice(&[0u8; 8]);
    meta.extend_from_slice(b"#Blob\0\0\0");

    let off_tables = meta.len() as u32;
    meta.extend_from_slice(&tables);
    let off_strings = meta.len() as u32;
    meta.extend_from_slice(&strings_padded);
    let off_blobs = meta.len() as u32;
    meta.extend_from_slice(&blobs_padded);

    meta[hdr_tables..hdr_tables + 4].copy_from_slice(&off_tables.to_le_bytes());
    meta[hdr_tables + 4..hdr_tables + 8].copy_from_slice(&(tables.len() as u32).to_le_bytes());
    meta[hdr_strings..hdr_strings + 4].copy_from_slice(&off_strings.to_le_bytes());
    meta[hdr_strings + 4..hdr_strings + 8]
        .copy_from_slice(&(strings_padded.len() as u32).to_le_bytes());
    meta[hdr_blobs..hdr_blobs + 4].copy_from_slice(&off_blobs.to_le_bytes());
    meta[hdr_blobs + 4..hdr_blobs + 8].copy_from_slice(&(blobs_padded.len() as u32).to_le_bytes());

    let text_len = (META_REL + meta.len()).next_multiple_of(0x200);
    let mut pe = vec![0u8; TEXT_OFF + text_len];
    // DOS header
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    // PE signature + COFF header at 0x80
    let pe_off = 0x80usize;
    pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    pe[pe_off + 4..pe_off + 6].copy_from_slice(&0x014cu16.to_le_bytes()); // i386
    pe[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    let opt_size = 224u16; // PE32 optional header
    pe[pe_off + 20..pe_off + 22].copy_from_slice(&opt_size.to_le_bytes());
    pe[pe_off + 22..pe_off + 24].copy_from_slice(&0x2102u16.to_le_bytes());
    // PE32 optional header at pe_off + 24
    let opt = pe_off + 24;
    pe[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes()); // PE32
    pe[opt + 56..opt + 60].copy_from_slice(&((TEXT_RVA + text_len as u32) + 0x1000).to_le_bytes());
    pe[opt + 60..opt + 64].copy_from_slice(&(TEXT_OFF as u32).to_le_bytes());
    pe[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    // DataDirectory[14] (COM Descriptor / CLI header) at opt + 96 + 14*8 = opt + 208
    pe[opt + 208..opt + 212].copy_from_slice(&TEXT_RVA.to_le_bytes());
    pe[opt + 212..opt + 216].copy_from_slice(&72u32.to_le_bytes());
    // Section header .text at opt + 224
    let sec = opt + opt_size as usize;
    pe[sec..sec + 5].copy_from_slice(b".text");
    pe[sec + 8..sec + 12].copy_from_slice(&(text_len as u32).to_le_bytes());
    pe[sec + 12..sec + 16].copy_from_slice(&TEXT_RVA.to_le_bytes());
    pe[sec + 16..sec + 20].copy_from_slice(&(text_len as u32).to_le_bytes());
    pe[sec + 20..sec + 24].copy_from_slice(&(TEXT_OFF as u32).to_le_bytes());
    pe[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    // CLI header (72 bytes) at TEXT_OFF
    pe[TEXT_OFF..TEXT_OFF + 4].copy_from_slice(&72u32.to_le_bytes()); // cb
    pe[TEXT_OFF + 4..TEXT_OFF + 6].copy_from_slice(&2u16.to_le_bytes()); // MajorRuntimeVersion
    pe[TEXT_OFF + 6..TEXT_OFF + 8].copy_from_slice(&5u16.to_le_bytes()); // MinorRuntimeVersion
    pe[TEXT_OFF + 8..TEXT_OFF + 12].copy_from_slice(&(TEXT_RVA + META_REL as u32).to_le_bytes());
    pe[TEXT_OFF + 12..TEXT_OFF + 16].copy_from_slice(&(meta.len() as u32).to_le_bytes());
    pe[TEXT_OFF + 16..TEXT_OFF + 20].copy_from_slice(&1u32.to_le_bytes()); // ILONLY
    // Tiny method body at TEXT_OFF + BODY_REL
    pe[TEXT_OFF + BODY_REL..TEXT_OFF + BODY_REL + 3].copy_from_slice(&[0x0a, 0x17, 0x2a]);
    // Metadata root at TEXT_OFF + META_REL
    pe[TEXT_OFF + META_REL..TEXT_OFF + META_REL + meta.len()].copy_from_slice(&meta);
    pe
}
