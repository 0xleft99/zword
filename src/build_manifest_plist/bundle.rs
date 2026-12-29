//! Selected top-level Info.plist fields of an Apple bundle.
//!
//! XML uses the existing bounded manifest reader. Binary property lists
//! follow CoreFoundation's CFBinaryPList.c object table and trailer.
//! No recursive deserialization of arbitrary binary plist graphs.

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::collections::HashSet;

pub const MAX_BUNDLE_INFO_BYTES: usize = 2 << 20;
const MAX_OBJECTS: usize = 1 << 17;
const MAX_KEYS: usize = 4096;
const MAX_FIELD_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlistEncoding {
    Xml,
    Binary,
}

/// Observed fields only. Some resource bundles have no executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BundleInfo {
    pub encoding: PlistEncoding,
    pub executable: Option<String>,
    pub identifier: Option<String>,
    pub package_type: Option<String>,
}

fn safe_component(text: &str) -> bool {
    !matches!(text, "" | "." | "..")
        && !text.contains(['/', '\\', ':'])
        && !text.chars().any(char::is_control)
}

impl BundleInfo {
    fn field(&mut self, key: &str, read: impl FnOnce() -> Result<String>) -> Result<()> {
        let slot = match key {
            "CFBundleExecutable" => &mut self.executable,
            "CFBundleIdentifier" => &mut self.identifier,
            "CFBundlePackageType" => &mut self.package_type,
            _ => return Ok(()),
        };
        let text = read().with_context(|| format!("invalid {key}"))?;
        ensure!(
            text.len() <= MAX_FIELD_BYTES && !text.chars().any(char::is_control),
            "oversized or invalid {key}"
        );
        if key == "CFBundleExecutable" {
            ensure!(
                safe_component(&text),
                "CFBundleExecutable must name a single file"
            );
        }
        *slot = Some(text);
        Ok(())
    }
}

/// Read a bundle dictionary. XML and binary inputs have the same field
/// rules. Keep unknown values out of the executable selection process.
pub fn parse_bundle_info(bytes: &[u8]) -> Result<BundleInfo> {
    ensure!(
        bytes.len() <= MAX_BUNDLE_INFO_BYTES,
        "Info.plist exceeds 2 MiB"
    );
    let binary = super::is_binary_plist(bytes);
    let mut info = BundleInfo {
        encoding: if binary {
            PlistEncoding::Binary
        } else {
            PlistEncoding::Xml
        },
        executable: None,
        identifier: None,
        package_type: None,
    };
    let mut keys = HashSet::new();
    if binary {
        let table = Table::parse(bytes)?;
        let (count, refs) = payload(table.object(table.root)?, 0xd)?;
        ensure!(count <= MAX_KEYS, "too many Info.plist keys");
        let half = count * table.width;
        let refs = refs
            .get(..2 * half)
            .context("truncated Info.plist dictionary")?;
        let (names, values) = refs.split_at(half);
        for (name, value) in names
            .chunks_exact(table.width)
            .zip(values.chunks_exact(table.width))
        {
            let key = text(table.object(number(name)?)?)?;
            let index = number(value)?;
            ensure!(index != table.root, "self-reference in Info.plist root");
            let value = table.object(index)?;
            info.field(&key, || text(value))?;
            ensure!(keys.insert(key), "duplicate Info.plist key");
        }
    } else {
        let root = super::parse(bytes)?;
        let entries = root
            .as_dict()
            .context("Info.plist root must be a dictionary")?;
        ensure!(entries.len() <= MAX_KEYS, "too many Info.plist keys");
        for (key, value) in entries {
            ensure!(key.len() <= MAX_FIELD_BYTES, "oversized Info.plist key");
            info.field(key, || {
                Ok(value.as_str().context("expected a string")?.to_owned())
            })?;
            ensure!(keys.insert(key.clone()), "duplicate Info.plist key");
        }
    }
    Ok(info)
}

fn number(bytes: &[u8]) -> Result<usize> {
    ensure!(
        (1..=8).contains(&bytes.len()),
        "bad binary plist integer width"
    );
    let mut value = [0_u8; 8];
    value[8 - bytes.len()..].copy_from_slice(bytes);
    usize::try_from(u64::from_be_bytes(value)).context("binary plist index exceeds platform")
}

struct Table<'a> {
    data: &'a [u8],
    root: usize,
    width: usize,
    offsets: Vec<usize>,
    ends: Vec<usize>,
}

impl<'a> Table<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        ensure!(
            data.starts_with(b"bplist00"),
            "unsupported binary plist version"
        );
        ensure!(data.len() >= 8 + 1 + 1 + 32, "short binary plist");
        let (body, trailer) = data.split_at(data.len() - 32);
        let offset_width = usize::from(trailer[6]);
        let width = usize::from(trailer[7]);
        ensure!(
            (1..=8).contains(&offset_width) && (1..=8).contains(&width),
            "invalid binary plist offset or reference width"
        );
        let count = number(&trailer[8..16])?;
        let root = number(&trailer[16..24])?;
        let start = number(&trailer[24..32])?;
        ensure!(
            (1..=MAX_OBJECTS).contains(&count) && root < count,
            "invalid binary plist object count or root"
        );
        ensure!(
            start > 8 && body.len().checked_sub(start) == Some(count * offset_width),
            "invalid binary plist offset table"
        );
        ensure!(
            (width == 8 || (1_u64 << (8 * width)) > count as u64)
                && (offset_width == 8 || (1_u64 << (8 * offset_width)) > start as u64),
            "binary plist index does not fit the declared width"
        );
        let mut offsets = Vec::with_capacity(count);
        for entry in body[start..].chunks_exact(offset_width) {
            let offset = number(entry)?;
            ensure!(
                (8..start).contains(&offset),
                "invalid binary plist object offset"
            );
            offsets.push(offset);
        }
        // Object indexes need not be in file order. Bound each decoded
        // object by its next neighbor, so a forged string length cannot
        // reach into the next object or the table.
        let mut order: Vec<_> = (0..count).collect();
        order.sort_unstable_by_key(|&i| offsets[i]);
        let mut ends = vec![start; count];
        for pair in order.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            ensure!(
                offsets[a] < offsets[b],
                "duplicate binary plist object offset"
            );
            ends[a] = offsets[b];
        }
        Ok(Self {
            data,
            root,
            width,
            offsets,
            ends,
        })
    }

    fn object(&self, index: usize) -> Result<&'a [u8]> {
        let &start = self
            .offsets
            .get(index)
            .context("invalid binary plist reference")?;
        Ok(&self.data[start..self.ends[index]])
    }
}

fn payload(bytes: &[u8], kind: u8) -> Result<(usize, &[u8])> {
    let (&marker, rest) = bytes.split_first().context("missing binary plist tag")?;
    ensure!(marker >> 4 == kind, "unexpected binary plist object");
    let size = marker & 15;
    if size != 15 {
        return Ok((usize::from(size), rest));
    }
    let (&integer, rest) = rest.split_first().context("missing binary plist length")?;
    ensure!(
        (0x10..=0x13).contains(&integer),
        "invalid binary plist length"
    );
    let width = 1 << (integer & 15);
    let (length, value) = rest
        .split_at_checked(width)
        .context("truncated binary plist length")?;
    Ok((number(length)?, value))
}

fn text(bytes: &[u8]) -> Result<String> {
    let kind = bytes.first().context("missing string marker")? >> 4;
    let (length, bytes) = payload(bytes, kind)?;
    ensure!(
        length <= MAX_FIELD_BYTES,
        "oversized bundle dictionary string"
    );
    match kind {
        5 => {
            let s = bytes.get(..length).context("truncated ASCII string")?;
            ensure!(s.is_ascii(), "non-ASCII byte in ASCII string");
            Ok(std::str::from_utf8(s)?.to_owned())
        }
        6 => {
            let s = bytes.get(..length * 2).context("truncated UTF-16 string")?;
            let words = s.chunks_exact(2).map(|b| u16::from_be_bytes([b[0], b[1]]));
            let text = char::decode_utf16(words).collect::<Result<String, _>>()?;
            ensure!(text.len() <= MAX_FIELD_BYTES, "oversized UTF-16 string");
            Ok(text)
        }
        _ => bail!("expected an ASCII or UTF-16 bundle string"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Actual plistlib FMT_BINARY output. The top dictionary refers to
    // three distinct keys and values, and uses extended-length strings.
    fn sample() -> Vec<u8> {
        b"bplist00\xd3\x01\x02\x03\x04\x05\x06\
          \x5f\x10\x12CFBundleExecutable\x5f\x10\x12CFBundleIdentifier\
          \x5f\x10\x13CFBundlePackageType\x53Foo\x5corg.demo.app\x54APPL\
          \x08\x0f\x24\x39\x4f\x53\x60\
          \x00\x00\x00\x00\x00\x00\x01\x01\
          \x00\x00\x00\x00\x00\x00\x00\x07\
          \x00\x00\x00\x00\x00\x00\x00\x00\
          \x00\x00\x00\x00\x00\x00\x00\x65"
            .to_vec()
    }

    #[test]
    fn reads_selected_fields_without_changing_the_manifest_reader() -> Result<()> {
        let bytes = sample();
        assert!(super::super::parse(&bytes).is_err());
        let binary = parse_bundle_info(&bytes)?;
        assert_eq!(binary.encoding, PlistEncoding::Binary);
        assert_eq!(binary.executable.as_deref(), Some("Foo"));
        assert_eq!(binary.identifier.as_deref(), Some("org.demo.app"));
        assert_eq!(binary.package_type.as_deref(), Some("APPL"));
        let xml = br#"<plist version="1.0"><dict>
            <key>CFBundleExecutable</key><string>F&#111;o</string>
            <key>Other</key><dict><key>CFBundleExecutable</key><string>X</string></dict>
            <key>CFBundleIdentifier</key><string>org.demo.app</string>
            <key>CFBundlePackageType</key><string>APPL</string>
        </dict></plist>"#;
        let decoded = parse_bundle_info(xml)?;
        assert_eq!(
            decoded,
            BundleInfo {
                encoding: PlistEncoding::Xml,
                ..binary
            }
        );
        let missing = parse_bundle_info(b"<plist><dict/></plist>")?;
        assert_eq!(missing.executable, None);
        Ok(())
    }

    #[test]
    fn reads_utf16_and_rejects_lone_surrogates() -> Result<()> {
        let mut b = b"bplist00\xd1\x01\x02\x5f\x10\x12CFBundleExecutable\
            \x64\x7f\x57\x76\xd8\xd8\x3e\xdd\xed\x08\x0b\x20\
            \x00\x00\x00\x00\x00\x00\x01\x01\
            \x00\x00\x00\x00\x00\x00\x00\x03\
            \x00\x00\x00\x00\x00\x00\x00\x00\
            \x00\x00\x00\x00\x00\x00\x00\x29"
            .to_vec();
        assert_eq!(parse_bundle_info(&b)?.executable.as_deref(), Some("罗盘🧭"));
        b[39] = 0x40;
        assert!(parse_bundle_info(&b).is_err());
        Ok(())
    }

    #[test]
    fn refuses_truncation_duplicate_keys_unsafe_names_and_bad_references() {
        let bytes = sample();
        for n in 0..bytes.len() {
            assert!(parse_bundle_info(&bytes[..n]).is_err(), "prefix {n}");
        }
        for (position, value) in [
            (7, b'1'),
            (8, 0xa3),
            (9, 0),
            (10, 1),
            (12, 0),
            (12, 7),
            (16, 0x14),
            (17, 0xff),
            (79, 0x54),
            (80, 0xff),
            (81, b'/'),
            (101, 7),
            (102, 8),
            (104, 101),
            (114, 0),
            (115, 9),
            (116, 0xff),
            (123, 0),
            (131, 7),
            (132, 0xff),
            (139, 100),
        ] {
            let mut bad = bytes.clone();
            bad[position] = value;
            assert!(parse_bundle_info(&bad).is_err(), "{position}: {value}");
        }
        for text in ["", ".", "..", "A/B", "a\\b", "C:file", "a&#0;b"] {
            let xml = format!(
                "<plist><dict><key>CFBundleExecutable</key><string>{text}</string></dict></plist>"
            );
            assert!(parse_bundle_info(xml.as_bytes()).is_err(), "{text:?}");
        }
        for xml in [
            "<plist><dict><key>CFBundleExecutable</key><integer>1</integer></dict></plist>",
            "<plist><dict><key>CFBundleExecutable</key><string>A</string><key>CFBundleExecutable</key><string>B</string></dict></plist>",
            "<plist><string>not a dictionary</string></plist>",
        ] {
            assert!(parse_bundle_info(xml.as_bytes()).is_err());
        }
        assert!(parse_bundle_info(&vec![b' '; MAX_BUNDLE_INFO_BYTES + 1]).is_err());
    }

    #[test]
    fn all_single_byte_mutations_are_bounded() {
        let mut bytes = sample();
        for pos in 0..bytes.len() {
            let old = bytes[pos];
            for v in 0..=255 {
                bytes[pos] = v;
                if let Ok(info) = parse_bundle_info(&bytes)
                    && let Some(name) = info.executable
                {
                    assert!(safe_component(&name));
                }
            }
            bytes[pos] = old;
        }
    }
}
