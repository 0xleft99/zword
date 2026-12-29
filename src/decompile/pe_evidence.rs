//! On-disk witnesses only. These queries do not model loader fixups,
//! runtime writes or the dynamic type of a thrown object.
use crate::image::{Image, ImageInput, Segment};
use std::sync::Mutex;

/// The library's standalone CalleeNames::build has no backing store.
/// Keep an independent reader tied to the image, with no global cache.
pub(super) struct Reader {
    input: Mutex<ImageInput>,
    base: Option<u64>,
    segments: Vec<Segment>,
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PE reader")
            .field("segments", &self.segments.len())
            .finish_non_exhaustive()
    }
}

impl Reader {
    pub(super) fn new(image: &Image, base: Option<u64>) -> Option<Self> {
        if image.info.format != "pe"
            || image.info.architecture != "x86_64"
            || image.info.segments.len() > 1024
        {
            return None;
        }
        Some(Self {
            base,
            input: Mutex::new(image.independent_input()?),
            segments: image.info.segments.clone(),
        })
    }

    /// Only unambiguous, contiguous, file-backed bytes in one segment.
    fn mapped(&self, address: u64, min: usize, limit: usize, code: bool) -> Option<Vec<u8>> {
        let end = address.checked_add(limit as u64)?;
        let mut found = None;
        for seg in &self.segments {
            let high = seg.address.checked_add(seg.memory_size)?;
            if seg.address >= end || high <= address {
                continue;
            }
            let offset = address.checked_sub(seg.address)?;
            let bytes = seg
                .memory_size
                .min(seg.file_size)
                .checked_sub(offset)?
                .min(limit as u64) as usize;
            if found.is_some()
                || bytes < min
                || seg.executable != code
                || !seg.readable
                || seg.writable && code
            {
                return None;
            }
            let file = seg.file_offset.checked_add(offset)?;
            file.checked_add(bytes as u64)?;
            found = Some((file, bytes));
        }
        let (file, n) = found?;
        let mut bytes = vec![0; n];
        self.input
            .lock()
            .ok()?
            .read_exact_at(file, &mut bytes)
            .ok()?;
        Some(bytes)
    }

    pub(super) fn code_pointer(&self, slot: u64) -> Option<u64> {
        if slot == 0 || !slot.is_multiple_of(8) {
            return None;
        }
        let target = u64::from_le_bytes(self.mapped(slot, 8, 8, false)?.try_into().ok()?);
        if target == 0 {
            return None;
        }
        self.mapped(target, 1, 1, true)?;
        Some(target)
    }
    pub(super) fn saved_vectors(&self, entry: u64) -> u8 {
        self.mapped(entry, 1, 128, true)
            .map_or(0, |bytes| copied_vectors(entry, &bytes))
    }

    /// x64 MSVC ThrowInfo -> CatchableTypeArray -> CatchableType rows.
    /// Require the complete ordered array. No inference about which catch fires.
    pub(super) fn throw_types(&self, info: u64) -> Option<Vec<u64>> {
        let base = self.base?;
        if !info.is_multiple_of(4) || info <= base {
            return None;
        }
        let word = |bytes: &[u8], offset: usize| {
            Some(u32::from_le_bytes(
                bytes.get(offset..offset + 4)?.try_into().ok()?,
            ))
        };
        let rva = |n: u32| {
            if n != 0 && n <= i32::MAX as u32 {
                base.checked_add(u64::from(n))
            } else {
                None
            }
        };
        let head = self.mapped(info, 16, 16, false)?;
        if word(&head, 0)? & !7 != 0 || word(&head, 8)? != 0 {
            return None;
        }
        let array = rva(word(&head, 12)?)?;
        if !array.is_multiple_of(4) {
            return None;
        }
        let count = word(&self.mapped(array, 4, 4, false)?, 0)? as usize;
        if !(1..=16).contains(&count) {
            return None;
        }
        let n = 4 + 4 * count;
        let rows = self.mapped(array, n, n, false)?;
        if word(&rows, 0)? as usize != count {
            return None;
        }
        let mut descriptors = Vec::with_capacity(count);
        for i in 0..count {
            let at = rva(word(&rows, 4 + i * 4)?)?;
            if !at.is_multiple_of(4) {
                return None;
            }
            let row = self.mapped(at, 28, 28, false)?;
            let descriptor = rva(word(&row, 4)?)?;
            if !descriptor.is_multiple_of(8)
                || descriptors.contains(&descriptor)
                || word(&row, 0)? & !0x1f != 0
            {
                return None;
            }
            descriptors.push(descriptor);
        }
        Some(descriptors)
    }
    pub(super) fn catch_type(&self, descriptor: u64) -> Option<String> {
        if descriptor == 0 || !descriptor.is_multiple_of(8) {
            return None;
        }
        // Two PE32+ pointers precede a NUL-terminated decorated name.
        let bytes = self.mapped(descriptor, 17, 16 + 192 + 1, false)?;
        let end = 16 + bytes[16..].iter().position(|&b| b == 0)?;
        let name = std::str::from_utf8(&bytes[16..end]).ok()?;
        qualified(name)?;
        Some(name.to_owned())
    }
}

pub(super) fn throw_binding(library: &str, name: &str) -> bool {
    name == "_CxxThrowException"
        && ["vcruntime140.dll", "vcruntime140d.dll"]
            .iter()
            .any(|dll| library.eq_ignore_ascii_case(dll))
}

/// Only plain class and struct names with zero or more namespaces.
/// Keep the raw name too. Never interpolate unsupported decorations into C.
pub(crate) fn qualified(raw: &str) -> Option<String> {
    if let Some(primitive) = match raw {
        ".H" => Some("int"),
        ".I" => Some("unsigned int"),
        "._N" => Some("bool"),
        ".N" => Some("double"),
        ".M" => Some("float"),
        ".D" => Some("char"),
        _ => None,
    } {
        return Some(primitive.to_owned());
    }
    if raw.len() > 192 {
        return None;
    }
    let body = raw
        .strip_prefix(".?AV")
        .or_else(|| raw.strip_prefix(".?AU"))?
        .strip_suffix("@@")?;
    let mut parts = Vec::new();
    for s in body.split('@') {
        if parts.len() >= 12
            || !s
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
            || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return None;
        }
        parts.push(s);
    }
    parts.reverse();
    Some(parts.join("::"))
}

#[test]
fn bounded_msvc_catch_types() {
    assert_eq!(
        qualified(".?AVbad_alloc@std@@").as_deref(),
        Some("std::bad_alloc")
    );
    assert_eq!(qualified(".?AUError@Ort@@").as_deref(), Some("Ort::Error"));
    for bad in [
        ".?AV@@",
        ".?AVFoo@",
        "Foo",
        ".?AVX@@@",
        " .?AVT@@",
        ".?AV*/bad@@",
        ".?AVa\nb@@",
        ".?AV?$T@H@@",
        ".?AV1@@",
    ] {
        assert!(qualified(bad).is_none());
    }
    assert!(qualified(&format!(".?AV{}@@", "T".repeat(200))).is_none());
}

// A first read by a full-width copy is evidence of an input, not its
// scalar type. Stop at control flow. Track aliases via the ZMM roots.
fn copied_vectors(entry: u64, bytes: &[u8]) -> u8 {
    use iced_x86::{
        Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, Mnemonic, Register,
    };
    let mut decoder = Decoder::with_ip(64, bytes, entry, DecoderOptions::NONE);
    let mut info = InstructionInfoFactory::new();
    let mut unseen = 14u8;
    let mut saved = 0;
    for _ in 0..24 {
        if !decoder.can_decode() || unseen == 0 {
            break;
        }
        let i = decoder.decode();
        if i.is_invalid() || i.flow_control() != FlowControl::Next {
            break;
        }
        if matches!(
            i.mnemonic(),
            Mnemonic::Movaps
                | Mnemonic::Movups
                | Mnemonic::Movapd
                | Mnemonic::Movupd
                | Mnemonic::Movdqa
                | Mnemonic::Movdqu
        ) && (Register::XMM6..=Register::XMM15).contains(&i.op0_register())
            && (Register::XMM1..=Register::XMM3).contains(&i.op1_register())
        {
            saved |= unseen & (1 << i.op1_register().number());
        }
        for used in info.info(&i).used_registers() {
            let reg = used.register().full_register();
            if (Register::ZMM1..=Register::ZMM3).contains(&reg) {
                unseen &= !(1 << reg.number());
            }
        }
    }
    saved
}

#[test]
fn whole_vector_copy_requires_original_value_on_a_straight_line() {
    let copy = [0x0f, 0x28, 0xf1]; // movaps xmm6,xmm1
    assert_eq!(copied_vectors(0x1000, &copy), 2);
    for prefix in [
        &[0x0f, 0x57, 0xc9][..],
        &[0xeb, 0],
        &[0xc3],
        &[0xe8, 0, 0, 0, 0],
        &[0xc5, 0xf5, 0xef, 0xc9],
    ] {
        assert_eq!(copied_vectors(0x1000, &[prefix, &copy].concat()), 0);
    }
}
