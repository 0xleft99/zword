//! Range reads for a physical DEX. Logical 041 headers and CompactDEX data
//! keep physical coordinates. Only a digest-pinned snapshot requires a full
//! sequential pass. In that pass retain *hashes*, not the entire input.
//!
//! Recheck each page as it enters the cache, including after eviction. The
//! file may be concurrently modified, even if its name and length are fixed.
//! The decoder can only see bytes from the verified snapshot or an error.
use super::{ReadResult, failure};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::VecDeque,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    ops::Range,
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

const PAGE: usize = 64 * 1024;
const CACHE_PAGES: usize = 16;
const SMALL: usize = CACHE_PAGES * PAGE;
/// The physical size field (container_size for DEX 041) is unsigned 32-bit.
pub const FORMAT_BYTES: u64 = u32::MAX as u64;
pub(crate) const FORMAT_LIMIT: &str = "DEX file size exceeds the 32-bit format range";

pub struct DexFile {
    backing: Backing,
    len: usize,
}
enum Backing {
    Small(Vec<u8>),
    Paged(PagedFile),
}
struct PagedFile {
    state: Mutex<State>,
    hashes: Option<Vec<[u8; 32]>>,
    error: AtomicBool,
    len: usize,
}
struct State {
    file: File,
    pages: VecDeque<(usize, Vec<u8>)>,
}

impl DexFile {
    /// Open for inspection without taking ownership of the entire image.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        Self::read(file, size, None)
    }

    pub(crate) fn verified(file: File, size: u64, id: &str) -> io::Result<Self> {
        Self::read(file, size, Some(id))
    }

    fn read(mut file: File, size: u64, id: Option<&str>) -> io::Result<Self> {
        if size > FORMAT_BYTES {
            return Err(io::Error::new(io::ErrorKind::Unsupported, FORMAT_LIMIT));
        }
        let len = usize::try_from(size)
            .map_err(|_| io::Error::new(io::ErrorKind::Unsupported, FORMAT_LIMIT))?;
        if file.metadata()?.len() != size {
            return Err(changed());
        }
        let backing = if len <= SMALL {
            let mut bytes = vec![0; len];
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut bytes)?;
            if id.is_some_and(|id| format!("{:x}", Sha256::digest(&bytes)) != id) {
                return Err(changed());
            }
            if file.metadata()?.len() != size {
                return Err(changed());
            }
            Backing::Small(bytes)
        } else {
            let hashes = if let Some(id) = id {
                file.seek(SeekFrom::Start(0))?;
                let mut full = Sha256::new();
                let mut hashes = Vec::with_capacity(len.div_ceil(PAGE));
                let mut buf = vec![0; PAGE];
                for start in (0..len).step_by(PAGE) {
                    let part = &mut buf[..(len - start).min(PAGE)];
                    file.read_exact(part)?;
                    full.update(&*part);
                    hashes.push(Sha256::digest(&*part).into());
                }
                if format!("{:x}", full.finalize()) != id {
                    return Err(changed());
                }
                Some(hashes)
            } else {
                None
            };
            Backing::Paged(PagedFile {
                state: Mutex::new(State {
                    file,
                    pages: VecDeque::with_capacity(CACHE_PAGES),
                }),
                hashes,
                error: AtomicBool::new(false),
                len,
            })
        };
        let result = Self { backing, len };
        result.check()?;
        Ok(result)
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn view(&self) -> DexBytes<'_> {
        match &self.backing {
            Backing::Small(data) => data.into(),
            Backing::Paged(file) => DexBytes {
                source: Source::File(file),
                start: 0,
                len: self.len,
            },
        }
    }
    pub(crate) fn check(&self) -> io::Result<()> {
        if let Backing::Paged(pages) = &self.backing {
            pages.check()?;
        }
        Ok(())
    }
}
fn changed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "DEX snapshot digest or size mismatch",
    )
}
impl PagedFile {
    fn state(&self) -> io::Result<std::sync::MutexGuard<'_, State>> {
        if self.error.load(Ordering::Relaxed) {
            return Err(changed());
        }
        self.state
            .lock()
            .map_err(|_| io::Error::other("DEX page cache lock poisoned"))
    }
    fn check(&self) -> io::Result<()> {
        if self.state()?.file.metadata()?.len() != self.len as u64 {
            return Err(changed());
        }
        Ok(())
    }
    fn copy(&self, mut start: usize, mut out: &mut [u8]) -> io::Result<()> {
        let mut state = self.state()?;
        while !out.is_empty() {
            let key = start / PAGE;
            if let Some(index) = state.pages.iter().position(|(page, _)| *page == key) {
                if index != 0 {
                    let hit = state.pages.remove(index).expect("cached page position");
                    state.pages.push_front(hit);
                }
            } else {
                let offset = key * PAGE;
                let mut bytes = if state.pages.len() == CACHE_PAGES {
                    state.pages.pop_back().expect("full page cache").1
                } else {
                    Vec::new()
                };
                bytes.resize((self.len - offset).min(PAGE), 0);
                state.file.seek(SeekFrom::Start(offset as u64))?;
                state.file.read_exact(&mut bytes)?;
                if let Some(hashes) = &self.hashes
                    && <[u8; 32]>::from(Sha256::digest(&bytes)) != hashes[key]
                {
                    return Err(changed());
                }
                state.pages.push_front((key, bytes));
            }
            let src = &state.pages[0].1[start % PAGE..];
            let n = src.len().min(out.len());
            out[..n].copy_from_slice(&src[..n]);
            out = &mut out[n..];
            start += n;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Source<'a> {
    Slice(&'a [u8]),
    File(&'a PagedFile),
}
/// A checked, borrowed view. No indexing operation implicitly materializes
/// a file. Subviews use the same page cache and constant storage.
#[derive(Clone, Copy)]
pub struct DexBytes<'a> {
    source: Source<'a>,
    start: usize,
    len: usize,
}

impl<'a> From<&'a [u8]> for DexBytes<'a> {
    fn from(value: &'a [u8]) -> Self {
        Self {
            source: Source::Slice(value),
            start: 0,
            len: value.len(),
        }
    }
}
impl<'a> From<&'a Vec<u8>> for DexBytes<'a> {
    fn from(value: &'a Vec<u8>) -> Self {
        value.as_slice().into()
    }
}
impl<'a, const N: usize> From<&'a [u8; N]> for DexBytes<'a> {
    fn from(value: &'a [u8; N]) -> Self {
        value.as_slice().into()
    }
}
impl<'a> From<&'a DexFile> for DexBytes<'a> {
    fn from(value: &'a DexFile) -> Self {
        value.view()
    }
}
impl<'a> DexBytes<'a> {
    pub fn len(self) -> usize {
        self.len
    }
    pub fn is_empty(self) -> bool {
        self.len == 0
    }
    pub(crate) fn sub(self, r: Range<usize>) -> Option<Self> {
        (r.start <= r.end && r.end <= self.len).then(|| Self {
            source: self.source,
            start: self.start + r.start,
            len: r.end - r.start,
        })
    }
    pub(crate) fn slice(self) -> Option<&'a [u8]> {
        match self.source {
            Source::Slice(data) => Some(&data[self.start..self.start + self.len]),
            Source::File(_) => None,
        }
    }
    pub(crate) fn window(self, r: Range<usize>) -> ReadResult<Cow<'a, [u8]>> {
        let offset = r.start;
        let part = self
            .sub(r)
            .ok_or_else(|| failure(offset, "DEX byte range out of bounds"))?;
        if let Some(bytes) = part.slice() {
            return Ok(Cow::Borrowed(bytes));
        }
        let mut out = Vec::new();
        out.try_reserve_exact(part.len)
            .map_err(|_| failure(offset, "could not reserve DEX read window"))?;
        out.resize(part.len, 0);
        part.copy(0, &mut out)?;
        Ok(Cow::Owned(out))
    }
    fn copy(self, at: usize, out: &mut [u8]) -> ReadResult<()> {
        if at > self.len || out.len() > self.len - at {
            return Err(failure(at, "DEX byte range out of bounds"));
        }
        let offset = self.start + at;
        match self.source {
            Source::Slice(bytes) => out.copy_from_slice(&bytes[offset..offset + out.len()]),
            Source::File(file) => {
                if file.copy(offset, out).is_err() {
                    file.error.store(true, Ordering::Relaxed);
                    return Err(failure(offset, "unable to read or verify DEX page"));
                }
            }
        }
        Ok(())
    }
    pub(crate) fn array<const N: usize>(self, at: usize) -> ReadResult<[u8; N]> {
        let mut buf = [0; N];
        self.copy(at, &mut buf)?;
        Ok(buf)
    }
    pub(crate) fn u16(self, at: usize) -> ReadResult<u16> {
        Ok(u16::from_le_bytes(self.array(at)?))
    }
    pub(crate) fn u32(self, at: usize) -> ReadResult<u32> {
        Ok(u32::from_le_bytes(self.array(at)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dex, store::Materialization};
    use std::{
        fs::{self, OpenOptions},
        io::Write,
    };

    #[test]
    fn lookup_after_a_large_gap_reads_only_touched_pages() -> anyhow::Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-late"))?;
        let path = staging.directory().join("late.dex");
        let mut bytes = dex::tests::fixture();
        // The code header and its instructions are on different pages;
        // the map is after the late code. Physical offsets never get rebased.
        let code = 64 * 1024 * 1024 + PAGE - 16;
        let delta = code - 228;
        for (at, value) in [
            (32, 376 + delta),
            (52, 252 + delta),
            (104, 180 + delta),
            (360, code),
            (372, 252 + delta),
        ] {
            bytes[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
        }
        let mut f = File::create(&path)?;
        f.write_all(&bytes[..222])?;
        let mut offset = code;
        while offset >= 128 {
            f.write_all(&[(offset as u8) | 0x80])?;
            offset >>= 7;
        }
        f.write_all(&[offset as u8])?;
        f.write_all(&bytes[224..228])?;
        f.seek(SeekFrom::Start(code as u64))?;
        f.write_all(&bytes[228..])?;
        drop(f);
        let file = DexFile::open(&path)?;
        let Backing::Paged(cache) = &file.backing else {
            panic!("whole file buffered")
        };
        assert!(cache.state()?.pages.is_empty());
        let info = dex::inspect(&file, 0, 2, 0, 2);
        assert!(info.issue.is_none(), "{:?}", info.issue);
        assert_eq!(dex::method_inventory(&file).unwrap().len(), 2);
        let page = dex::method_instructions(&file, 0, 0, 2, 1);
        let last = &page.instructions.as_ref().unwrap().items[0];
        assert_eq!(last.file_offset, code + 20);
        assert_eq!(last.mnemonic, "return-void");
        assert!(cache.state()?.pages.len() <= 3);
        Ok(())
    }

    #[test]
    fn a_verified_page_is_rechecked_after_eviction_even_for_an_in_place_write() -> anyhow::Result<()>
    {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-evict"))?;
        let path = staging.directory().join("test.dex");
        let mut bytes = vec![0; SMALL + PAGE + 5];
        bytes[PAGE - 2..PAGE + 2].copy_from_slice(&[1, 2, 3, 4]);
        fs::write(&path, &bytes)?;
        let digest = crate::dex_store::digest(&bytes);
        let file = DexFile::verified(File::open(&path)?, bytes.len() as u64, &digest)?;
        let view = file.view();
        assert_eq!(view.u32(PAGE - 2).unwrap(), 0x04030201);
        assert_eq!(&*view.window(PAGE - 2..PAGE + 2).unwrap(), &[1, 2, 3, 4]);
        assert!(view.u32(bytes.len() - 3).is_err());
        for start in (0..bytes.len()).step_by(PAGE) {
            view.u16(start).unwrap();
        }
        let Backing::Paged(cache) = &file.backing else {
            panic!("expected paged input")
        };
        assert_eq!(cache.state()?.pages.len(), CACHE_PAGES);
        let mut other = OpenOptions::new().write(true).open(&path)?;
        other.write_all(&[42])?;
        drop(other);
        assert!(view.u16(0).is_err());
        assert!(file.check().is_err());
        assert!(view.u16(PAGE * 2).is_err());
        Ok(())
    }

    #[test]
    fn paged_reads_fail_closed_on_short_files_and_format_overflow() -> anyhow::Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-short"))?;
        let path = staging.directory().join("test.dex");
        let file = File::create(&path)?;
        file.set_len((SMALL + 4) as u64)?;
        let source = DexFile::open(&path)?;
        file.set_len(19)?;
        assert!(source.view().u32(SMALL).is_err());
        assert!(source.check().is_err());
        assert!(
            matches!(DexFile::read(File::open(&path)?,FORMAT_BYTES+1,None),Err(error) if error.kind()==io::ErrorKind::Unsupported)
        );
        Ok(())
    }
}
