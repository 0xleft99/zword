//! A large method may occupy many files, independently of the size of
//! a shared sweep pack. The manifest is still the only public handle.
//! Its hash covers the page tree and therefore every byte read from a
//! segment. Pages and directory records can straddle file boundaries.
//! A lookup is published only after all of its segments and its root.
use super::*;

pub(super) const BYTES: u64 = 32 * 1024 * 1024;

pub(super) fn path(dir: &Path, id: &str, part: u64) -> PathBuf {
    dir.join(format!("dex-pages-{id}-{part:x}.seg"))
}

fn staged(temp: &Path, part: u64) -> PathBuf {
    temp.with_file_name(format!("segment-{part}"))
}

fn create(path: &Path) -> io::Result<BufWriter<File>> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map(BufWriter::new)
}

fn sync(out: &mut BufWriter<File>) -> io::Result<()> {
    out.flush()?;
    out.get_ref().sync_all()
}

pub(super) struct Writer<'a> {
    temp: &'a Path,
    file: BufWriter<File>,
    bytes: u64,
    width: u64,
}

impl<'a> Writer<'a> {
    pub(super) fn new(temp: &'a Path, profile: Profile) -> io::Result<Self> {
        let file = create(temp)?;
        Ok(Self {
            temp,
            file,
            bytes: 0,
            width: if profile >= Profile::V8 {
                BYTES
            } else {
                u64::MAX
            },
        })
    }

    pub(super) fn finish(
        mut self,
        root: &Path,
        dir: &Path,
        id: &str,
        logical: u64,
        manifest: &[u8],
    ) -> Result<()> {
        ensure!(self.bytes == logical, "Dalvik page stream length mismatch");
        if logical <= self.width {
            semantic_pack::append_manifest(&mut self.file, logical, manifest)?;
            sync(&mut self.file)?;
            return Ok(());
        }
        sync(&mut self.file)?;
        drop(self.file);
        let count = logical.div_ceil(self.width);
        for part in 0..count {
            let src = staged(self.temp, part);
            let destination = path(dir, id, part);
            match crate::store::publish_new(&src, &destination) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    // A failed publication may have left this part. Never
                    // attach a different file to the new root or overwrite it.
                    let existing = checked_file(&destination, OpenOptions::new().read(true))?;
                    trust::admit_local_cached_file(root, &destination, &existing)?;
                    identical(
                        File::open(&src)?,
                        existing,
                        (logical - part * self.width).min(self.width),
                    )?;
                }
                Err(error) => return Err(error).context("installing a Dalvik page segment"),
            }
        }
        sync_directory(dir)?;
        let mut file = create(self.temp)?;
        semantic_pack::append_manifest(&mut file, 0, manifest)?;
        sync(&mut file)?;
        Ok(())
    }
}

fn identical(a: File, b: File, size: u64) -> Result<()> {
    let hash = |file: File| -> Result<_> {
        let mut hasher = Sha256::new();
        ensure!(
            io::copy(&mut file.take(size + 1), &mut hasher)? == size,
            "invalid Dalvik page segment length"
        );
        Ok(hasher.finalize())
    };
    ensure!(hash(a)? == hash(b)?, "existing Dalvik page segment differs");
    Ok(())
}

impl Write for Writer<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let at = self.bytes % self.width;
        if self.bytes != 0 && at == 0 {
            sync(&mut self.file)?;
            let part = self.bytes / self.width;
            self.file = create(&staged(self.temp, part))?;
            if part == 1 {
                // Close part zero before moving it, including on Windows.
                fs::rename(self.temp, staged(self.temp, 0))?;
            }
        }
        let n = bytes
            .len()
            .min((self.width - at).try_into().unwrap_or(usize::MAX));
        self.file.write_all(&bytes[..n])?;
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// The reader keeps one file open and only authenticates the branches
/// requested. A damaged, unrelated page does not invalidate a good one.
pub(super) struct Reader<'a> {
    pub root: &'a Path,
    pub dir: &'a Path,
    pub id: &'a str,
    pub file: File,
    pub start: u64,
    pub external: Option<u64>,
    pub active: Option<u64>,
}

impl Reader<'_> {
    pub(super) fn read(&mut self, mut at: u64, mut dest: &mut [u8]) -> Result<()> {
        let Some(size) = self.external else {
            self.file.seek(SeekFrom::Start(
                self.start
                    .checked_add(at)
                    .context("Dalvik page address overflow")?,
            ))?;
            return self.file.read_exact(dest).context("reading Dalvik page");
        };
        ensure!(
            at <= size && dest.len() as u64 <= size - at,
            "Dalvik page outside segments"
        );
        while !dest.is_empty() {
            let part = at / BYTES;
            let offset = at % BYTES;
            if self.active != Some(part) {
                let file_path = path(self.dir, self.id, part);
                let file = checked_file(&file_path, OpenOptions::new().read(true))?;
                trust::admit_local_cached_file(self.root, &file_path, &file)?;
                ensure!(
                    file.metadata()?.len() == (size - part * BYTES).min(BYTES),
                    "invalid Dalvik page segment length"
                );
                self.file = file;
                self.active = Some(part);
            }
            let take = dest.len().min((BYTES - offset) as usize);
            self.file.seek(SeekFrom::Start(offset))?;
            self.file.read_exact(&mut dest[..take])?;
            at += take as u64;
            dest = &mut dest[take..];
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn cross_file_ranges_are_exact_and_existing_parts_must_match() -> Result<()> {
    let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-segments"))?;
    let root = staging.directory();
    let id = &digest(b"segment test");
    let dir = object_directory(root, id, true)?;
    let len = BYTES + 3;
    let put = |name: &str, data: &[u8; 6]| -> Result<_> {
        let work = root.join(name);
        fs::create_dir(&work)?;
        let temp = work.join("pending");
        let mut out = Writer::new(&temp, Profile::V8)?;
        // A sparse first file exercises the real cut point without generating
        // hundreds of thousands of instructions in the unit test.
        out.file.seek(SeekFrom::Start(BYTES - 3))?;
        out.bytes = BYTES - 3;
        out.write_all(data)?;
        out.finish(root, &dir, id, len, b"{}")?;
        Ok(temp)
    };
    let manifest = put("first", b"abcdef")?;
    assert!(manifest.metadata()?.len() < BYTES);
    assert_eq!(path(&dir, id, 0).metadata()?.len(), BYTES);
    assert_eq!(path(&dir, id, 1).metadata()?.len(), 3);
    let mut reader = Reader {
        root,
        dir: &dir,
        id,
        file: File::open(&manifest)?,
        start: 0,
        external: Some(len),
        active: None,
    };
    let mut data = [0; 6];
    reader.read(BYTES - 3, &mut data)?;
    assert_eq!(&data, b"abcdef");
    assert_eq!(reader.active, Some(1));
    reader.read(BYTES - 6, &mut data)?;
    assert_eq!(&data, b"\0\0\0abc");
    assert_eq!(reader.active, Some(0));
    assert!(reader.read(BYTES - 2, &mut data).is_err());
    assert!(reader.read(u64::MAX, &mut data).is_err());
    put("retry", b"abcdef")?;
    assert!(put("collision", b"abcdeg").is_err());
    assert!(!root.join("collision").join("pending").exists());
    assert_eq!(fs::read(path(&dir, id, 1))?, b"def");
    fs::write(path(&dir, id, 1), b"de")?;
    assert!(reader.read(BYTES - 3, &mut data).is_err());
    Ok(())
}
