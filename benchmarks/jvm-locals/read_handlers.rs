//! Optional JDK 17 exception-table checks for read_sweep.rs.
use super::{BufRead, BufReader, File, Name, Path, jvm_store, word};

pub struct Handlers {
    index: BufReader<File>,
    methods: usize,
    entries: usize,
    catch_all: usize,
    pages: usize,
    long: usize,
    tail: usize,
}

impl Handlers {
    pub fn open(methods: &Path) -> Self {
        Self {
            index: BufReader::new(File::open(methods.with_file_name("handlers.idx")).unwrap()),
            methods: 0,
            entries: 0,
            catch_all: 0,
            pages: 0,
            long: 0,
            tail: 0,
        }
    }

    pub fn verify(&mut self, root: &Path, meta: &jvm_store::JvmMetadata, pin: &str, end: usize) {
        let n = word(&mut self.index);
        let Some(code) = &meta.method.as_ref().unwrap().code else {
            assert_eq!(n, 0);
            assert!(meta.exception_table.is_empty());
            return;
        };
        assert_eq!(usize::from(code.exception_table_count), n);
        assert_eq!(code.exception_table_offset, end + 2);
        assert!(meta.exception_table.len() <= n);
        if n == 0 {
            return;
        }
        self.methods += 1;
        self.long += usize::from(n > 64);
        self.tail += n.saturating_sub(64);
        let mut seen = 0;
        while seen < n {
            // A stride not aligned to the writer's chunks exercises boundary pages.
            let page =
                jvm_store::handler_page(root, &meta.binary_id, meta.method_index, pin, seen, 17)
                    .unwrap();
            self.pages += 1;
            assert_eq!(page.binary_id, meta.binary_id);
            assert_eq!(page.artifact_id, pin);
            assert_eq!(page.method_index, meta.method_index);
            assert_eq!(page.status, meta.status);
            assert_eq!(page.schema_version, meta.schema_version);
            assert_eq!(page.declared_count, n);
            assert_eq!(page.available_count, n);
            assert_eq!(page.code_length, code.byte_length);
            assert_eq!(page.table_file_offset, Some(end + 2));
            assert_eq!(page.offset, seen);
            assert_eq!(page.entries.len(), (n - seen).min(17));
            for entry in page.entries {
                assert_eq!(entry.file_offset, end + 2 + seen * 8);
                assert_eq!(entry.start_offset, word(&mut self.index));
                assert_eq!(entry.end_offset, word(&mut self.index));
                assert_eq!(entry.handler_offset, word(&mut self.index));
                let catch = word(&mut self.index);
                assert_eq!(usize::from(entry.catch_type_index), catch);
                if catch == 0 {
                    assert!(entry.catch_type.is_none());
                    self.catch_all += 1;
                } else {
                    Name::read(&mut self.index).check(entry.catch_type.as_ref().unwrap());
                }
                seen += 1;
            }
            assert_eq!(page.next_offset, (seen < n).then_some(seen));
        }
        self.entries += n;
    }

    pub fn finish(mut self) {
        assert!(self.index.fill_buf().unwrap().is_empty());
        print!(
            " {} {} {} {} {} {}",
            self.methods, self.entries, self.catch_all, self.pages, self.long, self.tail
        );
    }
}
