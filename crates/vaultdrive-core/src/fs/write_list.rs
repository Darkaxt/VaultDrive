//! Tracks ciphertext files currently open with unsynced changes (D5, D6).
//!
//! Before the first modification of a file, its ciphertext path is added; it is removed only after
//! the last handle flushes, writes times and syncs the file to disk. If adding fails, the change
//! is refused so no unrecorded write can happen.
use std::io;
use std::path::Path;
use std::sync::Arc;

/// Persistent list of files open for writing, implemented by the host.
pub trait WriteList: Send + Sync + std::fmt::Debug {
    /// Records `ciphertext_path` before the first change to it. Returning an error refuses the
    /// change.
    fn add(&self, ciphertext_path: &Path) -> io::Result<()>;

    /// Removes `ciphertext_path` once its changes are synced to disk or the file is deleted.
    fn remove(&self, ciphertext_path: &Path) -> io::Result<()>;
}

/// Default list that records nothing (for callers without crash recovery, or read-only mounts).
#[derive(Debug, Default)]
pub struct NoopWriteList;

impl WriteList for NoopWriteList {
    fn add(&self, _ciphertext_path: &Path) -> io::Result<()> {
        Ok(())
    }

    fn remove(&self, _ciphertext_path: &Path) -> io::Result<()> {
        Ok(())
    }
}

pub fn noop_write_list() -> Arc<dyn WriteList> {
    Arc::new(NoopWriteList)
}

#[cfg(test)]
pub(crate) mod testing {
    use super::WriteList;
    use std::collections::BTreeMap;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    /// In-memory write list for tests, with injectable write failure.
    #[derive(Debug, Default)]
    pub struct MemoryWriteList {
        entries: Mutex<BTreeMap<PathBuf, usize>>,
        pub fail_adds: AtomicBool,
        /// Every `+path` and `-path` in order, as a crash would find them.
        pub log: Mutex<Vec<(bool, PathBuf)>>,
    }

    impl MemoryWriteList {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn snapshot(&self) -> Vec<PathBuf> {
            self.entries.lock().unwrap().keys().cloned().collect()
        }

        pub fn is_empty(&self) -> bool {
            self.entries.lock().unwrap().is_empty()
        }
    }

    impl WriteList for MemoryWriteList {
        fn add(&self, ciphertext_path: &Path) -> io::Result<()> {
            if self.fail_adds.load(Ordering::SeqCst) {
                return Err(io::Error::other("injected write-list failure"));
            }
            let path = ciphertext_path.to_path_buf();
            self.log.lock().unwrap().push((true, path.clone()));
            *self.entries.lock().unwrap().entry(path).or_insert(0) += 1;
            Ok(())
        }

        fn remove(&self, ciphertext_path: &Path) -> io::Result<()> {
            let path = ciphertext_path.to_path_buf();
            self.log.lock().unwrap().push((false, path.clone()));
            let mut entries = self.entries.lock().unwrap();
            if let Some(count) = entries.get_mut(&path) {
                *count -= 1;
                if *count == 0 {
                    entries.remove(&path);
                }
            }
            Ok(())
        }
    }
}
