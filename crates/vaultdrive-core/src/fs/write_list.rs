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
    use std::collections::BTreeSet;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    /// In-memory write list for tests, with injectable write failure.
    #[derive(Debug, Default)]
    pub struct MemoryWriteList {
        entries: Mutex<BTreeSet<PathBuf>>,
        pub fail_adds: AtomicBool,
    }

    impl MemoryWriteList {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn snapshot(&self) -> Vec<PathBuf> {
            self.entries.lock().unwrap().iter().cloned().collect()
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
            self.entries
                .lock()
                .unwrap()
                .insert(ciphertext_path.to_path_buf());
            Ok(())
        }

        fn remove(&self, ciphertext_path: &Path) -> io::Result<()> {
            self.entries.lock().unwrap().remove(ciphertext_path);
            Ok(())
        }
    }
}
