//! A storage for tests that lives under a made-up root and can fail on demand. Code that went
//! around [`Storage`](super::Storage) would look for the made-up paths on the real disk and fail.
use super::{
    DirEntry, FileId, FileTimes, LocalStorage, Metadata, OpenFlags, StorageBackend, StorageFile,
};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub const NO_LIMIT: usize = usize::MAX;

#[derive(Debug)]
pub struct Faults {
    /// How many more bytes file writes accept before they fail.
    pub writable_bytes: AtomicUsize,
    pub fail_renames: AtomicBool,
    /// So many more renames work, the next one fails, and those after it work again.
    pub renames_until_failure: AtomicUsize,
    /// When a file with the first name is removed, one with the second appears beside it.
    pub arrives_when_removed: Mutex<Option<(&'static str, &'static str)>>,
    /// The next file that is synced under a temporary name is replaced by one with these bytes.
    pub replaces_synced_draft: Mutex<Option<Vec<u8>>>,
    /// How often a file was read from.
    pub reads: AtomicUsize,
    /// What was read is not returned while it is set, and how often that happened.
    pub hold_answers: AtomicBool,
    pub held_answers: AtomicUsize,
    /// How often something was asked by its path.
    pub lookups: AtomicUsize,
    pub hide_file_ids: AtomicBool,
    /// Puts a file with this name next to a `dirid.c9r` that is removed, like a sync client whose
    /// change arrives at that moment.
    pub arrives_with_removed_dir_id: Mutex<Option<String>>,
    /// Everything fails, as on a drive that is gone.
    pub gone: AtomicBool,
    /// A directory that is there but cannot be listed.
    pub unlistable: Mutex<Option<PathBuf>>,
    /// Reads from this position on do not return while it is set.
    pub hang_from: AtomicU64,
    /// Durable file contents as of the last `sync_all` / `sync_data`, keyed by real path on disk.
    /// `power_cut()` reverts every tracked file to its last synced bytes.
    durable: Mutex<HashMap<PathBuf, Vec<u8>>>,
    /// Total `sync_all` calls observed.
    pub syncs: AtomicUsize,
    /// When a `name.c9s` file is renamed into this `.c9s` directory, puts a foreign `contents.c9r`
    /// there, simulating a sync client racing with a shortened-name publish.
    pub arrives_on_c9s_name: Mutex<Option<(PathBuf, Vec<u8>)>>,
}

impl Default for Faults {
    fn default() -> Self {
        Self {
            writable_bytes: AtomicUsize::new(NO_LIMIT),
            fail_renames: AtomicBool::new(false),
            renames_until_failure: AtomicUsize::new(NO_LIMIT),
            arrives_when_removed: Mutex::new(None),
            replaces_synced_draft: Mutex::new(None),
            reads: AtomicUsize::new(0),
            hold_answers: AtomicBool::new(false),
            held_answers: AtomicUsize::new(0),
            lookups: AtomicUsize::new(0),
            hide_file_ids: AtomicBool::new(false),
            arrives_with_removed_dir_id: Mutex::new(None),
            gone: AtomicBool::new(false),
            unlistable: Mutex::new(None),
            hang_from: AtomicU64::new(u64::MAX),
            durable: Mutex::new(HashMap::new()),
            syncs: AtomicUsize::new(0),
            arrives_on_c9s_name: Mutex::new(None),
        }
    }
}

impl Faults {
    /// Simulates a sudden power cut: every file modified since its last `sync_all`/`sync_data`
    /// reverts to the bytes that were durable at that last sync.
    pub fn power_cut(&self) {
        let snapshot = self.durable.lock().unwrap().clone();
        for (real, bytes) in snapshot {
            if real.is_file() {
                let _ = std::fs::write(&real, &bytes);
            }
        }
    }

    fn record_initial(&self, real: &Path) {
        let mut durable = self.durable.lock().unwrap();
        durable
            .entry(real.to_path_buf())
            .or_insert_with(|| std::fs::read(real).unwrap_or_default());
    }

    fn mark_durable(&self, real: &Path) {
        if let Ok(bytes) = std::fs::read(real) {
            self.durable
                .lock()
                .unwrap()
                .insert(real.to_path_buf(), bytes);
        }
    }

    fn rename_durable(&self, from: &Path, to: &Path) {
        let mut durable = self.durable.lock().unwrap();
        if let Some(bytes) = durable.remove(from) {
            durable.insert(to.to_path_buf(), bytes);
        }
    }

    fn remove_durable(&self, real: &Path) {
        self.durable.lock().unwrap().remove(real);
    }
}

#[derive(Debug)]
pub struct TestStorage {
    real: PathBuf,
    pub faults: Arc<Faults>,
}

/// Where a [`TestStorage`] pretends to be. Absolute, because the core makes its paths absolute.
pub fn virtual_root() -> PathBuf {
    std::path::absolute("vaultdrive-virtual-root").unwrap()
}

impl TestStorage {
    pub fn new(real: &Path) -> Self {
        Self {
            real: real.to_path_buf(),
            faults: Arc::default(),
        }
    }

    fn map(&self, path: &Path) -> io::Result<PathBuf> {
        self.faults.lookups.fetch_add(1, Ordering::SeqCst);
        if self.faults.gone.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected: the storage is gone"));
        }
        let rest = path
            .strip_prefix(virtual_root())
            .map_err(|_| io::Error::other(format!("{} is outside the storage", path.display())))?;
        Ok(self.real.join(rest))
    }

    fn check_rename(&self) -> io::Result<()> {
        if self.faults.fail_renames.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected rename failure"));
        }
        let left = &self.faults.renames_until_failure;
        match left.load(Ordering::SeqCst) {
            NO_LIMIT => {}
            0 => {
                left.store(NO_LIMIT, Ordering::SeqCst);
                return Err(io::Error::other("injected rename failure"));
            }
            n => left.store(n - 1, Ordering::SeqCst),
        }
        Ok(())
    }
}

struct TestFile {
    inner: Box<dyn StorageFile>,
    real: PathBuf,
    faults: Arc<Faults>,
}

impl StorageFile for TestFile {
    fn read_at(&self, buf: &mut [u8], position: u64) -> io::Result<usize> {
        self.faults.reads.fetch_add(1, Ordering::SeqCst);
        while position >= self.faults.hang_from.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let read = self.inner.read_at(buf, position);
        if self.faults.hold_answers.load(Ordering::SeqCst) {
            self.faults.held_answers.fetch_add(1, Ordering::SeqCst);
            while self.faults.hold_answers.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        read
    }
    fn write_at(&self, buf: &[u8], position: u64) -> io::Result<usize> {
        let left = self.faults.writable_bytes.load(Ordering::SeqCst);
        if left == NO_LIMIT {
            return self.inner.write_at(buf, position);
        }
        if left == 0 {
            return Err(io::Error::other("injected write failure"));
        }
        let n = self.inner.write_at(&buf[..buf.len().min(left)], position)?;
        self.faults.writable_bytes.store(left - n, Ordering::SeqCst);
        Ok(n)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }
    fn sync_all(&self) -> io::Result<()> {
        self.inner.sync_all()?;
        self.faults.syncs.fetch_add(1, Ordering::SeqCst);
        self.faults.mark_durable(&self.real);
        if self.real.extension().is_some_and(|e| e == "vdtmp") {
            if let Some(bytes) = self.faults.replaces_synced_draft.lock().unwrap().take() {
                let incoming = self.real.with_extension("incoming");
                std::fs::write(&incoming, bytes)?;
                std::fs::rename(&incoming, &self.real)?;
            }
        }
        Ok(())
    }
    fn sync_data(&self) -> io::Result<()> {
        self.inner.sync_data()?;
        self.faults.mark_durable(&self.real);
        Ok(())
    }
    fn metadata(&self) -> io::Result<Metadata> {
        self.inner.metadata()
    }
    fn set_times(&self, times: FileTimes) -> io::Result<()> {
        self.inner.set_times(times)
    }
    fn file_id(&self) -> io::Result<Option<FileId>> {
        if self.faults.hide_file_ids.load(Ordering::SeqCst) {
            return Ok(None);
        }
        self.inner.file_id()
    }
}

impl StorageBackend for TestStorage {
    fn metadata(&self, path: &Path) -> io::Result<Metadata> {
        LocalStorage.metadata(&self.map(path)?)
    }
    fn symlink_metadata(&self, path: &Path) -> io::Result<Metadata> {
        LocalStorage.symlink_metadata(&self.map(path)?)
    }
    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        if self.faults.unlistable.lock().unwrap().as_deref() == Some(path) {
            return Err(io::Error::other("injected: cannot be listed"));
        }
        Ok(LocalStorage
            .read_dir(&self.map(path)?)?
            .into_iter()
            .map(|e| DirEntry::new(path.join(e.file_name()), e.metadata().clone()))
            .collect())
    }
    fn create_dir(&self, path: &Path) -> io::Result<()> {
        LocalStorage.create_dir(&self.map(path)?)
    }
    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        LocalStorage.create_dir_all(&self.map(path)?)
    }
    fn remove_dir(&self, path: &Path) -> io::Result<()> {
        LocalStorage.remove_dir(&self.map(path)?)
    }
    fn remove_file(&self, path: &Path) -> io::Result<()> {
        let real = self.map(path)?;
        LocalStorage.remove_file(&real)?;
        self.faults.remove_durable(&real);
        let mut arrival = self.faults.arrives_when_removed.lock().unwrap();
        if arrival.is_some_and(|(gone, _)| real.ends_with(gone)) {
            let (_, name) = arrival.take().unwrap();
            std::fs::write(real.with_file_name(name), b"new")?;
        }
        drop(arrival);
        if real.ends_with(crate::constants::DIR_ID_BACKUP_FILE_NAME) {
            if let Some(name) = self
                .faults
                .arrives_with_removed_dir_id
                .lock()
                .unwrap()
                .take()
            {
                std::fs::write(real.with_file_name(name), b"new")?;
            }
        }
        Ok(())
    }
    fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        LocalStorage.remove_dir_all(&self.map(path)?)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.check_rename()?;
        let (f, t) = (self.map(from)?, self.map(to)?);
        LocalStorage.rename(&f, &t)?;
        self.faults.rename_durable(&f, &t);
        if to.file_name() == Some(std::ffi::OsStr::new(crate::constants::INFLATED_FILE_NAME)) {
            if let Some(parent) = to.parent() {
                let mut guard = self.faults.arrives_on_c9s_name.lock().unwrap();
                if guard.as_ref().is_some_and(|(p, _)| p == parent) {
                    let (_, bytes) = guard.take().unwrap();
                    let _ = std::fs::write(
                        t.parent()
                            .unwrap()
                            .join(crate::constants::CONTENTS_FILE_NAME),
                        bytes,
                    );
                }
            }
        }
        Ok(())
    }
    fn rename_noreplace(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.check_rename()?;
        let (f, t) = (self.map(from)?, self.map(to)?);
        LocalStorage.rename_noreplace(&f, &t)?;
        self.faults.rename_durable(&f, &t);
        Ok(())
    }
    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        LocalStorage.copy(&self.map(from)?, &self.map(to)?)
    }
    fn open(&self, path: &Path, flags: OpenFlags) -> io::Result<Box<dyn StorageFile>> {
        let real = self.map(path)?;
        if flags.write {
            self.faults.record_initial(&real);
        }
        let inner = LocalStorage.open(&real, flags)?;
        Ok(Box::new(TestFile {
            inner,
            real,
            faults: self.faults.clone(),
        }))
    }
    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        LocalStorage.sync_dir(&self.map(path)?)
    }
    fn set_times(&self, path: &Path, times: FileTimes) -> io::Result<()> {
        LocalStorage.set_times(&self.map(path)?, times)
    }
    fn file_id(&self, path: &Path) -> io::Result<Option<FileId>> {
        if self.faults.hide_file_ids.load(Ordering::SeqCst) {
            return Ok(None);
        }
        LocalStorage.file_id(&self.map(path)?)
    }
}
