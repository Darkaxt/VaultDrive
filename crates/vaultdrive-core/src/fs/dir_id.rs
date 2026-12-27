//! `DirectoryIdLoader`/`DirectoryIdProvider` (dir.c9r → directory id, cached) and `DirectoryIdBackup`
//! (`dirid.c9r`: the directory id encrypted like file content, inside its own content directory).
use super::ciphertext_path::CiphertextDirectory;
use super::claims::Claims;
use super::events::{EventSink, FilesystemEvent};
use super::expiring::ExpiringMap;
use crate::constants::{DIR_ID_BACKUP_FILE_NAME, MAX_DIR_ID_LENGTH};
use crate::crypto::rng::Rng;
use crate::crypto::stream::{decrypt_all, encrypt_all};
use crate::error::{CoreError, Result};
use crate::storage::Storage;
use crate::Cryptor;
use data_encoding::BASE32;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// `DirectoryIdLoader.MAX_DIR_ID_LENGTH` (the loader tolerates more than the 36 chars of a UUID).
pub const MAX_DIR_FILE_LENGTH: u64 = 1000;

/// Caches every directory id it has read. cryptofs caches these forever; a mount runs for days, so
/// an entry here expires after [`DIR_CACHE_TTL`](super::DIR_CACHE_TTL) like the mapper's -- and
/// because the mapper's own cache (`path_mapper.rs`) re-caches a mapping from a still-fresh id
/// after `invalidate_path_mapping`, a mapping can carry a dir id read up to 2 * `DIR_CACHE_TTL`
/// (40 s) earlier, not just `DIR_CACHE_TTL` (20 s).
pub struct DirIdLoader {
    storage: Storage,
    events: EventSink,
    cache: Mutex<ExpiringMap<PathBuf, CachedId>>,
    /// How often everything that was read was forgotten, changed with `cache` locked. What was read
    /// before that must not be remembered after it.
    purges: AtomicU64,
    claims: Claims,
}

#[derive(Debug, Clone)]
struct CachedId {
    id: String,
    /// Read from the file. Otherwise the file was missing and this is the id it would get.
    read: bool,
}

impl std::fmt::Debug for DirIdLoader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirIdLoader")
            .field("cached", &super::lock(&self.cache).len())
            .finish()
    }
}

impl DirIdLoader {
    pub fn new(storage: Storage, events: EventSink) -> Self {
        Self {
            storage,
            events,
            cache: Mutex::new(ExpiringMap::new()),
            purges: AtomicU64::new(0),
            claims: Claims::default(),
        }
    }

    /// Ages every cached id by `d`.
    #[cfg(test)]
    pub(crate) fn advance(&self, d: std::time::Duration) {
        super::lock(&self.cache).advance(d);
    }

    /// Reads `dir.c9r`. A missing file yields a fresh random UUID (which is cached, so a later
    /// `create_dir` writes exactly that id); empty or oversized files are broken.
    ///
    /// The path is claimed during the read, so a miss loads exactly once: two threads that race on a
    /// *missing* `dir.c9r` would otherwise invent two different random UUIDs and one of them would
    /// create the directory under an id nobody else can find. Other paths do not wait. A
    /// `BrokenDirFile` event is emitted under the claim -- an event sink must not call back into the
    /// file system.
    pub fn load(&self, dir_file: &Path) -> io::Result<String> {
        if let Some(cached) = self.cached(dir_file) {
            return Ok(cached.id);
        }
        let _claim = self.claims.claim(&[dir_file]);
        if let Some(cached) = self.cached(dir_file) {
            return Ok(cached.id);
        }
        Ok(match self.read_and_remember(dir_file)? {
            Some(id) => id,
            None => self.remember(dir_file, uuid::Uuid::new_v4().to_string(), false),
        })
    }

    /// Like [`load`](Self::load) for a directory that is there: a missing `dir.c9r` is `NotFound`,
    /// and an id that was made up for it before does not count.
    pub fn load_existing(&self, dir_file: &Path) -> io::Result<String> {
        if let Some(cached) = self.cached(dir_file).filter(|c| c.read) {
            return Ok(cached.id);
        }
        let _claim = self.claims.claim(&[dir_file]);
        if let Some(cached) = self.cached(dir_file).filter(|c| c.read) {
            return Ok(cached.id);
        }
        self.read_and_remember(dir_file)?
            .ok_or_else(|| super::not_found(dir_file.display()))
    }

    /// The id as it is stored now, whatever is remembered; `None` if there is none.
    pub fn read_now(&self, dir_file: &Path) -> io::Result<Option<String>> {
        self.read_id(dir_file)
    }

    /// Reads again if everything is forgotten meanwhile, because the answer may be from before that.
    fn read_and_remember(&self, dir_file: &Path) -> io::Result<Option<String>> {
        loop {
            let purges = self.purges.load(Ordering::SeqCst);
            let id = self.read_id(dir_file)?;
            let mut cache = super::lock(&self.cache);
            if self.purges.load(Ordering::SeqCst) != purges {
                continue;
            }
            if let Some(id) = &id {
                let now = cache.now();
                let cached = CachedId {
                    id: id.clone(),
                    read: true,
                };
                cache.insert(dir_file.to_path_buf(), cached, now);
            }
            return Ok(id);
        }
    }

    fn cached(&self, dir_file: &Path) -> Option<CachedId> {
        super::lock(&self.cache).get(dir_file).cloned()
    }

    fn remember(&self, dir_file: &Path, id: String, read: bool) -> String {
        let mut cache = super::lock(&self.cache);
        let now = cache.now();
        let cached = CachedId {
            id: id.clone(),
            read,
        };
        cache.insert(dir_file.to_path_buf(), cached, now);
        id
    }

    /// `None` if the file is missing. One open is all this costs: it runs once per directory in
    /// every listing.
    fn read_id(&self, dir_file: &Path) -> io::Result<Option<String>> {
        let bytes = match self
            .storage
            .read_up_to(dir_file, MAX_DIR_FILE_LENGTH as usize + 1)
        {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if bytes.is_empty() {
            (self.events)(FilesystemEvent::BrokenDirFile {
                ciphertext_path: dir_file.to_path_buf(),
            });
            return Err(super::invalid_data(format!(
                "Invalid, empty directory file: {}",
                dir_file.display()
            )));
        }
        if bytes.len() as u64 > MAX_DIR_FILE_LENGTH {
            (self.events)(FilesystemEvent::BrokenDirFile {
                ciphertext_path: dir_file.to_path_buf(),
            });
            return Err(super::invalid_data(format!(
                "Unexpectedly large directory file: {}",
                dir_file.display()
            )));
        }
        Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
    }

    pub fn delete(&self, dir_file: &Path) {
        let _claim = self.claims.claim(&[dir_file]);
        super::lock(&self.cache).remove(dir_file);
    }

    /// Forgets an id that was read, because somebody else changed the node it came from; says whether
    /// there was one. An id made up for a missing file stays: only this process knows it.
    pub fn forget_read(&self, dir_file: &Path) -> bool {
        let _claim = self.claims.claim(&[dir_file]);
        let mut cache = super::lock(&self.cache);
        let read = cache.get(dir_file).is_some_and(|c| c.read);
        read && cache.remove(dir_file).is_some()
    }

    /// Like [`forget_read`](Self::forget_read) for all of them.
    pub fn forget_all_read(&self) {
        let mut cache = super::lock(&self.cache);
        self.purges.fetch_add(1, Ordering::SeqCst);
        cache.retain(|_, id| !id.read);
    }

    /// `DirectoryIdProvider.move`: transfers a cached id to the new dir file path (with its load
    /// time, so a rename does not extend its life).
    pub fn move_id(&self, src: &Path, dst: &Path) {
        let _claim = self.claims.claim(&[src, dst]);
        let mut cache = super::lock(&self.cache);
        if let Some((loaded, id)) = cache.remove(src) {
            cache.insert(dst.to_path_buf(), id, loaded);
        }
    }
}

/// `CiphertextPathValidations.isCiphertextContentDir`: `<2 chars>/<30 chars>` that decode as BASE32.
pub fn is_ciphertext_content_dir(path: &Path) -> bool {
    let (Some(parent), Some(name)) = (path.parent().and_then(Path::file_name), path.file_name())
    else {
        return false;
    };
    let joined = format!("{}{}", parent.to_string_lossy(), name.to_string_lossy());
    joined.len() == 32 && BASE32.decode(joined.as_bytes()).is_ok()
}

/// `DirectoryIdBackup.write`: `dirid.c9r` (CREATE_NEW) with the id as encrypted file content.
pub fn write_dir_id_backup(
    storage: &Storage,
    cryptor: &Cryptor,
    dir: &CiphertextDirectory,
    rng: &mut dyn Rng,
) -> io::Result<()> {
    let ciphertext = encrypt_dir_id(cryptor, dir, rng)?;
    storage.write_new_synced(dir.path.join(DIR_ID_BACKUP_FILE_NAME), &ciphertext)
}

/// The contents of `dirid.c9r`.
pub(crate) fn encrypt_dir_id(
    cryptor: &Cryptor,
    dir: &CiphertextDirectory,
    rng: &mut dyn Rng,
) -> io::Result<Vec<u8>> {
    encrypt_all(cryptor, rng, dir.dir_id.as_bytes())
}

/// `DirectoryIdBackup.read`: decrypts `dirid.c9r` of a content directory (at most 36 chars).
pub fn read_dir_id_backup(
    storage: &Storage,
    cryptor: &Cryptor,
    content_dir: &Path,
) -> Result<String> {
    if !is_ciphertext_content_dir(content_dir) {
        return Err(CoreError::InvalidArgument(format!(
            "Directory {} is not a ciphertext content dir",
            content_dir.display()
        )));
    }
    let bytes = storage.read(content_dir.join(DIR_ID_BACKUP_FILE_NAME))?;
    let cleartext = decrypt_all(cryptor, &bytes).map_err(|e| match e.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            CoreError::AuthenticationFailed(e.to_string())
        }
        _ => CoreError::Io(e),
    })?;
    if cleartext.len() > MAX_DIR_ID_LENGTH {
        return Err(CoreError::InvalidArgument(format!(
            "Read directory id exceeds the maximum length of {MAX_DIR_ID_LENGTH} characters"
        )));
    }
    String::from_utf8(cleartext)
        .map_err(|_| CoreError::AuthenticationFailed("directory id is not UTF-8".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{DATA_DIR_NAME, ROOT_DIR_ID};
    use crate::crypto::rng::DetRng;
    use crate::fs::events::EventCollector;
    use crate::fs::testutil::new_vault;
    use crate::fs::FilesystemEvent;

    #[test]
    fn load_reads_cached_deletes_and_moves() {
        let dir = tempfile::tempdir().unwrap();
        let events = EventCollector::new();
        let loader = DirIdLoader::new(Storage::local(), events.sink());
        let dir_file = dir.path().join("dir.c9r");
        std::fs::write(&dir_file, "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f").unwrap();
        assert_eq!(
            loader.load(&dir_file).unwrap(),
            "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f"
        );
        // cached: a changed file is not re-read until delete()
        std::fs::write(&dir_file, "changed").unwrap();
        assert_eq!(
            loader.load(&dir_file).unwrap(),
            "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f"
        );
        let moved = dir.path().join("moved.c9r");
        loader.move_id(&dir_file, &moved);
        assert_eq!(
            loader.load(&moved).unwrap(),
            "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f"
        );
        loader.delete(&dir_file);
        assert_eq!(loader.load(&dir_file).unwrap(), "changed");
        assert!(events.take().is_empty());
    }

    #[test]
    fn an_id_that_was_read_before_everything_was_forgotten_is_read_again() {
        use crate::storage::testing::{virtual_root, TestStorage};
        let dir = tempfile::tempdir().unwrap();
        let backend = TestStorage::new(dir.path());
        let faults = backend.faults.clone();
        let loader = DirIdLoader::new(Storage::new(backend), crate::fs::discard_events());
        let (real, shown) = (dir.path().join("dir.c9r"), virtual_root().join("dir.c9r"));
        std::fs::write(&real, "first-id").unwrap();
        faults.hang_from.store(1, Ordering::SeqCst); // after the first id was read
        std::thread::scope(|scope| {
            let loaded = scope.spawn(|| loader.load_existing(&shown).unwrap());
            while faults.reads.load(Ordering::SeqCst) < 2 {
                std::thread::yield_now();
            }
            std::fs::write(&real, "other-id").unwrap();
            loader.forget_all_read();
            faults.hang_from.store(u64::MAX, Ordering::SeqCst);
            assert_eq!(loaded.join().unwrap(), "other-id");
        });
        assert_eq!(loader.load_existing(&shown).unwrap(), "other-id");
    }

    #[test]
    fn cached_ids_expire_after_the_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let loader = DirIdLoader::new(Storage::local(), crate::fs::discard_events());
        let dir_file = dir.path().join("dir.c9r");
        std::fs::write(&dir_file, "id-one").unwrap();
        assert_eq!(loader.load(&dir_file).unwrap(), "id-one");
        std::fs::write(&dir_file, "id-two").unwrap();
        loader.advance(crate::fs::DIR_CACHE_TTL / 2);
        assert_eq!(loader.load(&dir_file).unwrap(), "id-one", "still fresh");
        loader.advance(crate::fs::DIR_CACHE_TTL);
        assert_eq!(
            loader.load(&dir_file).unwrap(),
            "id-two",
            "expired, re-read"
        );
        // the expired entries of other files leave the map on the next miss
        loader.advance(crate::fs::DIR_CACHE_TTL);
        let other = dir.path().join("other.c9r");
        std::fs::write(&other, "id-other").unwrap();
        loader.load(&other).unwrap();
        assert_eq!(crate::fs::lock(&loader.cache).len(), 1);
    }

    #[test]
    fn missing_dir_file_yields_a_random_uuid_that_is_cached() {
        let dir = tempfile::tempdir().unwrap();
        let loader = DirIdLoader::new(Storage::local(), crate::fs::discard_events());
        let missing = dir.path().join("dir.c9r");
        let id = loader.load(&missing).unwrap();
        assert_eq!(id.len(), 36);
        assert!(uuid::Uuid::parse_str(&id).is_ok());
        assert_eq!(loader.load(&missing).unwrap(), id);
    }

    #[test]
    fn only_ids_that_were_read_are_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let loader = DirIdLoader::new(Storage::local(), crate::fs::discard_events());
        let (stored, missing) = (dir.path().join("dir.c9r"), dir.path().join("missing"));
        std::fs::write(&stored, "one").unwrap();
        loader.load(&stored).unwrap();
        let invented = loader.load(&missing).unwrap();
        std::fs::write(&stored, "two").unwrap();
        assert!(loader.forget_read(&stored) && !loader.forget_read(&missing));
        assert_eq!(loader.load(&stored).unwrap(), "two");
        std::fs::write(&stored, "three").unwrap();
        loader.forget_all_read();
        assert_eq!(loader.load(&stored).unwrap(), "three");
        assert_eq!(loader.load(&missing).unwrap(), invented);
    }

    /// A directory that arrives after somebody asked for it must not keep the id made up for it.
    #[test]
    fn an_invented_id_does_not_hide_a_directory_that_arrives() {
        let dir = tempfile::tempdir().unwrap();
        let loader = DirIdLoader::new(Storage::local(), crate::fs::discard_events());
        let dir_file = dir.path().join("dir.c9r");
        let invented = loader.load(&dir_file).unwrap();
        assert_eq!(
            loader.load_existing(&dir_file).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(loader.load(&dir_file).unwrap(), invented);
        std::fs::write(&dir_file, "arrived").unwrap();
        assert_eq!(loader.load_existing(&dir_file).unwrap(), "arrived");
        assert_eq!(loader.load(&dir_file).unwrap(), "arrived");
    }

    /// The path is claimed while the id is read (see the doc comment on `load`), so N threads
    /// racing on the same missing `dir.c9r` must all observe one random UUID, never invent their
    /// own -- otherwise one of them creates the directory under an id nobody else can find.
    #[test]
    fn concurrent_loads_of_a_missing_dir_file_agree_on_one_uuid() {
        let dir = tempfile::tempdir().unwrap();
        let loader = std::sync::Arc::new(DirIdLoader::new(
            Storage::local(),
            crate::fs::discard_events(),
        ));
        let missing = dir.path().join("dir.c9r");
        const THREADS: usize = 16;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
        let workers: Vec<_> = (0..THREADS)
            .map(|_| {
                let (loader, missing, barrier) = (loader.clone(), missing.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    loader.load(&missing).unwrap()
                })
            })
            .collect();
        let ids: Vec<String> = workers
            .into_iter()
            .map(|w| w.join().expect("worker panicked"))
            .collect();
        let first = &ids[0];
        assert!(uuid::Uuid::parse_str(first).is_ok());
        assert!(
            ids.iter().all(|id| id == first),
            "every thread must observe the same UUID: {ids:?}"
        );
    }

    #[test]
    fn a_slow_directory_file_does_not_hold_up_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let loader = std::sync::Arc::new(DirIdLoader::new(
            Storage::local(),
            crate::fs::discard_events(),
        ));
        let other = dir.path().join("other.c9r");
        std::fs::write(&other, "id-other").unwrap();
        let slow = dir.path().join("slow.c9r");
        let _being_read = loader.claims.claim(&[&slow]);
        let (tx, rx) = std::sync::mpsc::channel();
        let theirs = loader.clone();
        std::thread::spawn(move || tx.send(theirs.load(&other).unwrap()));
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(60)).unwrap(),
            "id-other"
        );
    }

    #[test]
    fn empty_and_oversized_dir_files_are_broken() {
        let dir = tempfile::tempdir().unwrap();
        let events = EventCollector::new();
        let loader = DirIdLoader::new(Storage::local(), events.sink());
        let empty = dir.path().join("empty.c9r");
        std::fs::write(&empty, b"").unwrap();
        let huge = dir.path().join("huge.c9r");
        std::fs::write(&huge, vec![b'a'; 1001]).unwrap();
        assert_eq!(
            loader.load(&empty).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(
            loader.load(&huge).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(events.kinds(), vec!["BROKEN_DIR_FILE", "BROKEN_DIR_FILE"]);
        assert!(
            matches!(&events.take()[0], FilesystemEvent::BrokenDirFile { ciphertext_path } if ciphertext_path == &empty)
        );
    }

    #[test]
    fn dir_id_backup_round_trip_and_validation() {
        let (vault, cryptor, _) = new_vault(220);
        let hash = cryptor.file_name_cryptor().hash_directory_id(ROOT_DIR_ID);
        let root = vault
            .path()
            .join(DATA_DIR_NAME)
            .join(&hash[..2])
            .join(&hash[2..]);
        assert!(is_ciphertext_content_dir(&root));
        assert!(!is_ciphertext_content_dir(vault.path()));
        // initialize() already wrote the root backup
        assert_eq!(
            read_dir_id_backup(&Storage::local(), &cryptor, &root).unwrap(),
            ROOT_DIR_ID
        );
        let child = CiphertextDirectory {
            dir_id: "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f".into(),
            path: vault
                .path()
                .join(DATA_DIR_NAME)
                .join("AA")
                .join("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
        };
        std::fs::create_dir_all(&child.path).unwrap();
        write_dir_id_backup(&Storage::local(), &cryptor, &child, &mut DetRng::default()).unwrap();
        assert_eq!(
            read_dir_id_backup(&Storage::local(), &cryptor, &child.path).unwrap(),
            child.dir_id
        );
        // CREATE_NEW: a second write fails
        assert!(
            write_dir_id_backup(&Storage::local(), &cryptor, &child, &mut DetRng::default())
                .is_err()
        );
        // tampered backup is an authentication failure, not an io error
        let backup = child.path.join(DIR_ID_BACKUP_FILE_NAME);
        let mut bytes = std::fs::read(&backup).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&backup, bytes).unwrap();
        assert!(matches!(
            read_dir_id_backup(&Storage::local(), &cryptor, &child.path),
            Err(crate::CoreError::AuthenticationFailed(_))
        ));
    }
}
