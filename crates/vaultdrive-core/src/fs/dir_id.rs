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
use crate::storage::{read_to_end_at, OpenFlags, Storage};
use crate::Cryptor;
use data_encoding::BASE32;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// `DirectoryIdLoader.MAX_DIR_ID_LENGTH` (the loader tolerates more than the 36 chars of a UUID).
pub const MAX_DIR_FILE_LENGTH: u64 = 1000;
/// A UUID, as everybody writes it.
const USUAL_LENGTH: u64 = 36;
/// More than anybody works in at the same time.
const MAX_CONFIRMED: usize = 10_000;
/// How often it is asked again because something changed meanwhile.
const MAX_ATTEMPTS: usize = 20;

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
    confirmed: Mutex<Confirmed>,
    trust: Duration,
}

/// The ids that were read by [`DirIdLoader::first_gone`], and when.
#[derive(Default)]
struct Confirmed {
    ids: HashMap<PathBuf, (String, Instant)>,
    asking: Vec<Question>,
    last_number: u64,
}

/// Somebody is finding out whether all of these are what they were.
struct Question {
    number: u64,
    dir_files: Vec<PathBuf>,
    /// One of them was forgotten since: what was read before does not count any more.
    is_outdated: bool,
}

impl Confirmed {
    fn is_current(&self, number: u64) -> bool {
        self.asking
            .iter()
            .any(|q| q.number == number && !q.is_outdated)
    }
}

/// How a question about the storage may be answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    Now,
    /// By an answer from a moment ago, if nothing was reported to have changed since.
    Lately,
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
            confirmed: Mutex::default(),
            trust: Duration::ZERO,
        }
    }

    /// For how long an answer counts as given [lately](Asked::Lately).
    pub(crate) fn trust_for(mut self, trust: Duration) -> Self {
        self.trust = trust;
        self
    }

    /// The only way to forget: what is known of these ids (`None` for all) does not count any more, not in
    /// the cache, not as confirmed, and not for who is asking right now.
    fn forget<R>(
        &self,
        dir_files: Option<&[&Path]>,
        from_cache: impl FnOnce(&mut ExpiringMap<PathBuf, CachedId>) -> R,
    ) -> R {
        {
            let mut confirmed = super::lock(&self.confirmed);
            let is_meant = |path: &Path| dir_files.is_none_or(|meant| meant.contains(&path));
            confirmed.ids.retain(|path, _| !is_meant(path));
            for question in &mut confirmed.asking {
                question.is_outdated |= question.dir_files.iter().any(|path| is_meant(path));
            }
        }
        from_cache(&mut super::lock(&self.cache))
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

    /// Which is the first of these folders that does not have its id any more, whatever is remembered. A
    /// broken file is one without it. The answer is about all of them together: if one is reported to
    /// have changed while the others are looked at, they are looked at again.
    pub fn first_gone(
        &self,
        way: &[(&Path, &str)],
        asked: impl Fn(usize) -> Asked,
    ) -> io::Result<Option<usize>> {
        for _ in 0..MAX_ATTEMPTS {
            let number = {
                let mut confirmed = super::lock(&self.confirmed);
                confirmed.last_number += 1;
                let number = confirmed.last_number;
                confirmed.asking.push(Question {
                    number,
                    dir_files: way.iter().map(|(d, _)| d.to_path_buf()).collect(),
                    is_outdated: false,
                });
                number
            };
            let answer = self.look_at(way, &asked, number);
            let mut confirmed = super::lock(&self.confirmed);
            let is_current = confirmed.is_current(number);
            confirmed.asking.retain(|q| q.number != number);
            if is_current {
                return answer;
            }
        }
        Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "the folders on the way are being changed",
        ))
    }

    fn look_at(
        &self,
        way: &[(&Path, &str)],
        asked: impl Fn(usize) -> Asked,
        number: u64,
    ) -> io::Result<Option<usize>> {
        for (i, (dir_file, id)) in way.iter().enumerate() {
            if asked(i) == Asked::Lately {
                let confirmed = super::lock(&self.confirmed);
                let known = confirmed.ids.get(*dir_file);
                if known.is_some_and(|(known, at)| known == id && at.elapsed() < self.trust) {
                    continue;
                }
            }
            let since = Instant::now();
            let now = match self.read_id(dir_file) {
                Err(e) if e.kind() == io::ErrorKind::InvalidData => None,
                now => now?,
            };
            let mut confirmed = super::lock(&self.confirmed);
            if now.as_deref() != Some(*id) {
                confirmed.ids.remove(*dir_file);
                return Ok(Some(i));
            }
            if !self.trust.is_zero() && confirmed.is_current(number) {
                if confirmed.ids.len() >= MAX_CONFIRMED {
                    confirmed.ids.clear();
                }
                let known = (id.to_string(), since);
                confirmed.ids.insert(dir_file.to_path_buf(), known);
            }
        }
        Ok(None)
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

    /// `None` if the file is missing. One open and one read is all this costs: it runs once per
    /// directory in every listing.
    fn read_id(&self, dir_file: &Path) -> io::Result<Option<String>> {
        let mut bytes = vec![0; MAX_DIR_FILE_LENGTH as usize + 1];
        let file = match self.storage.open(dir_file, OpenFlags::READ) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let len = read_to_end_at(&*file, &mut bytes, 0, Some(USUAL_LENGTH))?;
        bytes.truncate(len);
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
        self.forget(Some(&[dir_file]), |cache| cache.remove(dir_file));
    }

    /// Forgets an id that was read, because somebody else changed the node it came from; says whether
    /// there was one. An id made up for a missing file stays: only this process knows it.
    pub fn forget_read(&self, dir_file: &Path) -> bool {
        let _claim = self.claims.claim(&[dir_file]);
        self.forget(Some(&[dir_file]), |cache| {
            let read = cache.get(dir_file).is_some_and(|c| c.read);
            read && cache.remove(dir_file).is_some()
        })
    }

    /// Like [`forget_read`](Self::forget_read) for all of them.
    pub fn forget_all_read(&self) {
        self.forget(None, |cache| {
            self.purges.fetch_add(1, Ordering::SeqCst);
            cache.retain(|_, id| !id.read);
        });
    }

    /// `DirectoryIdProvider.move`: transfers a cached id to the new dir file path (with its load
    /// time, so a rename does not extend its life).
    pub fn move_id(&self, src: &Path, dst: &Path) {
        let _claim = self.claims.claim(&[src, dst]);
        self.forget(Some(&[src, dst]), |cache| {
            if let Some((loaded, id)) = cache.remove(src) {
                cache.insert(dst.to_path_buf(), id, loaded);
            }
        });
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

    const ID: &str = "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f";

    /// A loader, where it reads, and how often it did.
    fn counted(trust: Duration) -> (tempfile::TempDir, DirIdLoader, PathBuf, impl Fn() -> usize) {
        use crate::storage::testing::{virtual_root, TestStorage};
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("dir.c9r"), ID).unwrap();
        let backend = TestStorage::new(dir.path());
        let faults = backend.faults.clone();
        let loader = DirIdLoader::new(Storage::new(backend), EventCollector::new().sink());
        let reads = move || faults.reads.swap(0, Ordering::SeqCst);
        let dir_file = virtual_root().join("dir.c9r");
        (dir, loader.trust_for(trust), dir_file, reads)
    }

    fn is_still(loader: &DirIdLoader, dir_file: &Path, id: &str, asked: Asked) -> bool {
        let gone = loader.first_gone(&[(dir_file, id)], |_| asked).unwrap();
        gone.is_none()
    }

    /// The storage answered with the old id, and before anybody acts on it the folder is replaced: the
    /// one that was asked for, or the one above, which was asked for before.
    #[test]
    fn an_answer_does_not_count_if_a_folder_is_replaced_before_it_is_complete() {
        type Report = fn(&DirIdLoader, &Path);
        let reports: [Report; 2] = [
            |l, path| {
                l.forget_read(path);
            },
            |l, _| l.forget_all_read(),
        ];
        for report in reports {
            for replaced in 0..2 {
                use crate::storage::testing::{virtual_root, TestStorage};
                let dir = tempfile::tempdir().unwrap();
                let names = ["above", "own"];
                for name in names {
                    std::fs::write(dir.path().join(name), ID).unwrap();
                }
                let backend = TestStorage::new(dir.path());
                let faults = backend.faults.clone();
                let loader = DirIdLoader::new(Storage::new(backend), EventCollector::new().sink())
                    .trust_for(Duration::from_secs(3600));
                let paths = names.map(|name| virtual_root().join(name));
                let way = [(paths[0].as_path(), ID), (paths[1].as_path(), ID)];
                let asked = |i| [Asked::Lately, Asked::Now][i];
                assert_eq!(loader.first_gone(&way, asked).unwrap(), None);
                faults.hold_answers.store(true, Ordering::SeqCst);
                std::thread::scope(|scope| {
                    let answer = scope.spawn(|| loader.first_gone(&way, asked).unwrap());
                    while faults.held_answers.load(Ordering::SeqCst) == 0 {
                        std::thread::yield_now();
                    }
                    std::fs::write(dir.path().join(names[replaced]), "another").unwrap();
                    report(&loader, &paths[replaced]);
                    faults.hold_answers.store(false, Ordering::SeqCst);
                    assert_eq!(answer.join().unwrap(), Some(replaced));
                });
            }
        }
    }

    #[test]
    fn an_answer_from_a_moment_ago_will_do_until_something_is_reported() {
        let (dir, loader, dir_file, reads) = counted(Duration::from_secs(3600));
        let is_still = |asked| is_still(&loader, &dir_file, ID, asked);
        assert!(is_still(Asked::Lately));
        assert_eq!(reads(), 1, "an id takes one read");
        assert!(is_still(Asked::Lately));
        assert_eq!(reads(), 0);
        assert!(is_still(Asked::Now));
        assert_eq!(reads(), 1);

        std::fs::write(dir.path().join("dir.c9r"), "another").unwrap();
        assert!(is_still(Asked::Lately), "nobody said so yet");
        loader.forget_read(&dir_file);
        assert!(!is_still(Asked::Lately));

        for forget in [
            (|l, _| l.forget_all_read()) as fn(&DirIdLoader, &Path),
            |l, path| l.delete(path),
            |l, path| l.move_id(path, Path::new("elsewhere")),
            |l, path| l.move_id(Path::new("elsewhere"), path),
        ] {
            std::fs::write(dir.path().join("dir.c9r"), ID).unwrap();
            assert!(is_still(Asked::Now));
            std::fs::remove_file(dir.path().join("dir.c9r")).unwrap();
            assert!(is_still(Asked::Lately));
            forget(&loader, &dir_file);
            assert!(!is_still(Asked::Lately));
        }
    }

    #[test]
    fn what_is_found_to_be_gone_is_not_relied_on() {
        let (dir, loader, dir_file, _) = counted(Duration::from_secs(3600));
        assert!(is_still(&loader, &dir_file, ID, Asked::Now));
        assert!(!is_still(&loader, &dir_file, "other", Asked::Lately));
        std::fs::write(dir.path().join("dir.c9r"), b"").unwrap(); // broken
        assert!(!is_still(&loader, &dir_file, ID, Asked::Now));
        assert!(!is_still(&loader, &dir_file, ID, Asked::Lately));
    }

    #[test]
    fn unless_told_otherwise_every_question_is_asked() {
        let (_dir, loader, dir_file, reads) = counted(Duration::ZERO);
        for _ in 0..3 {
            assert!(is_still(&loader, &dir_file, ID, Asked::Lately));
        }
        assert_eq!(reads(), 3);
    }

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
