//! `fh/OpenCryptoFiles`: one `OpenCryptoFile` per (normalised) ciphertext path, shared by all
//! handles; the last handle flushes and closes it. An entry whose file was replaced on disk is
//! detached the next time somebody asks for the path, so new handles always get the current file.
//!
//! Lock order everywhere: the claim on the path, then the file, then the map. The map is only ever
//! locked for a moment and never while the storage is used, so a slow file holds up nobody else.
use super::claims::Claims;
use super::events::EventSink;
use super::open_file::{OpenCryptoFile, OpenOptions, Place, ReadsAhead};
use super::stats::CryptoFsStats;
use super::unpublished::normalize;
use super::write_list::{noop_write_list, WriteList};
use crate::crypto::rng::Rng;
use crate::storage::{FileId, FileTimes, Storage};
use crate::Cryptor;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

mod staged;
pub(crate) use staged::PublishContext;

pub type RngFactory = Arc<dyn Fn() -> Box<dyn Rng + Send> + Send + Sync>;
type SharedFile = Arc<Mutex<OpenCryptoFile>>;

/// The open files by path. Opening, renaming, deleting and the last close of a path happen under a
/// claim on it.
#[derive(Default)]
struct Registry {
    files: Mutex<HashMap<PathBuf, SharedFile>>,
    claims: Claims,
    /// Set while `files` is locked, so no file is added afterwards.
    revoked: AtomicBool,
    publisher: Option<Arc<PublishContext>>,
}

/// How often an open is tried again because the file was replaced meanwhile.
const OPEN_ATTEMPTS: usize = 3;

pub struct OpenCryptoFiles {
    storage: Storage,
    cryptor: Arc<Cryptor>,
    stats: Arc<CryptoFsStats>,
    events: EventSink,
    write_list: Arc<dyn WriteList>,
    rng_factory: RngFactory,
    registry: Arc<Registry>,
    reads_ahead: Arc<ReadsAhead>,
    trust: Duration,
}

impl std::fmt::Debug for OpenCryptoFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenCryptoFiles")
            .field("open", &self.len())
            .finish_non_exhaustive()
    }
}

impl Registry {
    fn refuse_if_revoked(&self) -> io::Result<()> {
        if self.revoked.load(Ordering::SeqCst) {
            return Err(super::locked());
        }
        Ok(())
    }

    /// The open file at `key`, unless another file (or none) is there by now; then the entry goes.
    fn current(&self, key: &Path) -> io::Result<Option<SharedFile>> {
        self.current_if(key, |open| Ok(!open.is_replaced()?))
    }

    fn current_if(
        &self,
        key: &Path,
        is_still: impl FnOnce(&mut OpenCryptoFile) -> io::Result<bool>,
    ) -> io::Result<Option<SharedFile>> {
        let found = super::lock(&self.files).get(key).cloned();
        let Some(file) = found else {
            return Ok(None);
        };
        {
            let mut open = super::lock(&file);
            // Without a claim the file may have been renamed or deleted since it was looked up.
            if open.path() == Some(key) {
                let since = Instant::now();
                if is_still(&mut open)? {
                    open.note_checked(since);
                    drop(open);
                    return Ok(Some(file));
                }
                open.detach_replaced();
                // Its temporary name is somebody else's now: nothing here may touch it any more.
                if let (true, Some(ctx)) = (open.is_unpublished(), &self.publisher) {
                    ctx.unpublished.remove(key);
                }
            }
        }
        self.forget(key, &file);
        Ok(None)
    }

    /// Refuses unless the file at `key` (open here as `open`, or not at all) is the one the caller
    /// means. Without an id he means whatever has the name.
    fn assert_same(
        &self,
        storage: &Storage,
        key: &Path,
        open: Option<&OpenCryptoFile>,
        meant: Option<FileId>,
    ) -> io::Result<()> {
        let Some(meant) = meant else {
            return Ok(());
        };
        let found = match open {
            Some(open) => open.file_id(),
            None => match storage.file_id(key) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(super::write_conflict(key.display()))
                }
                other => other?,
            },
        };
        match found {
            Some(found) if found != meant => Err(super::write_conflict(key.display())),
            _ => Ok(()),
        }
    }

    /// Removes the entry at `key` if it is still `file`.
    fn forget(&self, key: &Path, file: &SharedFile) {
        let mut files = super::lock(&self.files);
        if files.get(key).is_some_and(|f| Arc::ptr_eq(f, file)) {
            files.remove(key);
        }
    }
}

impl OpenCryptoFiles {
    pub fn new(
        storage: Storage,
        cryptor: Arc<Cryptor>,
        stats: Arc<CryptoFsStats>,
        events: EventSink,
        rng_factory: RngFactory,
    ) -> Self {
        Self::with_write_safety(
            storage,
            cryptor,
            stats,
            events,
            noop_write_list(),
            rng_factory,
            None,
        )
    }

    pub(crate) fn with_write_safety(
        storage: Storage,
        cryptor: Arc<Cryptor>,
        stats: Arc<CryptoFsStats>,
        events: EventSink,
        write_list: Arc<dyn WriteList>,
        rng_factory: RngFactory,
        publisher: Option<Arc<PublishContext>>,
    ) -> Self {
        Self {
            storage,
            cryptor,
            stats,
            events,
            write_list,
            rng_factory,
            registry: Arc::new(Registry {
                publisher,
                ..Registry::default()
            }),
            reads_ahead: Arc::default(),
            trust: Duration::ZERO,
        }
    }

    /// See [`CryptoFsOptions::trust_checks_for`](super::CryptoFsOptions).
    pub(crate) fn trust_checks_for(mut self, trust: Duration) -> Self {
        self.trust = trust;
        self
    }

    pub fn reads_ahead(&self) -> &ReadsAhead {
        &self.reads_ahead
    }

    pub fn len(&self) -> usize {
        super::lock(&self.registry.files).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The open file for a ciphertext path, if any (without opening it).
    pub fn get(&self, ciphertext_path: &Path) -> io::Result<Option<SharedFile>> {
        self.registry.current(&normalize(ciphertext_path))
    }

    /// Looks what others did to the open file at a path. `true` if it is another one now, which is not
    /// open, or if it got another size, which then counts here as well. That is said until it was
    /// [`told`](Self::told).
    pub fn look_again(&self, ciphertext_path: &Path) -> io::Result<bool> {
        if self.get_cached(ciphertext_path).is_none() {
            return Ok(false);
        }
        match self.registry.current(&normalize(ciphertext_path))? {
            Some(file) => super::lock(&file).look_at_size(),
            None => Ok(true),
        }
    }

    pub fn told(&self, ciphertext_path: &Path) {
        if let Some(open) = self.get_cached(ciphertext_path) {
            super::lock(&open).told();
        }
    }

    /// Has the contents of every open file read again.
    pub fn forget_read(&self) {
        let files: Vec<_> = super::lock(&self.registry.files)
            .values()
            .cloned()
            .collect();
        for file in files {
            super::lock(&file).forget_read();
        }
    }

    pub fn open(&self, ciphertext_path: &Path, options: OpenOptions) -> io::Result<FileHandle> {
        self.registry.refuse_if_revoked()?;
        let options = options.normalized();
        let key = normalize(ciphertext_path);
        let _claim = self.registry.claims.claim(&[&key]);
        for _ in 0..OPEN_ATTEMPTS {
            let since = Instant::now();
            let resumed = self.registry.current_if(&key, OpenCryptoFile::resume);
            let Some(existing) = resumed? else {
                let mut open = OpenCryptoFile::open_with(
                    self.storage.clone(),
                    self.cryptor.clone(),
                    (self.rng_factory)(),
                    self.stats.clone(),
                    self.events.clone(),
                    self.write_list.clone(),
                    &key,
                    None,
                    options,
                )?;
                open.count_reads_ahead_in(&self.reads_ahead);
                open.trust_checks_for(self.trust);
                open.note_checked(since);
                let file = Arc::new(Mutex::new(open));
                let mut files = super::lock(&self.registry.files);
                self.registry.refuse_if_revoked()?;
                files.insert(key, file.clone());
                drop(files);
                return Ok(self.handle(file, options));
            };
            let mut open = super::lock(&existing);
            if options.create_new {
                open.close_unused_handle();
                return Err(super::already_exists(key.display()));
            }
            if open.path().is_none() {
                open.close_unused_handle();
                continue; // somebody else noticed that it was replaced
            }
            let is_ready = match options.write {
                true => open.reopen_writable(),
                false => Ok(true),
            };
            if !is_ready.inspect_err(|_| open.close_unused_handle())? {
                open.close_unused_handle();
                open.detach_replaced(); // replaced since `current` looked
                self.registry.forget(&key, &existing);
                continue;
            }
            if options.truncate {
                match open.truncate(0) {
                    // The old handles lost their file; this one wants an empty one anyway.
                    Err(_) if open.is_conflicted() => {
                        open.close_unused_handle();
                        continue;
                    }
                    result => result.inspect_err(|_| open.close_unused_handle())?,
                }
            }
            open.retain();
            drop(open);
            return Ok(self.handle(existing, options));
        }
        Err(io::Error::other(format!(
            "{}: replaced over and over while it was being opened",
            key.display()
        )))
    }

    fn handle(&self, file: SharedFile, options: OpenOptions) -> FileHandle {
        FileHandle {
            file,
            registry: self.registry.clone(),
            readable: options.read,
            writable: options.write,
            cleaned_up: AtomicBool::new(false),
            saving: AtomicBool::new(false),
            released: false,
        }
    }

    /// Sets times through the open file if there is one, which then takes them for its own.
    pub fn set_times(
        &self,
        ciphertext_path: &Path,
        meant: Option<FileId>,
        times: FileTimes,
    ) -> io::Result<()> {
        let key = normalize(ciphertext_path);
        let _claim = self.registry.claims.claim(&[&key]);
        let file = self.registry.current(&key)?;
        let mut open = file.as_ref().map(|f| super::lock(f));
        self.registry
            .assert_same(&self.storage, &key, open.as_deref(), meant)?;
        match &mut open {
            Some(open) => open.set_times(times),
            None => self.storage.set_times(ciphertext_path, times),
        }
    }

    /// The id of the file that has this name now.
    pub fn file_id(&self, ciphertext_path: &Path) -> io::Result<Option<FileId>> {
        let key = normalize(ciphertext_path);
        match self.registry.current(&key)? {
            Some(file) => Ok(super::lock(&file).file_id()),
            None => self.storage.file_id(&key),
        }
    }

    /// `OpenCryptoFiles.delete`: runs `delete`, then forgets the mapping and marks the open file as
    /// deleted. Nobody can open or flush the file in between.
    pub fn delete(
        &self,
        ciphertext_path: &Path,
        delete: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let key = normalize(ciphertext_path);
        let _claim = self.registry.claims.claim(&[&key]);
        let file = super::lock(&self.registry.files).get(&key).cloned();
        let open = file.as_ref().map(|f| super::lock(f));
        delete()?;
        if let Some(mut open) = open {
            open.detach_deleted();
        }
        super::lock(&self.registry.files).remove(&key);
        Ok(())
    }

    /// Runs `rename`, which moves the file at `src` to `dst`, and carries an open file along. An
    /// open file at `dst` goes the way of the file it belongs to; without `replace_existing` it is
    /// refused. If `rename` fails nothing changes.
    ///
    /// `rename` runs with both paths claimed and must not use the registry for them. An open file at
    /// `dst` that has no real name yet is not in its way; it is dropped here afterwards.
    pub fn move_file(
        &self,
        src: &Path,
        dst: &Path,
        cleartext_dst: &str,
        replace_existing: bool,
        rename: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.move_known(src, None, dst, cleartext_dst, replace_existing, rename)
    }

    /// [`Self::move_file`] for exactly the file `meant`, whatever has its name by now.
    pub fn move_known(
        &self,
        src: &Path,
        meant: Option<FileId>,
        dst: &Path,
        cleartext_dst: &str,
        replace_existing: bool,
        rename: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let (src, dst) = (normalize(src), normalize(dst));
        let _claim = self.registry.claims.claim(&[&src, &dst]);
        let overwritten = self.registry.current(&dst)?;
        if overwritten.is_some() && !replace_existing {
            return Err(super::already_exists(cleartext_dst));
        }
        let moved = self.registry.current(&src)?;
        // Both locks at once are safe: nobody else can hold one of them and wait for the other
        // without the claims.
        let mut moved_open = moved.as_ref().map(|f| super::lock(f));
        let mut overwritten_open = overwritten.as_ref().map(|f| super::lock(f));
        self.registry
            .assert_same(&self.storage, &src, moved_open.as_deref(), meant)?;
        if let Some(open) = &mut moved_open {
            open.begin_list_move(&dst)?;
        }
        let result = rename();
        if let Some(open) = &mut moved_open {
            open.end_list_move(result.is_ok());
        }
        result?;
        self.drop_overwritten(&dst, overwritten_open.as_deref_mut());
        let mut files = super::lock(&self.registry.files);
        files.remove(&src);
        files.remove(&dst);
        if let Some(moved) = &moved {
            files.insert(dst.clone(), moved.clone());
        }
        drop(files);
        if let Some(mut open) = moved_open {
            open.set_path(dst);
            open.set_cleartext_path(cleartext_dst.to_string());
        }
        Ok(())
    }

    /// Runs `copy`, which copies the file at `src` over `dst`, after writing out what an open `src`
    /// still buffers. An open file at `dst` is detached like in [`Self::move_file`].
    pub fn copy_file(
        &self,
        src: &Path,
        dst: &Path,
        copy: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let (src, dst) = (normalize(src), normalize(dst));
        let _claim = self.registry.claims.claim(&[&src, &dst]);
        let source = self.registry.current(&src)?;
        let overwritten = self.registry.current(&dst)?;
        let mut open = source.as_ref().map(|f| super::lock(f));
        let mut overwritten_open = overwritten.as_ref().map(|f| super::lock(f));
        if let Some(open) = &mut open {
            open.flush()?;
        }
        copy()?;
        self.drop_overwritten(&dst, overwritten_open.as_deref_mut());
        super::lock(&self.registry.files).remove(&dst);
        Ok(())
    }

    /// Saves what is unsaved in every open file; they all stay open.
    pub fn flush_all(&self) -> io::Result<()> {
        let files: Vec<SharedFile> = super::lock(&self.registry.files)
            .values()
            .cloned()
            .collect();
        let mut first_error = None;
        for file in files {
            if let Err(e) = super::lock(&file).flush() {
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Writes out what is unsaved, closes every ciphertext file and takes its key away. All handles
    /// fail from now on, and nothing can be opened any more. An error means that changes were lost.
    ///
    /// A file that was deleted or replaced while it was open is no longer known here: its handles
    /// fail as well, but it is closed when the last of them goes.
    pub fn revoke_all(&self) -> io::Result<()> {
        let files: Vec<SharedFile> = {
            let mut files = super::lock(&self.registry.files);
            self.registry.revoked.store(true, Ordering::SeqCst);
            files.drain().map(|(_, f)| f).collect()
        };
        let mut first_error = None;
        for file in files {
            if let Err(e) = super::lock(&file).revoke() {
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

/// A cleartext view on a shared `OpenCryptoFile` (`CleartextFileChannel`).
pub struct FileHandle {
    pub(crate) file: SharedFile,
    registry: Arc<Registry>,
    readable: bool,
    writable: bool,
    cleaned_up: AtomicBool,
    /// See [`is_saving`](Self::is_saving).
    saving: AtomicBool,
    released: bool,
}

impl std::fmt::Debug for FileHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileHandle")
            .field("readable", &self.readable)
            .field("writable", &self.writable)
            .finish_non_exhaustive()
    }
}

fn not_writable() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "handle not opened for writing",
    )
}

impl FileHandle {
    pub fn is_readable(&self) -> bool {
        self.readable
    }
    pub fn is_writable(&self) -> bool {
        self.writable
    }
    /// Size and modification time as they are here, without asking the storage.
    pub fn live_attributes(&self) -> (u64, Option<std::time::SystemTime>) {
        super::lock(&self.file).live_attributes()
    }
    /// The same as the storage has them now.
    pub fn attributes_now(&self) -> io::Result<(u64, Option<std::time::SystemTime>)> {
        super::lock(&self.file).attributes_now()
    }
    pub fn size(&self) -> u64 {
        super::lock(&self.file).size()
    }
    pub fn read_at(&self, buf: &mut [u8], position: u64) -> io::Result<usize> {
        self.registry.refuse_if_revoked()?;
        if !self.readable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "handle not opened for reading",
            ));
        }
        super::lock(&self.file).read_at(buf, position)
    }
    pub fn read_exact_at(&self, buf: &mut [u8], position: u64) -> io::Result<()> {
        let mut done = 0;
        while done < buf.len() {
            match self.read_at(&mut buf[done..], position + done as u64)? {
                0 => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "read past end of file",
                    ))
                }
                n => done += n,
            }
        }
        Ok(())
    }
    /// Changes the contents and notes that this handle is saving, both under the lock of the file.
    fn change<T>(&self, make: impl FnOnce(&mut OpenCryptoFile) -> io::Result<T>) -> io::Result<T> {
        self.registry.refuse_if_revoked()?;
        if !self.writable {
            return Err(not_writable());
        }
        let mut file = super::lock(&self.file);
        let before = file.changes();
        let result = make(&mut file);
        if file.changes() != before {
            self.saving.store(true, Ordering::SeqCst);
        }
        result
    }
    pub fn write_at(&self, data: &[u8], position: u64) -> io::Result<usize> {
        self.change(|file| file.write_at(data, position))
    }
    /// See [`OpenCryptoFile::write_to`].
    pub fn write_to(&self, data: &[u8], place: Place) -> io::Result<usize> {
        self.change(|file| file.write_to(data, place))
    }
    /// See [`OpenCryptoFile::set_size`].
    pub fn set_size(&self, size: u64) -> io::Result<()> {
        self.change(|file| file.set_size(size))
    }
    pub fn write_all_at(&self, data: &[u8], position: u64) -> io::Result<()> {
        let mut done = 0;
        while done < data.len() {
            done += self.write_at(&data[done..], position + done as u64)?;
        }
        Ok(())
    }
    pub fn truncate(&self, size: u64) -> io::Result<()> {
        self.change(|file| file.truncate(size))
    }
    pub fn flush(&self) -> io::Result<()> {
        let mut file = super::lock(&self.file);
        file.flush()?;
        self.saving.store(false, Ordering::SeqCst);
        Ok(())
    }
    /// Whether this handle is in the middle of changing the contents: it did, and did not have them all
    /// written out since. Another handle of the same file neither shares its save nor ends it. A new
    /// file that has no name yet counts as well.
    pub fn is_saving(&self) -> bool {
        self.saving.load(Ordering::SeqCst) || self.is_unpublished()
    }
    pub fn sync(&self, metadata: bool) -> io::Result<()> {
        let mut file = super::lock(&self.file);
        file.sync(metadata)?;
        self.saving.store(false, Ordering::SeqCst);
        Ok(())
    }
    pub fn set_last_modified(&self, time: SystemTime) -> io::Result<()> {
        super::lock(&self.file).set_times(FileTimes {
            modified: Some(time),
            accessed: None,
        })
    }
    /// Sets times on this very file, whatever its name is by now.
    pub fn set_times(&self, times: FileTimes) -> io::Result<()> {
        self.registry.refuse_if_revoked()?;
        let mut file = super::lock(&self.file);
        if !file.is_writable() && file.is_replaced()? {
            return Err(file.found_replaced());
        }
        file.set_times(times)
    }
    pub fn file_id(&self) -> Option<FileId> {
        super::lock(&self.file).file_id()
    }
    /// Whether it is a new file that does not have its real name yet.
    pub fn is_unpublished(&self) -> bool {
        super::lock(&self.file).is_unpublished()
    }
    /// Whether somebody else's file was found under this one's name.
    pub fn lost_its_name(&self) -> bool {
        super::lock(&self.file).was_replaced()
    }
    /// Whether both are handles of the same open file.
    pub fn shares_file_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.file, &other.file)
    }
    /// The file is to end at `size`; see [`OpenCryptoFile::give_up_failed_beyond`].
    pub fn give_up_failed_beyond(&self, size: u64) {
        super::lock(&self.file).give_up_failed_beyond(size);
    }
    /// The name events report for this file.
    pub(crate) fn set_cleartext_path(&self, path: String) {
        super::lock(&self.file).set_cleartext_path(path);
    }

    /// Flushes; when this was the last handle the file leaves the registry, its times are
    /// written, it is synced to disk and (if new) published.
    pub fn close(mut self) -> io::Result<()> {
        self.release()
    }

    fn release(&mut self) -> io::Result<()> {
        self.release_inner()
    }
}

impl Drop for FileHandle {
    fn drop(&mut self) {
        let _ = self.release(); // errors are reported by an explicit close()
    }
}

// A file system adapter hands handles to worker threads, so this must not regress into `!Send`/`!Sync`.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<FileHandle>();
    assert_send_sync::<OpenCryptoFiles>();
};

#[cfg(test)]
mod tests;
