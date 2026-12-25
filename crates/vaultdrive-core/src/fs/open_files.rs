//! `fh/OpenCryptoFiles`: one `OpenCryptoFile` per (normalised) ciphertext path, shared by all
//! handles; the last handle flushes and closes it. An entry whose file was replaced on disk is
//! detached the next time somebody asks for the path, so new handles always get the current file.
//!
//! Lock order everywhere: the claim on the path, then the file, then the map. The map is only ever
//! locked for a moment and never while the storage is used, so a slow file holds up nobody else.
use super::claims::Claims;
use super::events::EventSink;
use super::open_file::{OpenCryptoFile, OpenOptions};
use super::stats::CryptoFsStats;
use crate::crypto::rng::Rng;
use crate::storage::{FileTimes, Storage};
use crate::Cryptor;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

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
}

/// How often an open is tried again because the file was replaced meanwhile.
const OPEN_ATTEMPTS: usize = 3;

pub struct OpenCryptoFiles {
    storage: Storage,
    cryptor: Arc<Cryptor>,
    stats: Arc<CryptoFsStats>,
    events: EventSink,
    rng_factory: RngFactory,
    registry: Arc<Registry>,
}

impl std::fmt::Debug for OpenCryptoFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenCryptoFiles")
            .field("open", &self.len())
            .finish_non_exhaustive()
    }
}

/// Only makes the path absolute; `..` components are kept as they are. Callers must pass paths
/// that the `CryptoPathMapper` produced, which never contain `..`.
fn normalize(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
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
        let found = super::lock(&self.files).get(key).cloned();
        let Some(file) = found else {
            return Ok(None);
        };
        {
            let mut open = super::lock(&file);
            // Without a claim the file may have been renamed or deleted since it was looked up.
            if open.path() == Some(key) {
                if !open.is_replaced()? {
                    drop(open);
                    return Ok(Some(file));
                }
                open.detach_replaced();
            }
        }
        self.forget(key, &file);
        Ok(None)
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
        Self {
            storage,
            cryptor,
            stats,
            events,
            rng_factory,
            registry: Arc::default(),
        }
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

    pub fn open(&self, ciphertext_path: &Path, options: OpenOptions) -> io::Result<FileHandle> {
        self.registry.refuse_if_revoked()?;
        let options = options.normalized();
        let key = normalize(ciphertext_path);
        let _claim = self.registry.claims.claim(&[&key]);
        for _ in 0..OPEN_ATTEMPTS {
            let Some(existing) = self.registry.current(&key)? else {
                let open = OpenCryptoFile::open(
                    self.storage.clone(),
                    self.cryptor.clone(),
                    (self.rng_factory)(),
                    self.stats.clone(),
                    self.events.clone(),
                    &key,
                    options,
                )?;
                let file = Arc::new(Mutex::new(open));
                let mut files = super::lock(&self.registry.files);
                self.registry.refuse_if_revoked()?;
                files.insert(key, file.clone());
                drop(files);
                return Ok(self.handle(file, options));
            };
            if options.create_new {
                return Err(super::already_exists(key.display()));
            }
            let mut open = super::lock(&existing);
            if open.path().is_none() {
                continue; // somebody else noticed that it was replaced
            }
            if options.write && !open.reopen_writable()? {
                open.detach_replaced(); // replaced since `current` looked
                self.registry.forget(&key, &existing);
                continue;
            }
            if options.truncate {
                match open.truncate(0) {
                    // The old handles lost their file; this one wants an empty one anyway.
                    Err(_) if open.is_conflicted() => continue,
                    result => result?,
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
            released: false,
        }
    }

    /// Sets times through the open file if there is one, which then takes them for its own.
    pub fn set_times(&self, ciphertext_path: &Path, times: FileTimes) -> io::Result<()> {
        let key = normalize(ciphertext_path);
        let _claim = self.registry.claims.claim(&[&key]);
        match self.registry.current(&key)? {
            Some(file) => {
                let result = super::lock(&file).set_times(times);
                result
            }
            None => self.storage.set_times(ciphertext_path, times),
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
    /// `rename` runs with both paths claimed and must not use the registry for them.
    pub fn move_file(
        &self,
        src: &Path,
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
        let moved_open = moved.as_ref().map(|f| super::lock(f));
        let overwritten_open = overwritten.as_ref().map(|f| super::lock(f));
        rename()?;
        if let Some(mut open) = overwritten_open {
            open.detach_deleted();
        }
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
        let overwritten_open = overwritten.as_ref().map(|f| super::lock(f));
        if let Some(open) = &mut open {
            open.flush()?;
        }
        copy()?;
        if let Some(mut open) = overwritten_open {
            open.detach_deleted();
        }
        super::lock(&self.registry.files).remove(&dst);
        Ok(())
    }

    /// Flushes every open file and forgets it. Handles that are still around keep their own file
    /// descriptor and stay usable, so this is for shutting the file system down (unmount), not for
    /// revoking access.
    ///
    /// Idempotent: the registry is drained first (even when a flush then fails), so a second call
    /// finds it empty and flushes nothing. [`CryptoFs::close`](crate::fs::CryptoFs::close) relies
    /// on that -- its `Drop` runs this again right after it.
    pub fn close_all(&self) -> io::Result<()> {
        let files: Vec<SharedFile> = super::lock(&self.registry.files)
            .drain()
            .map(|(_, f)| f)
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

impl FileHandle {
    pub fn is_readable(&self) -> bool {
        self.readable
    }
    pub fn is_writable(&self) -> bool {
        self.writable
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
    pub fn write_at(&self, data: &[u8], position: u64) -> io::Result<usize> {
        self.registry.refuse_if_revoked()?;
        if !self.writable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "handle not opened for writing",
            ));
        }
        super::lock(&self.file).write_at(data, position)
    }
    pub fn write_all_at(&self, data: &[u8], position: u64) -> io::Result<()> {
        let mut done = 0;
        while done < data.len() {
            done += self.write_at(&data[done..], position + done as u64)?;
        }
        Ok(())
    }
    pub fn truncate(&self, size: u64) -> io::Result<()> {
        self.registry.refuse_if_revoked()?;
        if !self.writable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "handle not opened for writing",
            ));
        }
        super::lock(&self.file).truncate(size)
    }
    pub fn flush(&self) -> io::Result<()> {
        super::lock(&self.file).flush()
    }
    pub fn sync(&self, metadata: bool) -> io::Result<()> {
        super::lock(&self.file).sync(metadata)
    }
    pub fn set_last_modified(&self, time: SystemTime) -> io::Result<()> {
        super::lock(&self.file).set_times(FileTimes {
            modified: Some(time),
            accessed: None,
        })
    }
    /// The name events report for this file.
    pub(crate) fn set_cleartext_path(&self, path: String) {
        super::lock(&self.file).set_cleartext_path(path);
    }

    /// Flushes; when this was the last handle the file leaves the registry and its times are
    /// written.
    pub fn close(mut self) -> io::Result<()> {
        self.release()
    }

    /// The flush, the slow part, needs only the file itself. The bookkeeping that follows holds the
    /// claim on the path, so nobody opens, renames or deletes the file in between, and it checks for
    /// unsaved data once more: another handle may have written after the flush.
    fn release(&mut self) -> io::Result<()> {
        if self.released {
            return Ok(());
        }
        self.released = true;
        let mut result = { super::lock(&self.file).flush() };
        loop {
            let path = { super::lock(&self.file).path().map(Path::to_path_buf) };
            let _claim = path.as_deref().map(|p| self.registry.claims.claim(&[p]));
            let mut file = super::lock(&self.file);
            if file.path() != path.as_deref() {
                continue; // renamed, deleted or replaced before the claim was granted
            }
            if file.release() > 0 {
                return result;
            }
            if file.is_dirty() {
                let late = file.flush();
                if result.is_ok() {
                    result = late;
                }
            }
            if let Some(path) = &path {
                self.registry.forget(path, &self.file);
            }
            // a deleted file has no times to write
            return match file.persist_own_times() {
                Err(e) if e.kind() != io::ErrorKind::NotFound && result.is_ok() => Err(e),
                _ => result,
            };
        }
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
mod tests {
    use super::*;
    use crate::crypto::rng::DetRng;
    use crate::crypto::stream::decrypt_all;
    use crate::fs::{discard_events, testutil};
    use std::sync::mpsc;
    use std::time::Duration;

    fn registry(cryptor: Arc<Cryptor>) -> OpenCryptoFiles {
        OpenCryptoFiles::new(
            Storage::local(),
            cryptor,
            Arc::new(CryptoFsStats::default()),
            discard_events(),
            Arc::new(|| Box::new(DetRng::default())),
        )
    }

    #[test]
    fn handles_share_one_open_file_and_close_on_last_drop() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let files = registry(cryptor.clone());
        let path = dir.path().join("f");
        let a = files.open(&path, OpenOptions::write_new()).unwrap();
        a.write_all_at(b"hello world", 0).unwrap();
        assert_eq!(
            a.read_at(&mut [0u8; 1], 0).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
            "write-only handle"
        );
        let b = files.open(&path, OpenOptions::read_only()).unwrap();
        let mut buf = [0u8; 5];
        b.read_exact_at(&mut buf, 6).unwrap();
        assert_eq!(&buf, b"world");
        assert_eq!(files.len(), 1);
        assert!(Arc::ptr_eq(&a.file, &b.file));
        assert!(
            files.open(&path, OpenOptions::write_new()).is_err(),
            "CREATE_NEW on an open file"
        );
        drop(a);
        assert_eq!(files.len(), 1, "still open through b");
        assert!(b.write_at(b"x", 0).is_err(), "read-only handle");
        b.close().unwrap();
        assert_eq!(files.len(), 0);
        assert_eq!(
            decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
            b"hello world"
        );
    }

    #[test]
    fn a_writable_handle_upgrades_a_read_only_open_file() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let files = registry(cryptor.clone());
        let path = dir.path().join("f");
        files
            .open(&path, OpenOptions::write_new())
            .unwrap()
            .close()
            .unwrap();
        let r = files.open(&path, OpenOptions::read_only()).unwrap();
        let w = files.open(&path, OpenOptions::read_write()).unwrap();
        w.write_all_at(b"data", 0).unwrap();
        assert_eq!(r.size(), 4);
        drop(w);
        drop(r);
        assert_eq!(
            decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
            b"data"
        );
    }

    /// Generous, because the tests also run on a cloud drive next to a build.
    const PATIENCE: Duration = Duration::from_secs(60);

    /// Fails the test instead of hanging forever when a lock-order regression deadlocks the
    /// workers: every worker reports completion, and this waits at most [`PATIENCE`] for all of
    /// them. A sender only drops without sending when its worker panicked before reporting, so a
    /// `Disconnected` receive means "join and re-raise that panic", not "deadlock" -- an actual
    /// `Timeout` is the only case that is one.
    fn join_in_time(workers: Vec<std::thread::JoinHandle<()>>, done: mpsc::Receiver<()>) {
        for _ in 0..workers.len() {
            match done.recv_timeout(PATIENCE) {
                Ok(()) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    panic!("a worker did not finish in time (deadlock?)");
                }
                // a worker panicked; joining it below re-raises the actual panic payload
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        for worker in workers {
            if let Err(payload) = worker.join() {
                std::panic::resume_unwind(payload);
            }
        }
    }

    /// A worker that panics before reporting drops its sender, which disconnects the channel
    /// immediately. Before the M5 fix that looked exactly like a hung worker and was reported as
    /// "did not finish in time (deadlock?)"; now it re-raises the worker's own panic instead.
    #[test]
    #[should_panic(expected = "boom")]
    fn join_in_time_reraises_a_workers_panic_instead_of_calling_it_a_deadlock() {
        let (tx, rx) = mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            let _tx = tx; // dropped by the unwind below, disconnecting `rx` without a send
            panic!("boom");
        });
        join_in_time(vec![worker], rx);
    }

    #[test]
    fn concurrent_writes_and_releases_on_two_files_do_not_deadlock() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let files = Arc::new(registry(cryptor.clone()));
        let payload = |round: u32| format!("round {round:04}").into_bytes();
        let (tx, rx) = mpsc::channel();
        let mut workers = Vec::new();
        for name in ["a", "b"] {
            let (files, path, tx) = (files.clone(), dir.path().join(name), tx.clone());
            workers.push(std::thread::spawn(move || {
                for round in 0..200u32 {
                    let options = if round == 0 {
                        OpenOptions::write_new()
                    } else {
                        OpenOptions::read_write()
                    };
                    let handle = files.open(&path, options).expect("open");
                    handle.write_all_at(&payload(round), 0).expect("write");
                    handle.close().expect("close");
                }
                tx.send(()).expect("report");
            }));
        }
        drop(tx);
        join_in_time(workers, rx);

        assert_eq!(files.len(), 0, "every entry left the registry");
        for name in ["a", "b"] {
            assert_eq!(
                decrypt_all(&cryptor, &std::fs::read(dir.path().join(name)).unwrap()).unwrap(),
                payload(199)
            );
        }
    }

    #[test]
    fn a_release_next_to_a_concurrent_open_of_the_same_path_keeps_the_data() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let files = Arc::new(registry(cryptor.clone()));
        let path = dir.path().join("shared");
        let payload = b"the same bytes every round";
        // start from a complete file, so a reader can always expect the full payload
        let first = files.open(&path, OpenOptions::write_new()).unwrap();
        first.write_all_at(payload, 0).unwrap();
        first.close().unwrap();

        let (tx, rx) = mpsc::channel();
        let mut workers = Vec::new();
        // one worker rewrites and releases; the entry leaves the registry whenever it wins the race
        let (w_files, w_path, w_tx) = (files.clone(), path.clone(), tx.clone());
        workers.push(std::thread::spawn(move || {
            for _ in 0..300 {
                let handle = w_files
                    .open(&w_path, OpenOptions::read_write())
                    .expect("open for writing");
                handle.write_all_at(payload, 0).expect("write");
                handle.close().expect("close");
            }
            w_tx.send(()).expect("report");
        }));
        // the other opens the same path in between and must never see a half-written file
        let (r_files, r_path, r_tx) = (files.clone(), path.clone(), tx.clone());
        workers.push(std::thread::spawn(move || {
            for _ in 0..300 {
                let handle = r_files
                    .open(&r_path, OpenOptions::read_only())
                    .expect("open for reading");
                assert_eq!(handle.size(), payload.len() as u64);
                let mut buf = vec![0u8; payload.len()];
                handle.read_exact_at(&mut buf, 0).expect("read");
                assert_eq!(buf, payload, "a concurrent release lost data");
                handle.close().expect("close");
            }
            r_tx.send(()).expect("report");
        }));
        drop(tx);
        join_in_time(workers, rx);

        assert_eq!(files.len(), 0);
        assert_eq!(
            decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
            payload
        );
    }

    #[test]
    fn move_and_delete_update_open_files() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let files = registry(cryptor);
        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        let h = files.open(&src, OpenOptions::write_new()).unwrap();
        // a failed rename or delete changes nothing
        let fail = || Err(io::Error::other("no"));
        files
            .move_file(&src, &dst, "/dst", false, fail)
            .unwrap_err();
        files.delete(&src, fail).unwrap_err();
        assert!(files.get(&src).unwrap().is_some());
        assert!(files.get(&dst).unwrap().is_none());

        files
            .move_file(&src, &dst, "/dst", false, || std::fs::rename(&src, &dst))
            .unwrap();
        assert!(files.get(&src).unwrap().is_none());
        assert_eq!(
            super::super::lock(&files.get(&dst).unwrap().unwrap()).path(),
            Some(dst.as_path())
        );
        // moving onto an open destination is refused unless it is to be replaced
        let other = dir.path().join("other");
        let o = files.open(&other, OpenOptions::write_new()).unwrap();
        assert_eq!(
            files
                .move_file(&dst, &other, "/other", false, || panic!("must not run"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        files
            .move_file(&dst, &other, "/other", true, || {
                std::fs::rename(&dst, &other)
            })
            .unwrap();
        assert_eq!(super::super::lock(&o.file).path(), None);
        assert_eq!(files.len(), 1);

        files
            .delete(&other, || std::fs::remove_file(&other))
            .unwrap();
        assert!(files.get(&other).unwrap().is_none());
        assert_eq!(super::super::lock(&h.file).path(), None);
        h.write_all_at(b"gone", 0).unwrap();
        h.close().unwrap();
        o.close().unwrap();
        files.close_all().unwrap();
        assert_eq!(files.len(), 0);
    }

    #[test]
    fn a_copy_sees_what_the_open_source_still_buffers() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let files = registry(cryptor.clone());
        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        let h = files.open(&src, OpenOptions::write_new()).unwrap();
        h.write_all_at(b"buffered", 0).unwrap();
        files
            .copy_file(&src, &dst, || std::fs::copy(&src, &dst).map(|_| ()))
            .unwrap();
        assert_eq!(
            decrypt_all(&cryptor, &std::fs::read(&dst).unwrap()).unwrap(),
            b"buffered"
        );
        h.close().unwrap();
    }

    #[test]
    fn a_replaced_file_leaves_the_registry_and_its_old_handles_cannot_write() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let files = registry(cryptor.clone());
        let path = dir.path().join("f");
        let incoming = dir.path().join("incoming");
        for (p, content) in [(&path, b"old"), (&incoming, b"new")] {
            let h = files.open(p, OpenOptions::write_new()).unwrap();
            h.write_all_at(content, 0).unwrap();
            h.close().unwrap();
        }
        let old = files.open(&path, OpenOptions::read_write()).unwrap();
        std::fs::rename(&incoming, &path).unwrap();

        let new = files.open(&path, OpenOptions::read_write()).unwrap();
        assert!(!Arc::ptr_eq(&old.file, &new.file));
        let mut buf = [0u8; 3];
        new.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(&buf, b"new");
        old.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(&buf, b"old");
        assert!(old.write_at(b"x", 0).is_err());
        old.close().unwrap_err();
        assert_eq!(files.len(), 1, "closing the old handle keeps the new entry");
        new.close().unwrap();
        assert_eq!(
            decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
            b"new"
        );
    }

    #[test]
    fn revoked_files_are_saved_closed_and_refuse_everything() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let files = registry(cryptor.clone());
        let [path, replaced] = ["f", "replaced"].map(|n| dir.path().join(n));
        let handle = files.open(&path, OpenOptions::write_new()).unwrap();
        handle.write_all_at(b"unsaved", 0).unwrap();
        let old = files.open(&replaced, OpenOptions::write_new()).unwrap();
        old.write_all_at(b"old", 0).unwrap();
        old.flush().unwrap();
        files
            .delete(&replaced, || std::fs::remove_file(&replaced))
            .unwrap();

        files.revoke_all().unwrap();
        for handle in [&handle, &old] {
            assert!(handle.read_at(&mut [0; 4], 0).is_err());
            assert!(handle.write_at(b"x", 0).is_err());
            assert!(handle.truncate(0).is_err());
        }
        assert!(files.open(&path, OpenOptions::read_only()).is_err());
        assert!(files.is_empty());
        handle.close().unwrap();
        assert_eq!(
            decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
            b"unsaved"
        );
        // the ciphertext is closed: nothing keeps the file from being removed
        std::fs::remove_file(&path).unwrap();
        assert!(!path.exists());
    }

    /// Runs `work` on its own thread and fails if it does not finish.
    fn in_time<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || tx.send(work()));
        rx.recv_timeout(PATIENCE)
            .expect("it waited for another file")
    }

    #[test]
    fn a_busy_file_does_not_hold_up_the_others() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let files = Arc::new(registry(cryptor));
        let [busy, other, renamed] = ["busy", "other", "renamed"].map(|n| dir.path().join(n));
        let handle = files.open(&busy, OpenOptions::write_new()).unwrap();
        // what a long read or flush of the file looks like to everybody else
        let in_use = super::super::lock(&handle.file);
        let waiting: Vec<_> = [OpenOptions::read_only(), OpenOptions::read_write()]
            .into_iter()
            .map(|options| {
                let (files, busy) = (files.clone(), busy.clone());
                std::thread::spawn(move || {
                    files.get(&busy).unwrap();
                    files.open(&busy, options).unwrap().close().unwrap();
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(100)); // let them reach the busy file
        let others = files.clone();
        in_time(move || {
            let h = others.open(&other, OpenOptions::write_new()).unwrap();
            h.write_all_at(b"x", 0).unwrap();
            assert!(others.get(&other).unwrap().is_some());
            others
                .move_file(&other, &renamed, "/renamed", false, || {
                    std::fs::rename(&other, &renamed)
                })
                .unwrap();
            h.close().unwrap();
            others
                .delete(&renamed, || std::fs::remove_file(&renamed))
                .unwrap();
        });
        drop(in_use);
        for thread in waiting {
            thread.join().unwrap();
        }
        handle.close().unwrap();
        assert!(files.is_empty());
    }

    #[test]
    fn renames_there_and_back_next_to_opens_and_closes_keep_the_data() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let files = Arc::new(registry(cryptor.clone()));
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        let first = files.open(&a, OpenOptions::write_new()).unwrap();
        first.write_all_at(b"0000", 0).unwrap();
        first.close().unwrap();
        let (tx, rx) = mpsc::channel();
        let mut workers = Vec::new();
        let (w_files, w_a, w_b, w_tx) = (files.clone(), a.clone(), b.clone(), tx.clone());
        workers.push(std::thread::spawn(move || {
            for _ in 0..100 {
                for (from, to) in [(&w_a, &w_b), (&w_b, &w_a)] {
                    w_files
                        .move_file(from, to, "/f", false, || std::fs::rename(from, to))
                        .unwrap();
                }
            }
            w_tx.send(()).unwrap();
        }));
        let (o_files, o_a) = (files.clone(), a.clone());
        workers.push(std::thread::spawn(move || {
            for round in 0..300u32 {
                // the file may be under its other name right now
                if let Ok(h) = o_files.open(&o_a, OpenOptions::read_write()) {
                    h.write_all_at(format!("{round:04}").as_bytes(), 0).unwrap();
                    h.close().unwrap();
                }
            }
            tx.send(()).unwrap();
        }));
        join_in_time(workers, rx);
        assert!(files.is_empty());
        let content = decrypt_all(&cryptor, &std::fs::read(&a).unwrap()).unwrap();
        assert_eq!(content.len(), 4);
    }
}
