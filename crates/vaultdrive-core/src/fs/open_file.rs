//! One open ciphertext file (`fh/OpenCryptoFile`, `fh/ChunkCache`, `fh/ChunkLoader`, `fh/ChunkSaver`,
//! `ch/CleartextFileChannel`): positional cleartext reads/writes over a cache of at most five
//! decrypted chunks. Not thread-safe by itself; `OpenCryptoFiles` wraps it in a `Mutex`.
//! Changes are guarded against other writers of the ciphertext, see [`OpenCryptoFile`].
use super::attrs::cleartext_size_of;
use super::events::{EventSink, FilesystemEvent};
use super::stats::CryptoFsStats;
use super::write_list::{noop_write_list, WriteList};
use crate::crypto::header::FileHeader;
use crate::crypto::rng::Rng;
use crate::storage::{read_fully_at, write_counting_at, FileId, OpenFlags, Storage, StorageFile};
use crate::Cryptor;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;
use zeroize::Zeroizing;

pub const MAX_CACHED_CLEARTEXT_CHUNKS: usize = 5;

#[cfg(test)]
thread_local! {
    /// How often [`OpenCryptoFile::sync`] ran on this thread.
    ///
    /// Whether an `fsync` really happened cannot be observed from a test -- no file system reports
    /// it -- so what a test can pin is that the call was made. Thread-local, because the test
    /// harness runs tests in parallel and a shared counter would see other tests' writes.
    pub(crate) static SYNC_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// `EffectiveOpenOptions` (subset: no APPEND/DSYNC/DELETE_ON_CLOSE – positional API).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenOptions {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub create_new: bool,
    pub truncate: bool,
}

impl OpenOptions {
    pub fn read_only() -> Self {
        Self {
            read: true,
            ..Self::default()
        }
    }
    pub fn read_write() -> Self {
        Self {
            read: true,
            write: true,
            ..Self::default()
        }
    }
    pub fn write_new() -> Self {
        Self {
            write: true,
            create_new: true,
            ..Self::default()
        }
    }
    pub fn write_truncate() -> Self {
        Self {
            write: true,
            create: true,
            truncate: true,
            ..Self::default()
        }
    }
    /// `EffectiveOpenOptions.cleanAndValidate`: no WRITE ⇒ READ and no create/truncate; CREATE_NEW wins over CREATE.
    pub fn normalized(mut self) -> Self {
        if !self.write {
            self.read = true;
            self.create = false;
            self.create_new = false;
            self.truncate = false;
        }
        if self.create_new {
            self.create = false;
        }
        self
    }
}

/// How many bytes at both ends of a chunk are compared to recognise it.
const EDGE: usize = 16;

/// What a chunk looked like on disk when it was last read or written here
/// (`CiphertextWriteGuard`'s observed edges). Every save encrypts with a fresh nonce, which is at the
/// start of the chunk, and authenticates with a tag, which is at its end: another writer cannot
/// change a chunk without changing one of the two.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Fingerprint {
    /// Ciphertext length; 0 means the chunk was not there.
    len: usize,
    head: Vec<u8>,
    tail: Vec<u8>,
}

impl Fingerprint {
    fn of(ciphertext: &[u8]) -> Self {
        let edge = ciphertext.len().min(EDGE);
        Self {
            len: ciphertext.len(),
            head: ciphertext[..edge].to_vec(),
            tail: ciphertext[ciphertext.len() - edge..].to_vec(),
        }
    }

    /// What is on disk after only the first `done` bytes of `ciphertext` were written over `self`.
    fn after_partial_write(&self, ciphertext: &[u8], done: usize) -> Self {
        if done >= self.len {
            return Self::of(&ciphertext[..done]);
        }
        let mut head = self.head.clone();
        let new_in_head = done.min(head.len());
        head[..new_in_head].copy_from_slice(&ciphertext[..new_in_head]);
        let mut tail = self.tail.clone();
        let tail_start = self.len - tail.len();
        if done > tail_start {
            let new_in_tail = done - tail_start;
            tail[..new_in_tail].copy_from_slice(&ciphertext[tail_start..done]);
        }
        Self {
            len: self.len,
            head,
            tail,
        }
    }
}

struct Chunk {
    data: Zeroizing<Vec<u8>>,
    dirty: bool,
    seen: Fingerprint,
}

/// LRU cache keyed by chunk index (`ChunkCache` with `MAX_CACHED_CLEARTEXT_CHUNKS`).
#[derive(Default)]
struct ChunkCache {
    chunks: HashMap<u64, Chunk>,
    lru: VecDeque<u64>, // front = least recently used
}

impl ChunkCache {
    fn len(&self) -> usize {
        self.chunks.len()
    }
    fn contains(&self, index: u64) -> bool {
        self.chunks.contains_key(&index)
    }
    /// Marks `index` as most recently used.
    fn touch(&mut self, index: u64) {
        self.lru.retain(|i| *i != index);
        self.lru.push_back(index);
    }
    fn insert(&mut self, index: u64, chunk: Chunk) {
        self.touch(index);
        self.chunks.insert(index, chunk);
    }
    fn least_recently_used(&self) -> Option<u64> {
        self.lru.front().copied()
    }
    fn remove(&mut self, index: u64) {
        self.lru.retain(|i| *i != index);
        self.chunks.remove(&index);
    }
    fn get(&self, index: u64) -> Option<&Chunk> {
        self.chunks.get(&index)
    }
    fn get_mut(&mut self, index: u64) -> Option<&mut Chunk> {
        self.chunks.get_mut(&index)
    }
    fn dirty_indices(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .chunks
            .iter()
            .filter(|(_, c)| c.dirty)
            .map(|(i, _)| *i)
            .collect();
        v.sort_unstable();
        v
    }
    fn any_dirty(&self) -> bool {
        self.chunks.values().any(|c| c.dirty)
    }
    fn clear(&mut self) {
        self.chunks.clear();
        self.lru.clear();
    }
}

/// The open file, plus the write guard of cryptofs 2.13 (`fh/CiphertextWriteGuard`): before a byte
/// of ciphertext is written, the header, the file size and the chunk on disk are compared with what
/// this file last saw. If somebody else (a sync client, another PC's change arriving) altered them,
/// the write is refused, one [`FilesystemEvent::FileWriteConflict`] is emitted and the file accepts
/// no more changes. Beyond cryptofs, a file that was *replaced* under its name is recognised by its
/// file id, so an edit never disappears into the replaced file.
pub struct OpenCryptoFile {
    storage: Storage,
    cryptor: Arc<Cryptor>,
    rng: Box<dyn Rng + Send>,
    stats: Arc<CryptoFsStats>,
    events: EventSink,
    write_list: Arc<dyn WriteList>,
    /// On-disk path currently recorded in `write_list`, if any.
    listed_path: Option<PathBuf>,
    /// `None` once the file was deleted or replaced while open.
    path: Option<PathBuf>,
    /// Temporary `.vdtmp` path on disk while the file is unpublished.
    staged_path: Option<PathBuf>,
    /// The path to name in events, also after `path` is gone.
    last_path: PathBuf,
    cleartext_path: Option<String>,
    file: Arc<dyn StorageFile>,
    handle_closed: bool,
    ahead: runs::ReadAhead,
    reads_ahead: Arc<ReadsAhead>,
    file_id: Option<FileId>,
    writable: bool,
    header: FileHeader,
    encrypted_header: Vec<u8>,
    header_persisted: bool,
    /// Cleartext size, including changes that are not on disk yet.
    size: u64,
    chunks: ChunkCache,
    /// The ciphertext size this file left behind, or found when it was opened.
    expected_size: u64,
    /// Another writer's change was found; nothing is written any more.
    conflicted: bool,
    /// Another file took this one's name.
    replaced: bool,
    /// Another writer made the file shorter and that size was adopted.
    adopted_shrink: bool,
    /// The time of the last edit made here.
    last_modified: Option<SystemTime>,
    /// The modification time on disk as this file last saw it; `None` before the first edit.
    time_baseline: Option<SystemTime>,
    /// Ciphertext was written since the times were last persisted.
    own_changes: bool,
    /// Somebody else changed the modification time before one of those writes.
    foreign_time: bool,
    /// Whether any write or truncate happened since the last sync.
    changed: bool,
    handles: usize,
    active_handles: usize,
}

impl std::fmt::Debug for OpenCryptoFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenCryptoFile")
            .field("path", &self.path)
            .field("size", &self.size)
            .field("handles", &self.handles)
            .field("conflicted", &self.conflicted)
            .finish_non_exhaustive()
    }
}

impl OpenCryptoFile {
    pub fn open(
        storage: Storage,
        cryptor: Arc<Cryptor>,
        mut rng: Box<dyn Rng + Send>,
        stats: Arc<CryptoFsStats>,
        events: EventSink,
        path: &Path,
        options: OpenOptions,
    ) -> io::Result<Self> {
        let options = options.normalized();
        let file = storage.open(
            path,
            OpenFlags {
                write: options.write,
                create: options.create,
                create_new: options.create_new,
            },
        )?;
        let ciphertext_size = file.metadata()?.len;
        let header_cryptor = cryptor.file_header_cryptor();
        let (header, encrypted_header, header_persisted) =
            if options.create_new || (options.create && ciphertext_size == 0) {
                // `FileHeaderHolder.createNew`: encrypt right away so the nonce is never reused
                let header = header_cryptor.create(&mut *rng);
                let encrypted = header_cryptor
                    .encrypt_header(&header)
                    .map_err(|e| super::invalid_data(e.to_string()))?;
                (header, encrypted, false)
            } else {
                let mut buf = vec![0u8; header_cryptor.header_size()];
                let read = read_fully_at(&*file, &mut buf, 0)?;
                if read != buf.len() {
                    events(FilesystemEvent::DecryptionFailed {
                        ciphertext_path: path.to_path_buf(),
                        reason: "truncated file header".into(),
                    });
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("Unable to read header of file {}", path.display()),
                    ));
                }
                let header = header_cryptor.decrypt_header(&buf).map_err(|e| {
                    events(FilesystemEvent::DecryptionFailed {
                        ciphertext_path: path.to_path_buf(),
                        reason: e.to_string(),
                    });
                    super::invalid_data(format!(
                        "Unable to decrypt header of file {}: {e}",
                        path.display()
                    ))
                })?;
                (header, buf, true)
            };
        // `OpenCryptoFile.initFileSize`: an invalid ciphertext size counts as an empty file.
        let size = cleartext_size_of(&cryptor, ciphertext_size).unwrap_or(0);
        let file_id = file.file_id()?;
        let mut this = Self {
            storage,
            cryptor,
            rng,
            stats,
            events,
            write_list: noop_write_list(),
            listed_path: None,
            path: Some(path.to_path_buf()),
            staged_path: None,
            last_path: path.to_path_buf(),
            cleartext_path: None,
            file: file.into(),
            handle_closed: false,
            ahead: runs::ReadAhead::default(),
            reads_ahead: Arc::default(),
            file_id,
            writable: options.write,
            header,
            encrypted_header,
            header_persisted,
            size,
            chunks: ChunkCache::default(),
            expected_size: ciphertext_size,
            conflicted: false,
            replaced: false,
            adopted_shrink: false,
            last_modified: None,
            time_baseline: None,
            own_changes: false,
            foreign_time: false,
            changed: false,
            handles: 1,
            active_handles: 1,
        };
        if options.truncate {
            this.truncate(0)?;
        }
        Ok(this)
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
    /// The file was renamed by this file system.
    pub fn set_path(&mut self, path: PathBuf) {
        self.last_path.clone_from(&path);
        self.path = Some(path);
    }
    /// The file was deleted (or overwritten by a rename) through this file system. Its handles stay
    /// usable and their changes vanish with it, as on any file system.
    pub fn detach_deleted(&mut self) {
        self.clear_write_list();
        self.path = None;
        self.staged_path = None;
        if self.handle_closed {
            // Closed for the delete, so there is nothing left to write to.
            self.chunks.clear();
            self.header_persisted = true;
            self.changed = false;
        }
    }
    /// Somebody else put another file under this one's name. Reads go on; the next change is refused.
    pub fn detach_replaced(&mut self) {
        self.path = None;
        self.replaced = true;
    }
    /// The name to use in conflict events.
    pub fn set_cleartext_path(&mut self, path: String) {
        self.cleartext_path = Some(path);
    }
    pub fn is_writable(&self) -> bool {
        self.writable
    }
    pub fn is_conflicted(&self) -> bool {
        self.conflicted
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn handles(&self) -> usize {
        self.handles
    }
    pub fn retain(&mut self) {
        self.handles += 1;
        self.active_handles += 1;
    }
    /// Returns the remaining handle count.
    pub fn release(&mut self) -> usize {
        self.handles = self.handles.saturating_sub(1);
        self.handles
    }

    /// Re-opens the ciphertext with write access (a second, writable handle joined a read-only one).
    /// `false` if the name now leads to another file, which this one must not write to.
    pub fn reopen_writable(&mut self) -> io::Result<bool> {
        if self.writable {
            return Ok(true);
        }
        let Some(path) = self.disk_path().map(Path::to_path_buf) else {
            return Ok(false);
        };
        let file = self.storage.open(&path, OpenFlags::WRITE)?;
        let file_id = file.file_id()?;
        if ids_differ(self.file_id, file_id) || !self.header_matches(&*file)? {
            return Ok(false);
        }
        self.file = file.into();
        self.handle_closed = false;
        self.ahead = runs::ReadAhead::default();
        self.writable = true;
        Ok(true)
    }

    /// Whether the file under this one's name is no longer the one that is open here.
    pub fn is_replaced(&self) -> io::Result<bool> {
        let (false, false, Some(path)) = (self.conflicted, self.replaced, self.disk_path()) else {
            return Ok(true);
        };
        let gone = |e: io::Error| match e.kind() {
            io::ErrorKind::NotFound => Ok(true),
            _ => Err(e),
        };
        let current_id = match self.storage.file_id(path) {
            Ok(id) => id,
            Err(e) => return gone(e),
        };
        if ids_differ(self.file_id, current_id) {
            return Ok(true);
        }
        if !self.handle_closed && self.file_id.is_some() && current_id.is_some() {
            // The same file, but its contents may have been rewritten in place.
            return Ok(!self.header_matches(&*self.file)?);
        }
        match self.storage.open(path, OpenFlags::READ) {
            Ok(current) => Ok(!self.header_matches(&*current)?),
            Err(e) => gone(e),
        }
    }

    /// `CleartextFileChannel.readLocked`: returns 0 at or beyond EOF.
    pub fn read_at(&mut self, dst: &mut [u8], position: u64) -> io::Result<usize> {
        self.ensure_open()?;
        let readable = self.readable_size()?;
        if position >= readable {
            return Ok(0);
        }
        let limit = (readable - position).min(dst.len() as u64) as usize;
        let chunk_size = self.cryptor.file_content_cryptor().cleartext_chunk_size() as u64;
        let last = (position + limit.saturating_sub(1) as u64) / chunk_size;
        let (mut run, ahead) = self.continue_reading(position, limit);
        let mut read = 0usize;
        while read < limit {
            let pos = position + read as u64;
            let index = pos / chunk_size;
            let offset = (pos % chunk_size) as usize;
            let cached = self.chunks.contains(index);
            if !cached && !run.contains(index) && (index < last || ahead > 0) {
                run = self.next_run(index, last, ahead)?;
            }
            if !cached && run.contains(index) {
                if offset == 0 && limit - read >= chunk_size as usize {
                    let out = &mut dst[read..read + chunk_size as usize];
                    let len = self.decrypt_into(&run, index, out)?;
                    read += len;
                    if len < out.len() {
                        break; // inconsistent ciphertext: shorter than its size claims
                    }
                    continue;
                }
                self.cache_from(&run, index)?;
            }
            let chunk = self.chunk(index)?;
            let available = chunk.data.len().saturating_sub(offset);
            if available == 0 {
                break; // inconsistent ciphertext: shorter than its size claims
            }
            let len = available.min(limit - read);
            dst[read..read + len].copy_from_slice(&chunk.data[offset..offset + len]);
            read += len;
        }
        self.pause_reading(position + read as u64, run, ahead);
        self.stats.add_bytes_read(read as u64);
        Ok(read)
    }

    /// The end of what can be read (`readableSize`): normally the size, but less if somebody else
    /// cut the file short.
    fn readable_size(&self) -> io::Result<u64> {
        let actual = self.file.metadata()?.len;
        if actual == self.expected_size && !self.conflicted {
            return Ok(self.size);
        }
        let content = self.cryptor.file_content_cryptor();
        let cleartext_chunk = content.cleartext_chunk_size() as u64;
        let ciphertext_chunk = content.ciphertext_chunk_size() as u64;
        let payload = actual.saturating_sub(self.header_size());
        let on_disk = payload / ciphertext_chunk * cleartext_chunk
            + (payload % ciphertext_chunk).saturating_sub(ciphertext_chunk - cleartext_chunk);
        let unsaved = if self.conflicted || actual < self.expected_size {
            0
        } else {
            self.chunks
                .dirty_indices()
                .into_iter()
                .filter_map(|i| Some(i * cleartext_chunk + self.chunks.get(i)?.data.len() as u64))
                .max()
                .unwrap_or(0)
        };
        Ok(self.size.min(on_disk.max(unsaved)))
    }

    /// `CleartextFileChannel.writeLocked`: a position beyond EOF zero-fills the gap first.
    pub fn write_at(&mut self, src: &[u8], position: u64) -> io::Result<usize> {
        self.assert_writable()?;
        if position.checked_add(src.len() as u64).is_none() {
            return Err(super::invalid_input("file offset out of range"));
        }
        self.admit_change()?;
        let old_size = self.size;
        let written = if position > old_size {
            if self.adopted_shrink {
                // The writer still counts on the bytes the other one cut off; zeros are no substitute.
                return Err(self.conflict());
            }
            let gap = position - old_size;
            self.write_internal(write_safety::ByteSource { zeroes: gap, src }, old_size)? - gap
        } else {
            self.write_internal(write_safety::ByteSource { zeroes: 0, src }, position)?
        };
        // `CleartextFileChannel.writeLocked` counts the caller's bytes, not the zero-filled gap.
        self.stats.add_bytes_written(written);
        Ok(written as usize)
    }

    fn write_internal(
        &mut self,
        mut src: write_safety::ByteSource<'_>,
        position: u64,
    ) -> io::Result<u64> {
        self.changed = true;
        self.write_header_if_needed()?;
        let chunk_size = self.cryptor.file_content_cryptor().cleartext_chunk_size();
        let mut written: u64 = 0;
        while src.remaining() > 0 {
            let current = position
                .checked_add(written)
                .ok_or_else(|| super::invalid_input("file offset out of range"))?;
            let index = current / chunk_size as u64;
            let offset = (current % chunk_size as u64) as usize;
            let len = src.remaining().min((chunk_size - offset) as u64) as usize;
            if offset == 0 && len == chunk_size {
                // complete chunk: no need to load and decrypt it first
                let seen = self.observe_for_overwrite(index)?;
                let mut data = Zeroizing::new(vec![0u8; chunk_size]);
                src.copy_to(&mut data);
                self.put_chunk(
                    index,
                    Chunk {
                        data,
                        dirty: true,
                        seen,
                    },
                )?;
            } else {
                self.drop_outdated_chunk(index)?;
                let chunk = self.chunk(index)?;
                if chunk.data.len() < offset + len {
                    chunk.data.resize(offset + len, 0);
                }
                src.copy_to(&mut chunk.data[offset..offset + len]);
                chunk.dirty = true;
            }
            // An eviction that made room for this chunk may have found a conflict.
            self.refuse_if_conflicted()?;
            written += len as u64;
            self.size = self.size.max(current + len as u64);
            self.last_modified = Some(SystemTime::now());
        }
        Ok(written)
    }

    /// `CleartextFileChannel.truncateLocked`
    pub fn truncate(&mut self, new_size: u64) -> io::Result<()> {
        self.assert_writable()?;
        self.admit_change()?;
        // A file of an invalid size counts as empty and still has something to cut off.
        let only_garbage = new_size == 0 && self.expected_size > self.header_size();
        if new_size >= self.size && !only_garbage {
            return Ok(());
        }
        self.flush()?;
        let content = self.cryptor.file_content_cryptor();
        let chunk_size = content.cleartext_chunk_size() as u64;
        let ciphertext_size = self.header_size() + content.ciphertext_size(new_size);
        let index = new_size / chunk_size;
        let kept = (new_size % chunk_size) as usize;
        let mut full_chunk = None;
        if kept > 0 {
            self.drop_outdated_chunk(index)?;
            let chunk = self.chunk(index)?;
            full_chunk = Some(chunk.data.clone());
            chunk.data.truncate(kept);
            chunk.dirty = true;
        }
        let shortened = if kept > 0 {
            self.save_chunk(index)
        } else {
            Ok(())
        };
        let cut = shortened.and_then(|()| self.set_ciphertext_len(ciphertext_size));
        if let Err(e) = cut {
            // The shortened chunk may be on disk with the old rest behind it. Keeping the full one as
            // unsaved lets the next flush repair that.
            if let (Some(data), Some(chunk)) = (full_chunk, self.chunks.get_mut(index)) {
                chunk.data = data;
                chunk.dirty = true;
            }
            return Err(e);
        }
        self.chunks.clear();
        self.size = new_size;
        self.adopted_shrink = false;
        self.changed = true;
        self.last_modified = Some(SystemTime::now());
        Ok(())
    }

    /// Whether [`flush`](Self::flush) would write anything -- an unwritten header or a dirty
    /// chunk. Always `false` for a read-only file, whose `flush` is a no-op.
    pub fn is_dirty(&self) -> bool {
        self.writable && (!self.header_persisted || self.chunks.any_dirty())
    }

    /// Persists the header (if new) and every dirty chunk; a no-op for read-only files. Once a
    /// conflict was found this keeps failing, because what the caller wrote is not in the file.
    pub fn flush(&mut self) -> io::Result<()> {
        if !self.writable {
            return Ok(());
        }
        self.refuse_if_conflicted()?;
        if !self.is_dirty() {
            return Ok(());
        }
        self.ensure_open()?;
        self.assert_not_replaced()?;
        self.write_header_if_needed()?;
        for index in self.chunks.dirty_indices() {
            self.save_chunk(index)?;
        }
        Ok(())
    }

    /// `force`: flush + fsync (+ mtime when `metadata`).
    pub fn sync(&mut self, metadata: bool) -> io::Result<()> {
        #[cfg(test)]
        SYNC_CALLS.with(|calls| calls.set(calls.get() + 1));
        self.flush()?;
        if !self.writable {
            return Ok(()); // nothing of ours to sync, and Windows refuses it on a read-only handle
        }
        self.ensure_open()?;
        if metadata {
            self.persist_own_times()?;
            self.file.sync_all()
        } else {
            self.file.sync_data()
        }
    }

    // ---- write guard -------------------------------------------------------------------------

    fn assert_writable(&self) -> io::Result<()> {
        if self.writable {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "file not opened for writing",
        ))
    }

    /// Marks the file as conflicted, reports that once, and returns the error to refuse with.
    fn conflict(&mut self) -> io::Error {
        if !self.conflicted {
            self.conflicted = true;
            (self.events)(FilesystemEvent::FileWriteConflict {
                cleartext_path: self.cleartext_path.clone(),
                ciphertext_path: self.last_path.clone(),
            });
        }
        self.refusal()
    }

    fn refusal(&self) -> io::Error {
        let name = match &self.cleartext_path {
            Some(path) => path.clone(),
            None => self.last_path.display().to_string(),
        };
        super::write_conflict(name)
    }

    fn refuse_if_conflicted(&self) -> io::Result<()> {
        if self.conflicted {
            Err(self.refusal())
        } else {
            Ok(())
        }
    }

    /// Refuses if another file is under this one's name, or none at all.
    fn assert_not_replaced(&mut self) -> io::Result<()> {
        if self.replaced {
            return Err(self.conflict());
        }
        let Some(path) = self.disk_path() else {
            return Ok(()); // deleted by us: the handles keep working on the nameless file
        };
        match self.storage.file_id(path) {
            Ok(id) if ids_differ(self.file_id, id) => Err(self.conflict()),
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(self.conflict()),
            Err(e) => Err(e),
        }
    }

    /// `beforeWrite`: may the contents be changed at all? A size another writer left behind is
    /// adopted as long as nothing unsaved was based on the old one.
    fn admit_change(&mut self) -> io::Result<()> {
        self.refuse_if_conflicted()?;
        self.ensure_open()?;
        self.assert_not_replaced()?;
        self.record_write_list()?;
        if self.time_baseline.is_none() {
            self.time_baseline = self.time_on_disk();
            self.last_modified = self.time_baseline;
        }
        let actual = self.file.metadata()?.len;
        if actual == self.expected_size {
            return Ok(());
        }
        match cleartext_size_of(&self.cryptor, actual) {
            Some(size) if !self.is_dirty() => {
                self.adopted_shrink |= size < self.size;
                self.size = size;
                self.expected_size = actual;
                self.chunks.clear();
                Ok(())
            }
            _ => Err(self.conflict()),
        }
    }

    /// Whether the header in `file` is this file's. One that is still to be written may be missing
    /// or cut off by a failed attempt.
    fn header_matches(&self, file: &dyn StorageFile) -> io::Result<bool> {
        let mut on_disk = vec![0u8; self.encrypted_header.len()];
        let read = read_fully_at(file, &mut on_disk, 0)?;
        let complete = read == on_disk.len() || !self.header_persisted;
        Ok(complete && on_disk[..read] == self.encrypted_header[..read])
    }

    fn assert_header_unchanged(&mut self) -> io::Result<()> {
        if self.header_matches(&*self.file)? {
            Ok(())
        } else {
            Err(self.conflict())
        }
    }

    /// The checks every change of the ciphertext starts with.
    fn before_guarded_write(&mut self) -> io::Result<()> {
        self.refuse_if_conflicted()?;
        self.before_own_write();
        self.assert_header_unchanged()?;
        if self.file.metadata()?.len != self.expected_size {
            return Err(self.conflict());
        }
        Ok(())
    }

    fn header_size(&self) -> u64 {
        self.cryptor.file_header_cryptor().header_size() as u64
    }

    /// The edges of a chunk of `len` ciphertext bytes as they are on disk.
    fn read_edges(&self, position: u64, len: usize) -> io::Result<Fingerprint> {
        let edge = len.min(EDGE);
        let read = |at: u64| -> io::Result<Vec<u8>> {
            let mut buf = vec![0u8; edge];
            let n = read_fully_at(&*self.file, &mut buf, at)?;
            buf.truncate(n);
            Ok(buf)
        };
        Ok(Fingerprint {
            len,
            head: read(position)?,
            tail: read(position + (len - edge) as u64)?,
        })
    }

    /// How much of the chunk at `position` lies within the expected size.
    fn expected_chunk_len(&self, position: u64) -> usize {
        let chunk = self.cryptor.file_content_cryptor().ciphertext_chunk_size() as u64;
        self.expected_size.saturating_sub(position).min(chunk) as usize
    }

    fn is_unchanged_on_disk(&self, position: u64, seen: &Fingerprint) -> io::Result<bool> {
        if seen.len > 0 {
            return Ok(self.read_edges(position, seen.len)? == *seen);
        }
        if position >= self.expected_size {
            return Ok(true);
        }
        // Not there when it was looked at: a later chunk may have been saved first, which leaves zeros.
        let chunk = self.cryptor.file_content_cryptor().ciphertext_chunk_size();
        let edges = self.read_edges(position, chunk)?;
        Ok(edges.head.iter().chain(&edges.tail).all(|b| *b == 0))
    }

    /// The fingerprint a chunk that is about to be overwritten as a whole must still have when it is
    /// saved.
    fn observe_for_overwrite(&mut self, index: u64) -> io::Result<Fingerprint> {
        if let Some(chunk) = self.chunks.get(index) {
            if chunk.dirty {
                return Ok(chunk.seen.clone());
            }
        }
        self.assert_header_unchanged()?;
        let position = ciphertext_position(&self.cryptor, index)?;
        match self.expected_chunk_len(position) {
            0 => Ok(Fingerprint::default()),
            len => self.read_edges(position, len),
        }
    }

    /// Before a chunk is changed in part: forget a cached copy somebody else's change outdated.
    fn drop_outdated_chunk(&mut self, index: u64) -> io::Result<()> {
        if self.chunks.get(index).is_some_and(|c| c.dirty) {
            return Ok(());
        }
        self.assert_header_unchanged()?;
        let position = ciphertext_position(&self.cryptor, index)?;
        let len = self.expected_chunk_len(position);
        let current = match self.chunks.get(index) {
            None => return Ok(()),
            Some(chunk) => {
                chunk.seen.len == len && self.is_unchanged_on_disk(position, &chunk.seen)?
            }
        };
        if !current {
            self.chunks.remove(index);
        }
        Ok(())
    }

    fn write_header_if_needed(&mut self) -> io::Result<()> {
        if self.header_persisted {
            return Ok(());
        }
        self.before_guarded_write()?;
        let (done, result) = write_counting_at(&*self.file, &self.encrypted_header, 0);
        self.expected_size = self.expected_size.max(done as u64);
        self.after_own_write();
        result?;
        self.header_persisted = true;
        Ok(())
    }

    /// `ChunkSaver.save` inside `guardedSave`
    fn save_chunk(&mut self, index: u64) -> io::Result<()> {
        self.before_guarded_write()?;
        let position = ciphertext_position(&self.cryptor, index)?;
        let Some(chunk) = self.chunks.get(index) else {
            return Ok(());
        };
        if !self.is_unchanged_on_disk(position, &chunk.seen)? {
            return Err(self.conflict());
        }
        self.stats.add_bytes_encrypted(chunk.data.len() as u64);
        let ciphertext = self.cryptor.file_content_cryptor().encrypt_chunk(
            &chunk.data,
            index,
            &self.header,
            &mut *self.rng,
        );
        let (done, result) = write_counting_at(&*self.file, &ciphertext, position);
        self.expected_size = self.expected_size.max(position + done as u64);
        self.after_own_write();
        if let Some(chunk) = self.chunks.get_mut(index) {
            if result.is_ok() {
                chunk.seen = Fingerprint::of(&ciphertext);
                chunk.dirty = false;
            } else {
                chunk.seen = chunk.seen.after_partial_write(&ciphertext, done);
            }
        }
        result
    }

    /// `guardedTruncate`
    fn set_ciphertext_len(&mut self, len: u64) -> io::Result<()> {
        self.before_guarded_write()?;
        if len >= self.expected_size {
            return Ok(());
        }
        self.file.set_len(len)?;
        self.expected_size = len;
        self.after_own_write();
        Ok(())
    }

    // ---- chunks ------------------------------------------------------------------------------

    /// `ChunkCache.getChunk`
    fn chunk(&mut self, index: u64) -> io::Result<&mut Chunk> {
        self.stats.add_chunk_cache_access();
        if !self.chunks.contains(index) {
            let run = self.read_run(index, index)?;
            self.cache_from(&run, index)?;
        }
        self.chunks.touch(index);
        self.chunks
            .get_mut(index)
            .ok_or_else(|| io::Error::other(format!("chunk {index} vanished from the cache")))
    }

    /// `ChunkCache.putChunk` + eviction: the least recently used chunk is saved before it leaves the
    /// cache, and stays there if that fails.
    fn put_chunk(&mut self, index: u64, chunk: Chunk) -> io::Result<()> {
        if !self.chunks.contains(index) {
            while self.chunks.len() >= MAX_CACHED_CLEARTEXT_CHUNKS {
                let Some(evicted) = self.chunks.least_recently_used() else {
                    break;
                };
                if self.chunks.get(evicted).is_some_and(|c| c.dirty) {
                    if let Err(e) = self.save_chunk(evicted) {
                        // After a conflict the change is lost anyway; dropping it keeps reads going.
                        if !self.conflicted {
                            return Err(e);
                        }
                    }
                }
                self.chunks.remove(evicted);
            }
        }
        self.chunks.insert(index, chunk);
        Ok(())
    }
}

/// Without ids on both sides nothing can be said, so that is no difference.
fn ids_differ(a: Option<FileId>, b: Option<FileId>) -> bool {
    matches!((a, b), (Some(a), Some(b)) if a != b)
}

/// Where chunk `index` starts in the ciphertext. Cleartext offsets up to `u64::MAX` map to
/// ciphertext offsets slightly beyond it, so the arithmetic is checked instead of wrapping onto
/// an unrelated chunk.
fn ciphertext_position(cryptor: &Cryptor, index: u64) -> io::Result<u64> {
    index
        .checked_mul(cryptor.file_content_cryptor().ciphertext_chunk_size() as u64)
        .and_then(|p| p.checked_add(cryptor.file_header_cryptor().header_size() as u64))
        .ok_or_else(|| super::invalid_input("file offset out of range"))
}

mod reads_ahead;
mod revoked;
mod runs;
#[cfg(test)]
mod tests;
mod times;
mod write_safety;

pub use reads_ahead::ReadsAhead;

/// The write guard: `CiphertextWriteGuardTest` of cryptofs 2.13, plus replaced files.
#[cfg(test)]
mod guard_tests;
