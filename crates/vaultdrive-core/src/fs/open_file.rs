//! One open ciphertext file (`fh/OpenCryptoFile`, `fh/ChunkCache`, `fh/ChunkLoader`, `fh/ChunkSaver`,
//! `ch/CleartextFileChannel`): positional cleartext reads/writes over a cache of at most five
//! decrypted chunks. Not thread-safe by itself; `OpenCryptoFiles` wraps it in a `Mutex`.
//! Changes are guarded against other writers of the ciphertext, see [`OpenCryptoFile`].
use super::attrs::cleartext_size_of;
use super::events::{EventSink, FilesystemEvent};
use super::stats::CryptoFsStats;
use crate::crypto::header::FileHeader;
use crate::crypto::rng::Rng;
use crate::storage::{
    read_fully_at, write_counting_at, FileId, FileTimes, OpenFlags, Storage, StorageFile,
};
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

/// Zeroes followed by the caller's bytes (`ByteSource.repeatingZeroes(gap).followedBy(src)`).
struct ByteSource<'a> {
    zeroes: u64,
    src: &'a [u8],
}

impl ByteSource<'_> {
    fn remaining(&self) -> u64 {
        self.zeroes + self.src.len() as u64
    }
    /// `dst` must not be longer than [`Self::remaining`].
    fn copy_to(&mut self, dst: &mut [u8]) {
        let zeroes = self.zeroes.min(dst.len() as u64) as usize;
        dst[..zeroes].fill(0);
        self.zeroes -= zeroes as u64;
        let n = dst.len() - zeroes;
        dst[zeroes..].copy_from_slice(&self.src[..n]);
        self.src = &self.src[n..];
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
    /// `None` once the file was deleted or replaced while open.
    path: Option<PathBuf>,
    /// The path to name in events, also after `path` is gone.
    last_path: PathBuf,
    cleartext_path: Option<String>,
    file: Box<dyn StorageFile>,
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
    handles: usize,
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
            path: Some(path.to_path_buf()),
            last_path: path.to_path_buf(),
            cleartext_path: None,
            file,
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
            handles: 1,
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
        self.path = None;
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
        let Some(path) = &self.path else {
            return Ok(false);
        };
        let file = self.storage.open(path, OpenFlags::WRITE)?;
        let file_id = file.file_id()?;
        if ids_differ(self.file_id, file_id) || !self.header_matches(&*file)? {
            return Ok(false);
        }
        self.file = file;
        self.writable = true;
        Ok(true)
    }

    /// Whether the file under this one's name is no longer the one that is open here.
    pub fn is_replaced(&self) -> io::Result<bool> {
        let (false, false, Some(path)) = (self.conflicted, self.replaced, &self.path) else {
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
        if self.file_id.is_some() && current_id.is_some() {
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
        let readable = self.readable_size()?;
        if position >= readable {
            return Ok(0);
        }
        let limit = (readable - position).min(dst.len() as u64) as usize;
        let chunk_size = self.cryptor.file_content_cryptor().cleartext_chunk_size() as u64;
        let mut read = 0usize;
        while read < limit {
            let pos = position + read as u64;
            let index = pos / chunk_size;
            let offset = (pos % chunk_size) as usize;
            let chunk = self.chunk(index)?;
            let available = chunk.data.len().saturating_sub(offset);
            if available == 0 {
                break; // inconsistent ciphertext: shorter than its size claims
            }
            let len = available.min(limit - read);
            dst[read..read + len].copy_from_slice(&chunk.data[offset..offset + len]);
            read += len;
        }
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
            self.write_internal(ByteSource { zeroes: gap, src }, old_size)? - gap
        } else {
            self.write_internal(ByteSource { zeroes: 0, src }, position)?
        };
        // `CleartextFileChannel.writeLocked` counts the caller's bytes, not the zero-filled gap.
        self.stats.add_bytes_written(written);
        Ok(written as usize)
    }

    fn write_internal(&mut self, mut src: ByteSource<'_>, position: u64) -> io::Result<u64> {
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
        if metadata {
            self.persist_own_times()?;
            self.file.sync_all()
        } else {
            self.file.sync_data()
        }
    }

    // ---- modification time -------------------------------------------------------------------

    fn time_on_disk(&self) -> Option<SystemTime> {
        self.file.metadata().ok().and_then(|m| m.modified)
    }

    /// The modification time to show (`reportedLastModifiedTime`): that of the last edit made here,
    /// unless somebody else changed the time on disk since.
    pub fn reported_modified(&self, on_disk: Option<SystemTime>) -> Option<SystemTime> {
        if self.time_baseline.is_some() && self.time_baseline == on_disk {
            self.last_modified.or(on_disk)
        } else {
            on_disk
        }
    }

    /// Sets times on request of the user; the modification time becomes the file's own.
    pub fn set_times(&mut self, times: FileTimes) -> io::Result<()> {
        match (&self.path, self.writable) {
            (_, true) => self.file.set_times(times)?,
            (Some(path), false) => self.storage.set_times(path, times)?,
            (None, false) => {
                return Err(super::invalid_input("file was deleted or replaced"));
            }
        }
        if times.modified.is_some() {
            self.time_baseline = self.time_on_disk();
            self.last_modified = times.modified;
            self.foreign_time = false;
        }
        Ok(())
    }

    /// `persistOwnTimes`: writing chunk by chunk changed the ciphertext's mtime; restore the time of
    /// the last edit. Skipped if somebody else set a time meanwhile, which must not be undone. The
    /// access time is left alone: writing it would make a sync client upload metadata for a read.
    pub fn persist_own_times(&mut self) -> io::Result<()> {
        if !self.writable || !self.own_changes {
            return Ok(());
        }
        let on_disk = self.time_on_disk();
        if self.conflicted || self.foreign_time || on_disk != self.time_baseline {
            self.last_modified = on_disk;
            self.time_baseline = on_disk;
        } else if self.last_modified.is_some() {
            self.file.set_times(FileTimes {
                modified: self.last_modified,
                accessed: None,
            })?;
            self.time_baseline = self.time_on_disk();
        }
        self.own_changes = false;
        self.foreign_time = false;
        Ok(())
    }

    fn before_own_write(&mut self) {
        if self.time_baseline.is_some() && self.time_on_disk() != self.time_baseline {
            self.foreign_time = true;
        }
    }

    fn after_own_write(&mut self) {
        self.time_baseline = self.time_on_disk();
        self.own_changes = true;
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
        let Some(path) = &self.path else {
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
        self.assert_not_replaced()?;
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
            self.stats.add_chunk_cache_miss();
            let chunk = self.load_chunk(index)?;
            self.put_chunk(index, chunk)?;
        }
        self.chunks.touch(index);
        self.chunks
            .get_mut(index)
            .ok_or_else(|| io::Error::other(format!("chunk {index} vanished from the cache")))
    }

    /// `ChunkLoader.load`: beyond EOF the chunk is empty.
    fn load_chunk(&mut self, index: u64) -> io::Result<Chunk> {
        let position = ciphertext_position(&self.cryptor, index)?;
        let content = self.cryptor.file_content_cryptor();
        let overhead = content.ciphertext_chunk_size() - content.cleartext_chunk_size();
        let mut buf = vec![0u8; content.ciphertext_chunk_size()];
        let read = read_fully_at(&*self.file, &mut buf, position)?;
        let seen = Fingerprint::of(&buf[..read]);
        let data = if read <= overhead {
            // Nothing there, an encrypted empty chunk as Java's streams write it, or the start of
            // one whose write failed.
            Zeroizing::new(Vec::new())
        } else {
            content
                .decrypt_chunk(&buf[..read], index, &self.header)
                .map_err(|e| {
                    (self.events)(FilesystemEvent::DecryptionFailed {
                        ciphertext_path: self.last_path.clone(),
                        reason: e.to_string(),
                    });
                    super::invalid_data(format!("Unauthentic ciphertext in chunk {index}: {e}"))
                })?
        };
        self.stats.add_bytes_decrypted(data.len() as u64);
        Ok(Chunk {
            data,
            dirty: false,
            seen,
        })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::rng::DetRng;
    use crate::crypto::stream::{decrypt_all, encrypt_all};
    use crate::fs::{discard_events, testutil};
    use crate::{CipherCombo, Cryptor};
    use proptest::prelude::*;

    fn cryptor(combo: CipherCombo) -> Arc<Cryptor> {
        Arc::new(Cryptor::new(combo, &testutil::masterkey()))
    }

    fn open(
        cryptor: &Arc<Cryptor>,
        path: &Path,
        options: OpenOptions,
    ) -> io::Result<OpenCryptoFile> {
        OpenCryptoFile::open(
            Storage::local(),
            cryptor.clone(),
            Box::new(DetRng::default()),
            Arc::new(CryptoFsStats::default()),
            discard_events(),
            path,
            options,
        )
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7) as u8).collect()
    }

    #[test]
    fn chunk_offsets_reject_overflow_but_cover_huge_files() {
        let cryptor = cryptor(CipherCombo::SivGcm);
        let cleartext_chunk = cryptor.file_content_cryptor().cleartext_chunk_size() as u64;
        // a cleartext offset of 2^62 is still addressable
        assert!(ciphertext_position(&cryptor, (1u64 << 62) / cleartext_chunk).is_ok());
        let err = ciphertext_position(&cryptor, u64::MAX).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("out of range"), "{err}");
        // the same guard on the writing side, before any chunk is touched
        let dir = tempfile::tempdir().unwrap();
        let mut f = open(&cryptor, &dir.path().join("f"), OpenOptions::write_new()).unwrap();
        assert_eq!(
            f.write_at(b"x", u64::MAX).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn reads_java_written_files_at_arbitrary_offsets() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let data = pattern(100_000);
        let path = dir.path().join("f");
        std::fs::write(
            &path,
            encrypt_all(&cryptor, &mut DetRng::default(), &data).unwrap(),
        )
        .unwrap();
        let mut f = open(&cryptor, &path, OpenOptions::read_only()).unwrap();
        assert_eq!(f.size(), 100_000);
        for (pos, len) in [
            (0, 10),
            (32_760, 20),
            (65_535, 2),
            (99_990, 100),
            (100_000, 5),
            (200_000, 1),
        ] {
            let mut buf = vec![0u8; len];
            let n = f.read_at(&mut buf, pos).unwrap();
            let expected_len = (100_000u64.saturating_sub(pos) as usize).min(len);
            assert_eq!(n, expected_len, "pos {pos}");
            let start = (pos as usize).min(data.len());
            assert_eq!(&buf[..n], &data[start..start + n]);
        }
        assert!(f.write_at(b"x", 0).is_err(), "read-only handle");
    }

    #[test]
    fn empty_file_is_header_only_and_reads_as_empty() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let path = dir.path().join("empty");
        let mut f = open(&cryptor, &path, OpenOptions::write_new()).unwrap();
        f.flush().unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            cryptor.file_header_cryptor().header_size() as u64
        );
        drop(f);
        let f = open(&cryptor, &path, OpenOptions::read_only()).unwrap();
        assert_eq!(f.size(), 0);
        // Java writes header + empty chunk via streams; that file has cleartext size 0 too
        std::fs::write(
            &path,
            encrypt_all(&cryptor, &mut DetRng::default(), b"").unwrap(),
        )
        .unwrap();
        let f = open(&cryptor, &path, OpenOptions::read_only()).unwrap();
        assert_eq!(f.size(), 0);
    }

    #[test]
    fn writes_across_chunks_gaps_and_truncates_like_java() {
        for combo in [CipherCombo::SivGcm, CipherCombo::SivCtrMac] {
            let dir = tempfile::tempdir().unwrap();
            let cryptor = cryptor(combo);
            let path = dir.path().join("f");
            let mut f = open(&cryptor, &path, OpenOptions::write_new()).unwrap();
            let data = pattern(70_000);
            assert_eq!(f.write_at(&data[..40_000], 0).unwrap(), 40_000);
            assert_eq!(f.write_at(&data[40_000..], 40_000).unwrap(), 30_000);
            assert_eq!(f.size(), 70_000);
            // overwrite in the middle of chunk 1
            f.write_at(&[0xFF; 100], 33_000).unwrap();
            // gap: zero fill between EOF and the new position
            assert_eq!(f.write_at(b"tail", 80_000).unwrap(), 4);
            assert_eq!(f.size(), 80_004);
            f.flush().unwrap();
            let mut expected = data.clone();
            expected[33_000..33_100].copy_from_slice(&[0xFF; 100]);
            expected.resize(80_000, 0);
            expected.extend_from_slice(b"tail");
            assert_eq!(
                decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
                expected
            );
            let ciphertext_len = cryptor.file_header_cryptor().header_size() as u64
                + cryptor.file_content_cryptor().ciphertext_size(80_004);
            assert_eq!(std::fs::metadata(&path).unwrap().len(), ciphertext_len);
            // truncate inside chunk 1, then to a chunk boundary, then to 0
            f.truncate(33_050).unwrap();
            assert_eq!(f.size(), 33_050);
            expected.truncate(33_050);
            assert_eq!(
                decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
                expected
            );
            f.truncate(32_768).unwrap();
            expected.truncate(32_768);
            assert_eq!(
                decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
                expected
            );
            f.truncate(0).unwrap();
            assert_eq!(
                std::fs::metadata(&path).unwrap().len(),
                cryptor.file_header_cryptor().header_size() as u64
            );
            // growing again after truncate to 0 reuses the header (no size 0 file)
            f.write_at(b"again", 0).unwrap();
            f.flush().unwrap();
            assert_eq!(
                decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
                b"again"
            );
        }
    }

    #[test]
    fn cache_evicts_least_recently_used_and_saves_dirty_chunks() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let path = dir.path().join("f");
        let mut f = open(&cryptor, &path, OpenOptions::write_new()).unwrap();
        let chunk = cryptor.file_content_cryptor().cleartext_chunk_size();
        let data = pattern(chunk * 8 + 5);
        // write chunk by chunk, out of order: more than MAX_CACHED chunks are dirty at once
        for i in (0..9).rev() {
            let start = i * chunk;
            let end = (start + chunk).min(data.len());
            f.write_at(&data[start..end], start as u64).unwrap();
        }
        assert!(f.chunks.len() <= MAX_CACHED_CLEARTEXT_CHUNKS);
        let stats = f.stats.snapshot();
        assert!(
            stats.bytes_encrypted > 0,
            "evictions wrote chunks before flush"
        );
        f.flush().unwrap();
        assert_eq!(
            decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
            data
        );
        assert_eq!(f.stats.snapshot().bytes_written, data.len() as u64);
    }

    #[test]
    fn open_options_semantics() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let path = dir.path().join("f");
        assert_eq!(
            open(&cryptor, &path, OpenOptions::read_only())
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let mut f = open(&cryptor, &path, OpenOptions::write_new()).unwrap();
        f.write_at(b"hello", 0).unwrap();
        f.flush().unwrap();
        drop(f);
        assert_eq!(
            open(&cryptor, &path, OpenOptions::write_new())
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        let f = open(&cryptor, &path, OpenOptions::read_write()).unwrap();
        assert_eq!(f.size(), 5);
        drop(f);
        let mut f = open(&cryptor, &path, OpenOptions::write_truncate()).unwrap();
        assert_eq!(f.size(), 0);
        f.write_at(b"x", 0).unwrap();
        f.flush().unwrap();
        drop(f);
        assert_eq!(
            decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
            b"x"
        );
        // a file with a garbage header cannot be opened for reading
        std::fs::write(&path, vec![0u8; 200]).unwrap();
        assert_eq!(
            open(&cryptor, &path, OpenOptions::read_only())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        // truncated header
        std::fs::write(&path, vec![0u8; 10]).unwrap();
        assert!(open(&cryptor, &path, OpenOptions::read_only()).is_err());
    }

    #[derive(Debug, Clone)]
    enum Op {
        Write { pos: u64, len: usize },
        Truncate(u64),
    }

    fn ops() -> impl Strategy<Value = Vec<Op>> {
        prop::collection::vec(
            prop_oneof![
                (0u64..120_000, 1usize..40_000).prop_map(|(pos, len)| Op::Write { pos, len }),
                (0u64..120_000).prop_map(Op::Truncate),
            ],
            1..12,
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]
        #[test]
        fn random_writes_and_truncates_match_an_in_memory_model(ops in ops()) {
            let dir = tempfile::tempdir().unwrap();
            let cryptor = cryptor(CipherCombo::SivGcm);
            let path = dir.path().join("f");
            let mut f = open(&cryptor, &path, OpenOptions::write_new()).unwrap();
            let mut model: Vec<u8> = Vec::new();
            for (i, op) in ops.iter().enumerate() {
                match *op {
                    Op::Write { pos, len } => {
                        let data: Vec<u8> = (0..len).map(|j| (i * 31 + j) as u8).collect();
                        prop_assert_eq!(f.write_at(&data, pos).unwrap(), len);
                        let end = pos as usize + len;
                        if model.len() < end { model.resize(end, 0); }
                        model[pos as usize..end].copy_from_slice(&data);
                    }
                    Op::Truncate(size) => {
                        f.truncate(size).unwrap();
                        model.truncate(size as usize);
                    }
                }
                prop_assert_eq!(f.size(), model.len() as u64);
                let mut buf = vec![0u8; model.len()];
                let n = f.read_at(&mut buf, 0).unwrap();
                prop_assert_eq!(&buf[..n], &model[..]);
            }
            f.flush().unwrap();
            prop_assert_eq!(decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(), model);
        }
    }
}

/// The write guard: `CiphertextWriteGuardTest` of cryptofs 2.13, plus replaced files.
#[cfg(test)]
mod guard_tests {
    use super::*;
    use crate::crypto::rng::OsRng;
    use crate::crypto::stream::{decrypt_all, encrypt_all};
    use crate::fs::{testutil, EventCollector, WriteConflict};
    use crate::storage::testing::{virtual_root, Faults, TestStorage, NO_LIMIT};
    use crate::CipherCombo;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    const HEADER: usize = 68;
    const CLEAR: usize = 32 * 1024;
    const CIPHER: usize = CLEAR + 28;

    struct Fixture {
        dir: tempfile::TempDir,
        storage: Storage,
        faults: Arc<Faults>,
        cryptor: Arc<Cryptor>,
        events: EventCollector,
    }

    fn data(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed))
            .collect()
    }

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000 + secs)
    }

    fn is_conflict<T: std::fmt::Debug>(result: io::Result<T>) -> bool {
        let err = result.unwrap_err();
        err.get_ref().is_some_and(|e| e.is::<WriteConflict>())
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let backend = TestStorage::new(dir.path());
            let faults = backend.faults.clone();
            Self {
                dir,
                storage: Storage::new(backend),
                faults,
                cryptor: Arc::new(Cryptor::new(CipherCombo::SivGcm, &testutil::masterkey())),
                events: EventCollector::new(),
            }
        }
        fn real(&self) -> PathBuf {
            self.dir.path().join("f")
        }
        /// Random nonces, as in real life: every encryption looks different.
        fn encrypted(&self, cleartext: &[u8]) -> Vec<u8> {
            encrypt_all(&self.cryptor, &mut OsRng, cleartext).unwrap()
        }
        fn open(&self, options: OpenOptions) -> OpenCryptoFile {
            OpenCryptoFile::open(
                self.storage.clone(),
                self.cryptor.clone(),
                Box::new(OsRng),
                Arc::new(CryptoFsStats::default()),
                self.events.sink(),
                &virtual_root().join("f"),
                options,
            )
            .unwrap()
        }
        /// An existing file with this cleartext, open for writing.
        fn existing(&self, cleartext: &[u8]) -> OpenCryptoFile {
            std::fs::write(self.real(), self.encrypted(cleartext)).unwrap();
            self.open(OpenOptions::read_write())
        }
        /// Changes bytes the way another writer would, in place.
        fn foreign_write(&self, position: usize, bytes: &[u8]) {
            let mut all = self.raw();
            if all.len() < position + bytes.len() {
                all.resize(position + bytes.len(), 0);
            }
            all[position..position + bytes.len()].copy_from_slice(bytes);
            self.foreign_contents(&all);
        }
        /// Rewrites the file in place, keeping its id.
        fn foreign_contents(&self, bytes: &[u8]) {
            std::fs::write(self.real(), bytes).unwrap();
        }
        fn replace(&self, bytes: &[u8]) {
            let other = self.dir.path().join("incoming");
            std::fs::write(&other, bytes).unwrap();
            std::fs::rename(&other, self.real()).unwrap();
        }
        fn raw(&self) -> Vec<u8> {
            std::fs::read(self.real()).unwrap()
        }
        fn cleartext(&self) -> Vec<u8> {
            decrypt_all(&self.cryptor, &self.raw()).unwrap().to_vec()
        }
        fn accept_bytes(&self, n: usize) {
            self.faults.writable_bytes.store(n, Ordering::SeqCst);
        }
        fn conflicts(&self) -> usize {
            self.events
                .kinds()
                .iter()
                .filter(|k| **k == "FILE_WRITE_CONFLICT")
                .count()
        }
        fn set_disk_time(&self, time: SystemTime) {
            std::fs::OpenOptions::new()
                .write(true)
                .open(self.real())
                .unwrap()
                .set_modified(time)
                .unwrap();
        }
        fn disk_time(&self) -> SystemTime {
            std::fs::metadata(self.real()).unwrap().modified().unwrap()
        }
    }

    // ---- saves ----

    #[test]
    fn a_torn_save_is_no_conflict_and_succeeds_on_retry() {
        for completed in [0, 10, 100] {
            let x = Fixture::new();
            let mut f = x.existing(&data(1000, 1));
            f.write_at(b"changed", 5).unwrap();
            x.accept_bytes(completed);
            assert!(!is_conflict(f.flush()));
            assert!(f.is_dirty());
            x.accept_bytes(NO_LIMIT);
            f.flush().unwrap();
            assert!(!f.is_dirty(), "a completed save leaves nothing unsaved");
            let mut expected = data(1000, 1);
            expected[5..12].copy_from_slice(b"changed");
            assert_eq!(x.cleartext(), expected);
            assert_eq!(x.conflicts(), 0);
        }
    }

    #[test]
    fn a_foreign_change_after_a_torn_save_is_refused_once_and_leaves_other_chunks_alone() {
        for completed in [10, 100] {
            let x = Fixture::new();
            let mut f = x.existing(&data(2 * CLEAR, 1));
            f.write_at(b"one", 0).unwrap();
            f.write_at(b"two", CLEAR as u64).unwrap();
            x.accept_bytes(completed);
            f.flush().unwrap_err();
            x.accept_bytes(NO_LIMIT);
            x.foreign_write(HEADER, &[0xAB; 16]);
            let before = x.raw();
            assert!(is_conflict(f.flush()));
            assert!(is_conflict(f.flush()), "stays refused");
            assert!(is_conflict(f.write_at(b"x", 0)));
            assert!(is_conflict(f.truncate(0)));
            assert_eq!(x.raw(), before);
            assert_eq!(x.conflicts(), 1);
        }
    }

    #[test]
    fn a_torn_save_that_extends_the_file_is_no_conflict_for_the_next_one() {
        for completed in [10, 100, CIPHER - 1] {
            let x = Fixture::new();
            let mut f = x.existing(&data(CLEAR, 1));
            f.write_at(&data(CLEAR + 50, 9), CLEAR as u64).unwrap();
            x.accept_bytes(completed);
            f.flush().unwrap_err();
            x.accept_bytes(NO_LIMIT);
            f.write_at(b"more", 7).unwrap();
            f.flush().unwrap();
            let mut expected = data(CLEAR, 1);
            expected.extend(data(CLEAR + 50, 9));
            expected[7..11].copy_from_slice(b"more");
            assert_eq!(x.cleartext(), expected);
            assert_eq!(x.conflicts(), 0);
        }
    }

    #[test]
    fn a_failed_eviction_keeps_the_unsaved_chunk() {
        let x = Fixture::new();
        let mut f = x.existing(b"");
        let expected = data(6 * CLEAR, 3);
        for i in 0..MAX_CACHED_CLEARTEXT_CHUNKS {
            f.write_at(&expected[i * CLEAR..(i + 1) * CLEAR], (i * CLEAR) as u64)
                .unwrap();
        }
        x.accept_bytes(100);
        let last = &expected[5 * CLEAR..];
        assert!(!is_conflict(f.write_at(last, 5 * CLEAR as u64)));
        x.accept_bytes(NO_LIMIT);
        f.write_at(last, 5 * CLEAR as u64).unwrap();
        f.flush().unwrap();
        assert_eq!(x.cleartext(), expected);
        assert_eq!(x.conflicts(), 0);
    }

    #[test]
    fn a_torn_header_write_is_retried() {
        for completed in [0, 10, HEADER - 1] {
            let x = Fixture::new();
            let mut f = x.open(OpenOptions::write_new());
            x.accept_bytes(completed);
            f.write_at(b"hello", 0).unwrap_err();
            x.accept_bytes(NO_LIMIT);
            f.write_at(b"hello", 0).unwrap();
            f.flush().unwrap();
            assert_eq!(x.cleartext(), b"hello");
            assert_eq!(x.conflicts(), 0);
        }
    }

    #[test]
    fn a_changed_header_refuses_the_save() {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        f.write_at(b"x", 0).unwrap();
        x.foreign_write(3, &[0xAB; 4]);
        let before = x.raw();
        assert!(is_conflict(f.flush()));
        assert_eq!(x.raw(), before);
        assert_eq!(x.conflicts(), 1);
    }

    #[test]
    fn a_header_another_writer_put_into_a_new_file_refuses_ours() {
        let x = Fixture::new();
        let mut f = x.open(OpenOptions::write_new());
        x.foreign_contents(&x.encrypted(b"theirs"));
        assert!(is_conflict(f.write_at(b"ours", 0)));
        assert_eq!(x.cleartext(), b"theirs");
    }

    #[test]
    fn a_changed_size_refuses_save_and_truncate_when_something_is_unsaved() {
        for new_size in [HEADER + 28 + 40, HEADER + 28 + 200] {
            let x = Fixture::new();
            let mut f = x.existing(&data(100, 1));
            f.write_at(b"x", 0).unwrap();
            let mut raw = x.raw();
            raw.resize(new_size, 0xCD);
            x.foreign_contents(&raw);
            assert!(is_conflict(f.truncate(10)));
            assert!(is_conflict(f.flush()));
            assert_eq!(x.raw(), raw);
            assert_eq!(x.conflicts(), 1);
        }
    }

    #[test]
    fn a_chunk_that_was_absent_is_refused_once_another_writer_filled_it() {
        for filled in [false, true] {
            let x = Fixture::new();
            let mut f = x.open(OpenOptions::write_new());
            // chunk 0 stays unsaved while chunk 1 is saved behind it, which leaves a hole of zeros
            f.write_at(&data(2 * CLEAR, 4), 0).unwrap();
            f.save_chunk(1).unwrap();
            assert_eq!(x.raw().len(), HEADER + 2 * CIPHER);
            if filled {
                x.foreign_write(HEADER, &[0xAB; 40]);
                assert!(is_conflict(f.flush()));
                assert_eq!(x.conflicts(), 1);
            } else {
                f.flush().unwrap();
                assert_eq!(x.cleartext(), data(2 * CLEAR, 4));
            }
        }
    }

    #[test]
    fn a_full_overwrite_of_a_foreign_chunk_seen_beforehand_is_allowed() {
        let x = Fixture::new();
        let mut f = x.existing(&data(CLEAR, 1));
        f.read_at(&mut [0u8; 10], 0).unwrap();
        // another writer with the same header rewrote the chunk before the overwrite started
        x.foreign_write(HEADER, &[0xAB; 16]);
        f.write_at(&data(CLEAR, 2), 0).unwrap();
        f.flush().unwrap();
        assert_eq!(x.cleartext(), data(CLEAR, 2));
    }

    #[test]
    fn a_partial_write_starts_from_the_chunk_on_disk_not_from_an_outdated_copy() {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        f.read_at(&mut [0u8; 10], 0).unwrap();
        // a second handle of the same file (same header) saves other contents of equal length
        let mut other = x.open(OpenOptions::read_write());
        other.write_at(&data(100, 50), 0).unwrap();
        other.flush().unwrap();
        f.write_at(b"zz", 0).unwrap();
        f.flush().unwrap();
        let mut expected = data(100, 50);
        expected[..2].copy_from_slice(b"zz");
        assert_eq!(x.cleartext(), expected);
        assert_eq!(x.conflicts(), 0);
    }

    // ---- sizes ----

    #[test]
    fn a_truncate_past_the_end_changes_nothing() {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        let before = x.raw();
        f.truncate(100).unwrap();
        f.truncate(5000).unwrap();
        assert_eq!(x.raw(), before);
        f.write_at(b"x", 100).unwrap();
        f.flush().unwrap();
        assert_eq!(x.cleartext().len(), 101);
    }

    #[test]
    fn a_failed_truncate_is_repaired_by_the_next_flush() {
        for completed in [0, 10, 100] {
            let x = Fixture::new();
            let mut f = x.existing(&data(1000, 1));
            x.accept_bytes(completed);
            f.truncate(500).unwrap_err();
            x.accept_bytes(NO_LIMIT);
            assert_eq!(f.size(), 1000);
            f.flush().unwrap();
            assert_eq!(x.cleartext(), data(1000, 1));
            f.truncate(500).unwrap();
            assert_eq!(x.cleartext(), data(1000, 1)[..500]);
            assert_eq!(x.conflicts(), 0);
        }
    }

    /// Lets another handle of the same file change its size.
    fn resize_elsewhere(x: &Fixture, size: u64) {
        let mut other = x.open(OpenOptions::read_write());
        if size > other.size() {
            let end = other.size();
            let more = data((size - end) as usize, 77);
            other.write_at(&more, end).unwrap();
        } else {
            other.truncate(size).unwrap();
        }
        other.flush().unwrap();
    }

    #[test]
    fn a_valid_foreign_size_is_adopted_when_nothing_is_unsaved() {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        resize_elsewhere(&x, 150);
        f.write_at(b"end", 150).unwrap();
        f.flush().unwrap();
        assert_eq!(f.size(), 153);
        let mut expected = data(100, 1);
        expected.extend(data(50, 77));
        expected.extend(b"end");
        assert_eq!(x.cleartext(), expected);
        assert_eq!(x.conflicts(), 0);
    }

    #[test]
    fn a_gap_write_after_an_adopted_shrink_is_refused() {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        resize_elsewhere(&x, 40);
        f.write_at(b"in place", 0).unwrap();
        f.flush().unwrap();
        assert_eq!(f.size(), 40);
        assert!(is_conflict(f.write_at(b"tail", 100)));
        assert_eq!(x.cleartext().len(), 40);
        assert_eq!(x.conflicts(), 1);
    }

    #[test]
    fn a_truncate_of_our_own_makes_gap_writes_fine_again() {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        resize_elsewhere(&x, 40);
        f.truncate(10).unwrap();
        f.write_at(b"tail", 20).unwrap();
        f.flush().unwrap();
        let mut expected = data(10, 1);
        expected.resize(20, 0);
        expected.extend(b"tail");
        assert_eq!(x.cleartext(), expected);
    }

    #[test]
    fn a_size_no_file_can_have_is_a_conflict() {
        for size in [1, HEADER - 1, HEADER + 1, HEADER + 27] {
            let x = Fixture::new();
            let mut f = x.existing(&data(100, 1));
            let raw = x.raw()[..size].to_vec();
            x.foreign_contents(&raw);
            assert!(is_conflict(f.write_at(b"x", 0)), "size {size}");
            assert_eq!(x.raw(), raw);
        }
    }

    #[test]
    fn reads_stop_where_another_writer_cut_the_file() {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        f.write_at(b"unsaved", 100).unwrap();
        let mut buf = [0u8; 200];
        assert_eq!(
            f.read_at(&mut buf, 0).unwrap(),
            107,
            "unsaved bytes are readable"
        );
        x.foreign_contents(&x.raw()[..HEADER + 28 + 30]);
        assert_eq!(f.readable_size().unwrap(), 30);
        assert!(is_conflict(f.flush()));
        assert_eq!(f.readable_size().unwrap(), 30);
    }

    /// cryptolib's whole-file writer (and so `encrypt_all`) ends a file whose size is a multiple of
    /// the chunk size with an empty chunk.
    #[test]
    fn a_trailing_empty_chunk_does_not_hide_the_contents() {
        for chunks in [0, 1, 2] {
            let x = Fixture::new();
            let mut f = x.existing(&data(chunks * CLEAR, 1));
            assert_eq!(x.raw().len(), HEADER + chunks * CIPHER + 28);
            assert_eq!(f.size(), (chunks * CLEAR) as u64);
            let mut buf = vec![0u8; chunks * CLEAR + 10];
            assert_eq!(f.read_at(&mut buf, 0).unwrap(), chunks * CLEAR);
            f.write_at(b"more", (chunks * CLEAR) as u64).unwrap();
            f.flush().unwrap();
            let mut expected = data(chunks * CLEAR, 1);
            expected.extend(b"more");
            assert_eq!(x.cleartext(), expected);
            f.truncate((chunks * CLEAR) as u64).unwrap();
            assert_eq!(x.raw().len(), HEADER + chunks * CIPHER);
            assert_eq!(x.conflicts(), 0);
        }
    }

    // ---- replaced files ----

    #[test]
    fn a_replaced_file_refuses_changes_and_keeps_reading_the_old_one() {
        let x = Fixture::new();
        let mut f = x.existing(&data(2 * CLEAR, 1));
        f.set_cleartext_path("/notes.txt".into());
        assert!(!f.is_replaced().unwrap());
        x.replace(&x.encrypted(&data(2 * CLEAR, 2)));
        assert!(f.is_replaced().unwrap());
        assert!(is_conflict(f.write_at(b"x", 0)));
        assert_eq!(
            x.cleartext(),
            data(2 * CLEAR, 2),
            "the new file is untouched"
        );
        let mut buf = vec![0u8; 2 * CLEAR];
        assert_eq!(f.read_at(&mut buf, 0).unwrap(), buf.len());
        assert_eq!(buf, data(2 * CLEAR, 1));
        assert_eq!(
            x.events.take(),
            [FilesystemEvent::FileWriteConflict {
                cleartext_path: Some("/notes.txt".into()),
                ciphertext_path: virtual_root().join("f"),
            }]
        );
    }

    #[test]
    fn unsaved_changes_are_refused_when_the_file_was_replaced_or_deleted_elsewhere() {
        for deleted in [false, true] {
            let x = Fixture::new();
            let mut f = x.existing(&data(100, 1));
            f.write_at(b"unsaved", 0).unwrap();
            if deleted {
                std::fs::remove_file(x.real()).unwrap();
            } else {
                x.replace(&x.encrypted(b"new"));
            }
            assert!(is_conflict(f.flush()));
            assert_eq!(x.conflicts(), 1);
        }
    }

    #[test]
    fn a_file_deleted_here_stays_usable_through_its_handle() {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        f.detach_deleted();
        std::fs::remove_file(x.real()).unwrap();
        f.write_at(b"still works", 0).unwrap();
        f.flush().unwrap();
        let mut buf = [0u8; 11];
        f.read_at(&mut buf, 0).unwrap();
        assert_eq!(&buf, b"still works");
        assert_eq!(x.conflicts(), 0);
    }

    #[test]
    fn a_conflict_after_detaching_names_the_last_path() {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        f.set_path(virtual_root().join("moved"));
        f.detach_replaced();
        assert!(is_conflict(f.write_at(b"x", 0)));
        assert!(matches!(
            &x.events.take()[..],
            [FilesystemEvent::FileWriteConflict { cleartext_path: None, ciphertext_path }]
                if *ciphertext_path == virtual_root().join("moved")
        ));
    }

    #[test]
    fn without_file_ids_the_header_tells_a_replaced_file() {
        let x = Fixture::new();
        x.faults.hide_file_ids.store(true, Ordering::SeqCst);
        let f = x.existing(&data(100, 1));
        assert!(!f.is_replaced().unwrap());
        x.replace(&x.encrypted(&data(100, 1)));
        assert!(f.is_replaced().unwrap());
        std::fs::remove_file(x.real()).unwrap();
        assert!(f.is_replaced().unwrap());
    }

    #[test]
    fn a_read_only_file_does_not_become_writable_on_a_replaced_file() {
        let x = Fixture::new();
        std::fs::write(x.real(), x.encrypted(b"old")).unwrap();
        let mut same = x.open(OpenOptions::read_only());
        assert!(same.reopen_writable().unwrap());
        let mut f = x.open(OpenOptions::read_only());
        x.replace(&x.encrypted(b"new"));
        assert!(!f.reopen_writable().unwrap());
        assert!(!f.is_writable());
    }

    // ---- modification time ----

    #[test]
    fn the_time_of_the_last_edit_survives_later_saves() {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        f.write_at(b"x", 0).unwrap();
        f.set_times(FileTimes {
            modified: Some(at(1)),
            accessed: None,
        })
        .unwrap();
        assert_eq!(x.disk_time(), at(1), "written at once");
        assert_eq!(f.reported_modified(Some(at(1))), Some(at(1)));
        f.flush().unwrap();
        f.persist_own_times().unwrap();
        assert_eq!(x.disk_time(), at(1));
        // nothing of our own left to persist: a time set elsewhere stays
        x.set_disk_time(at(2));
        f.persist_own_times().unwrap();
        assert_eq!(x.disk_time(), at(2));
        assert_eq!(f.reported_modified(Some(at(2))), Some(at(2)));
    }

    #[test]
    fn a_foreign_time_before_a_save_is_not_undone_but_the_next_edit_counts_again() {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        f.write_at(b"x", 0).unwrap();
        x.set_disk_time(at(3));
        f.flush().unwrap();
        let saved = x.disk_time();
        f.persist_own_times().unwrap();
        assert_eq!(
            x.disk_time(),
            saved,
            "our time is not written over the foreign one"
        );
        f.set_times(FileTimes {
            modified: Some(at(4)),
            accessed: None,
        })
        .unwrap();
        f.write_at(b"y", 0).unwrap();
        f.last_modified = Some(at(5));
        f.flush().unwrap();
        f.persist_own_times().unwrap();
        assert_eq!(x.disk_time(), at(5));
    }

    #[test]
    fn a_conflict_or_a_read_only_file_never_writes_times() {
        let x = Fixture::new();
        let mut f = x.existing(&data(2 * CLEAR, 1));
        f.write_at(b"x", 0).unwrap();
        f.write_at(b"y", CLEAR as u64).unwrap();
        f.save_chunk(0).unwrap();
        x.foreign_write(HEADER + CIPHER, &[0xAB; 16]);
        assert!(is_conflict(f.flush()));
        x.set_disk_time(at(6));
        f.persist_own_times().unwrap();
        assert_eq!(x.disk_time(), at(6));

        let mut r = x.open(OpenOptions::read_only());
        r.persist_own_times().unwrap();
        assert_eq!(x.disk_time(), at(6));
    }

    #[test]
    fn before_any_edit_the_time_on_disk_is_reported() {
        let x = Fixture::new();
        let f = x.existing(b"abc");
        assert_eq!(f.reported_modified(Some(at(9))), Some(at(9)));
        assert_eq!(f.reported_modified(None), None);
    }
}
