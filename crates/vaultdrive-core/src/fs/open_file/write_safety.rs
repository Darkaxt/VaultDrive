//! Write-list tracking, sync-on-last-close, dormant handle reopening and staged-path support
//! for [`OpenCryptoFile`] (D1–D5, D10).
use super::revoked::Revoked;
use super::{OpenCryptoFile, OpenOptions};
use crate::crypto::rng::Rng;
use crate::fs::events::EventSink;
use crate::fs::stats::CryptoFsStats;
use crate::fs::write_list::WriteList;
use crate::storage::{FileId, OpenFlags, Storage};
use crate::Cryptor;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Zeroes followed by the caller's bytes (`ByteSource.repeatingZeroes(gap).followedBy(src)`).
pub(super) struct ByteSource<'a> {
    pub(super) zeroes: u64,
    pub(super) src: &'a [u8],
}

impl ByteSource<'_> {
    pub(super) fn remaining(&self) -> u64 {
        self.zeroes + self.src.len() as u64
    }
    /// `dst` must not be longer than [`Self::remaining`].
    pub(super) fn copy_to(&mut self, dst: &mut [u8]) {
        let zeroes = self.zeroes.min(dst.len() as u64) as usize;
        dst[..zeroes].fill(0);
        self.zeroes -= zeroes as u64;
        let n = dst.len() - zeroes;
        dst[zeroes..].copy_from_slice(&self.src[..n]);
        self.src = &self.src[n..];
    }
}

impl OpenCryptoFile {
    /// Opens an existing or new file with a [`WriteList`]. When `staged` is `Some`, the file is
    /// opened at `staged` on disk while its logical identity is `logical_path`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_with(
        storage: Storage,
        cryptor: Arc<Cryptor>,
        rng: Box<dyn Rng + Send>,
        stats: Arc<CryptoFsStats>,
        events: EventSink,
        write_list: Arc<dyn WriteList>,
        logical_path: &Path,
        staged: Option<PathBuf>,
        options: OpenOptions,
    ) -> io::Result<Self> {
        let on_disk = staged.as_deref().unwrap_or(logical_path);
        // Defer truncate until `write_list` and `path` are installed (Point 7).
        let open_opts = OpenOptions {
            truncate: false,
            ..options
        };
        let mut open = Self::open(storage, cryptor, rng, stats, events, on_disk, open_opts)?;
        open.write_list = write_list;
        open.path = Some(logical_path.to_path_buf());
        open.last_path = logical_path.to_path_buf();
        open.staged_path = staged;
        if open.staged_path.is_some() {
            open.changed = true;
            if let Err(e) = open.record_write_list() {
                let disk = open.staged_path.clone();
                open.close_handle();
                if let Some(p) = disk {
                    let _ = open.storage.remove_file(p);
                }
                return Err(e);
            }
        }
        if options.normalized().truncate {
            open.truncate(0)?;
        }
        Ok(open)
    }

    /// The actual ciphertext path on disk (staged `.vdtmp` if unpublished, else the real path).
    pub(crate) fn disk_path(&self) -> Option<&Path> {
        self.staged_path.as_deref().or(self.path.as_deref())
    }

    pub(crate) fn is_unpublished(&self) -> bool {
        self.staged_path.is_some()
    }

    pub(crate) fn has_unsynced_changes(&self) -> bool {
        self.changed || self.listed_path.is_some() || self.is_dirty()
    }

    /// Updates the staged path when an unpublished file is moved to another directory.
    pub(crate) fn set_staged_path(&mut self, staged: PathBuf) {
        self.staged_path = Some(staged);
    }

    /// Transitions an unpublished file to its final published path on disk.
    pub(crate) fn mark_published(&mut self, published_path: PathBuf) {
        self.staged_path = None;
        self.last_path.clone_from(&published_path);
        self.path = Some(published_path);
    }

    /// Records the file's on-disk ciphertext path in the write list before its first change (D5).
    pub(super) fn record_write_list(&mut self) -> io::Result<()> {
        if self.listed_path.is_some() {
            return Ok(());
        }
        let Some(path) = self.disk_path().map(Path::to_path_buf) else {
            return Ok(()); // deleted file: no longer on disk
        };
        self.write_list.add(&path)?;
        self.listed_path = Some(path);
        Ok(())
    }

    /// Removes the file from the write list after its changes are synced or it is deleted.
    pub(crate) fn clear_write_list(&mut self) {
        if let Some(path) = self.listed_path.take() {
            let _ = self.write_list.remove(&path);
        }
    }

    /// Puts the name a listed file is about to get on the write list as well: after a crash one of the
    /// two leads to it. If that fails the file must not be moved.
    pub(crate) fn begin_list_move(&mut self, to: &Path) -> io::Result<()> {
        if self.listed_path.as_deref().is_some_and(|old| old != to) {
            self.write_list.add(to)?;
            self.moving_to = Some(to.to_path_buf());
        }
        Ok(())
    }

    /// Takes the name off the write list that leads nowhere now that the move is over.
    pub(crate) fn end_list_move(&mut self, moved: bool) {
        let Some(to) = self.moving_to.take() else {
            return;
        };
        let gone = if moved {
            self.listed_path.replace(to)
        } else {
            Some(to)
        };
        if let Some(path) = gone {
            let _ = self.write_list.remove(&path);
        }
    }

    pub(crate) fn was_replaced(&self) -> bool {
        self.replaced
    }

    pub(crate) fn file_id(&self) -> Option<FileId> {
        self.file_id
    }

    /// Whether the file is still under its own name, asked right before that name is moved or
    /// deleted, when the handle is closed already.
    pub(crate) fn is_at_its_path(&self) -> io::Result<bool> {
        let Some(path) = self.disk_path() else {
            return Ok(false);
        };
        match self.storage.file_id(path) {
            Ok(Some(id)) if self.file_id.is_some() => Ok(self.file_id == Some(id)),
            Ok(_) => Ok(self.header_matches(&*self.storage.open(path, OpenFlags::READ)?)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Notes that somebody else's file is under this one's name, and returns the error to refuse
    /// with. The write list keeps the name: what was written here is not in a file any more.
    pub(crate) fn found_replaced(&mut self) -> io::Error {
        self.replaced = true;
        self.conflict()
    }

    /// Closes the underlying OS ciphertext handle while keeping the `OpenCryptoFile` alive so a
    /// rename or delete is not blocked by our own handle, and reopens lazily if needed later. What was
    /// read goes: until then others can change the file, and nobody looks.
    pub(crate) fn close_handle(&mut self) {
        self.chunks.drop_clean();
        self.ahead = Default::default();
        self.file = Arc::new(Revoked);
        self.handle_closed = true;
    }

    /// Reopens the underlying OS ciphertext handle if it was closed after cleanup, verifying that
    /// the file on disk is still the same file (id and header) and refusing if replaced (Point 3).
    pub(crate) fn ensure_open(&mut self) -> io::Result<()> {
        if !self.handle_closed {
            return Ok(());
        }
        if self.conflicted || self.replaced {
            return Err(self.refusal());
        }
        let Some(path) = self.disk_path().map(Path::to_path_buf) else {
            return Err(crate::fs::not_found("the deleted file"));
        };
        match self.reopen(&path) {
            Ok(true) => Ok(()),
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => {
                self.replaced = true;
                Err(self.conflict())
            }
        }
    }

    /// Opens what is at `path` and goes on with it, if that still is this file.
    fn reopen(&mut self, path: &Path) -> io::Result<bool> {
        let flags = OpenFlags {
            write: self.writable,
            create: false,
            create_new: false,
        };
        let file = self.storage.open(path, flags)?;
        let id = file.file_id()?;
        if super::ids_differ(self.file_id, id) || !self.header_matches(&*file)? {
            return Ok(false);
        }
        self.file = file.into();
        self.handle_closed = false;
        self.checked.forget();
        Ok(true)
    }

    /// Whether this still is the file under its name, asked by somebody who is going to use it: if the
    /// handle was closed it is open afterwards, so that nobody has to look a second time.
    pub(crate) fn resume(&mut self) -> io::Result<bool> {
        if self.handle_closed && !self.conflicted && !self.replaced {
            if let Some(path) = self.disk_path().map(Path::to_path_buf) {
                if let Ok(is_this) = self.reopen(&path) {
                    return Ok(is_this);
                }
            }
        }
        Ok(!self.is_replaced()?) // it also knows what a denial means
    }

    #[cfg(test)]
    pub(crate) fn is_closed(&self) -> bool {
        self.handle_closed
    }

    /// Closes the handle again if whoever wanted to use the file does not get it.
    pub(crate) fn close_unused_handle(&mut self) {
        if self.active_handles == 0 {
            self.close_handle();
        }
    }

    /// Marks one handle as cleaned up; returns how many handles are still active (not cleaned up).
    pub(crate) fn mark_cleaned_up(&mut self) -> usize {
        self.active_handles = self.active_handles.saturating_sub(1);
        self.active_handles
    }

    /// Flushes dirty chunks/header, restores own mtime, and syncs to disk if the file changed (D5).
    /// Removes the file from the write list only if sync succeeded (for published files; callers
    /// remove unpublished files after publishing).
    pub(crate) fn flush_and_sync(&mut self, remove_from_list: bool) -> io::Result<()> {
        if !self.writable {
            return Ok(());
        }
        if !self.has_unsynced_changes() {
            return Ok(());
        }
        self.ensure_open()?;
        self.flush()?;
        if let Err(e) = self.persist_own_times() {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
        }
        self.file.sync_all()?;
        self.refuse_if_incomplete()?;
        self.changed = false;
        if remove_from_list {
            self.clear_write_list();
        }
        Ok(())
    }
}
