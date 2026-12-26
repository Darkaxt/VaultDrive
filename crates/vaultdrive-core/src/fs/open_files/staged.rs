//! Staged (unpublished) file lifecycle, cleanup-time publish/sync and write-list integration
//! for [`OpenCryptoFiles`] and [`FileHandle`] (D1–D5, D10).
use super::{normalize, FileHandle, OpenCryptoFiles, SharedFile};
use crate::fs::events::{EventSink, FilesystemEvent};
use crate::fs::open_file::{OpenCryptoFile, OpenOptions};
use crate::fs::path_mapper::CryptoPathMapper;
use crate::fs::unpublished::{publish_staged, Unpublished, UnpublishedEntry};
use crate::storage::Storage;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// Everything `FileHandle::cleanup` / `release` needs to publish an unpublished file.
pub(crate) struct PublishContext {
    pub storage: Storage,
    pub mapper: Arc<CryptoPathMapper>,
    pub events: EventSink,
    pub unpublished: Arc<Unpublished>,
}

impl OpenCryptoFiles {
    /// Creates a new file under `entry.staged_path` and registers it under `real_file_path` (D1).
    pub(crate) fn open_staged(
        &self,
        real_file_path: &Path,
        entry: UnpublishedEntry,
        options: OpenOptions,
    ) -> io::Result<FileHandle> {
        self.registry.refuse_if_revoked()?;
        let options = options.normalized();
        let key = normalize(real_file_path);
        let _claim = self.registry.claims.claim(&[&key]);
        if let Some(existing) = self.registry.current(&key)? {
            if options.create_new {
                return Err(crate::fs::already_exists(key.display()));
            }
            let mut open = crate::fs::lock(&existing);
            if options.write && !open.reopen_writable()? {
                return Err(crate::fs::write_conflict(key.display()));
            }
            if options.truncate {
                open.truncate(0)?;
            }
            open.retain();
            drop(open);
            return Ok(self.handle(existing, options));
        }
        let staged = entry.staged_path.clone();
        let mut open = OpenCryptoFile::open_with(
            self.storage.clone(),
            self.cryptor.clone(),
            (self.rng_factory)(),
            self.stats.clone(),
            self.events.clone(),
            self.write_list.clone(),
            &key,
            Some(staged),
            OpenOptions {
                read: true,
                write: true,
                create: false,
                create_new: true,
                truncate: false,
            },
        )?;
        open.count_reads_ahead_in(&self.reads_ahead);
        let file = Arc::new(std::sync::Mutex::new(open));
        {
            let mut files = crate::fs::lock(&self.registry.files);
            self.registry.refuse_if_revoked()?;
            if let Some(ctx) = &self.registry.publisher {
                ctx.unpublished.insert(key.clone(), entry);
            }
            files.insert(key, file.clone());
        }
        Ok(self.handle(file, options))
    }

    /// Renames an unpublished file without publishing it, moving its `.vdtmp` file if the parent
    /// content directory changed (D3).
    pub(crate) fn move_unpublished(
        &self,
        src_real: &Path,
        dst_real: &Path,
        cleartext_dst: &str,
        mut new_entry: UnpublishedEntry,
        move_staged: bool,
    ) -> io::Result<()> {
        let (src, dst) = (normalize(src_real), normalize(dst_real));
        let _claim = self.registry.claims.claim(&[&src, &dst]);
        let moved = self.registry.current(&src)?;
        let mut moved_open = moved.as_ref().map(|f| crate::fs::lock(f));
        if move_staged {
            let old_staged = moved_open
                .as_ref()
                .and_then(|o| o.disk_path().map(Path::to_path_buf))
                .or_else(|| {
                    self.registry
                        .publisher
                        .as_ref()
                        .and_then(|c| c.unpublished.get(&src))
                        .map(|e| e.staged_path)
                })
                .ok_or_else(|| crate::fs::not_found(cleartext_dst))?;
            if let Some(open) = &mut moved_open {
                open.close_handle();
                open.move_in_write_list(&new_entry.staged_path)?;
            }
            if let Err(e) = self.storage.rename(&old_staged, &new_entry.staged_path) {
                if let Some(open) = &mut moved_open {
                    let _ = open.move_in_write_list(&old_staged);
                }
                return Err(e);
            }
            if let Some(open) = &mut moved_open {
                open.set_staged_path(new_entry.staged_path.clone());
            }
        } else if let Some(ctx) = &self.registry.publisher {
            if let Some(prev) = ctx.unpublished.get(&src) {
                new_entry.staged_path = prev.staged_path;
            }
        }
        if let Some(ctx) = &self.registry.publisher {
            ctx.unpublished.rename(&src, dst.clone(), new_entry);
        }
        {
            let mut files = crate::fs::lock(&self.registry.files);
            files.remove(&src);
            if let Some(moved) = &moved {
                files.insert(dst.clone(), moved.clone());
            }
        }
        if let Some(mut open) = moved_open {
            open.set_path(dst);
            open.set_cleartext_path(cleartext_dst.to_string());
        }
        Ok(())
    }

    /// Publishes an unpublished file by atomically replacing an existing target at `dst_real` (D3).
    pub(crate) fn publish_and_replace(
        &self,
        src_real: &Path,
        dst_real: &Path,
        cleartext_dst: &str,
        replace: impl FnOnce(&Path) -> io::Result<()>,
    ) -> io::Result<()> {
        let (src, dst) = (normalize(src_real), normalize(dst_real));
        let _claim = self.registry.claims.claim(&[&src, &dst]);
        let moved = self.registry.current(&src)?;
        let overwritten = self.registry.current(&dst)?;
        let mut moved_open = moved.as_ref().map(|f| crate::fs::lock(f));
        let overwritten_open = overwritten.as_ref().map(|f| crate::fs::lock(f));
        let staged_path = if let Some(open) = &mut moved_open {
            open.flush_and_sync(false)?;
            let staged = open
                .disk_path()
                .map(Path::to_path_buf)
                .ok_or_else(|| crate::fs::not_found(cleartext_dst))?;
            open.close_handle();
            staged
        } else {
            self.registry
                .publisher
                .as_ref()
                .and_then(|c| c.unpublished.get(&src))
                .map(|e| e.staged_path)
                .ok_or_else(|| crate::fs::not_found(cleartext_dst))?
        };
        replace(&staged_path)?;
        if let Some(mut open) = overwritten_open {
            open.detach_deleted();
        }
        if let Some(ctx) = &self.registry.publisher {
            ctx.unpublished.remove(&src);
            ctx.unpublished.remove(&dst);
        }
        {
            let mut files = crate::fs::lock(&self.registry.files);
            files.remove(&src);
            files.remove(&dst);
            if let Some(moved) = &moved {
                files.insert(dst.clone(), moved.clone());
            }
        }
        if let Some(mut open) = moved_open {
            open.clear_write_list();
            open.mark_published(dst);
            open.set_cleartext_path(cleartext_dst.to_string());
        }
        Ok(())
    }

    /// Deletes an unpublished file: closes its handle, removes the `.vdtmp` file, and clears both
    /// tables (D3).
    pub(crate) fn delete_unpublished(&self, real_file_path: &Path) -> io::Result<()> {
        let key = normalize(real_file_path);
        let _claim = self.registry.claims.claim(&[&key]);
        let file = crate::fs::lock(&self.registry.files).get(&key).cloned();
        let mut open = file.as_ref().map(|f| crate::fs::lock(f));
        let staged = open
            .as_ref()
            .and_then(|o| o.disk_path().map(Path::to_path_buf))
            .or_else(|| {
                self.registry
                    .publisher
                    .as_ref()
                    .and_then(|c| c.unpublished.get(&key))
                    .map(|e| e.staged_path)
            });
        if let Some(open) = &mut open {
            open.close_handle();
        }
        if let Some(staged) = staged {
            match self.storage.remove_file(&staged) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                other => other?,
            }
        }
        if let Some(mut open) = open {
            open.detach_deleted();
        }
        if let Some(ctx) = &self.registry.publisher {
            ctx.unpublished.remove(&key);
        }
        crate::fs::lock(&self.registry.files).remove(&key);
        Ok(())
    }

    /// Deletes a published file, closing our own OS ciphertext handle first so streaming drives
    /// do not deny the delete, then detaches and removes it from the registry (Point 1).
    pub(crate) fn delete_closing(
        &self,
        ciphertext_path: &Path,
        delete: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let key = normalize(ciphertext_path);
        let _claim = self.registry.claims.claim(&[&key]);
        let file = crate::fs::lock(&self.registry.files).get(&key).cloned();
        let mut open = file.as_ref().map(|f| crate::fs::lock(f));
        if let Some(open) = &mut open {
            open.close_handle();
        }
        delete()?;
        if let Some(mut open) = open {
            open.detach_deleted();
        }
        crate::fs::lock(&self.registry.files).remove(&key);
        Ok(())
    }

    /// Returns the open file if it is currently in the map, without touching storage.
    pub(crate) fn get_cached(&self, ciphertext_path: &Path) -> Option<SharedFile> {
        let key = normalize(ciphertext_path);
        crate::fs::lock(&self.registry.files).get(&key).cloned()
    }
}

impl FileHandle {
    /// Current logical ciphertext file path of this handle (e.g. conflict path after publish).
    pub fn current_path(&self) -> Option<PathBuf> {
        crate::fs::lock(&self.file).path().map(Path::to_path_buf)
    }

    /// WinFsp `cleanup`: when the last active handle is cleaned up, flushes, writes times, syncs
    /// to disk, publishes if unpublished, and closes the OS ciphertext handle (D2, D5, D10).
    pub fn cleanup(&self) -> io::Result<()> {
        if self.cleaned_up.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let mut result = { crate::fs::lock(&self.file).flush() };
        loop {
            let path = { crate::fs::lock(&self.file).path().map(Path::to_path_buf) };
            let _claim = path.as_deref().map(|p| self.registry.claims.claim(&[p]));
            let mut file = crate::fs::lock(&self.file);
            if file.path() != path.as_deref() {
                continue;
            }
            if file.mark_cleaned_up() > 0 {
                return result;
            }
            let finished = self.sync_and_publish(&mut file, path.as_deref(), false);
            if result.is_ok() {
                result = finished;
            }
            if file.handles() > 0 && file.path().is_some() {
                file.close_handle();
            }
            return result;
        }
    }

    /// Flushes, persists times, syncs, and publishes an unpublished file if needed.
    /// Called under the claim on `path` and the lock on `file`.
    pub(super) fn sync_and_publish(
        &self,
        file: &mut OpenCryptoFile,
        path: Option<&Path>,
        is_final_close: bool,
    ) -> io::Result<()> {
        if !file.is_writable() {
            return Ok(());
        }
        let unpublished_entry = path.and_then(|p| {
            self.registry
                .publisher
                .as_ref()
                .and_then(|ctx| ctx.unpublished.get(p))
        });
        let Some(entry) = unpublished_entry else {
            return file.flush_and_sync(true).inspect_err(|e| {
                self.emit_save_failed(file.disk_path().or(path), e);
            });
        };
        if let Err(e) = file.flush_and_sync(false) {
            self.emit_save_failed(Some(&entry.staged_path), &e);
            return Err(e);
        }
        file.close_handle();
        let Some(ctx) = &self.registry.publisher else {
            return Ok(());
        };
        let published_path = match publish_staged(&ctx.storage, &ctx.mapper, &ctx.events, &entry) {
            Ok(p) => p,
            Err(e) => {
                // Keep in `unpublished` while handles are open (Point 9); keep on write_list always.
                if is_final_close {
                    if let Some(p) = path {
                        ctx.unpublished.remove(p);
                    }
                }
                self.emit_save_failed(Some(&entry.staged_path), &e);
                return Err(e);
            }
        };
        if let Some(p) = path {
            ctx.unpublished.remove(p);
        }
        file.clear_write_list();
        let normalized_pub = normalize(&published_path);
        file.mark_published(normalized_pub.clone());
        if !is_final_close {
            if let Some(old) = path {
                if old != normalized_pub.as_path() {
                    let mut files = crate::fs::lock(&self.registry.files);
                    if files.get(old).is_some_and(|f| Arc::ptr_eq(f, &self.file)) {
                        files.remove(old);
                        files.insert(normalized_pub, self.file.clone());
                    }
                }
            }
        }
        Ok(())
    }

    fn emit_save_failed(&self, path: Option<&Path>, err: &io::Error) {
        if let Some(ctx) = &self.registry.publisher {
            (ctx.events)(FilesystemEvent::SaveFailed {
                ciphertext_path: path.map(Path::to_path_buf).unwrap_or_default(),
                reason: err.to_string(),
            });
        }
    }

    /// Releases this handle on `close()` or `Drop`.
    pub(super) fn release_inner(&mut self) -> io::Result<()> {
        if self.released {
            return Ok(());
        }
        self.released = true;
        let was_cleaned = self.cleaned_up.swap(true, Ordering::SeqCst);
        let mut result = {
            let mut file = crate::fs::lock(&self.file);
            if !was_cleaned || file.has_unsynced_changes() {
                file.flush()
            } else {
                Ok(())
            }
        };
        loop {
            let path = { crate::fs::lock(&self.file).path().map(Path::to_path_buf) };
            let _claim = path.as_deref().map(|p| self.registry.claims.claim(&[p]));
            let mut file = crate::fs::lock(&self.file);
            if file.path() != path.as_deref() {
                continue;
            }
            if !was_cleaned {
                file.mark_cleaned_up();
            }
            if file.release() > 0 {
                return result;
            }
            if file.has_unsynced_changes() || file.is_unpublished() {
                let late = self.sync_and_publish(&mut file, path.as_deref(), true);
                if result.is_ok() {
                    result = late;
                }
            }
            let current_path = file.path().map(Path::to_path_buf);
            if let Some(p) = &path {
                self.registry.forget(p, &self.file);
            }
            if let Some(p) = &current_path {
                if path.as_deref() != Some(p.as_path()) {
                    self.registry.forget(p, &self.file);
                }
            }
            return result;
        }
    }
}
