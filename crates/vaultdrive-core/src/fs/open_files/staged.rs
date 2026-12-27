//! Staged (unpublished) file lifecycle, cleanup-time publish/sync and write-list integration
//! for [`OpenCryptoFiles`] and [`FileHandle`] (D1–D5, D10).
use super::{normalize, FileHandle, OpenCryptoFiles, SharedFile};
use crate::fs::dir_id::Asked;
use crate::fs::events::{EventSink, FilesystemEvent};
use crate::fs::open_file::{OpenCryptoFile, OpenOptions};
use crate::fs::path_mapper::CryptoPathMapper;
use crate::fs::unpublished::{publish_staged, Unpublished, UnpublishedEntry};
use crate::storage::{FileId, Storage};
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
        open.trust_checks_for(self.trust);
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

    /// What becomes of the open file at `dst` once another file took its place: it is a file without
    /// a name, and if it never had its real name, its temporary one goes as well.
    pub(super) fn drop_overwritten(&self, dst: &Path, open: Option<&mut OpenCryptoFile>) {
        let entry = self
            .registry
            .publisher
            .as_ref()
            .and_then(|ctx| ctx.unpublished.remove(dst));
        let Some(open) = open else { return };
        if let Some(entry) = entry {
            open.close_handle();
            // What cannot be removed is found as a leftover the next time.
            if open.is_at_its_path().unwrap_or(false) {
                let _ = self.storage.remove_file(&entry.staged_path);
            }
        }
        open.detach_deleted();
    }

    /// Closes the handle, so that a streaming drive lets go of the name, and makes sure that the name
    /// still leads to this file. From here to the rename or delete it is one call to the storage.
    fn release_name(open: &mut OpenCryptoFile) -> io::Result<()> {
        open.close_handle();
        if open.is_at_its_path()? {
            Ok(())
        } else {
            Err(open.found_replaced())
        }
    }

    /// Renames an unpublished file without publishing it, moving its `.vdtmp` file if the parent
    /// content directory changed (D3). An unpublished file at `dst_real` is dropped once that is done.
    pub(crate) fn move_unpublished(
        &self,
        src_real: &Path,
        meant: Option<FileId>,
        dst_real: &Path,
        cleartext_dst: &str,
        mut new_entry: UnpublishedEntry,
        move_staged: bool,
    ) -> io::Result<()> {
        let (src, dst) = (normalize(src_real), normalize(dst_real));
        let _claim = self.registry.claims.claim(&[&src, &dst]);
        let overwritten = self.registry.current(&dst)?;
        let Some(moved) = self.registry.current(&src)? else {
            return Err(crate::fs::write_conflict(cleartext_dst));
        };
        let mut open = crate::fs::lock(&moved);
        let mut overwritten_open = overwritten.as_ref().map(|f| crate::fs::lock(f));
        self.registry
            .assert_same(&self.storage, &src, Some(&*open), meant)?;
        let staged = open
            .disk_path()
            .map(Path::to_path_buf)
            .ok_or_else(|| crate::fs::not_found(cleartext_dst))?;
        if move_staged {
            Self::release_name(&mut open)?;
            open.begin_list_move(&new_entry.staged_path)?;
            let result = self
                .storage
                .rename_noreplace(&staged, &new_entry.staged_path);
            open.end_list_move(result.is_ok());
            result?;
            open.set_staged_path(new_entry.staged_path.clone());
        } else {
            new_entry.staged_path = staged;
        }
        self.drop_overwritten(&dst, overwritten_open.as_deref_mut());
        if let Some(ctx) = &self.registry.publisher {
            ctx.unpublished.rename(&src, dst.clone(), new_entry);
        }
        {
            let mut files = crate::fs::lock(&self.registry.files);
            files.remove(&src);
            files.insert(dst.clone(), moved.clone());
        }
        open.set_path(dst);
        open.set_cleartext_path(cleartext_dst.to_string());
        Ok(())
    }

    /// Publishes an unpublished file by atomically replacing an existing target at `dst_real` (D3).
    pub(crate) fn publish_and_replace(
        &self,
        src_real: &Path,
        meant: Option<FileId>,
        dst_real: &Path,
        cleartext_dst: &str,
        replace: impl FnOnce(&Path) -> io::Result<()>,
    ) -> io::Result<()> {
        let (src, dst) = (normalize(src_real), normalize(dst_real));
        let _claim = self.registry.claims.claim(&[&src, &dst]);
        let Some(moved) = self.registry.current(&src)? else {
            return Err(crate::fs::write_conflict(cleartext_dst));
        };
        let overwritten = self.registry.current(&dst)?;
        let mut open = crate::fs::lock(&moved);
        let mut overwritten_open = overwritten.as_ref().map(|f| crate::fs::lock(f));
        self.registry
            .assert_same(&self.storage, &src, Some(&*open), meant)?;
        open.flush_and_sync(false)?;
        let staged = open
            .disk_path()
            .map(Path::to_path_buf)
            .ok_or_else(|| crate::fs::not_found(cleartext_dst))?;
        Self::release_name(&mut open)?;
        replace(&staged)?;
        self.drop_overwritten(&dst, overwritten_open.as_deref_mut());
        if let Some(ctx) = &self.registry.publisher {
            ctx.unpublished.remove(&src);
        }
        {
            let mut files = crate::fs::lock(&self.registry.files);
            files.remove(&src);
            files.insert(dst.clone(), moved.clone());
        }
        open.clear_write_list();
        open.mark_published(dst);
        open.set_cleartext_path(cleartext_dst.to_string());
        Ok(())
    }

    /// Deletes an unpublished file: closes its handle, removes the `.vdtmp` file, and clears both
    /// tables (D3). Somebody else's file under the temporary name stays.
    pub(crate) fn delete_unpublished(
        &self,
        real_file_path: &Path,
        meant: Option<FileId>,
    ) -> io::Result<()> {
        let key = normalize(real_file_path);
        let _claim = self.registry.claims.claim(&[&key]);
        let Some(file) = self.registry.current(&key)? else {
            if let Some(ctx) = &self.registry.publisher {
                ctx.unpublished.remove(&key);
            }
            return Ok(()); // it is gone already
        };
        let mut open = crate::fs::lock(&file);
        self.registry
            .assert_same(&self.storage, &key, Some(&*open), meant)?;
        let staged = open.disk_path().map(Path::to_path_buf);
        open.close_handle();
        if let (Some(staged), true) = (staged, open.is_at_its_path()?) {
            match self.storage.remove_file(&staged) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                other => other?,
            }
        }
        open.detach_deleted();
        if let Some(ctx) = &self.registry.publisher {
            ctx.unpublished.remove(&key);
        }
        crate::fs::lock(&self.registry.files).remove(&key);
        Ok(())
    }

    /// Deletes exactly the published file `meant`, closing our own OS ciphertext handle first so
    /// streaming drives do not deny the delete, then detaches and removes it from the registry
    /// (Point 1).
    pub(crate) fn delete_known(
        &self,
        ciphertext_path: &Path,
        meant: Option<FileId>,
        delete: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let key = normalize(ciphertext_path);
        let _claim = self.registry.claims.claim(&[&key]);
        let was_open = self.get_cached(&key).is_some();
        let file = self.registry.current(&key)?;
        if was_open && file.is_none() && meant.is_some() {
            return Err(crate::fs::write_conflict(key.display())); // perhaps rewritten in place
        }
        let mut open = file.as_ref().map(|f| crate::fs::lock(f));
        self.registry
            .assert_same(&self.storage, &key, open.as_deref(), meant)?;
        if let Some(open) = &mut open {
            Self::release_name(open)?;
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
        self.saving.store(false, Ordering::SeqCst);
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
            if is_final_close {
                // Nobody can save it any more. What there is stays as a leftover, and the name is free.
                if let (Some(ctx), Some(p)) = (&self.registry.publisher, path) {
                    ctx.unpublished.remove(p);
                }
            }
            self.emit_save_failed(Some(&entry.staged_path), &e);
            return Err(e);
        }
        let Some(ctx) = &self.registry.publisher else {
            return Ok(());
        };
        // Another draft may be about to get the conflict name, and has it on the drive already.
        let reserve = |path: &Path| {
            let key = normalize(path);
            let claim = self.registry.claims.try_claim(&key)?;
            let free = !ctx.unpublished.contains(&key)
                && !crate::fs::lock(&self.registry.files).contains_key(&key);
            free.then_some(claim)
        };
        let published = Self::assert_way(ctx, file)
            .and_then(|()| OpenCryptoFiles::release_name(file))
            .and_then(|()| publish_staged(&ctx.storage, &ctx.mapper, &ctx.events, &entry, reserve));
        let (published_path, _conflict_claim) = match published {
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

    /// Refuses if the folder a new file was made in is not where it was: it would get its name where
    /// nobody finds it. That folder itself is asked for now; who copies a tree would wait longest for
    /// the ones above it, which seldom change.
    fn assert_way(ctx: &PublishContext, file: &OpenCryptoFile) -> io::Result<()> {
        let way = file.way().iter();
        let way: Vec<_> = way.map(|(d, id)| (d.as_path(), id.as_str())).collect();
        let asked = |i| match i + 1 == way.len() {
            true => Asked::Now,
            false => Asked::Lately,
        };
        match ctx.mapper.dir_ids.first_gone(&way, asked)? {
            Some(_) => Err(crate::fs::write_conflict("the folder of the new file")),
            None => Ok(()),
        }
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
                // Opened again for this one, which was refused or gave up before anybody cleaned up.
                if !was_cleaned && file.path().is_some() {
                    file.close_unused_handle();
                }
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
