//! Which modification time an open file has: writing chunk by chunk changes the ciphertext's, but the
//! user cares about the time of the last edit, and a time somebody else set must survive.
use super::OpenCryptoFile;
use crate::storage::FileTimes;
use std::io;
use std::time::SystemTime;

impl OpenCryptoFile {
    pub(super) fn time_on_disk(&self) -> Option<SystemTime> {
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

    /// Size and modification time as they are here, without asking the storage.
    pub fn live_attributes(&self) -> (u64, Option<SystemTime>) {
        (self.size, self.last_modified.or(self.time_baseline))
    }

    /// Sets times on request of the user; the modification time becomes the file's own.
    pub fn set_times(&mut self, times: FileTimes) -> io::Result<()> {
        match (
            self.disk_path().map(std::path::Path::to_path_buf),
            self.writable,
        ) {
            (_, true) => {
                self.ensure_open()?;
                self.file.set_times(times)?;
            }
            (Some(path), false) => self.storage.set_times(path, times)?,
            (None, false) => {
                return Err(crate::fs::invalid_input("file was deleted or replaced"));
            }
        }
        self.written = true;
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

    pub(super) fn before_own_write(&mut self) {
        if self.time_baseline.is_some() && self.time_on_disk() != self.time_baseline {
            self.foreign_time = true;
        }
    }

    pub(super) fn after_own_write(&mut self) {
        self.time_baseline = self.time_on_disk();
        self.own_changes = true;
        self.written = true;
    }

    /// Whether anything of the file was changed on disk since [`take_written`](Self::take_written). A
    /// new file without its real name does not count yet.
    pub fn has_written(&self) -> bool {
        self.written && !self.is_unpublished()
    }

    pub fn take_written(&mut self) -> bool {
        let has_written = self.has_written();
        self.written &= !has_written;
        has_written
    }
}
