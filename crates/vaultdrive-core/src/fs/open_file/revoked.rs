//! Taking an open file away from its handles when the vault is locked.
use super::OpenCryptoFile;
use crate::crypto::header::FileHeader;
use crate::fs::locked;
use crate::storage::{FileId, FileTimes, Metadata, StorageFile};
use std::io;
use std::sync::Arc;

/// Stands where the ciphertext file was, so that it is closed now and not with the last handle.
pub(super) struct Revoked;

impl StorageFile for Revoked {
    fn read_at(&self, _: &mut [u8], _: u64) -> io::Result<usize> {
        Err(locked())
    }
    fn write_at(&self, _: &[u8], _: u64) -> io::Result<usize> {
        Err(locked())
    }
    fn set_len(&self, _: u64) -> io::Result<()> {
        Err(locked())
    }
    fn sync_all(&self) -> io::Result<()> {
        Err(locked())
    }
    fn sync_data(&self) -> io::Result<()> {
        Err(locked())
    }
    fn metadata(&self) -> io::Result<Metadata> {
        Err(locked())
    }
    fn set_times(&self, _: FileTimes) -> io::Result<()> {
        Err(locked())
    }
    fn file_id(&self) -> io::Result<Option<FileId>> {
        Err(locked())
    }
}

impl OpenCryptoFile {
    /// Saves what is unsaved, then closes the file and forgets its contents and its key, also if
    /// saving failed.
    pub fn revoke(&mut self) -> io::Result<()> {
        let saved = self.flush_and_sync(!self.is_unpublished());
        self.chunks.clear();
        self.header = FileHeader::new(Vec::new(), 0, Default::default());
        self.ahead = Default::default();
        self.file = Arc::new(Revoked);
        self.path = None;
        self.staged_path = None;
        self.handle_closed = false;
        self.writable = false;
        saved
    }
}
