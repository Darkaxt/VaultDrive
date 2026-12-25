//! Deleting files, links and directories.
use super::{is_not_empty_error, remove_recursively, CryptoFs};
use crate::constants::{DIR_ID_BACKUP_FILE_NAME, INUSE_FILE_SUFFIX};
use crate::fs::dir_stream::matches_encrypted_content_pattern;
use crate::fs::{
    self, CiphertextDirectory, CiphertextFilePath, CiphertextFileType, CleartextPath,
    FilesystemEvent,
};
use std::io;

/// Whether an entry of a content directory is an encrypted file, directory or link. In-use markers
/// (`.c9u`) and everything else are leftovers once the directory goes.
fn is_vault_node(name: &str) -> bool {
    matches_encrypted_content_pattern(name) && !name.ends_with(INUSE_FILE_SUFFIX)
}

impl CryptoFs {
    /// `delete`: files and symlinks always, directories only when empty.
    pub fn delete(&self, path: &CleartextPath) -> io::Result<()> {
        self.assert_writable()?;
        if path.is_root() {
            return Err(fs::invalid_input("The filesystem root cannot be deleted."));
        }
        let file_type = self.mapper.ciphertext_file_type(path)?;
        let ciphertext = self.mapper.ciphertext_file_path(path)?;
        match file_type {
            CiphertextFileType::Directory => self.delete_directory(path, &ciphertext),
            CiphertextFileType::File | CiphertextFileType::Symlink => {
                let open_path = match file_type {
                    CiphertextFileType::Symlink => ciphertext.symlink_file_path(),
                    _ => ciphertext.file_path(),
                };
                self.open_files.delete(&open_path, || {
                    remove_recursively(&self.storage, ciphertext.raw_path())
                })
            }
        }
    }

    /// Depth-first delete of a whole subtree (convenience for `fs rm -r`).
    pub fn delete_recursive(&self, path: &CleartextPath) -> io::Result<()> {
        if self.symlink_metadata(path)?.is_dir() {
            for entry in self.read_dir(path)? {
                self.delete_recursive(
                    &path
                        .join(&entry.cleartext_name)
                        .map_err(|e| fs::invalid_input(e.to_string()))?,
                )?;
            }
        }
        self.delete(path)
    }

    fn delete_directory(
        &self,
        path: &CleartextPath,
        ciphertext: &CiphertextFilePath,
    ) -> io::Result<()> {
        let ciphertext_dir = self.mapper.ciphertext_dir(path)?;
        let dir_file = ciphertext.dir_file_path();
        let result = self
            .delete_ciphertext_dir_including_non_ciphertext_files(&ciphertext_dir, path)
            .and_then(|_| remove_recursively(&self.storage, ciphertext.raw_path()));
        match result {
            Ok(()) => {
                self.mapper.invalidate_path_mapping(path);
                self.dir_ids.delete(&dir_file);
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(fs::not_found(path)),
            Err(e) if is_not_empty_error(&e) => Err(fs::directory_not_empty(path)),
            Err(e) => Err(e),
        }
    }

    /// `CiphertextDirectoryDeleter`: a content dir that only holds non-ciphertext leftovers
    /// (`dirid.c9r`, `.DS_Store`, …) is emptied and removed; real content keeps it.
    ///
    /// Deliberate deviations from Java's `CiphertextDirectoryDeleter`: any encrypted node keeps the
    /// directory, also one the listing hides (a name file that has not arrived yet, a conflict copy
    /// that could not be renamed), where Java deletes those; and nothing at all is removed, not even
    /// `dirid.c9r`, when the delete is refused.
    fn delete_ciphertext_dir_including_non_ciphertext_files(
        &self,
        dir: &CiphertextDirectory,
        cleartext_dir: &CleartextPath,
    ) -> io::Result<()> {
        match self.storage.remove_dir(&dir.path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) if !is_not_empty_error(&e) => return Err(e),
            Err(_) => {}
        }
        let (nodes, leftovers): (Vec<_>, Vec<_>) = self
            .storage
            .read_dir(&dir.path)?
            .into_iter()
            .partition(|entry| is_vault_node(&entry.file_name().to_string_lossy()));
        if !nodes.is_empty() {
            if self.lister().list(cleartext_dir)?.is_empty() {
                (self.options.events)(FilesystemEvent::HiddenEntriesKept {
                    cleartext_path: cleartext_dir.to_string(),
                    entries: nodes.len(),
                });
            }
            return Err(fs::directory_not_empty(cleartext_dir));
        }
        // the directory id goes last, so an interrupted delete leaves a recoverable directory
        let (backup, others): (Vec<_>, Vec<_>) = leftovers
            .into_iter()
            .partition(|entry| entry.file_name() == DIR_ID_BACKUP_FILE_NAME);
        for entry in others.iter().chain(&backup) {
            remove_recursively(&self.storage, &entry.path())?;
        }
        self.storage.remove_dir(&dir.path).inspect_err(|_| {
            // Something arrived meanwhile and the directory stays, so it needs its id again.
            if !backup.is_empty() {
                let _ = self.write_dir_id_backup(dir);
            }
        })
    }
}
