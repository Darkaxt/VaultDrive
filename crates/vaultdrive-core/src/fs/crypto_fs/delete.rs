//! Deleting files, links and directories.
use super::nodes::entry_file_path;
use super::{is_not_empty_error, remove_recursively, CryptoFs};
use crate::constants::{
    CONTENTS_FILE_NAME, DEFLATED_FILE_SUFFIX, DIR_FILE_NAME, DIR_ID_BACKUP_FILE_NAME,
    INUSE_FILE_SUFFIX, SYMLINK_FILE_NAME,
};
use crate::fs::dir_stream::matches_encrypted_content_pattern;
use crate::fs::unpublished::is_temp_name;
use crate::fs::{
    self, CiphertextDirectory, CiphertextFilePath, CiphertextFileType, CleartextPath, DirEntry,
    FileHandle, FilesystemEvent,
};
use std::io;
use std::path::{Path, PathBuf};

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
        let file_type = self.file_type(path)?;
        let ciphertext = self.mapper.ciphertext_file_path(path)?;
        match file_type {
            CiphertextFileType::Directory => self.delete_directory(path, &ciphertext),
            CiphertextFileType::File => {
                let open_path = ciphertext.file_path();
                if self.unpublished.contains(&open_path) {
                    self.open_files.delete_unpublished(&open_path)
                } else {
                    self.open_files.delete(&open_path, || {
                        remove_recursively(&self.storage, ciphertext.raw_path())
                    })
                }
            }
            CiphertextFileType::Symlink => {
                let open_path = ciphertext.symlink_file_path();
                self.open_files.delete(&open_path, || {
                    remove_recursively(&self.storage, ciphertext.raw_path())
                })
            }
        }
    }

    /// Deletes an open file or a listed entry without publishing an unpublished file first (Point 1).
    /// If `handle` is present, deletes the handle's exact current node (e.g. a conflict name it was
    /// published to), never an unrelated file that appeared under the old name.
    pub fn delete_open_or_entry(
        &self,
        handle: Option<&FileHandle>,
        entry: &DirEntry,
        shown_as: &CleartextPath,
    ) -> io::Result<()> {
        self.assert_writable()?;
        if let Some(handle) = handle {
            let Some(current) = handle.current_path() else {
                return Ok(()); // already deleted/detached
            };
            if self.unpublished.contains(&current) {
                return self.open_files.delete_unpublished(&current);
            }
            let raw = raw_node_for_file(&current);
            return self
                .open_files
                .delete_closing(&current, || remove_recursively(&self.storage, &raw));
        }
        self.delete_entry(entry, shown_as)
    }

    /// Deletes a listed entry by its stored node (D3, D7).
    pub fn delete_entry(&self, entry: &DirEntry, shown_as: &CleartextPath) -> io::Result<()> {
        self.assert_writable()?;
        match entry.attributes.file_type {
            CiphertextFileType::Directory => {
                let ciphertext_dir = self.directory_of(entry)?;
                self.delete_directory_node(&entry.ciphertext_path, &ciphertext_dir, shown_as)
            }
            CiphertextFileType::File => {
                let file_path = entry_file_path(&entry.ciphertext_path);
                if self.unpublished.contains(&file_path) {
                    self.open_files.delete_unpublished(&file_path)
                } else {
                    self.open_files.delete(&file_path, || {
                        remove_recursively(&self.storage, &entry.ciphertext_path)
                    })
                }
            }
            CiphertextFileType::Symlink => {
                let open_path = entry.ciphertext_path.join(SYMLINK_FILE_NAME);
                self.open_files.delete(&open_path, || {
                    remove_recursively(&self.storage, &entry.ciphertext_path)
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
        self.delete_directory_node(ciphertext.raw_path(), &ciphertext_dir, path)
    }

    fn delete_directory_node(
        &self,
        raw_node: &Path,
        ciphertext_dir: &CiphertextDirectory,
        shown_as: &CleartextPath,
    ) -> io::Result<()> {
        let dir_file = raw_node.join(DIR_FILE_NAME);
        let result = self
            .delete_ciphertext_dir_including_non_ciphertext_files(ciphertext_dir, shown_as)
            .and_then(|_| remove_recursively(&self.storage, raw_node));
        match result {
            Ok(()) => {
                self.mapper.invalidate_path_mapping(shown_as);
                self.dir_ids.delete(&dir_file);
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(fs::not_found(shown_as)),
            Err(e) if is_not_empty_error(&e) => Err(fs::directory_not_empty(shown_as)),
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
        if self.unpublished.has_entries_in(&dir.path) {
            return Err(fs::directory_not_empty(cleartext_dir));
        }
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
            .partition(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                is_vault_node(&name)
                    || (is_temp_name(&name) && !self.unpublished.is_own_staged(&entry.path()))
            });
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

/// Maps a ciphertext file path (`<node>.c9r` or `<node>.c9s/contents.c9r`) back to its raw node.
fn raw_node_for_file(file_path: &Path) -> PathBuf {
    if file_path.file_name() == Some(std::ffi::OsStr::new(CONTENTS_FILE_NAME)) {
        if let Some(parent) = file_path.parent() {
            if parent.to_string_lossy().ends_with(DEFLATED_FILE_SUFFIX) {
                return parent.to_path_buf();
            }
        }
    }
    file_path.to_path_buf()
}
