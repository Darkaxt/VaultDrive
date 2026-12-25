//! Access by the stored node instead of a cleartext path. A [`CleartextPath`] is always NFC, but
//! other clients also store names that are not; whoever goes from listing to listing reaches those
//! as well, and never has a name encrypted.
use super::CryptoFs;
use crate::constants::{CONTENTS_FILE_NAME, DEFLATED_FILE_SUFFIX, DIR_FILE_NAME};
use crate::fs::{
    self, CiphertextDirectory, CiphertextFileType, CleartextPath, DirEntry, FileHandle, OpenOptions,
};
use std::io;

impl CryptoFs {
    pub fn root_directory(&self) -> CiphertextDirectory {
        self.mapper.root().clone()
    }

    /// The entries of a content directory; `shown_as` only names it in events.
    pub fn read_directory(
        &self,
        dir: &CiphertextDirectory,
        shown_as: &CleartextPath,
    ) -> io::Result<Vec<DirEntry>> {
        self.stats.increment_accesses();
        self.lister().list_ciphertext_dir(shown_as, dir)
    }

    /// The content directory of a listed directory.
    pub fn directory_of(&self, entry: &DirEntry) -> io::Result<CiphertextDirectory> {
        if entry.attributes.file_type != CiphertextFileType::Directory {
            return Err(fs::not_a_directory(&entry.cleartext_name));
        }
        match &entry.directory {
            Some(dir) => Ok(dir.clone()),
            None => self
                .mapper
                .resolve_existing_directory(&entry.ciphertext_path.join(DIR_FILE_NAME)),
        }
    }

    /// Opens a listed file for reading. Links are not followed; use [`CryptoFs::open_file`] for them.
    pub fn open_entry(&self, entry: &DirEntry) -> io::Result<FileHandle> {
        match entry.attributes.file_type {
            CiphertextFileType::File => {}
            CiphertextFileType::Directory => return Err(fs::is_a_directory(&entry.cleartext_name)),
            CiphertextFileType::Symlink => {
                return Err(fs::invalid_input(format!(
                    "{} is a link",
                    entry.cleartext_name
                )))
            }
        }
        let node = &entry.ciphertext_path;
        let shortened = node.to_string_lossy().ends_with(DEFLATED_FILE_SUFFIX);
        let handle = if shortened {
            self.open_files
                .open(&node.join(CONTENTS_FILE_NAME), OpenOptions::read_only())?
        } else {
            self.open_files.open(node, OpenOptions::read_only())?
        };
        self.stats.increment_accesses_read();
        self.stats.increment_accesses();
        Ok(handle)
    }
}
