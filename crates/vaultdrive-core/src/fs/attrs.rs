//! `attr/CryptoBasicFileAttributes`: ciphertext metadata with the cleartext size; an open file
//! overrides size and mtime.
use super::ciphertext_path::CiphertextFileType;
use super::open_file::OpenCryptoFile;
use crate::storage::{Metadata, Storage};
use crate::Cryptor;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAttributes {
    pub file_type: CiphertextFileType,
    pub size: u64,
    pub modified: Option<SystemTime>,
    pub accessed: Option<SystemTime>,
    pub created: Option<SystemTime>,
    /// The vault is read-only, or the ciphertext node is.
    pub read_only: bool,
}

impl FileAttributes {
    pub fn is_dir(&self) -> bool {
        self.file_type == CiphertextFileType::Directory
    }
    pub fn is_file(&self) -> bool {
        self.file_type == CiphertextFileType::File
    }
    pub fn is_symlink(&self) -> bool {
        self.file_type == CiphertextFileType::Symlink
    }
}

/// The cleartext size of a ciphertext file, or `None` if no file can have that size. An empty file
/// is one whose header is still to be written.
///
/// Beyond cryptofs, a trailing *empty* chunk is accepted. Since cryptolib 2.2.1 its
/// `EncryptingWritableByteChannel` ends every file whose size is a multiple of the chunk size with
/// one, and cryptofs shows such files as empty. Cryptomator for Android writes with that class but
/// stays on cryptolib 2.2.0 (as of 3.2.0), which leaves the empty chunk out.
pub(crate) fn cleartext_size_of(cryptor: &Cryptor, ciphertext_size: u64) -> Option<u64> {
    if ciphertext_size == 0 {
        return Some(0);
    }
    let content = cryptor.file_content_cryptor();
    let chunk = content.ciphertext_chunk_size() as u64;
    let empty_chunk = chunk - content.cleartext_chunk_size() as u64;
    let payload = ciphertext_size.checked_sub(cryptor.file_header_cryptor().header_size() as u64)?;
    let payload = match payload % chunk {
        rest if rest == empty_chunk => payload - rest,
        _ => payload,
    };
    content.cleartext_size(payload).ok()
}

/// The attributes of a node whose ciphertext has `meta`.
pub(crate) fn attributes_from(
    meta: &Metadata,
    file_type: CiphertextFileType,
    cryptor: &Cryptor,
    read_only: bool,
) -> FileAttributes {
    FileAttributes {
        file_type,
        size: match file_type {
            CiphertextFileType::Directory => meta.len,
            // `calculatePlaintextFileSize`: undefined sizes count as 0
            CiphertextFileType::File | CiphertextFileType::Symlink => {
                cleartext_size_of(cryptor, meta.len).unwrap_or(0)
            }
        },
        modified: meta.modified,
        accessed: meta.accessed,
        created: meta.created,
        read_only: read_only || meta.read_only,
    }
}

pub(crate) fn attributes_of(
    storage: &Storage,
    ciphertext_path: &Path,
    file_type: CiphertextFileType,
    cryptor: &Cryptor,
    open_file: Option<Arc<Mutex<OpenCryptoFile>>>,
    read_only: bool,
) -> io::Result<FileAttributes> {
    let meta = storage.metadata(ciphertext_path)?;
    let mut attributes = attributes_from(&meta, file_type, cryptor, read_only);
    if let (Some(open), false) = (open_file, file_type == CiphertextFileType::Directory) {
        let open = super::lock(&open);
        attributes.size = open.size();
        attributes.modified = open.reported_modified(meta.modified);
    }
    Ok(attributes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::rng::DetRng;
    use crate::crypto::stream::encrypt_all;
    use crate::fs::testutil;

    #[test]
    fn file_size_is_the_cleartext_size_and_a_read_only_vault_marks_files() {
        let (dir, cryptor, _) = testutil::new_vault(220);
        let path = dir.path().join("f");
        std::fs::write(
            &path,
            encrypt_all(&cryptor, &mut DetRng::default(), &[1u8; 40_000]).unwrap(),
        )
        .unwrap();
        let attrs = attributes_of(
            &Storage::local(),
            &path,
            CiphertextFileType::File,
            &cryptor,
            None,
            false,
        )
        .unwrap();
        assert_eq!(attrs.size, 40_000);
        assert!(attrs.is_file());
        assert!(!attrs.read_only);
        let ro = attributes_of(
            &Storage::local(),
            &path,
            CiphertextFileType::File,
            &cryptor,
            None,
            true,
        )
        .unwrap();
        assert!(ro.read_only);
        std::fs::write(&path, b"garbage").unwrap();
        assert_eq!(
            attributes_of(
                &Storage::local(),
                &path,
                CiphertextFileType::File,
                &cryptor,
                None,
                false
            )
            .unwrap()
            .size,
            0
        );
        let d = attributes_of(
            &Storage::local(),
            dir.path(),
            CiphertextFileType::Directory,
            &cryptor,
            None,
            false,
        )
        .unwrap();
        assert!(d.is_dir());
    }
}
