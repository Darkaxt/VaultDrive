//! Following links by the nodes that are stored, never by a [`CleartextPath`](super::CleartextPath):
//! that is NFC, and could lead to a sibling whose name differs only in its composition.
use super::CryptoFs;
use crate::constants::SYMLINK_FILE_NAME;
use crate::fs::{self, CiphertextDirectory, CiphertextFileType, DirEntry};
use std::collections::VecDeque;
use std::io;
use unicode_normalization::UnicodeNormalization;

/// More links on the way are a loop, as on Linux.
const MAX_LINKS: usize = 40;

/// What a link leads to in the end.
#[derive(Debug)]
pub enum LinkEnd {
    /// With the content directory it is in.
    File(Box<DirEntry>, CiphertextDirectory),
    Directory,
}

impl CryptoFs {
    /// Follows a listed link. `trail` are the content directories from the root to the one the link
    /// is in. A target that begins with `/` starts at the root of the vault.
    pub fn follow_link(
        &self,
        trail: &[CiphertextDirectory],
        link: &DirEntry,
    ) -> io::Result<LinkEnd> {
        let missing = || fs::not_found(&link.cleartext_name);
        let mut trail = trail.to_vec();
        let mut rest = VecDeque::new();
        self.read_target(link, &mut trail, &mut rest)?;
        let mut links = 1;
        while let Some(name) = rest.pop_front() {
            match name.as_str() {
                "" | "." => continue,
                ".." => {
                    if trail.len() > 1 {
                        trail.pop();
                    }
                    continue;
                }
                _ => {}
            }
            let dir = trail.last().ok_or_else(missing)?;
            let entry = self.find_in(dir, &name)?.ok_or_else(missing)?;
            match entry.attributes.file_type {
                CiphertextFileType::Directory => trail.push(self.directory_of(&entry)?),
                CiphertextFileType::File if rest.iter().all(|r| r.is_empty() || r == ".") => {
                    return Ok(LinkEnd::File(Box::new(entry), dir.clone()));
                }
                CiphertextFileType::File => return Err(fs::not_a_directory(&name)),
                CiphertextFileType::Symlink if links == MAX_LINKS => {
                    return Err(fs::fs_loop(&link.cleartext_name));
                }
                CiphertextFileType::Symlink => {
                    links += 1;
                    self.read_target(&entry, &mut trail, &mut rest)?;
                }
            }
        }
        Ok(LinkEnd::Directory)
    }

    /// Puts the parts of the target before what is left to walk.
    fn read_target(
        &self,
        link: &DirEntry,
        trail: &mut Vec<CiphertextDirectory>,
        rest: &mut VecDeque<String>,
    ) -> io::Result<()> {
        let file = link.ciphertext_path.join(SYMLINK_FILE_NAME);
        let target = self.symlinks.read_target(&file, &link.cleartext_name)?;
        if target.starts_with('/') {
            trail.truncate(1);
        }
        for part in target.rsplit('/') {
            rest.push_front(part.to_string());
        }
        Ok(())
    }

    /// The entry with exactly this name, or else with its composed form, which is how Cryptomator
    /// stores a name whatever a link calls it.
    fn find_in(&self, dir: &CiphertextDirectory, name: &str) -> io::Result<Option<DirEntry>> {
        if let Some(entry) = self.lister().find(dir, name)? {
            return Ok(Some(entry));
        }
        let composed: String = name.nfc().collect();
        if composed == name {
            return Ok(None);
        }
        self.lister().find(dir, &composed)
    }
}
