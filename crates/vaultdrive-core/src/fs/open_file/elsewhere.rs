//! What somebody else does to the file while it is open here: another size, or another file under its
//! name.
use super::{ids_differ, runs, OpenCryptoFile};
use crate::fs::attrs::cleartext_size_of;
use crate::storage::OpenFlags;
use std::io;
use std::path::{Path, PathBuf};

/// Which file a name leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Owner {
    This,
    Another,
    Nobody,
}

/// Where to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    At(u64),
    /// At the end, wherever that is.
    End,
    /// The same, but the file must not grow.
    Within(u64),
}

impl OpenCryptoFile {
    /// Writes at a place that depends on the size the file has now. Returns how much was written: less
    /// than all only [`Within`](Place::Within) the file.
    pub fn write_to(&mut self, src: &[u8], place: Place) -> io::Result<usize> {
        self.assert_writable()?;
        if let Place::At(position) = place {
            return self.write_at(src, position);
        }
        if let Err(e) = self.admit_change() {
            let from = match place {
                Place::Within(position) => position,
                _ => self.size,
            };
            self.note_failed(from..from.saturating_add(src.len() as u64));
            return Err(e);
        }
        match place {
            Place::Within(position) => {
                let room = self.size.saturating_sub(position).min(src.len() as u64) as usize;
                if room == 0 {
                    return Ok(0);
                }
                self.write_admitted(&src[..room], position)
            }
            _ if self.size.checked_add(src.len() as u64).is_none() => {
                Err(crate::fs::invalid_input("file offset out of range"))
            }
            _ => self.write_admitted(src, self.size),
        }
    }

    /// Cuts the file or fills it up with zeros, whatever size it has now.
    pub fn set_size(&mut self, new_size: u64) -> io::Result<()> {
        self.assert_writable()?;
        self.admit_change()?;
        if new_size > self.size {
            self.write_admitted(&[], new_size).map(|_| ())
        } else {
            self.truncate_admitted(new_size)
        }
    }

    pub(super) fn adopt_size(&mut self, actual: u64) -> bool {
        self.notice(actual);
        match cleartext_size_of(&self.cryptor, actual) {
            Some(size) if !self.is_dirty() => {
                self.adopted_shrink |= size < self.size;
                self.size = size;
                self.expected_size = actual;
                self.chunks.clear();
                self.ahead = runs::ReadAhead::default();
                self.noticed_size = None;
                true
            }
            _ => false,
        }
    }

    fn notice(&mut self, size: u64) {
        if self.noticed_size.replace(size) != Some(size) {
            self.changed_elsewhere = true;
        }
    }

    /// Adopts a size another writer left behind, if nothing unsaved was based on the old one. Says
    /// whether somebody else changed the size since that was last [told](Self::told).
    pub fn look_at_size(&mut self) -> io::Result<bool> {
        if !self.handle_closed && !self.conflicted {
            let actual = self.file.metadata()?.len;
            if actual != self.expected_size {
                self.adopt_size(actual);
            }
        }
        Ok(self.changed_elsewhere)
    }

    /// Everybody knows now what somebody else did to the size.
    pub fn told(&mut self) {
        self.changed_elsewhere = false;
    }

    /// Forgets contents that were read, because somebody else may have changed them in place. What is
    /// unsaved stays, and is compared with the file before it is saved.
    pub fn forget_read(&mut self) {
        self.chunks.drop_clean();
        self.ahead = runs::ReadAhead::default();
    }

    /// See the field `way`.
    pub fn set_way(&mut self, way: Vec<(PathBuf, String)>) {
        self.way = way;
    }

    pub(in crate::fs) fn way(&self) -> &[(PathBuf, String)] {
        &self.way
    }

    /// Whether `path` leads to this file: by its id, and by its header, as it may have been rewritten in
    /// place or have no id.
    pub(super) fn who_has(&self, path: &Path) -> io::Result<Owner> {
        let nobody = |e: io::Error| match e.kind() {
            io::ErrorKind::NotFound => Ok(Owner::Nobody),
            _ => Err(e),
        };
        let id = match self.storage.file_id(path) {
            Ok(id) => id,
            Err(e) => return nobody(e),
        };
        if ids_differ(self.file_id, id) {
            return Ok(Owner::Another);
        }
        let is_this = if !self.handle_closed && self.file_id.is_some() && id.is_some() {
            self.header_matches(&*self.file)?
        } else {
            match self.storage.open(path, OpenFlags::READ) {
                Ok(current) => self.header_matches(&*current)?,
                Err(e) => return nobody(e),
            }
        };
        Ok(if is_this { Owner::This } else { Owner::Another })
    }

    /// Asked before every read, also of what is in memory: nobody may take that for the contents of the
    /// file that has the name now. One that was only deleted can still be read.
    pub(super) fn refuse_to_read_if_replaced(&mut self) -> io::Result<()> {
        let path = match self.disk_path() {
            Some(path) => path,
            None if self.replaced => &self.last_path,
            None => return Ok(()), // deleted or overwritten by us
        };
        if self.who_has(path)? == Owner::Another {
            self.replaced = true;
            return Err(self.refusal());
        }
        Ok(())
    }
}
