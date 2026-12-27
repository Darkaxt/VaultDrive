//! What somebody else does to the file while it is open here: another size, or another file under its
//! name.
use super::{ids_differ, runs, OpenCryptoFile};
use crate::fs::attrs::cleartext_size_of;
use crate::storage::OpenFlags;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// Which file a name leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Owner {
    This,
    Another,
    Nobody,
}

/// When the name was last seen to lead to this file, and for how long reads rely on that.
#[derive(Debug, Default)]
pub(super) struct Checked {
    trust: Duration,
    at: Option<Instant>,
}

impl Checked {
    pub(super) fn forget(&mut self) {
        self.at = None;
    }

    fn is_recent(&self) -> bool {
        self.at.is_some_and(|at| at.elapsed() < self.trust)
    }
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

    /// Size and modification time as the storage has them now, asked through the open file: once it is
    /// known to be the right one there is no need to look it up again.
    pub fn attributes_now(&mut self) -> io::Result<(u64, Option<SystemTime>)> {
        let stored = if self.handle_closed {
            let path = self.disk_path().unwrap_or(&self.last_path);
            self.storage.metadata(path)?
        } else {
            self.file.metadata()?
        };
        if !self.handle_closed && !self.conflicted && stored.len != self.expected_size {
            self.adopt_size(stored.len);
        }
        Ok((self.size, self.reported_modified(stored.modified)))
    }

    /// Everybody knows now what somebody else did to the size.
    pub fn told(&mut self) {
        self.changed_elsewhere = false;
    }

    /// Forgets contents that were read, because somebody else may have changed them in place. What is
    /// unsaved stays, and is compared with the file before it is saved.
    pub fn forget_read(&mut self) {
        self.checked.forget();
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

    /// For how long a read relies on the last check that the name leads to this file.
    pub(in crate::fs) fn trust_checks_for(&mut self, trust: Duration) {
        self.checked.trust = trust;
    }

    /// The name led to this file at some moment after `since`.
    pub(in crate::fs) fn note_checked(&mut self, since: Instant) {
        self.checked.at = Some(since);
    }

    /// Asked before every read, also of what is in memory: nobody may take that for the contents of the
    /// file that has the name now. One that was only deleted can still be read. The last answer counts
    /// for the moments a program needs to read on. Old and new do not mix meanwhile: what is open stays
    /// the old file, and in one that is rewritten in place no chunk fits the old header. Its length says
    /// nothing about the old one, though: it is returned as it was before the check, and one that is not
    /// as expected ends the reliance.
    pub(super) fn length_unless_replaced(&mut self) -> io::Result<u64> {
        let length = self.file.metadata()?.len;
        let path = match self.disk_path() {
            Some(path) => path,
            None if self.replaced => &self.last_path,
            None => return Ok(length), // deleted or overwritten by us
        };
        let relies = !self.replaced && !self.conflicted && self.checked.is_recent();
        if relies && length == self.expected_size {
            return Ok(length);
        }
        let since = Instant::now();
        match self.who_has(path)? {
            Owner::This => self.note_checked(since),
            Owner::Another => {
                self.replaced = true;
                return Err(self.refusal());
            }
            Owner::Nobody => {}
        }
        Ok(length)
    }
}
