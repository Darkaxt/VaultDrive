//! What somebody else does to the file while it is open here: another size, or another file under its
//! name.
use super::{ids_differ, runs, OpenCryptoFile};
use crate::fs::attrs::cleartext_size_of;
use std::io;
use std::time::{Duration, Instant};

/// How long a read relies on an earlier look at who has the name of the file. Looking costs about as
/// much as a small read.
const LOOK_AGAIN: Duration = Duration::from_millis(100);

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
                self.write_at(&src[..room], position)
            }
            _ => self.write_at(src, self.size),
        }
    }

    /// Cuts the file or fills it up with zeros, whatever size it has now.
    pub fn set_size(&mut self, new_size: u64) -> io::Result<()> {
        self.assert_writable()?;
        self.admit_change()?;
        if new_size > self.size {
            self.write_at(&[], new_size).map(|_| ())
        } else {
            self.truncate(new_size)
        }
    }

    pub(super) fn adopt_size(&mut self, actual: u64) -> bool {
        match cleartext_size_of(&self.cryptor, actual) {
            Some(size) if !self.is_dirty() => {
                self.adopted_shrink |= size < self.size;
                self.size = size;
                self.expected_size = actual;
                self.chunks.clear();
                self.ahead = runs::ReadAhead::default();
                true
            }
            _ => false,
        }
    }

    /// Adopts a size another writer left behind, if nothing unsaved was based on the old one. Says
    /// whether there was one.
    pub fn look_at_size(&mut self) -> io::Result<bool> {
        if self.handle_closed || self.conflicted {
            return Ok(false);
        }
        let actual = self.file.metadata()?.len;
        Ok(actual != self.expected_size && self.adopt_size(actual))
    }

    /// Forgets contents that were read, because somebody else may have changed them in place.
    pub fn forget_read(&mut self) {
        if !self.is_dirty() {
            self.chunks.clear();
            self.ahead = runs::ReadAhead::default();
        }
    }

    /// Nobody may take what is read here for the contents of the file that has the name now. One that
    /// was only deleted can still be read.
    pub(super) fn refuse_to_read_if_replaced(&mut self) -> io::Result<()> {
        if self.looked.is_some_and(|t| t.elapsed() < LOOK_AGAIN) {
            return Ok(());
        }
        let path = match self.disk_path() {
            Some(path) => path,
            None if self.replaced => &self.last_path,
            None => return Ok(()), // deleted or overwritten by us
        };
        let another = match self.storage.file_id(path) {
            Ok(id) => ids_differ(self.file_id, id) || !self.header_matches(&*self.file)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        if another {
            self.replaced = true;
            self.looked = None;
            return Err(self.refusal());
        }
        self.looked = Some(Instant::now());
        Ok(())
    }
}
