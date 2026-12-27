//! Saving chunks: one at a time from the cache, or a run of whole chunks with a single write.
use super::write_safety::ByteSource;
use super::{ciphertext_position, Chunk, Fingerprint, OpenCryptoFile};
use crate::storage::write_counting_at;
use std::io;
use std::ops::Range;
use std::time::SystemTime;
use zeroize::Zeroizing;

/// Chunks written at once (1 MiB). On a streaming drive every call costs far more than its bytes.
const WRITE_RUN: u64 = 32;

impl OpenCryptoFile {
    /// Writes all of `src` at `position` and returns its length. What could not be written stays noted
    /// in `failed` until somebody writes it or cuts it off.
    pub(super) fn write_internal(
        &mut self,
        mut src: ByteSource<'_>,
        position: u64,
    ) -> io::Result<u64> {
        let end = position
            .checked_add(src.remaining())
            .ok_or_else(|| crate::fs::invalid_input("file offset out of range"))?;
        self.changed = true;
        let mut reached = position;
        let result = self.write_pieces(&mut src, &mut reached);
        self.no_longer_failed(position..reached);
        if result.is_err() {
            self.note_failed(reached..end);
        }
        if result.is_ok() && end > position {
            self.changes += 1;
        }
        result.map(|()| end - position)
    }

    /// `reached` is where what the file has taken ends, also after an error.
    fn write_pieces(&mut self, src: &mut ByteSource<'_>, reached: &mut u64) -> io::Result<()> {
        self.write_header_if_needed()?;
        let chunk_size = self.cryptor.file_content_cryptor().cleartext_chunk_size();
        while src.remaining() > 0 {
            let index = *reached / chunk_size as u64;
            let offset = (*reached % chunk_size as u64) as usize;
            if offset == 0 && self.write_run(src, index, reached)? {
                continue;
            }
            let len = src.remaining().min((chunk_size - offset) as u64) as usize;
            if offset == 0 && len == chunk_size {
                // complete chunk: no need to load and decrypt it first
                let seen = self.observe_for_overwrite(index)?;
                let mut data = Zeroizing::new(vec![0u8; chunk_size]);
                src.copy_to(&mut data);
                self.put_chunk(
                    index,
                    Chunk {
                        data,
                        dirty: true,
                        seen,
                    },
                )?;
            } else {
                self.drop_outdated_chunk(index)?;
                let chunk = self.chunk(index)?;
                if chunk.data.len() < offset + len {
                    chunk.data.resize(offset + len, 0);
                }
                src.copy_to(&mut chunk.data[offset..offset + len]);
                chunk.dirty = true;
            }
            // An eviction that made room for this chunk may have found a conflict.
            self.refuse_if_conflicted()?;
            *reached += len as u64;
            self.size = self.size.max(*reached);
            self.last_modified = Some(SystemTime::now());
        }
        Ok(())
    }

    pub(super) fn note_failed(&mut self, range: Range<u64>) {
        if !range.is_empty() {
            self.failed.push(range);
        }
    }

    fn no_longer_failed(&mut self, written: Range<u64>) {
        self.failed = std::mem::take(&mut self.failed)
            .into_iter()
            .flat_map(|f| {
                [
                    f.start..f.end.min(written.start),
                    f.start.max(written.end)..f.end,
                ]
            })
            .filter(|f| !f.is_empty())
            .collect();
    }

    /// The file is to end at `size`, so nobody waits for what could not be written after it.
    pub(crate) fn give_up_failed_beyond(&mut self, size: u64) {
        self.no_longer_failed(size..u64::MAX);
    }

    /// Whoever wrote was told that it failed, but may still take the file for good when it closes.
    pub(super) fn refuse_if_incomplete(&self) -> io::Result<()> {
        if self.failed.is_empty() {
            return Ok(());
        }
        Err(io::Error::other("a part of the file could not be written"))
    }

    /// `ChunkSaver.save` inside `guardedSave`
    pub(super) fn save_chunk(&mut self, index: u64) -> io::Result<()> {
        self.save_before(index)?;
        self.save_one(index)
    }

    /// Saves the unsaved chunks before `index` if they are not on disk yet in their full length and
    /// `index` is: written first, it would leave a hole there that a crash makes permanent.
    fn save_before(&mut self, index: u64) -> io::Result<()> {
        if ciphertext_position(&self.cryptor, index)? <= self.expected_size {
            return Ok(());
        }
        for earlier in self.chunks.dirty_indices() {
            if earlier >= index {
                break;
            }
            let len = self.chunks.get(earlier).map_or(0, |c| c.data.len());
            let len = self
                .cryptor
                .file_content_cryptor()
                .ciphertext_size(len as u64);
            if ciphertext_position(&self.cryptor, earlier)? + len > self.expected_size {
                self.save_one(earlier)?;
            }
        }
        Ok(())
    }

    pub(super) fn save_one(&mut self, index: u64) -> io::Result<()> {
        self.before_guarded_write()?;
        let position = ciphertext_position(&self.cryptor, index)?;
        let Some(chunk) = self.chunks.get(index) else {
            return Ok(());
        };
        if !self.is_unchanged_on_disk(position, &chunk.seen)? {
            return Err(self.conflict());
        }
        self.stats.add_bytes_encrypted(chunk.data.len() as u64);
        let ciphertext = self.cryptor.file_content_cryptor().encrypt_chunk(
            &chunk.data,
            index,
            &self.header,
            &mut *self.rng,
        );
        let (done, result) = write_counting_at(&*self.file, &ciphertext, position);
        self.expected_size = self.expected_size.max(position + done as u64);
        self.after_own_write();
        if let Some(chunk) = self.chunks.get_mut(index) {
            if result.is_ok() {
                chunk.seen = Fingerprint::of(&ciphertext);
                chunk.dirty = false;
            } else {
                chunk.seen = chunk.seen.after_partial_write(&ciphertext, done);
            }
        }
        result
    }

    /// Writes the whole chunks at the front of `src`, as many as fit in one run, past the cache.
    /// `false` if there are fewer than two, which the cache serves better. `reached` moves to the end
    /// of what the file has taken, also if that is not everything.
    fn write_run(
        &mut self,
        src: &mut ByteSource<'_>,
        first: u64,
        reached: &mut u64,
    ) -> io::Result<bool> {
        let content = self.cryptor.file_content_cryptor();
        let chunk_size = content.cleartext_chunk_size();
        let count = (src.remaining() / chunk_size as u64).min(WRITE_RUN);
        if count < 2 {
            return Ok(false);
        }
        // Unsaved changes in the way still have to find out about somebody else's.
        for index in first..first + count {
            if self.chunks.get(index).is_some_and(|c| c.dirty) {
                self.save_chunk(index)?;
            }
        }
        let position = ciphertext_position(&self.cryptor, first)?;
        ciphertext_position(&self.cryptor, first + count)?;
        self.save_before(first)?;
        self.before_guarded_write()?;

        let content = self.cryptor.file_content_cryptor();
        let ciphertext_size = content.ciphertext_chunk_size();
        let mut cleartext = Zeroizing::new(vec![0u8; count as usize * chunk_size]);
        src.copy_to(&mut cleartext);
        let mut ciphertext = Vec::with_capacity(count as usize * ciphertext_size);
        for (index, data) in (first..).zip(cleartext.chunks(chunk_size)) {
            ciphertext.extend(content.encrypt_chunk(data, index, &self.header, &mut *self.rng));
        }
        self.stats.add_bytes_encrypted(cleartext.len() as u64);
        for index in first..first + count {
            self.chunks.remove(index);
        }
        let (done, result) = write_counting_at(&*self.file, &ciphertext, position);
        self.expected_size = self.expected_size.max(position + done as u64);
        self.after_own_write();
        let whole = done / ciphertext_size;
        let mut taken = whole;
        if result.is_err() && done % ciphertext_size > 0 {
            // Half a chunk is on disk. Kept as unsaved, the next flush repairs it; if that is not
            // possible, `failed` begins with it.
            let index = first + whole as u64;
            let at = ciphertext_position(&self.cryptor, index)?;
            if let Ok(seen) = self.read_edges(at, self.expected_chunk_len(at)) {
                let start = whole * chunk_size;
                let data = Zeroizing::new(cleartext[start..start + chunk_size].to_vec());
                let chunk = Chunk {
                    data,
                    dirty: true,
                    seen,
                };
                if self.put_chunk(index, chunk).is_ok() {
                    taken += 1;
                }
            }
        }
        if taken > 0 {
            *reached = (first + taken as u64) * chunk_size as u64;
            self.size = self.size.max(*reached);
            self.last_modified = Some(SystemTime::now());
        }
        result.map(|()| true)
    }
}
