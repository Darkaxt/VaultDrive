//! Saving chunks: one at a time from the cache, or a run of whole chunks with a single write.
use super::write_safety::ByteSource;
use super::{ciphertext_position, Chunk, Fingerprint, OpenCryptoFile};
use crate::storage::write_counting_at;
use std::io;
use zeroize::Zeroizing;

/// Chunks written at once (1 MiB). On a streaming drive every call costs far more than its bytes.
const WRITE_RUN: u64 = 32;

impl OpenCryptoFile {
    /// `ChunkSaver.save` inside `guardedSave`
    pub(super) fn save_chunk(&mut self, index: u64) -> io::Result<()> {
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
    /// Returns the cleartext length; 0 if there are fewer than two, which the cache serves better.
    pub(super) fn write_run(&mut self, src: &mut ByteSource<'_>, first: u64) -> io::Result<u64> {
        let content = self.cryptor.file_content_cryptor();
        let chunk_size = content.cleartext_chunk_size();
        let count = (src.remaining() / chunk_size as u64).min(WRITE_RUN);
        if count < 2 {
            return Ok(0);
        }
        // Unsaved changes in the way still have to find out about somebody else's.
        for index in first..first + count {
            if self.chunks.get(index).is_some_and(|c| c.dirty) {
                self.save_chunk(index)?;
            }
        }
        let position = ciphertext_position(&self.cryptor, first)?;
        ciphertext_position(&self.cryptor, first + count)?;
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
        let mut reached = whole;
        if result.is_err() && done % ciphertext_size > 0 {
            // Half a chunk is on disk. Kept as unsaved, the next flush repairs it.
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
                    reached += 1;
                }
            }
        }
        if reached > 0 {
            let end = (first + reached as u64) * chunk_size as u64;
            self.size = self.size.max(end);
        }
        result.map(|()| cleartext.len() as u64)
    }
}
