//! Reading ciphertext. A cloud drive takes the same time for any small request, so chunks that lie
//! next to each other are read with one, and who reads a file from one end to the other gets the next
//! part while still busy with this one, as Windows does it for plain files.
use super::{ciphertext_position, Chunk, Fingerprint, OpenCryptoFile, ReadsAhead};
use crate::fs::events::FilesystemEvent;
use crate::fs::invalid_data;
use crate::storage::{read_to_end_at, StorageFile};
use crate::CoreError;
use std::io;
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::Arc;
use zeroize::Zeroizing;

/// 1 MiB of contents.
const MAX_RUN: usize = 32;
/// The least that is read ahead, in chunks.
const MIN_AHEAD: usize = 4;

/// The ciphertext of consecutive chunks. In a file that is open for writing it lives no longer than
/// the request it was read for, so that no change made here meets an older copy.
#[derive(Default)]
pub(super) struct Run {
    first: u64,
    count: u64,
    ciphertext: Vec<u8>,
    chunk_size: usize,
}

impl Run {
    pub(super) fn contains(&self, index: u64) -> bool {
        (self.first..self.first + self.count).contains(&index)
    }

    /// Shorter at the end of the file, and empty behind it.
    fn chunk(&self, index: u64) -> &[u8] {
        let start = (index - self.first) as usize * self.chunk_size;
        let end = (start + self.chunk_size).min(self.ciphertext.len());
        &self.ciphertext[start.min(end)..end]
    }
}

/// What is kept between two requests that follow one another. Only used while the file is not open
/// for writing.
#[derive(Default)]
pub(super) struct ReadAhead {
    /// Where the last request ended.
    position: u64,
    run: Run,
    /// The run behind that one.
    coming: Option<Coming>,
}

/// A run that is being read.
struct Coming {
    first: u64,
    count: u64,
    ciphertext: Receiver<io::Result<Vec<u8>>>,
}

/// `end` is where the file is thought to end.
fn read_ciphertext(
    file: &dyn StorageFile,
    position: u64,
    len: usize,
    end: u64,
) -> io::Result<Vec<u8>> {
    let mut ciphertext = vec![0u8; len];
    let read = read_to_end_at(file, &mut ciphertext, position, Some(end))?;
    ciphertext.truncate(read);
    Ok(ciphertext)
}

impl OpenCryptoFile {
    pub(in crate::fs) fn count_reads_ahead_in(&mut self, reads: &Arc<ReadsAhead>) {
        self.reads_ahead = reads.clone();
    }

    /// What is left from the last request, and how many chunks to read ahead: 0 if this request does
    /// not begin where that one ended.
    pub(super) fn continue_reading(&mut self, position: u64, len: usize) -> (Run, usize) {
        if self.writable || position == 0 || position != self.ahead.position {
            self.ahead = ReadAhead::default();
            return (Run::default(), 0);
        }
        let chunks = len / self.cryptor.file_content_cryptor().cleartext_chunk_size();
        let ahead = (4 * chunks).clamp(MIN_AHEAD, MAX_RUN);
        (std::mem::take(&mut self.ahead.run), ahead)
    }

    pub(super) fn pause_reading(&mut self, position: u64, run: Run, ahead: usize) {
        self.ahead.position = position;
        let next = position / self.cryptor.file_content_cryptor().cleartext_chunk_size() as u64;
        if ahead > 0 && run.contains(next) {
            self.ahead.run = run;
        }
    }

    /// The run that begins with `index`. With `ahead`, the one behind it is on its way afterwards.
    pub(super) fn next_run(&mut self, index: u64, last: u64, ahead: usize) -> io::Result<Run> {
        if ahead == 0 {
            return self.read_run(index, last);
        }
        let chunk_size = self.cryptor.file_content_cryptor().ciphertext_chunk_size();
        let arrived = match self.ahead.coming.take() {
            // A failure is not reported from here: the same is asked again.
            Some(coming) if coming.first == index => match coming.ciphertext.recv() {
                Ok(Ok(ciphertext)) => Some(Run {
                    first: index,
                    count: coming.count,
                    ciphertext,
                    chunk_size,
                }),
                _ => None,
            },
            _ => None,
        };
        let run = match arrived {
            Some(run) => run,
            None => self.read_run(index, last.max(index + ahead as u64 - 1))?,
        };
        let first = run.first + run.count;
        let position = ciphertext_position(&self.cryptor, first)?;
        let allowed = (position < self.expected_size).then(|| self.reads_ahead.begin());
        if let Some(running) = allowed.flatten() {
            let (file, (done, ciphertext)) = (self.file.clone(), sync_channel(1));
            let end = self.expected_size;
            let started = std::thread::Builder::new().spawn(move || {
                let ciphertext = read_ciphertext(&*file, position, ahead * chunk_size, end);
                drop(file); // before it stops counting
                let _ = done.send(ciphertext);
                drop(running);
            });
            if started.is_ok() {
                self.ahead.coming = Some(Coming {
                    first,
                    count: ahead as u64,
                    ciphertext,
                });
            }
        }
        Ok(run)
    }

    /// Reads the chunks from `index` to `last`, but at most [`MAX_RUN`] and only up to the first one
    /// in the cache: that one may be changed, and saved before its turn comes.
    pub(super) fn read_run(&self, index: u64, last: u64) -> io::Result<Run> {
        let count = (index..=last)
            .take(MAX_RUN)
            .take_while(|i| *i == index || !self.chunks.contains(*i))
            .count();
        let chunk_size = self.cryptor.file_content_cryptor().ciphertext_chunk_size();
        let position = ciphertext_position(&self.cryptor, index)?;
        Ok(Run {
            first: index,
            count: count as u64,
            ciphertext: read_ciphertext(
                &*self.file,
                position,
                count * chunk_size,
                self.expected_size,
            )?,
            chunk_size,
        })
    }

    /// Decrypts a whole chunk straight to whoever reads it; the cache would not get to use it.
    pub(super) fn decrypt_into(&self, run: &Run, index: u64, out: &mut [u8]) -> io::Result<usize> {
        let content = self.cryptor.file_content_cryptor();
        let ciphertext = run.chunk(index);
        if self.is_empty_chunk(ciphertext) {
            return Ok(0);
        }
        let len = content
            .decrypt_chunk_into(ciphertext, index, &self.header, out)
            .map_err(|e| self.unauthentic(index, &e))?;
        self.count_decrypted(len);
        Ok(len)
    }

    /// `ChunkLoader.load`: beyond EOF the chunk is empty.
    pub(super) fn cache_from(&mut self, run: &Run, index: u64) -> io::Result<()> {
        let ciphertext = run.chunk(index);
        let data = if self.is_empty_chunk(ciphertext) {
            Zeroizing::new(Vec::new())
        } else {
            self.cryptor
                .file_content_cryptor()
                .decrypt_chunk(ciphertext, index, &self.header)
                .map_err(|e| self.unauthentic(index, &e))?
        };
        self.count_decrypted(data.len());
        let chunk = Chunk {
            data,
            dirty: false,
            seen: Fingerprint::of(ciphertext),
        };
        self.put_chunk(index, chunk)
    }

    /// Nothing there, an encrypted empty chunk as Java's streams write it, or the start of one whose
    /// write failed.
    fn is_empty_chunk(&self, ciphertext: &[u8]) -> bool {
        let content = self.cryptor.file_content_cryptor();
        ciphertext.len() <= content.ciphertext_chunk_size() - content.cleartext_chunk_size()
    }

    fn count_decrypted(&self, len: usize) {
        self.stats.add_chunk_cache_miss();
        self.stats.add_bytes_decrypted(len as u64);
    }

    fn unauthentic(&self, index: u64, e: &CoreError) -> io::Error {
        (self.events)(FilesystemEvent::DecryptionFailed {
            ciphertext_path: self.last_path.clone(),
            reason: e.to_string(),
        });
        invalid_data(format!("Unauthentic ciphertext in chunk {index}: {e}"))
    }
}
