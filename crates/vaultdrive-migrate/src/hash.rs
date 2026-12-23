use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

/// Passes everything on and hashes it.
pub struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    len: u64,
}

impl<W: Write> HashingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            len: 0,
        }
    }

    /// The inner writer, the hash in hexadecimal and the number of bytes.
    pub fn finish(self) -> (W, String, u64) {
        (self.inner, hex(self.hasher), self.len)
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn hex(hasher: Sha256) -> String {
    data_encoding::HEXLOWER.encode(&hasher.finalize())
}

/// Hash and length of everything `reader` returns. `progress` hears about each piece.
pub fn hash_reader(
    reader: &mut impl Read,
    buf: &mut [u8],
    mut progress: impl FnMut(u64),
) -> io::Result<(String, u64)> {
    let mut out = HashingWriter::new(io::sink());
    loop {
        match reader.read(buf) {
            Ok(0) => break,
            Ok(n) => {
                out.write_all(&buf[..n])?;
                progress(n as u64);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let (_, hash, len) = out.finish();
    Ok((hash, len))
}

pub fn hash_text(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex(hasher)
}
