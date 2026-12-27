use super::*;
use crate::crypto::rng::DetRng;
use crate::crypto::stream::{decrypt_all, encrypt_all};
use crate::fs::{discard_events, testutil};
use crate::{CipherCombo, Cryptor};
use proptest::prelude::*;

fn cryptor(combo: CipherCombo) -> Arc<Cryptor> {
    Arc::new(Cryptor::new(combo, &testutil::masterkey()))
}

fn open(cryptor: &Arc<Cryptor>, path: &Path, options: OpenOptions) -> io::Result<OpenCryptoFile> {
    OpenCryptoFile::open(
        Storage::local(),
        cryptor.clone(),
        Box::new(DetRng::default()),
        Arc::new(CryptoFsStats::default()),
        discard_events(),
        path,
        options,
    )
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7) as u8).collect()
}

#[test]
fn chunk_offsets_reject_overflow_but_cover_huge_files() {
    let cryptor = cryptor(CipherCombo::SivGcm);
    let cleartext_chunk = cryptor.file_content_cryptor().cleartext_chunk_size() as u64;
    // a cleartext offset of 2^62 is still addressable
    assert!(ciphertext_position(&cryptor, (1u64 << 62) / cleartext_chunk).is_ok());
    let err = ciphertext_position(&cryptor, u64::MAX).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("out of range"), "{err}");
    // the same guard on the writing side, before any chunk is touched
    let dir = tempfile::tempdir().unwrap();
    let mut f = open(&cryptor, &dir.path().join("f"), OpenOptions::write_new()).unwrap();
    assert_eq!(
        f.write_at(b"x", u64::MAX).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn reads_java_written_files_at_arbitrary_offsets() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let data = pattern(100_000);
    let path = dir.path().join("f");
    std::fs::write(
        &path,
        encrypt_all(&cryptor, &mut DetRng::default(), &data).unwrap(),
    )
    .unwrap();
    let mut f = open(&cryptor, &path, OpenOptions::read_only()).unwrap();
    assert_eq!(f.size(), 100_000);
    for (pos, len) in [
        (0, 10),
        (32_760, 20),
        (65_535, 2),
        (99_990, 100),
        (100_000, 5),
        (200_000, 1),
    ] {
        let mut buf = vec![0u8; len];
        let n = f.read_at(&mut buf, pos).unwrap();
        let expected_len = (100_000u64.saturating_sub(pos) as usize).min(len);
        assert_eq!(n, expected_len, "pos {pos}");
        let start = (pos as usize).min(data.len());
        assert_eq!(&buf[..n], &data[start..start + n]);
    }
    assert!(f.write_at(b"x", 0).is_err(), "read-only handle");
}

#[test]
fn empty_file_is_header_only_and_reads_as_empty() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let path = dir.path().join("empty");
    let mut f = open(&cryptor, &path, OpenOptions::write_new()).unwrap();
    f.flush().unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        cryptor.file_header_cryptor().header_size() as u64
    );
    drop(f);
    let f = open(&cryptor, &path, OpenOptions::read_only()).unwrap();
    assert_eq!(f.size(), 0);
    // Java writes header + empty chunk via streams; that file has cleartext size 0 too
    std::fs::write(
        &path,
        encrypt_all(&cryptor, &mut DetRng::default(), b"").unwrap(),
    )
    .unwrap();
    let f = open(&cryptor, &path, OpenOptions::read_only()).unwrap();
    assert_eq!(f.size(), 0);
}

#[test]
fn writes_across_chunks_gaps_and_truncates_like_java() {
    for combo in [CipherCombo::SivGcm, CipherCombo::SivCtrMac] {
        let dir = tempfile::tempdir().unwrap();
        let cryptor = cryptor(combo);
        let path = dir.path().join("f");
        let mut f = open(&cryptor, &path, OpenOptions::write_new()).unwrap();
        let data = pattern(70_000);
        assert_eq!(f.write_at(&data[..40_000], 0).unwrap(), 40_000);
        assert_eq!(f.write_at(&data[40_000..], 40_000).unwrap(), 30_000);
        assert_eq!(f.size(), 70_000);
        // overwrite in the middle of chunk 1
        f.write_at(&[0xFF; 100], 33_000).unwrap();
        // gap: zero fill between EOF and the new position
        assert_eq!(f.write_at(b"tail", 80_000).unwrap(), 4);
        assert_eq!(f.size(), 80_004);
        f.flush().unwrap();
        let mut expected = data.clone();
        expected[33_000..33_100].copy_from_slice(&[0xFF; 100]);
        expected.resize(80_000, 0);
        expected.extend_from_slice(b"tail");
        assert_eq!(
            decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
            expected
        );
        let ciphertext_len = cryptor.file_header_cryptor().header_size() as u64
            + cryptor.file_content_cryptor().ciphertext_size(80_004);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), ciphertext_len);
        // truncate inside chunk 1, then to a chunk boundary, then to 0
        f.truncate(33_050).unwrap();
        assert_eq!(f.size(), 33_050);
        expected.truncate(33_050);
        assert_eq!(
            decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
            expected
        );
        f.truncate(32_768).unwrap();
        expected.truncate(32_768);
        assert_eq!(
            decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
            expected
        );
        f.truncate(0).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            cryptor.file_header_cryptor().header_size() as u64
        );
        // growing again after truncate to 0 reuses the header (no size 0 file)
        f.write_at(b"again", 0).unwrap();
        f.flush().unwrap();
        assert_eq!(
            decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
            b"again"
        );
    }
}

#[test]
fn cache_evicts_least_recently_used_and_saves_dirty_chunks() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let path = dir.path().join("f");
    let mut f = open(&cryptor, &path, OpenOptions::write_new()).unwrap();
    let chunk = cryptor.file_content_cryptor().cleartext_chunk_size();
    let data = pattern(chunk * 8 + 5);
    // write chunk by chunk, out of order: more than MAX_CACHED chunks are dirty at once
    for i in (0..9).rev() {
        let start = i * chunk;
        let end = (start + chunk).min(data.len());
        f.write_at(&data[start..end], start as u64).unwrap();
    }
    assert!(f.chunks.len() <= MAX_CACHED_CLEARTEXT_CHUNKS);
    let stats = f.stats.snapshot();
    assert!(
        stats.bytes_encrypted > 0,
        "evictions wrote chunks before flush"
    );
    f.flush().unwrap();
    assert_eq!(
        decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
        data
    );
    assert_eq!(f.stats.snapshot().bytes_written, data.len() as u64);
}

#[test]
fn open_options_semantics() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let path = dir.path().join("f");
    assert_eq!(
        open(&cryptor, &path, OpenOptions::read_only())
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    let mut f = open(&cryptor, &path, OpenOptions::write_new()).unwrap();
    f.write_at(b"hello", 0).unwrap();
    f.flush().unwrap();
    drop(f);
    assert_eq!(
        open(&cryptor, &path, OpenOptions::write_new())
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    let f = open(&cryptor, &path, OpenOptions::read_write()).unwrap();
    assert_eq!(f.size(), 5);
    drop(f);
    let mut f = open(&cryptor, &path, OpenOptions::write_truncate()).unwrap();
    assert_eq!(f.size(), 0);
    f.write_at(b"x", 0).unwrap();
    f.flush().unwrap();
    drop(f);
    assert_eq!(
        decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
        b"x"
    );
    // a file with a garbage header cannot be opened for reading
    std::fs::write(&path, vec![0u8; 200]).unwrap();
    assert_eq!(
        open(&cryptor, &path, OpenOptions::read_only())
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    // truncated header
    std::fs::write(&path, vec![0u8; 10]).unwrap();
    assert!(open(&cryptor, &path, OpenOptions::read_only()).is_err());
}

#[derive(Debug, Clone)]
enum Op {
    Write { pos: u64, len: usize },
    Truncate(u64),
}

fn ops() -> impl Strategy<Value = Vec<Op>> {
    prop::collection::vec(
        prop_oneof![
            (0u64..120_000, 1usize..40_000).prop_map(|(pos, len)| Op::Write { pos, len }),
            (0u64..120_000).prop_map(Op::Truncate),
        ],
        1..12,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]
    #[test]
    fn random_writes_and_truncates_match_an_in_memory_model(ops in ops()) {
        let dir = tempfile::tempdir().unwrap();
        let cryptor = cryptor(CipherCombo::SivGcm);
        let path = dir.path().join("f");
        let mut f = open(&cryptor, &path, OpenOptions::write_new()).unwrap();
        let mut model: Vec<u8> = Vec::new();
        for (i, op) in ops.iter().enumerate() {
            match *op {
                Op::Write { pos, len } => {
                    let data: Vec<u8> = (0..len).map(|j| (i * 31 + j) as u8).collect();
                    prop_assert_eq!(f.write_at(&data, pos).unwrap(), len);
                    let end = pos as usize + len;
                    if model.len() < end { model.resize(end, 0); }
                    model[pos as usize..end].copy_from_slice(&data);
                }
                Op::Truncate(size) => {
                    f.truncate(size).unwrap();
                    model.truncate(size as usize);
                }
            }
            prop_assert_eq!(f.size(), model.len() as u64);
            let mut buf = vec![0u8; model.len()];
            let n = f.read_at(&mut buf, 0).unwrap();
            prop_assert_eq!(&buf[..n], &model[..]);
        }
        f.flush().unwrap();
        prop_assert_eq!(decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(), model);
    }
}

#[test]
fn a_large_read_asks_the_storage_once_per_run_and_sees_unsaved_changes() {
    use crate::storage::testing::{virtual_root, TestStorage};
    use std::sync::atomic::Ordering;
    const CHUNK: usize = 32 * 1024;
    let cryptor = cryptor(CipherCombo::SivGcm);
    let mut data = pattern(70 * CHUNK + 100);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("f"),
        encrypt_all(&cryptor, &mut DetRng::default(), &data).unwrap(),
    )
    .unwrap();
    let backend = TestStorage::new(dir.path());
    let faults = backend.faults.clone();
    let mut f = OpenCryptoFile::open(
        Storage::new(backend),
        cryptor.clone(),
        Box::new(DetRng::default()),
        Arc::new(CryptoFsStats::default()),
        discard_events(),
        &virtual_root().join("f"),
        OpenOptions::read_write(),
    )
    .unwrap();
    let reads = || faults.reads.swap(0, Ordering::SeqCst);
    let mut buf = vec![0u8; data.len() + 10];
    reads();
    assert_eq!(f.read_at(&mut buf, 0).unwrap(), data.len());
    assert!(buf[..data.len()] == data);
    // the header, to see that it still is this file, and 32 + 32 + 7 chunks; the end of the file may
    // take a request of its own
    assert!((4..=5).contains(&reads()));

    // Changed chunks in the middle: they are saved and leave the cache while the read goes on.
    for chunk in [5, 9, 40] {
        let at = chunk * CHUNK + 17;
        data[at..at + 3].copy_from_slice(b"new");
        f.write_at(b"new", at as u64).unwrap();
    }
    for start in [0, 1, 3 * CHUNK + 5, 9 * CHUNK] {
        let n = f.read_at(&mut buf, start as u64).unwrap();
        assert!(buf[..n] == data[start..], "from {start}");
    }

    f.flush().unwrap();
    // A damaged chunk makes the read fail, but not reads of what is around it.
    drop(f);
    let mut stored = std::fs::read(dir.path().join("f")).unwrap();
    let content = cryptor.file_content_cryptor();
    let header = cryptor.file_header_cryptor().header_size();
    stored[header + 20 * content.ciphertext_chunk_size() + 1000] ^= 1;
    std::fs::write(dir.path().join("f"), stored).unwrap();
    let mut f = open(&cryptor, &dir.path().join("f"), OpenOptions::read_only()).unwrap();
    let e = f.read_at(&mut buf, 0).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    assert_eq!(f.read_at(&mut buf[..20 * CHUNK], 0).unwrap(), 20 * CHUNK);
    let n = f.read_at(&mut buf, 21 * CHUNK as u64).unwrap();
    assert!(buf[..n] == data[21 * CHUNK..]);
}

#[test]
fn reading_on_gives_the_same_as_reading_anywhere() {
    const CHUNK: usize = 32 * 1024;
    let cryptor = cryptor(CipherCombo::SivGcm);
    let mut data = pattern(70 * CHUNK + 100);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f");
    let stored = encrypt_all(&cryptor, &mut DetRng::default(), &data).unwrap();
    std::fs::write(&path, stored).unwrap();
    for step in [4096, 50_000, 2 * CHUNK, 32 * CHUNK, 33 * CHUNK + 1] {
        let mut f = open(&cryptor, &path, OpenOptions::read_only()).unwrap();
        let mut buf = vec![0u8; step];
        // with a jump back and one forward, which leave what was read ahead behind
        for start in [0, 3 * CHUNK + 7, 40 * CHUNK] {
            let mut at = start;
            loop {
                let n = f.read_at(&mut buf, at as u64).unwrap();
                assert!(buf[..n] == data[at..at + n], "{step} bytes at {at}");
                at += n;
                if n == 0 || (start != 40 * CHUNK && at > start + 45 * CHUNK) {
                    break;
                }
            }
            assert!(start != 40 * CHUNK || at == data.len());
        }
    }

    // Once the file is open for writing, nothing that was read ahead counts any more.
    let mut f = open(&cryptor, &path, OpenOptions::read_only()).unwrap();
    let mut buf = vec![0u8; 4 * CHUNK];
    for i in 0..3 {
        f.read_at(&mut buf, i * 4 * CHUNK as u64).unwrap();
    }
    assert!(f.reopen_writable().unwrap());
    for chunk in 12..30 {
        data[chunk * CHUNK] ^= 1;
        f.write_at(&[data[chunk * CHUNK]], (chunk * CHUNK) as u64)
            .unwrap();
    }
    let mut rest = vec![0u8; data.len()];
    let n = f.read_at(&mut rest, 12 * CHUNK as u64).unwrap();
    assert!(rest[..n] == data[12 * CHUNK..]);
}

#[test]
fn long_writes_give_the_same_file_as_short_ones() {
    const CHUNK: usize = 32 * 1024;
    let cryptor = cryptor(CipherCombo::SivGcm);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f");
    let mut f = open(&cryptor, &path, OpenOptions::write_new()).unwrap();
    let mut expected: Vec<u8> = Vec::new();
    // (position, length): appended, over unsaved chunks, unaligned, behind a gap, over the end
    for (round, (at, len)) in [
        (0, 40 * CHUNK + 5),
        (40 * CHUNK + 5, 70 * CHUNK),
        (3 * CHUNK + 1, 10),
        (2 * CHUNK, 5 * CHUNK),
        (7 * CHUNK - 9, 34 * CHUNK),
        (130 * CHUNK + 77, 3 * CHUNK),
        (132 * CHUNK, 4 * CHUNK),
    ]
    .into_iter()
    .enumerate()
    {
        let data: Vec<u8> = pattern(len).iter().map(|b| b ^ round as u8).collect();
        assert_eq!(f.write_at(&data, at as u64).unwrap(), len);
        expected.resize(expected.len().max(at + len), 0);
        expected[at..at + len].copy_from_slice(&data);
        assert_eq!(f.size(), expected.len() as u64);
        let mut seen = vec![0u8; expected.len()];
        assert_eq!(f.read_at(&mut seen, 0).unwrap(), seen.len());
        assert!(seen == expected, "{len} bytes at {at}");
    }
    f.flush().unwrap();
    let stored = std::fs::read(&path).unwrap();
    assert!(decrypt_all(&cryptor, &stored).unwrap() == expected);
}
