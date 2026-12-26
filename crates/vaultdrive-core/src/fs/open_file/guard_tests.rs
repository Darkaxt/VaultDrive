use super::*;
use crate::crypto::rng::OsRng;
use crate::crypto::stream::{decrypt_all, encrypt_all};
use crate::fs::{testutil, EventCollector, WriteConflict};
use crate::storage::testing::{virtual_root, Faults, TestStorage, NO_LIMIT};
use crate::storage::FileTimes;
use crate::CipherCombo;
use std::sync::atomic::Ordering;
use std::time::Duration;

const HEADER: usize = 68;
const CLEAR: usize = 32 * 1024;
const CIPHER: usize = CLEAR + 28;

struct Fixture {
    dir: tempfile::TempDir,
    storage: Storage,
    faults: Arc<Faults>,
    cryptor: Arc<Cryptor>,
    events: EventCollector,
}

fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed))
        .collect()
}

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000 + secs)
}

fn is_conflict<T: std::fmt::Debug>(result: io::Result<T>) -> bool {
    let err = result.unwrap_err();
    err.get_ref().is_some_and(|e| e.is::<WriteConflict>())
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let backend = TestStorage::new(dir.path());
        let faults = backend.faults.clone();
        Self {
            dir,
            storage: Storage::new(backend),
            faults,
            cryptor: Arc::new(Cryptor::new(CipherCombo::SivGcm, &testutil::masterkey())),
            events: EventCollector::new(),
        }
    }
    fn real(&self) -> PathBuf {
        self.dir.path().join("f")
    }
    /// Random nonces, as in real life: every encryption looks different.
    fn encrypted(&self, cleartext: &[u8]) -> Vec<u8> {
        encrypt_all(&self.cryptor, &mut OsRng, cleartext).unwrap()
    }
    fn open(&self, options: OpenOptions) -> OpenCryptoFile {
        OpenCryptoFile::open(
            self.storage.clone(),
            self.cryptor.clone(),
            Box::new(OsRng),
            Arc::new(CryptoFsStats::default()),
            self.events.sink(),
            &virtual_root().join("f"),
            options,
        )
        .unwrap()
    }
    /// An existing file with this cleartext, open for writing.
    fn existing(&self, cleartext: &[u8]) -> OpenCryptoFile {
        std::fs::write(self.real(), self.encrypted(cleartext)).unwrap();
        self.open(OpenOptions::read_write())
    }
    /// Changes bytes the way another writer would, in place.
    fn foreign_write(&self, position: usize, bytes: &[u8]) {
        let mut all = self.raw();
        if all.len() < position + bytes.len() {
            all.resize(position + bytes.len(), 0);
        }
        all[position..position + bytes.len()].copy_from_slice(bytes);
        self.foreign_contents(&all);
    }
    /// Rewrites the file in place, keeping its id.
    fn foreign_contents(&self, bytes: &[u8]) {
        std::fs::write(self.real(), bytes).unwrap();
    }
    fn replace(&self, bytes: &[u8]) {
        let other = self.dir.path().join("incoming");
        std::fs::write(&other, bytes).unwrap();
        std::fs::rename(&other, self.real()).unwrap();
    }
    fn raw(&self) -> Vec<u8> {
        std::fs::read(self.real()).unwrap()
    }
    fn cleartext(&self) -> Vec<u8> {
        decrypt_all(&self.cryptor, &self.raw()).unwrap().to_vec()
    }
    fn accept_bytes(&self, n: usize) {
        self.faults.writable_bytes.store(n, Ordering::SeqCst);
    }
    fn conflicts(&self) -> usize {
        self.events
            .kinds()
            .iter()
            .filter(|k| **k == "FILE_WRITE_CONFLICT")
            .count()
    }
    fn set_disk_time(&self, time: SystemTime) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(self.real())
            .unwrap()
            .set_modified(time)
            .unwrap();
    }
    fn disk_time(&self) -> SystemTime {
        std::fs::metadata(self.real()).unwrap().modified().unwrap()
    }
}

// ---- saves ----

#[test]
fn a_torn_save_is_no_conflict_and_succeeds_on_retry() {
    for completed in [0, 10, 100] {
        let x = Fixture::new();
        let mut f = x.existing(&data(1000, 1));
        f.write_at(b"changed", 5).unwrap();
        x.accept_bytes(completed);
        assert!(!is_conflict(f.flush()));
        assert!(f.is_dirty());
        x.accept_bytes(NO_LIMIT);
        f.flush().unwrap();
        assert!(!f.is_dirty(), "a completed save leaves nothing unsaved");
        let mut expected = data(1000, 1);
        expected[5..12].copy_from_slice(b"changed");
        assert_eq!(x.cleartext(), expected);
        assert_eq!(x.conflicts(), 0);
    }
}

#[test]
fn a_foreign_change_after_a_torn_save_is_refused_once_and_leaves_other_chunks_alone() {
    for completed in [10, 100] {
        let x = Fixture::new();
        let mut f = x.existing(&data(2 * CLEAR, 1));
        f.write_at(b"one", 0).unwrap();
        f.write_at(b"two", CLEAR as u64).unwrap();
        x.accept_bytes(completed);
        f.flush().unwrap_err();
        x.accept_bytes(NO_LIMIT);
        x.foreign_write(HEADER, &[0xAB; 16]);
        let before = x.raw();
        assert!(is_conflict(f.flush()));
        assert!(is_conflict(f.flush()), "stays refused");
        assert!(is_conflict(f.write_at(b"x", 0)));
        assert!(is_conflict(f.truncate(0)));
        assert_eq!(x.raw(), before);
        assert_eq!(x.conflicts(), 1);
    }
}

#[test]
fn a_torn_save_that_extends_the_file_is_no_conflict_for_the_next_one() {
    for completed in [10, 100, CIPHER - 1] {
        let x = Fixture::new();
        let mut f = x.existing(&data(CLEAR, 1));
        f.write_at(&data(CLEAR + 50, 9), CLEAR as u64).unwrap();
        x.accept_bytes(completed);
        f.flush().unwrap_err();
        x.accept_bytes(NO_LIMIT);
        f.write_at(b"more", 7).unwrap();
        f.flush().unwrap();
        let mut expected = data(CLEAR, 1);
        expected.extend(data(CLEAR + 50, 9));
        expected[7..11].copy_from_slice(b"more");
        assert_eq!(x.cleartext(), expected);
        assert_eq!(x.conflicts(), 0);
    }
}

#[test]
fn a_failed_eviction_keeps_the_unsaved_chunk() {
    let x = Fixture::new();
    let mut f = x.existing(b"");
    let expected = data(6 * CLEAR, 3);
    for i in 0..MAX_CACHED_CLEARTEXT_CHUNKS {
        f.write_at(&expected[i * CLEAR..(i + 1) * CLEAR], (i * CLEAR) as u64)
            .unwrap();
    }
    x.accept_bytes(100);
    let last = &expected[5 * CLEAR..];
    assert!(!is_conflict(f.write_at(last, 5 * CLEAR as u64)));
    x.accept_bytes(NO_LIMIT);
    f.write_at(last, 5 * CLEAR as u64).unwrap();
    f.flush().unwrap();
    assert_eq!(x.cleartext(), expected);
    assert_eq!(x.conflicts(), 0);
}

#[test]
fn a_long_write_that_stops_halfway_leaves_a_readable_file() {
    let x = Fixture::new();
    let old = data(10 * CLEAR, 1);
    let new = data(8 * CLEAR, 2);
    let mut f = x.existing(&old);
    x.accept_bytes(3 * (CLEAR + 28) + 1000);
    assert!(!is_conflict(f.write_at(&new, 0)));
    x.accept_bytes(NO_LIMIT);
    f.flush().unwrap();
    // the chunk that was cut off is complete again, what comes after it was never touched
    let expected = [&new[..4 * CLEAR], &old[4 * CLEAR..]].concat();
    assert!(x.cleartext() == expected);
    assert_eq!(x.conflicts(), 0);
}

#[test]
fn a_torn_header_write_is_retried() {
    for completed in [0, 10, HEADER - 1] {
        let x = Fixture::new();
        let mut f = x.open(OpenOptions::write_new());
        x.accept_bytes(completed);
        f.write_at(b"hello", 0).unwrap_err();
        x.accept_bytes(NO_LIMIT);
        f.write_at(b"hello", 0).unwrap();
        f.flush().unwrap();
        assert_eq!(x.cleartext(), b"hello");
        assert_eq!(x.conflicts(), 0);
    }
}

#[test]
fn a_changed_header_refuses_the_save() {
    let x = Fixture::new();
    let mut f = x.existing(&data(100, 1));
    f.write_at(b"x", 0).unwrap();
    x.foreign_write(3, &[0xAB; 4]);
    let before = x.raw();
    assert!(is_conflict(f.flush()));
    assert_eq!(x.raw(), before);
    assert_eq!(x.conflicts(), 1);
}

#[test]
fn a_header_another_writer_put_into_a_new_file_refuses_ours() {
    let x = Fixture::new();
    let mut f = x.open(OpenOptions::write_new());
    x.foreign_contents(&x.encrypted(b"theirs"));
    assert!(is_conflict(f.write_at(b"ours", 0)));
    assert_eq!(x.cleartext(), b"theirs");
}

#[test]
fn a_changed_size_refuses_save_and_truncate_when_something_is_unsaved() {
    for new_size in [HEADER + 28 + 40, HEADER + 28 + 200] {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        f.write_at(b"x", 0).unwrap();
        let mut raw = x.raw();
        raw.resize(new_size, 0xCD);
        x.foreign_contents(&raw);
        assert!(is_conflict(f.truncate(10)));
        assert!(is_conflict(f.flush()));
        assert_eq!(x.raw(), raw);
        assert_eq!(x.conflicts(), 1);
    }
}

#[test]
fn a_chunk_that_was_absent_is_refused_once_another_writer_filled_it() {
    for filled in [false, true] {
        let x = Fixture::new();
        let mut f = x.open(OpenOptions::write_new());
        // Chunk 1 saved without the unsaved chunk 0 before it leaves a hole of zeros. No caller does
        // that; other programs may.
        for (i, chunk) in data(2 * CLEAR, 4).chunks(CLEAR).enumerate() {
            f.write_at(chunk, (i * CLEAR) as u64).unwrap();
        }
        f.save_one(1).unwrap();
        assert_eq!(x.raw().len(), HEADER + 2 * CIPHER);
        if filled {
            x.foreign_write(HEADER, &[0xAB; 40]);
            assert!(is_conflict(f.flush()));
            assert_eq!(x.conflicts(), 1);
        } else {
            f.flush().unwrap();
            assert_eq!(x.cleartext(), data(2 * CLEAR, 4));
        }
    }
}

#[test]
fn a_full_overwrite_of_a_foreign_chunk_seen_beforehand_is_allowed() {
    let x = Fixture::new();
    let mut f = x.existing(&data(CLEAR, 1));
    f.read_at(&mut [0u8; 10], 0).unwrap();
    // another writer with the same header rewrote the chunk before the overwrite started
    x.foreign_write(HEADER, &[0xAB; 16]);
    f.write_at(&data(CLEAR, 2), 0).unwrap();
    f.flush().unwrap();
    assert_eq!(x.cleartext(), data(CLEAR, 2));
}

#[test]
fn a_partial_write_starts_from_the_chunk_on_disk_not_from_an_outdated_copy() {
    let x = Fixture::new();
    let mut f = x.existing(&data(100, 1));
    f.read_at(&mut [0u8; 10], 0).unwrap();
    // a second handle of the same file (same header) saves other contents of equal length
    let mut other = x.open(OpenOptions::read_write());
    other.write_at(&data(100, 50), 0).unwrap();
    other.flush().unwrap();
    f.write_at(b"zz", 0).unwrap();
    f.flush().unwrap();
    let mut expected = data(100, 50);
    expected[..2].copy_from_slice(b"zz");
    assert_eq!(x.cleartext(), expected);
    assert_eq!(x.conflicts(), 0);
}

// ---- sizes ----

#[test]
fn a_truncate_past_the_end_changes_nothing() {
    let x = Fixture::new();
    let mut f = x.existing(&data(100, 1));
    let before = x.raw();
    f.truncate(100).unwrap();
    f.truncate(5000).unwrap();
    assert_eq!(x.raw(), before);
    f.write_at(b"x", 100).unwrap();
    f.flush().unwrap();
    assert_eq!(x.cleartext().len(), 101);
}

#[test]
fn a_failed_truncate_is_repaired_by_the_next_flush() {
    for completed in [0, 10, 100] {
        let x = Fixture::new();
        let mut f = x.existing(&data(1000, 1));
        x.accept_bytes(completed);
        f.truncate(500).unwrap_err();
        x.accept_bytes(NO_LIMIT);
        assert_eq!(f.size(), 1000);
        f.flush().unwrap();
        assert_eq!(x.cleartext(), data(1000, 1));
        f.truncate(500).unwrap();
        assert_eq!(x.cleartext(), data(1000, 1)[..500]);
        assert_eq!(x.conflicts(), 0);
    }
}

/// Lets another handle of the same file change its size.
fn resize_elsewhere(x: &Fixture, size: u64) {
    let mut other = x.open(OpenOptions::read_write());
    if size > other.size() {
        let end = other.size();
        let more = data((size - end) as usize, 77);
        other.write_at(&more, end).unwrap();
    } else {
        other.truncate(size).unwrap();
    }
    other.flush().unwrap();
}

#[test]
fn a_valid_foreign_size_is_adopted_when_nothing_is_unsaved() {
    let x = Fixture::new();
    let mut f = x.existing(&data(100, 1));
    resize_elsewhere(&x, 150);
    f.write_at(b"end", 150).unwrap();
    f.flush().unwrap();
    assert_eq!(f.size(), 153);
    let mut expected = data(100, 1);
    expected.extend(data(50, 77));
    expected.extend(b"end");
    assert_eq!(x.cleartext(), expected);
    assert_eq!(x.conflicts(), 0);
}

#[test]
fn a_gap_write_after_an_adopted_shrink_is_refused() {
    let x = Fixture::new();
    let mut f = x.existing(&data(100, 1));
    resize_elsewhere(&x, 40);
    f.write_at(b"in place", 0).unwrap();
    f.flush().unwrap();
    assert_eq!(f.size(), 40);
    assert!(is_conflict(f.write_at(b"tail", 100)));
    assert_eq!(x.cleartext().len(), 40);
    assert_eq!(x.conflicts(), 1);
}

#[test]
fn a_truncate_of_our_own_makes_gap_writes_fine_again() {
    let x = Fixture::new();
    let mut f = x.existing(&data(100, 1));
    resize_elsewhere(&x, 40);
    f.truncate(10).unwrap();
    f.write_at(b"tail", 20).unwrap();
    f.flush().unwrap();
    let mut expected = data(10, 1);
    expected.resize(20, 0);
    expected.extend(b"tail");
    assert_eq!(x.cleartext(), expected);
}

#[test]
fn a_size_no_file_can_have_is_a_conflict() {
    for size in [1, HEADER - 1, HEADER + 1, HEADER + 27] {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        let raw = x.raw()[..size].to_vec();
        x.foreign_contents(&raw);
        assert!(is_conflict(f.write_at(b"x", 0)), "size {size}");
        assert_eq!(x.raw(), raw);
    }
}

#[test]
fn reads_stop_where_another_writer_cut_the_file() {
    let x = Fixture::new();
    let mut f = x.existing(&data(100, 1));
    f.write_at(b"unsaved", 100).unwrap();
    let mut buf = [0u8; 200];
    assert_eq!(
        f.read_at(&mut buf, 0).unwrap(),
        107,
        "unsaved bytes are readable"
    );
    x.foreign_contents(&x.raw()[..HEADER + 28 + 30]);
    assert_eq!(f.readable_size().unwrap(), 30);
    assert!(is_conflict(f.flush()));
    assert_eq!(f.readable_size().unwrap(), 30);
}

/// cryptolib's whole-file writer (and so `encrypt_all`) ends a file whose size is a multiple of
/// the chunk size with an empty chunk.
#[test]
fn a_trailing_empty_chunk_does_not_hide_the_contents() {
    for chunks in [0, 1, 2] {
        let x = Fixture::new();
        let mut f = x.existing(&data(chunks * CLEAR, 1));
        assert_eq!(x.raw().len(), HEADER + chunks * CIPHER + 28);
        assert_eq!(f.size(), (chunks * CLEAR) as u64);
        let mut buf = vec![0u8; chunks * CLEAR + 10];
        assert_eq!(f.read_at(&mut buf, 0).unwrap(), chunks * CLEAR);
        f.write_at(b"more", (chunks * CLEAR) as u64).unwrap();
        f.flush().unwrap();
        let mut expected = data(chunks * CLEAR, 1);
        expected.extend(b"more");
        assert_eq!(x.cleartext(), expected);
        f.truncate((chunks * CLEAR) as u64).unwrap();
        assert_eq!(x.raw().len(), HEADER + chunks * CIPHER);
        assert_eq!(x.conflicts(), 0);
    }
}

// ---- replaced files ----

#[test]
fn a_replaced_file_refuses_changes_and_keeps_reading_the_old_one() {
    let x = Fixture::new();
    let mut f = x.existing(&data(2 * CLEAR, 1));
    f.set_cleartext_path("/notes.txt".into());
    assert!(!f.is_replaced().unwrap());
    x.replace(&x.encrypted(&data(2 * CLEAR, 2)));
    assert!(f.is_replaced().unwrap());
    assert!(is_conflict(f.write_at(b"x", 0)));
    assert_eq!(
        x.cleartext(),
        data(2 * CLEAR, 2),
        "the new file is untouched"
    );
    let mut buf = vec![0u8; 2 * CLEAR];
    assert_eq!(f.read_at(&mut buf, 0).unwrap(), buf.len());
    assert_eq!(buf, data(2 * CLEAR, 1));
    assert_eq!(
        x.events.take(),
        [FilesystemEvent::FileWriteConflict {
            cleartext_path: Some("/notes.txt".into()),
            ciphertext_path: virtual_root().join("f"),
        }]
    );
}

#[test]
fn unsaved_changes_are_refused_when_the_file_was_replaced_or_deleted_elsewhere() {
    for deleted in [false, true] {
        let x = Fixture::new();
        let mut f = x.existing(&data(100, 1));
        f.write_at(b"unsaved", 0).unwrap();
        if deleted {
            std::fs::remove_file(x.real()).unwrap();
        } else {
            x.replace(&x.encrypted(b"new"));
        }
        assert!(is_conflict(f.flush()));
        assert_eq!(x.conflicts(), 1);
    }
}

#[test]
fn a_file_deleted_here_stays_usable_through_its_handle() {
    let x = Fixture::new();
    let mut f = x.existing(&data(100, 1));
    f.detach_deleted();
    std::fs::remove_file(x.real()).unwrap();
    f.write_at(b"still works", 0).unwrap();
    f.flush().unwrap();
    let mut buf = [0u8; 11];
    f.read_at(&mut buf, 0).unwrap();
    assert_eq!(&buf, b"still works");
    assert_eq!(x.conflicts(), 0);
}

#[test]
fn a_conflict_after_detaching_names_the_last_path() {
    let x = Fixture::new();
    let mut f = x.existing(&data(100, 1));
    f.set_path(virtual_root().join("moved"));
    f.detach_replaced();
    assert!(is_conflict(f.write_at(b"x", 0)));
    assert!(matches!(
        &x.events.take()[..],
        [FilesystemEvent::FileWriteConflict { cleartext_path: None, ciphertext_path }]
            if *ciphertext_path == virtual_root().join("moved")
    ));
}

#[test]
fn without_file_ids_the_header_tells_a_replaced_file() {
    let x = Fixture::new();
    x.faults.hide_file_ids.store(true, Ordering::SeqCst);
    let f = x.existing(&data(100, 1));
    assert!(!f.is_replaced().unwrap());
    x.replace(&x.encrypted(&data(100, 1)));
    assert!(f.is_replaced().unwrap());
    std::fs::remove_file(x.real()).unwrap();
    assert!(f.is_replaced().unwrap());
}

#[test]
fn a_read_only_file_does_not_become_writable_on_a_replaced_file() {
    let x = Fixture::new();
    std::fs::write(x.real(), x.encrypted(b"old")).unwrap();
    let mut same = x.open(OpenOptions::read_only());
    assert!(same.reopen_writable().unwrap());
    let mut f = x.open(OpenOptions::read_only());
    x.replace(&x.encrypted(b"new"));
    assert!(!f.reopen_writable().unwrap());
    assert!(!f.is_writable());
}

// ---- modification time ----

#[test]
fn the_time_of_the_last_edit_survives_later_saves() {
    let x = Fixture::new();
    let mut f = x.existing(&data(100, 1));
    f.write_at(b"x", 0).unwrap();
    f.set_times(FileTimes {
        modified: Some(at(1)),
        accessed: None,
    })
    .unwrap();
    assert_eq!(x.disk_time(), at(1), "written at once");
    assert_eq!(f.reported_modified(Some(at(1))), Some(at(1)));
    f.flush().unwrap();
    f.persist_own_times().unwrap();
    assert_eq!(x.disk_time(), at(1));
    // nothing of our own left to persist: a time set elsewhere stays
    x.set_disk_time(at(2));
    f.persist_own_times().unwrap();
    assert_eq!(x.disk_time(), at(2));
    assert_eq!(f.reported_modified(Some(at(2))), Some(at(2)));
}

#[test]
fn a_foreign_time_before_a_save_is_not_undone_but_the_next_edit_counts_again() {
    let x = Fixture::new();
    let mut f = x.existing(&data(100, 1));
    f.write_at(b"x", 0).unwrap();
    x.set_disk_time(at(3));
    f.flush().unwrap();
    let saved = x.disk_time();
    f.persist_own_times().unwrap();
    assert_eq!(
        x.disk_time(),
        saved,
        "our time is not written over the foreign one"
    );
    f.set_times(FileTimes {
        modified: Some(at(4)),
        accessed: None,
    })
    .unwrap();
    f.write_at(b"y", 0).unwrap();
    f.last_modified = Some(at(5));
    f.flush().unwrap();
    f.persist_own_times().unwrap();
    assert_eq!(x.disk_time(), at(5));
}

#[test]
fn a_conflict_or_a_read_only_file_never_writes_times() {
    let x = Fixture::new();
    let mut f = x.existing(&data(2 * CLEAR, 1));
    f.write_at(b"x", 0).unwrap();
    f.write_at(b"y", CLEAR as u64).unwrap();
    f.save_chunk(0).unwrap();
    x.foreign_write(HEADER + CIPHER, &[0xAB; 16]);
    assert!(is_conflict(f.flush()));
    x.set_disk_time(at(6));
    f.persist_own_times().unwrap();
    assert_eq!(x.disk_time(), at(6));

    let mut r = x.open(OpenOptions::read_only());
    r.persist_own_times().unwrap();
    assert_eq!(x.disk_time(), at(6));
}

#[test]
fn before_any_edit_the_time_on_disk_is_reported() {
    let x = Fixture::new();
    let f = x.existing(b"abc");
    assert_eq!(f.reported_modified(Some(at(9))), Some(at(9)));
    assert_eq!(f.reported_modified(None), None);
}

#[test]
fn a_run_of_chunks_never_leaves_a_hole_before_it() {
    let x = Fixture::new();
    let expected = data(5 * CLEAR, 3);
    let mut f = x.existing(&expected[..CLEAR]);
    f.write_at(&expected[CLEAR..2 * CLEAR], CLEAR as u64)
        .unwrap();
    f.write_at(&expected[2 * CLEAR..3 * CLEAR], 2 * CLEAR as u64)
        .unwrap();
    f.write_at(&expected[3 * CLEAR..], 3 * CLEAR as u64)
        .unwrap();
    // As a crash would leave it: nothing was flushed or closed.
    assert_eq!(x.cleartext(), expected);
}

#[test]
fn a_file_with_a_part_missing_is_not_taken_for_saved() {
    let x = Fixture::new();
    let mut f = x.existing(&data(10, 1));
    let new = data(4 * CLEAR, 5);
    // Fails exactly between two chunks, so no half chunk tells of it.
    x.accept_bytes(2 * CIPHER);
    f.write_at(&new, 0).unwrap_err();
    x.accept_bytes(NO_LIMIT);
    assert_eq!(f.size(), 2 * CLEAR as u64);
    f.flush_and_sync(true).unwrap_err();

    // Writing half of the missing part is not enough, all of it is.
    f.write_at(&new[2 * CLEAR..3 * CLEAR], 2 * CLEAR as u64)
        .unwrap();
    f.flush_and_sync(true).unwrap_err();
    f.write_at(&new[3 * CLEAR..], 3 * CLEAR as u64).unwrap();
    f.flush_and_sync(true).unwrap();
    assert_eq!(x.cleartext(), new);
}

#[test]
fn a_missing_part_can_be_cut_off() {
    let x = Fixture::new();
    let mut f = x.existing(&data(10, 1));
    let new = data(4 * CLEAR, 5);
    x.accept_bytes(2 * CIPHER);
    f.write_at(&new, 0).unwrap_err();
    x.accept_bytes(NO_LIMIT);
    f.truncate(2 * CLEAR as u64).unwrap(); // no change of size
    f.flush_and_sync(true).unwrap();
    assert_eq!(x.cleartext(), new[..2 * CLEAR]);
}
