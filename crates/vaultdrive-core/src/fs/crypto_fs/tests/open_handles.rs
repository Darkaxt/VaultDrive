use super::*;
use crate::storage::testing::virtual_root;
use std::sync::atomic::Ordering;

#[test]
fn write_from_reader_syncs_the_file_before_it_returns() {
    use crate::fs::open_file::SYNC_CALLS;
    let (_dir, fs) = test_fs(220, false);
    let path = CleartextPath::parse("/put.42.tmp");
    SYNC_CALLS.with(|calls| calls.set(0));
    let written = fs
        .write_from_reader(&path, &mut &b"payload"[..], false)
        .unwrap();
    assert_eq!(
        SYNC_CALLS.with(std::cell::Cell::get),
        1,
        "write_from_reader must fsync the file it wrote, exactly once"
    );
    assert_eq!(written, 7);
    assert_eq!(fs.read_file(&path).unwrap(), b"payload");
}

#[test]
fn streaming_write_and_read_over_many_chunks() {
    let (_dir, fs) = test_fs(220, false);
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let p = CleartextPath::parse("/big");
    assert_eq!(
        fs.write_from_reader(&p, &mut &data[..], false).unwrap(),
        200_000
    );
    let mut out = Vec::new();
    assert_eq!(fs.copy_to_writer(&p, &mut out).unwrap(), 200_000);
    assert_eq!(out, data);
}

#[test]
fn flush_all_writes_out_open_files_without_consuming_the_fs() {
    let (_dir, fs) = test_fs(220, false);
    let path = CleartextPath::parse("/buffered");
    let handle = fs.open_file(&path, OpenOptions::write_new()).unwrap();
    handle.write_all_at(b"payload", 0).unwrap();
    let ciphertext = fs.ciphertext_path(&path).unwrap();
    let buffered = std::fs::metadata(&ciphertext).unwrap().len();

    fs.flush_all().unwrap();
    let flushed = std::fs::metadata(&ciphertext).unwrap().len();
    assert!(
        flushed > buffered,
        "flush_all wrote the dirty chunk out ({buffered} -> {flushed} bytes)"
    );
    assert_eq!(fs.read_file(&path).unwrap(), b"payload");
    fs.close().unwrap();
}

#[test]
fn closing_takes_files_from_their_handles_also_after_a_flush() {
    let (dir, fs) = test_fs(220, false);
    let path = CleartextPath::parse("/kept");
    fs.write_file(&path, b"init", false).unwrap();
    let handle = fs.open_file(&path, OpenOptions::read_write()).unwrap();
    handle.write_all_at(b"first", 0).unwrap();
    fs.flush_all().unwrap();
    handle.write_all_at(b"again", 0).unwrap();
    let reader = fs.open_file(&path, OpenOptions::read_only()).unwrap();
    fs.close().unwrap();
    let mut buf = [0; 5];
    assert!(reader.read_at(&mut buf, 0).is_err());
    assert!(handle.write_at(b"late!", 0).is_err());
    assert_eq!(reopen(dir.path()).read_file(&path).unwrap(), b"again");
}

#[test]
fn dropping_the_file_system_flushes_open_files() {
    let (dir, fs) = test_fs(220, false);
    let path = CleartextPath::parse("/buffered");
    fs.write_file(&path, b"", false).unwrap();
    let handle = fs.open_file(&path, OpenOptions::read_write()).unwrap();
    handle.write_all_at(b"payload", 0).unwrap();
    let ciphertext = fs.ciphertext_path(&path).unwrap();
    let buffered = std::fs::metadata(&ciphertext).unwrap().len();

    drop(fs);

    assert!(
        std::fs::metadata(&ciphertext).unwrap().len() > buffered,
        "the Drop wrote the dirty chunk out"
    );

    let fs2 = reopen(dir.path());
    assert_eq!(fs2.read_file(&path).unwrap(), b"payload");
    drop(handle);
}

#[test]
fn close_and_the_following_drop_do_not_flush_twice() {
    let (dir, fs) = test_fs(220, false);
    let path = CleartextPath::parse("/buffered");
    fs.write_file(&path, b"", false).unwrap();
    let handle = fs.open_file(&path, OpenOptions::read_write()).unwrap();
    handle.write_all_at(b"payload", 0).unwrap();

    let stats = fs.stats.clone();

    fs.flush_all().unwrap();
    let after_first_flush = stats.snapshot();
    assert!(
        after_first_flush.bytes_encrypted > 0,
        "the first flush must have encrypted and written the dirty chunk"
    );

    drop(fs);
    assert_eq!(
        stats.snapshot(),
        after_first_flush,
        "the Drop must not flush a second time"
    );

    let fs2 = reopen(dir.path());
    assert_eq!(fs2.read_file(&path).unwrap(), b"payload");
    drop(handle);
}

#[test]
fn a_file_replaced_on_disk_is_opened_afresh_while_old_handles_are_refused() {
    let (_dir, fs) = test_fs(220, false);
    let p = path("/f");
    fs.write_file(&p, b"old contents", false).unwrap();
    let old = fs.open_file(&p, OpenOptions::read_write()).unwrap();
    replace_on_disk(&fs, &p, b"new");
    assert_eq!(fs.metadata(&p).unwrap().size, 3);
    assert_eq!(fs.read_file(&p).unwrap(), b"new");
    assert!(old.write_at(b"x", 0).is_err());
    let mut buf = [0u8; 12];
    assert!(old.read_at(&mut buf, 0).is_err());
    assert!(old.close().is_err(), "the refused write is not forgotten");
    let new = fs.open_file(&p, OpenOptions::read_write()).unwrap();
    new.write_all_at(b"N", 0).unwrap();
    new.close().unwrap();
    assert_eq!(fs.read_file(&p).unwrap(), b"New");
}

#[test]
fn a_file_that_vanished_on_disk_can_be_created_again() {
    let (_dir, fs) = test_fs(220, false);
    let p = path("/f");
    fs.write_file(&p, b"old", false).unwrap();
    let old = fs.open_file(&p, OpenOptions::read_write()).unwrap();
    let ciphertext = fs.ciphertext_path(&p).unwrap();
    std::fs::remove_file(&ciphertext).unwrap();
    assert!(old.write_at(b"x", 0).is_err());
    let error = std::fs::File::open(&ciphertext).unwrap_err();
    if error.kind() != io::ErrorKind::NotFound {
        old.close().unwrap_err();
    }
    assert_eq!(fs.metadata(&p).unwrap_err().kind(), io::ErrorKind::NotFound);
    fs.write_file(&p, b"new", false).unwrap();
    assert_eq!(fs.read_file(&p).unwrap(), b"new");
}

#[test]
fn times_set_on_an_open_file_survive_its_close() {
    let (_dir, fs) = test_fs(220, false);
    let p = path("/f");
    let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    let h = fs.open_file(&p, OpenOptions::write_new()).unwrap();
    h.write_all_at(b"data", 0).unwrap();
    fs.set_times(&p, Some(t), None).unwrap();
    assert_eq!(fs.metadata(&p).unwrap().modified, Some(t));
    h.close().unwrap();
    assert_eq!(fs.metadata(&p).unwrap().modified, Some(t));
    assert_eq!(fs.read_file(&p).unwrap(), b"data");
}

/// Each look at the storage costs milliseconds on a streaming drive, and the system keeps files open
/// that programs closed, so most of what is opened is open already.
#[test]
fn opening_a_listed_file_looks_at_the_storage_once() {
    let (_dir, fs, faults) = faulty_fs(CryptoFsOptions::default());
    fs.write_file(&path("/a.txt"), b"text", true).unwrap();
    let mut entry = fs.read_dir(&CleartextPath::root()).unwrap().remove(0);
    let reads = || faults.reads.swap(0, Ordering::SeqCst);
    reads();
    let first = fs.open_bound(&mut entry).unwrap();
    assert_eq!(reads(), 1);
    let second = fs.open_bound(&mut entry).unwrap();
    assert_eq!(reads(), 1);
    assert!(second.shares_file_with(&first));
    assert_eq!(
        (entry.identity, entry.attributes.size),
        (first.file_id(), 4)
    );
}

/// The system tells much later that a file was closed than that the program is done with it. The
/// storage gets it back at once, so who comes next opens it there again: once, and not to look first
/// and to read then.
#[test]
fn a_file_everybody_is_done_with_is_opened_again_with_one_look() {
    let (dir, fs, faults) = faulty_fs(CryptoFsOptions {
        trust_checks_for: Duration::from_secs(3600),
        ..Default::default()
    });
    fs.write_file(&path("/a.txt"), b"old", true).unwrap();
    let mut entry = fs.read_dir(&CleartextPath::root()).unwrap().remove(0);
    let done = fs.open_bound(&mut entry).unwrap();
    done.cleanup().unwrap();
    let mut buf = [0; 3];
    let count = |n: &std::sync::atomic::AtomicUsize| n.swap(0, Ordering::SeqCst);
    count(&faults.lookups);
    count(&faults.reads);
    let next = fs.open_bound(&mut entry).unwrap();
    assert!(next.shares_file_with(&done));
    next.read_exact_at(&mut buf, 0).unwrap();
    assert_eq!(&buf, b"old");
    assert_eq!(count(&faults.lookups), 1);
    assert_eq!(count(&faults.reads), 2, "the header and the contents");
    next.cleanup().unwrap();

    // Another file has the name by then.
    let bytes = crate::encrypt_all(fs.cryptor_ref(), &mut OsRng, b"new").unwrap();
    let relative = entry.ciphertext_path.strip_prefix(virtual_root()).unwrap();
    let stored = dir.path().join(relative);
    std::fs::rename(&stored, dir.path().join("aside")).unwrap();
    std::fs::write(&stored, bytes).unwrap();
    let new = fs.open_bound(&mut entry).unwrap();
    assert!(!new.shares_file_with(&next));
    new.read_exact_at(&mut buf, 0).unwrap();
    assert_eq!(&buf, b"new");
}

fn is_closed(handle: &FileHandle) -> bool {
    crate::fs::lock(&handle.file).is_closed()
}

/// Or a sync client could not put another file there.
#[test]
fn who_does_not_get_a_file_leaves_it_closed() {
    let (_dir, fs, faults) = faulty_fs(CryptoFsOptions::default());
    fs.write_file(&path("/a.txt"), b"old", true).unwrap();
    let done = fs
        .open_file(&path("/a.txt"), OpenOptions::read_only())
        .unwrap();
    done.cleanup().unwrap();
    let node = fs.ciphertext_path(&path("/a.txt")).unwrap();
    let refused = fs.open_files.open(&node, OpenOptions::write_new());
    let refused = refused.map(|_| ()).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(is_closed(&done));

    // Or gets it, and the program is refused for another reason: nobody cleans up after that one.
    done.read_exact_at(&mut [0; 3], 0).unwrap();
    assert!(!is_closed(&done));
    let given_up = fs.open_files.open(&node, OpenOptions::read_only()).unwrap();
    assert!(given_up.shares_file_with(&done));
    drop(given_up);
    assert!(is_closed(&done));
    faults.lookups.store(0, Ordering::SeqCst);
    done.read_exact_at(&mut [0; 3], 0).unwrap();
    assert!(faults.lookups.load(Ordering::SeqCst) > 0, "opened again");
}

#[test]
fn opening_a_listed_file_opens_what_has_its_name_now() {
    let (_dir, fs) = test_fs(220, false);
    fs.write_file(&path("/a.txt"), b"old", true).unwrap();
    let mut entry = fs.read_dir(&CleartextPath::root()).unwrap().remove(0);
    let old = fs.open_bound(&mut entry).unwrap();
    let before = entry.identity;
    replace_on_disk(&fs, &path("/a.txt"), b"another");
    let new = fs.open_bound(&mut entry).unwrap();
    assert!(!new.shares_file_with(&old) && entry.identity != before);
    assert_eq!(entry.identity, new.file_id());
    assert_eq!(entry.attributes.size, 7);
    let stored = std::fs::metadata(fs.ciphertext_path(&path("/a.txt")).unwrap()).unwrap();
    assert_eq!(entry.attributes.modified, stored.modified().ok());
    let mut buf = [0; 7];
    new.read_exact_at(&mut buf, 0).unwrap();
    assert_eq!(&buf, b"another");
    old.read_exact_at(&mut buf[..3], 0).unwrap_err();
}

/// Reading on does not ask again and again whether it still is the same file. Whatever says that
/// something changed ends that, and what is opened is always looked at.
#[test]
fn reads_rely_on_the_last_check_until_a_change_is_reported() {
    let (dir, fs, faults) = faulty_fs(CryptoFsOptions {
        trust_checks_for: Duration::from_secs(3600),
        ..Default::default()
    });
    let root = CleartextPath::root();
    fs.write_file(&path("/a.txt"), b"old", true).unwrap();
    let mut entry = fs.read_dir(&root).unwrap().remove(0);
    let handle = fs.open_bound(&mut entry).unwrap();
    let mut buf = [0; 3];
    let reads = || faults.reads.swap(0, Ordering::SeqCst);
    reads();
    handle.read_exact_at(&mut buf, 0).unwrap();
    assert_eq!(reads(), 1, "the contents, and not the header as well");

    // Another file takes the name.
    let bytes = crate::encrypt_all(fs.cryptor_ref(), &mut OsRng, b"new").unwrap();
    let relative = entry.ciphertext_path.strip_prefix(virtual_root()).unwrap();
    let stored = dir.path().join(relative);
    std::fs::rename(&stored, dir.path().join("aside")).unwrap();
    std::fs::write(&stored, bytes).unwrap();
    handle.read_exact_at(&mut buf, 0).unwrap();
    assert_eq!(&buf, b"old", "never a mixture");
    let new = fs.open_bound(&mut entry).unwrap();
    new.read_exact_at(&mut buf, 0).unwrap();
    assert_eq!(&buf, b"new");
    handle.read_exact_at(&mut buf, 0).unwrap_err();
}

/// The file is rewritten in place, shorter, while a part of the old one is in memory. Neither that part
/// nor the end of the new one is taken for the old file.
#[test]
fn a_length_that_is_not_as_expected_ends_the_reliance_on_the_last_check() {
    for rest in [Some(&b"xyz"[..]), None] {
        let (dir, fs, _faults) = faulty_fs(CryptoFsOptions {
            trust_checks_for: Duration::from_secs(3600),
            ..Default::default()
        });
        fs.write_file(&path("/a.txt"), b"ABCDEF", true).unwrap();
        let mut entry = fs.read_dir(&CleartextPath::root()).unwrap().remove(0);
        let handle = fs.open_bound(&mut entry).unwrap();
        handle.read_exact_at(&mut [0; 1], 0).unwrap();
        let bytes = rest.map(|text| crate::encrypt_all(fs.cryptor_ref(), &mut OsRng, text));
        let relative = entry.ciphertext_path.strip_prefix(virtual_root()).unwrap();
        // `write` keeps the file and its id.
        std::fs::write(
            dir.path().join(relative),
            bytes.map_or(Vec::new(), |b| b.unwrap()),
        )
        .unwrap();
        for position in [1, 3, 6] {
            assert!(handle.read_at(&mut [0; 2], position).is_err(), "{position}");
        }
    }
}

/// Another device changes both parts of a file in place after everybody was done with it here. Header,
/// length and id stay the same.
#[test]
fn a_file_that_is_opened_again_shows_nothing_from_before() {
    const PART: usize = 32 * 1024;
    let (dir, fs) = test_fs(220, false);
    let p = path("/a.bin");
    fs.write_file(&p, &[b'o'; 2 * PART], true).unwrap();
    let mut entry = fs.read_dir(&CleartextPath::root()).unwrap().remove(0);
    let done = fs.open_bound(&mut entry).unwrap();
    done.read_exact_at(&mut [0; 1], 0).unwrap();
    done.cleanup().unwrap();
    let other = reopen(dir.path());
    let writer = other.open_file(&p, OpenOptions::read_write()).unwrap();
    writer.write_all_at(&[b'n'; 2 * PART], 0).unwrap();
    writer.close().unwrap();
    let again = fs.open_bound(&mut entry).unwrap();
    assert!(again.shares_file_with(&done), "the same file");
    let mut both = vec![0; 2 * PART];
    again.read_exact_at(&mut both, 0).unwrap();
    assert!(both.iter().all(|b| *b == b'n'));
}

#[test]
fn a_reported_change_ends_the_reliance_on_the_last_check() {
    type Report = fn(&CryptoFs, &Path);
    let reports: [Report; 2] = [
        |fs, node| assert!(fs.look_again(node).unwrap()),
        |fs, _| fs.forget_all_nodes(),
    ];
    for report in reports {
        let (dir, fs, _faults) = faulty_fs(CryptoFsOptions {
            trust_checks_for: Duration::from_secs(3600),
            ..Default::default()
        });
        fs.write_file(&path("/a.txt"), b"old", true).unwrap();
        let mut entry = fs.read_dir(&CleartextPath::root()).unwrap().remove(0);
        let handle = fs.open_bound(&mut entry).unwrap();
        let mut buf = [0; 3];
        handle.read_exact_at(&mut buf, 0).unwrap();
        let bytes = crate::encrypt_all(fs.cryptor_ref(), &mut OsRng, b"new").unwrap();
        let relative = entry.ciphertext_path.strip_prefix(virtual_root()).unwrap();
        let stored = dir.path().join(relative);
        std::fs::rename(&stored, dir.path().join("aside")).unwrap();
        std::fs::write(&stored, bytes).unwrap();
        report(&fs, &entry.ciphertext_path);
        handle.read_exact_at(&mut buf, 0).unwrap_err();
    }
}
