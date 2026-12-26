use super::*;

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
    old.read_exact_at(&mut buf, 0).unwrap();
    assert_eq!(&buf, b"old contents", "no mix of old and new");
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
