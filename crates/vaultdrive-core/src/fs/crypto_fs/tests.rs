use super::*;
use crate::constants::INFLATED_FILE_NAME;
use crate::crypto::rng::DetRng;
use crate::fs::testutil;
use crate::{open_vault_with_key, CipherCombo};

pub(crate) fn test_fs(threshold: u32, read_only: bool) -> (tempfile::TempDir, CryptoFs) {
    let (dir, _, _) = testutil::new_vault(threshold);
    let opened = open_vault_with_key(&Storage::local(), dir.path(), testutil::masterkey()).unwrap();
    let options = CryptoFsOptions {
        read_only,
        ..Default::default()
    };
    let fs = CryptoFs::with_rng(
        opened,
        options,
        Box::new(DetRng::default()),
        Arc::new(|| Box::new(DetRng::default())),
    );
    assert_eq!(fs.config().cipher_combo, CipherCombo::SivGcm);
    (dir, fs)
}

/// `crypto fs put` renames this file over its target the moment `write_from_reader` returns,
/// so the bytes have to be on the platter by then: `close()` flushes -- it encrypts and writes
/// every dirty chunk -- but it does not sync. Whether the `fsync` reached the disk cannot be
/// observed from a test; that it was asked for, exactly once per written file, can.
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
fn creates_directories_files_and_symlinks() {
    let (_dir, fs) = test_fs(220, false);
    let docs = CleartextPath::parse("/docs");
    fs.create_dir(&docs).unwrap();
    assert_eq!(
        fs.create_dir(&docs).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(
        fs.create_dir(&CleartextPath::parse("/a/b"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    fs.create_dir_all(&CleartextPath::parse("/a/b/c")).unwrap();
    fs.create_dir_all(&CleartextPath::parse("/a/b/c")).unwrap();
    let notes = docs.join("notes.md").unwrap();
    fs.write_file(&notes, b"# Notes\n", false).unwrap();
    assert_eq!(
        fs.write_file(&notes, b"x", false).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    fs.write_file(&notes, b"# Notes v2\n", true).unwrap();
    assert_eq!(fs.read_file(&notes).unwrap(), b"# Notes v2\n");
    assert_eq!(fs.metadata(&notes).unwrap().size, 11);
    fs.create_symlink(&CleartextPath::parse("/link"), "docs/notes.md")
        .unwrap();
    assert_eq!(
        fs.read_link(&CleartextPath::parse("/link")).unwrap(),
        "docs/notes.md"
    );
    assert_eq!(
        fs.metadata(&CleartextPath::parse("/link")).unwrap().size,
        11,
        "follows the link"
    );
    assert!(fs
        .symlink_metadata(&CleartextPath::parse("/link"))
        .unwrap()
        .is_symlink());
    assert_eq!(
        fs.read_file(&CleartextPath::parse("/link")).unwrap(),
        b"# Notes v2\n"
    );
    let names: Vec<String> = fs
        .read_dir(&CleartextPath::root())
        .unwrap()
        .into_iter()
        .map(|e| e.cleartext_name)
        .collect();
    assert_eq!(names, vec!["a", "docs", "link"]);
    assert_eq!(
        fs.create_dir_all(&notes.join("sub").unwrap())
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotADirectory
    );
    assert_eq!(
        fs.open_file(&docs, OpenOptions::read_only())
            .unwrap_err()
            .kind(),
        io::ErrorKind::IsADirectory
    );
}

#[test]
fn long_names_and_name_limits() {
    let (_dir, fs) = test_fs(220, false);
    let long = CleartextPath::root().join(&"n".repeat(200)).unwrap();
    fs.create_dir(&long).unwrap();
    let inner = long.join(&"m".repeat(200)).unwrap();
    fs.write_file(&inner, b"deep", false).unwrap();
    assert!(fs
        .ciphertext_path(&inner)
        .unwrap()
        .ends_with("contents.c9r"));
    assert_eq!(fs.read_file(&inner).unwrap(), b"deep");
    let (_dir, limited) = {
        let (dir, _, _) = testutil::new_vault(220);
        let opened =
            open_vault_with_key(&Storage::local(), dir.path(), testutil::masterkey()).unwrap();
        let options = CryptoFsOptions {
            max_cleartext_name_length: 5,
            ..Default::default()
        };
        (
            dir,
            CryptoFs::with_rng(
                opened,
                options,
                Box::new(DetRng::default()),
                Arc::new(|| Box::new(DetRng::default())),
            ),
        )
    };
    assert_eq!(
        limited
            .create_dir(&CleartextPath::parse("/toolong"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        limited
            .write_file(&CleartextPath::parse("/toolong"), b"", false)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    limited
        .write_file(&CleartextPath::parse("/ok"), b"", false)
        .unwrap();
}

#[test]
fn read_only_rejects_writes() {
    let (_dir, fs) = test_fs(220, true);
    assert_eq!(
        fs.create_dir(&CleartextPath::parse("/d"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::ReadOnlyFilesystem
    );
    assert_eq!(
        fs.write_file(&CleartextPath::parse("/f"), b"", false)
            .unwrap_err()
            .kind(),
        io::ErrorKind::ReadOnlyFilesystem
    );
    assert!(fs.read_dir(&CleartextPath::root()).unwrap().is_empty());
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
fn delete_semantics_match_java() {
    let (_dir, fs) = test_fs(220, false);
    let d = CleartextPath::parse("/d");
    fs.create_dir(&d).unwrap();
    fs.write_file(&d.join("f").unwrap(), b"1", false).unwrap();
    fs.create_symlink(&d.join("l").unwrap(), "f").unwrap();
    assert_eq!(
        fs.delete(&CleartextPath::root()).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        fs.delete(&d).unwrap_err().kind(),
        io::ErrorKind::DirectoryNotEmpty
    );
    // a failed delete leaves the surviving directory with its dir id backup
    let dir_id_backup = fs
        .mapper()
        .ciphertext_dir(&d)
        .unwrap()
        .path
        .join(DIR_ID_BACKUP_FILE_NAME);
    assert!(dir_id_backup.exists());
    fs.delete(&d.join("l").unwrap()).unwrap();
    fs.delete(&d.join("f").unwrap()).unwrap();
    assert_eq!(
        fs.delete(&d.join("f").unwrap()).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    // stray non-ciphertext files inside the content dir do not block the delete
    std::fs::write(
        fs.mapper()
            .ciphertext_dir(&d)
            .unwrap()
            .path
            .join(".DS_Store"),
        b"x",
    )
    .unwrap();
    let content_dir = fs.mapper().ciphertext_dir(&d).unwrap().path;
    // dirid.c9r + .DS_Store are the only leftovers now, so the directory is deletable
    assert!(dir_id_backup.exists());
    fs.delete(&d).unwrap();
    assert!(!content_dir.exists());
    assert_eq!(
        fs.mapper().ciphertext_file_type(&d).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    fs.create_dir_all(&CleartextPath::parse("/x/y/z")).unwrap();
    fs.write_file(&CleartextPath::parse("/x/y/z/f"), b"deep", false)
        .unwrap();
    fs.delete_recursive(&CleartextPath::parse("/x")).unwrap();
    assert!(fs.read_dir(&CleartextPath::root()).unwrap().is_empty());
}

#[test]
fn rename_files_symlinks_and_directories() {
    let (_dir, fs) = test_fs(220, false);
    fs.create_dir_all(&CleartextPath::parse("/a/sub")).unwrap();
    fs.write_file(&CleartextPath::parse("/a/sub/f"), b"content", false)
        .unwrap();
    fs.create_symlink(&CleartextPath::parse("/a/l"), "sub/f")
        .unwrap();
    fs.rename(
        &CleartextPath::parse("/a/sub/f"),
        &CleartextPath::parse("/a/g"),
        false,
    )
    .unwrap();
    assert_eq!(
        fs.read_file(&CleartextPath::parse("/a/g")).unwrap(),
        b"content"
    );
    fs.write_file(&CleartextPath::parse("/a/h"), b"other", false)
        .unwrap();
    assert_eq!(
        fs.rename(
            &CleartextPath::parse("/a/g"),
            &CleartextPath::parse("/a/h"),
            false
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::AlreadyExists
    );
    fs.rename(
        &CleartextPath::parse("/a/g"),
        &CleartextPath::parse("/a/h"),
        true,
    )
    .unwrap();
    assert_eq!(
        fs.read_file(&CleartextPath::parse("/a/h")).unwrap(),
        b"content"
    );
    // long name target: contents.c9r inside .c9s; back to a short name removes name.c9s
    let long = CleartextPath::root().join(&"L".repeat(200)).unwrap();
    fs.rename(&CleartextPath::parse("/a/h"), &long, false)
        .unwrap();
    assert!(fs.ciphertext_path(&long).unwrap().ends_with("contents.c9r"));
    fs.rename(&long, &CleartextPath::parse("/a/h"), false)
        .unwrap();
    assert!(fs
        .ciphertext_path(&CleartextPath::parse("/a/h"))
        .unwrap()
        .extension()
        .is_some_and(|e| e == "c9r"));
    fs.rename(
        &CleartextPath::parse("/a/l"),
        &CleartextPath::parse("/a/m"),
        false,
    )
    .unwrap();
    assert_eq!(
        fs.read_link(&CleartextPath::parse("/a/m")).unwrap(),
        "sub/f"
    );
    // directory rename keeps the content dir (same dir id), moves the cached mapping
    let content = fs
        .mapper()
        .ciphertext_dir(&CleartextPath::parse("/a"))
        .unwrap();
    fs.rename(
        &CleartextPath::parse("/a"),
        &CleartextPath::parse("/b"),
        false,
    )
    .unwrap();
    assert_eq!(
        fs.mapper()
            .ciphertext_dir(&CleartextPath::parse("/b"))
            .unwrap(),
        content
    );
    assert_eq!(
        fs.read_file(&CleartextPath::parse("/b/h")).unwrap(),
        b"content"
    );
    assert_eq!(
        fs.mapper()
            .ciphertext_file_type(&CleartextPath::parse("/a"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    fs.create_dir(&CleartextPath::parse("/empty")).unwrap();
    assert_eq!(
        fs.rename(
            &CleartextPath::parse("/b"),
            &CleartextPath::parse("/empty"),
            false
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::AlreadyExists
    );
    fs.rename(
        &CleartextPath::parse("/b"),
        &CleartextPath::parse("/empty"),
        true,
    )
    .unwrap();
    assert_eq!(
        fs.read_file(&CleartextPath::parse("/empty/h")).unwrap(),
        b"content"
    );
    fs.create_dir(&CleartextPath::parse("/full")).unwrap();
    fs.write_file(&CleartextPath::parse("/full/x"), b"", false)
        .unwrap();
    assert_eq!(
        fs.rename(
            &CleartextPath::parse("/empty"),
            &CleartextPath::parse("/full"),
            true
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::DirectoryNotEmpty
    );
    assert!(fs
        .rename(&CleartextPath::root(), &CleartextPath::parse("/r"), false)
        .is_err());
    fs.rename(
        &CleartextPath::parse("/empty"),
        &CleartextPath::parse("/empty"),
        false,
    )
    .unwrap();
    // an open file survives a rename
    let h = fs
        .open_file(&CleartextPath::parse("/empty/h"), OpenOptions::read_write())
        .unwrap();
    fs.rename(
        &CleartextPath::parse("/empty/h"),
        &CleartextPath::parse("/moved"),
        false,
    )
    .unwrap();
    h.write_all_at(b"X", 0).unwrap();
    h.close().unwrap();
    assert_eq!(
        fs.read_file(&CleartextPath::parse("/moved")).unwrap(),
        b"Xontent"
    );
}

#[test]
fn flush_all_writes_out_open_files_without_consuming_the_fs() {
    let (_dir, fs) = test_fs(220, false);
    let path = CleartextPath::parse("/buffered");
    let handle = fs.open_file(&path, OpenOptions::write_new()).unwrap();
    handle.write_all_at(b"payload", 0).unwrap();
    let ciphertext = fs.ciphertext_path(&path).unwrap();
    // Only the header is on disk so far; the chunk sits in the write buffer.
    let buffered = std::fs::metadata(&ciphertext).unwrap().len();

    fs.flush_all().unwrap();
    let flushed = std::fs::metadata(&ciphertext).unwrap().len();
    assert!(
        flushed > buffered,
        "flush_all wrote the dirty chunk out ({buffered} -> {flushed} bytes)"
    );
    // Unlike `close`, this leaves the file system usable.
    assert_eq!(fs.read_file(&path).unwrap(), b"payload");
    fs.close().unwrap();
}

#[test]
fn closing_takes_files_from_their_handles_also_after_a_flush() {
    let (dir, fs) = test_fs(220, false);
    let path = CleartextPath::parse("/kept");
    let handle = fs.open_file(&path, OpenOptions::write_new()).unwrap();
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
    let handle = fs.open_file(&path, OpenOptions::write_new()).unwrap();
    handle.write_all_at(b"payload", 0).unwrap();
    let ciphertext = fs.ciphertext_path(&path).unwrap();
    // only the header is on disk so far; the chunk sits in the write buffer
    let buffered = std::fs::metadata(&ciphertext).unwrap().len();

    drop(fs); // no close(): the Drop is the only thing that can still write the chunk out

    assert!(
        std::fs::metadata(&ciphertext).unwrap().len() > buffered,
        "the Drop wrote the dirty chunk out"
    );

    // reopen the vault: what is on disk must be the complete file
    let fs2 = reopen(dir.path());
    assert_eq!(fs2.read_file(&path).unwrap(), b"payload");
    drop(handle);
}

#[test]
fn close_and_the_following_drop_do_not_flush_twice() {
    // `close(self)` consumes the fs, so its own trailing Drop cannot be observed from here.
    // A `flush_all` followed by a `drop` writes in the same two steps.
    let (dir, fs) = test_fs(220, false);
    let path = CleartextPath::parse("/buffered");
    let handle = fs.open_file(&path, OpenOptions::write_new()).unwrap();
    handle.write_all_at(b"payload", 0).unwrap();

    // an owned clone of the stats outlives `fs` itself, so the second flush stays observable
    // after the `drop(fs)` below.
    let stats = fs.stats.clone();

    fs.flush_all().unwrap();
    let after_first_flush = stats.snapshot();
    assert!(
        after_first_flush.bytes_encrypted > 0,
        "the first flush must have encrypted and written the dirty chunk"
    );

    // a real second flush would encrypt the same chunk again and move the counters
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

/// A second `CryptoFs` on the same vault directory, for reading back what a dropped one wrote.
fn reopen(vault: &Path) -> CryptoFs {
    let opened = open_vault_with_key(&Storage::local(), vault, testutil::masterkey()).unwrap();
    CryptoFs::with_rng(
        opened,
        CryptoFsOptions::default(),
        Box::new(DetRng::default()),
        Arc::new(|| Box::new(DetRng::default())),
    )
}

#[test]
fn copy_and_set_times() {
    let (_dir, fs) = test_fs(220, false);
    fs.write_file(&CleartextPath::parse("/f"), b"data", false)
        .unwrap();
    fs.copy(
        &CleartextPath::parse("/f"),
        &CleartextPath::parse("/g"),
        false,
    )
    .unwrap();
    assert_eq!(fs.read_file(&CleartextPath::parse("/g")).unwrap(), b"data");
    assert_eq!(
        fs.copy(
            &CleartextPath::parse("/f"),
            &CleartextPath::parse("/g"),
            false
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::AlreadyExists
    );
    fs.write_file(&CleartextPath::parse("/f"), b"new", true)
        .unwrap();
    fs.copy(
        &CleartextPath::parse("/f"),
        &CleartextPath::parse("/g"),
        true,
    )
    .unwrap();
    assert_eq!(fs.read_file(&CleartextPath::parse("/g")).unwrap(), b"new");
    fs.create_symlink(&CleartextPath::parse("/l"), "f").unwrap();
    fs.copy(
        &CleartextPath::parse("/l"),
        &CleartextPath::parse("/l2"),
        false,
    )
    .unwrap();
    assert_eq!(fs.read_link(&CleartextPath::parse("/l2")).unwrap(), "f");
    fs.create_dir(&CleartextPath::parse("/d")).unwrap();
    fs.copy(
        &CleartextPath::parse("/d"),
        &CleartextPath::parse("/d2"),
        false,
    )
    .unwrap();
    assert!(fs.metadata(&CleartextPath::parse("/d2")).unwrap().is_dir());
    let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    fs.set_times(&CleartextPath::parse("/g"), Some(t), None)
        .unwrap();
    assert_eq!(
        fs.metadata(&CleartextPath::parse("/g")).unwrap().modified,
        Some(t)
    );
    fs.set_times(&CleartextPath::parse("/d"), Some(t), Some(t))
        .unwrap();
    assert_eq!(
        fs.metadata(&CleartextPath::parse("/d")).unwrap().modified,
        Some(t)
    );
}

#[test]
fn replacing_a_directory_node_removes_its_content_dir() {
    let (_dir, fs) = test_fs(220, false);
    let d = CleartextPath::parse("/d");
    let l = CleartextPath::parse("/l");
    fs.create_dir(&d).unwrap();
    fs.create_symlink(&l, "target").unwrap();
    let content_dir = fs.mapper().ciphertext_dir(&d).unwrap().path;
    assert!(content_dir.exists());
    fs.rename(&l, &d, true).unwrap();
    assert!(!content_dir.exists()); // no orphaned content dir
    assert_eq!(
        fs.mapper().ciphertext_file_type(&d).unwrap(),
        CiphertextFileType::Symlink
    );
    assert_eq!(fs.read_link(&d).unwrap(), "target");
    // the cached mapping of the replaced directory is gone (a fresh lookup no longer
    // resolves to the removed content dir)
    assert_ne!(fs.mapper().ciphertext_dir(&d).unwrap().path, content_dir);

    // copying a symlink over an empty directory cleans up the same way
    let e = CleartextPath::parse("/e");
    fs.create_dir(&e).unwrap();
    let e_content_dir = fs.mapper().ciphertext_dir(&e).unwrap().path;
    fs.copy(&d, &e, true).unwrap();
    assert!(!e_content_dir.exists());
    assert_eq!(fs.read_link(&e).unwrap(), "target");

    // a non-empty directory is never replaced by a symlink, and nothing is deleted
    let full = CleartextPath::parse("/full");
    let x = CleartextPath::parse("/full/x");
    let l2 = CleartextPath::parse("/l2");
    fs.create_dir(&full).unwrap();
    fs.write_file(&x, b"keep", false).unwrap();
    fs.create_symlink(&l2, "target").unwrap();
    assert_eq!(
        fs.rename(&l2, &full, true).unwrap_err().kind(),
        io::ErrorKind::DirectoryNotEmpty
    );
    assert_eq!(
        fs.copy(&l2, &full, true).unwrap_err().kind(),
        io::ErrorKind::DirectoryNotEmpty
    );
    assert_eq!(fs.read_file(&x).unwrap(), b"keep");
    assert_eq!(fs.read_link(&l2).unwrap(), "target");
    assert_eq!(
        fs.mapper().ciphertext_file_type(&full).unwrap(),
        CiphertextFileType::Directory
    );
}

#[test]
fn renaming_a_directory_onto_an_open_file_is_rejected() {
    let (_dir, fs) = test_fs(220, false);
    let d = CleartextPath::parse("/d");
    let f = CleartextPath::parse("/f");
    fs.create_dir(&d).unwrap();
    fs.write_file(&f, b"data", false).unwrap();
    let h = fs.open_file(&f, OpenOptions::read_write()).unwrap();
    assert_eq!(
        fs.rename(&d, &f, true).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs.read_file(&f).unwrap(), b"data");
    h.close().unwrap();
    fs.rename(&d, &f, true).unwrap();
    assert!(fs.metadata(&f).unwrap().is_dir());
}

/// A directory or symlink that moves from a shortened to a short name must leave the `.c9s`
/// layout behind completely: the new node is a plain `.c9r` directory with `dir.c9r` or
/// `symlink.c9r` and no `name.c9s`.
#[test]
fn moving_a_directory_to_a_short_name_drops_name_c9s() {
    let (_dir, fs) = test_fs(220, false);
    let long = CleartextPath::root().join(&"D".repeat(200)).unwrap();
    let short = CleartextPath::parse("/d");
    fs.create_dir(&long).unwrap();
    fs.write_file(&long.join("f").unwrap(), b"inside", false)
        .unwrap();
    let long_node = fs.mapper().ciphertext_file_path(&long).unwrap();
    assert!(long_node.is_shortened());
    assert!(long_node.inflated_name_path().is_file());

    fs.rename(&long, &short, false).unwrap();

    let node = fs.mapper().ciphertext_file_path(&short).unwrap();
    assert!(!node.is_shortened(), "{}", node.raw_path().display());
    assert!(
        node.raw_path().extension().is_some_and(|e| e == "c9r"),
        "{}",
        node.raw_path().display()
    );
    assert!(node.dir_file_path().is_file());
    assert!(!node.raw_path().join(INFLATED_FILE_NAME).exists());
    assert!(!long_node.raw_path().exists(), "old .c9s node removed");
    assert_eq!(fs.read_file(&short.join("f").unwrap()).unwrap(), b"inside");
}

#[test]
fn moving_a_symlink_to_a_short_name_drops_name_c9s() {
    let (_dir, fs) = test_fs(220, false);
    let long = CleartextPath::root().join(&"S".repeat(200)).unwrap();
    let short = CleartextPath::parse("/l");
    fs.write_file(&CleartextPath::parse("/target"), b"t", false)
        .unwrap();
    fs.create_symlink(&long, "target").unwrap();
    let long_node = fs.mapper().ciphertext_file_path(&long).unwrap();
    assert!(long_node.is_shortened());
    assert!(long_node.inflated_name_path().is_file());

    fs.rename(&long, &short, false).unwrap();

    let node = fs.mapper().ciphertext_file_path(&short).unwrap();
    assert!(!node.is_shortened(), "{}", node.raw_path().display());
    assert!(node.symlink_file_path().is_file());
    assert!(!node.raw_path().join(INFLATED_FILE_NAME).exists());
    assert!(!long_node.raw_path().exists(), "old .c9s node removed");
    assert_eq!(fs.read_link(&short).unwrap(), "target");
}

#[test]
fn opening_a_symlink_to_a_directory_is_a_directory() {
    let (_dir, fs) = test_fs(220, false);
    let d = CleartextPath::parse("/d");
    fs.create_dir(&d).unwrap();
    fs.create_symlink(&CleartextPath::parse("/link"), "d")
        .unwrap();
    // a link chain that ends on a directory counts too
    fs.create_symlink(&CleartextPath::parse("/link2"), "link")
        .unwrap();
    for path in ["/link", "/link2"] {
        let p = CleartextPath::parse(path);
        assert_eq!(
            fs.open_file(&p, OpenOptions::read_only())
                .unwrap_err()
                .kind(),
            io::ErrorKind::IsADirectory,
            "{path}"
        );
        assert_eq!(
            fs.open_file(&p, OpenOptions::read_write())
                .unwrap_err()
                .kind(),
            io::ErrorKind::IsADirectory,
            "{path}"
        );
        assert_eq!(
            fs.read_file(&p).unwrap_err().kind(),
            io::ErrorKind::IsADirectory,
            "{path}"
        );
    }
}

fn path(p: &str) -> CleartextPath {
    CleartextPath::parse(p)
}

/// Puts another ciphertext file under the name of `p`, like a sync client does.
fn replace_on_disk(fs: &CryptoFs, p: &CleartextPath, cleartext: &[u8]) {
    let target = fs.ciphertext_path(p).unwrap();
    let incoming = target.with_file_name("incoming.tmp");
    let bytes = crate::encrypt_all(fs.cryptor_ref(), &mut OsRng, cleartext).unwrap();
    std::fs::write(&incoming, bytes).unwrap();
    std::fs::rename(&incoming, &target).unwrap();
}

/// The whole file system on a storage whose paths do not exist on the real disk: anything that
/// went around the storage would fail.
#[test]
fn everything_goes_through_the_storage() {
    use crate::storage::testing::{virtual_root, TestStorage};
    let (dir, _, _) = testutil::new_vault(220);
    let storage = Storage::new(TestStorage::new(dir.path()));
    let opened = open_vault_with_key(&storage, &virtual_root(), testutil::masterkey()).unwrap();
    let fs = CryptoFs::open(opened, CryptoFsOptions::default());
    let long = "n".repeat(200);
    fs.create_dir_all(&path("/a/b")).unwrap();
    fs.write_file(&path("/a/b/f"), b"content", false).unwrap();
    fs.write_file(&path("/a/b/f"), b"changed", true).unwrap();
    fs.create_symlink(&path("/l"), "a/b/f").unwrap();
    fs.rename(&path("/a/b/f"), &path(&format!("/a/{long}")), false)
        .unwrap();
    fs.copy(&path(&format!("/a/{long}")), &path("/a/b/f"), false)
        .unwrap();
    fs.copy(&path("/l"), &path("/l2"), false).unwrap();
    fs.rename(&path("/l2"), &path("/l3"), false).unwrap();
    fs.rename(&path("/a"), &path("/c"), false).unwrap();
    fs.set_times(&path("/c"), Some(SystemTime::now()), None)
        .unwrap();
    assert_eq!(fs.read_file(&path("/c/b/f")).unwrap(), b"changed");
    assert_eq!(fs.metadata(&path("/c/b/f")).unwrap().size, 7);
    assert_eq!(fs.read_dir(&CleartextPath::root()).unwrap().len(), 3);
    fs.delete_recursive(&path("/c")).unwrap();
    fs.delete(&path("/l")).unwrap();
    fs.delete(&path("/l3")).unwrap();
    assert!(fs.read_dir(&CleartextPath::root()).unwrap().is_empty());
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
    // Google Drive for Desktop keeps the name until the last handle is closed.
    let error = std::fs::File::open(&ciphertext).unwrap_err();
    if error.kind() != io::ErrorKind::NotFound {
        old.close().unwrap_err();
    }
    assert_eq!(fs.metadata(&p).unwrap_err().kind(), io::ErrorKind::NotFound);
    fs.write_file(&p, b"new", false).unwrap();
    assert_eq!(fs.read_file(&p).unwrap(), b"new");
}

#[test]
fn renaming_over_an_open_file_detaches_it() {
    let (_dir, fs) = test_fs(220, false);
    fs.write_file(&path("/a"), b"source", false).unwrap();
    fs.write_file(&path("/b"), b"target", false).unwrap();
    let source = fs
        .open_file(&path("/a"), OpenOptions::read_write())
        .unwrap();
    source.write_all_at(b"S", 0).unwrap();
    let target = fs
        .open_file(&path("/b"), OpenOptions::read_write())
        .unwrap();
    target.write_all_at(b"T", 0).unwrap();
    assert_eq!(
        fs.rename(&path("/a"), &path("/b"), false)
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    fs.rename(&path("/a"), &path("/b"), true).unwrap();
    // what is written to the overwritten file goes with it, the moved one keeps its handle
    target.write_all_at(b"lost", 0).unwrap();
    target.close().unwrap();
    source.write_all_at(b"E", 5).unwrap();
    source.close().unwrap();
    assert_eq!(fs.read_file(&path("/b")).unwrap(), b"SourcE");
    assert_eq!(fs.read_dir(&CleartextPath::root()).unwrap().len(), 1);
}

#[test]
fn a_failed_rename_changes_nothing() {
    use crate::storage::testing::{virtual_root, TestStorage};
    let (dir, _, _) = testutil::new_vault(220);
    let backend = TestStorage::new(dir.path());
    let faults = backend.faults.clone();
    let opened = open_vault_with_key(
        &Storage::new(backend),
        &virtual_root(),
        testutil::masterkey(),
    )
    .unwrap();
    let fs = CryptoFs::open(opened, CryptoFsOptions::default());
    let long = path(&format!("/{}", "n".repeat(200)));
    fs.write_file(&path("/a"), b"source", false).unwrap();
    fs.write_file(&path("/b"), b"target", false).unwrap();
    let h = fs
        .open_file(&path("/a"), OpenOptions::read_write())
        .unwrap();
    faults
        .fail_renames
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(fs.rename(&path("/a"), &path("/b"), true).is_err());
    assert!(fs.rename(&path("/a"), &long, false).is_err());
    faults
        .fail_renames
        .store(false, std::sync::atomic::Ordering::SeqCst);
    h.write_all_at(b"S", 0).unwrap();
    h.close().unwrap();
    assert_eq!(fs.read_file(&path("/a")).unwrap(), b"Source");
    assert_eq!(fs.read_file(&path("/b")).unwrap(), b"target");
    assert_eq!(fs.read_dir(&CleartextPath::root()).unwrap().len(), 2);
}

#[test]
fn copying_takes_unsaved_changes_and_detaches_an_open_target() {
    let (_dir, fs) = test_fs(220, false);
    fs.write_file(&path("/a"), b"source", false).unwrap();
    fs.write_file(&path("/b"), b"target", false).unwrap();
    let source = fs
        .open_file(&path("/a"), OpenOptions::read_write())
        .unwrap();
    source.write_all_at(b"S", 0).unwrap();
    let target = fs.open_file(&path("/b"), OpenOptions::read_only()).unwrap();
    fs.copy(&path("/a"), &path("/b"), true).unwrap();
    assert_eq!(fs.read_file(&path("/b")).unwrap(), b"Source");
    let mut buf = [0u8; 6];
    target.read_exact_at(&mut buf, 0).unwrap();
    assert_eq!(&buf, b"target");
    // the two are independent files
    source.write_all_at(b"xxx", 0).unwrap();
    source.close().unwrap();
    assert_eq!(fs.read_file(&path("/b")).unwrap(), b"Source");
}

#[test]
fn a_file_replaces_a_symlink_but_never_a_directory() {
    for name in ["d".to_string(), "d".repeat(200)] {
        let (_dir, fs) = test_fs(220, false);
        let d = CleartextPath::root().join(&name).unwrap();
        fs.write_file(&path("/f"), b"file", false).unwrap();
        fs.create_dir(&d).unwrap();
        for result in [
            fs.rename(&path("/f"), &d, true),
            fs.copy(&path("/f"), &d, true),
        ] {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::IsADirectory);
        }
        assert!(fs.read_dir(&d).unwrap().is_empty());
        fs.delete(&d).unwrap();
        fs.create_symlink(&d, "f").unwrap();
        fs.rename(&path("/f"), &d, true).unwrap();
        assert!(fs.symlink_metadata(&d).unwrap().is_file());
        assert_eq!(fs.read_file(&d).unwrap(), b"file");
    }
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

/// Nodes the listing cannot show are still somebody's files.
#[test]
fn a_directory_with_hidden_nodes_is_not_deleted() {
    let (_dir, fs) = test_fs(220, false);
    let d = CleartextPath::parse("/d");
    fs.create_dir(&d).unwrap();
    let long = d.join(&"x".repeat(200)).unwrap();
    fs.write_file(&long, b"precious", false).unwrap();
    let content_dir = fs.mapper().ciphertext_dir(&d).unwrap().path;
    let node = fs.mapper().ciphertext_file_path(&long).unwrap();
    // the name has not arrived yet
    std::fs::write(node.inflated_name_path(), b"").unwrap();
    std::fs::write(content_dir.join("desktop.ini"), b"x").unwrap();
    assert!(fs.read_dir(&d).unwrap().is_empty());
    for result in [fs.delete(&d), fs.delete_recursive(&d)] {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::DirectoryNotEmpty);
    }
    assert!(node.file_path().exists());
    assert!(content_dir.join("desktop.ini").exists(), "nothing is swept");
    assert!(content_dir.join(DIR_ID_BACKUP_FILE_NAME).exists());

    // next to a visible file the hidden one survives a refused delete as well
    fs.write_file(&d.join("visible").unwrap(), b"1", false)
        .unwrap();
    fs.delete(&d).unwrap_err();
    assert!(node.file_path().exists());

    // once the name is there, everything is back
    node.persist_long_file_name(&Storage::local()).unwrap();
    assert_eq!(fs.read_file(&long).unwrap(), b"precious");
    fs.delete_recursive(&d).unwrap();
    assert!(!content_dir.exists());
}

#[test]
fn a_symlink_does_not_replace_a_node_of_unknown_type() {
    let (_dir, fs) = test_fs(220, false);
    let (link, dst) = (CleartextPath::parse("/link"), CleartextPath::parse("/dst"));
    fs.create_symlink(&link, "target").unwrap();
    let d = fs.mapper().ciphertext_file_path(&dst).unwrap();
    std::fs::create_dir(d.raw_path()).unwrap();
    assert_eq!(
        fs.clear_existing_node(&dst, &d, false).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(d.raw_path().exists());
}

/// The limit is in bytes, as it is when the link is read again.
#[test]
fn a_symlink_that_could_not_be_read_again_is_not_created() {
    use crate::constants::MAX_SYMLINK_LENGTH;
    let (_dir, fs) = test_fs(220, false);
    let link = CleartextPath::parse("/link");
    let too_long = "\u{e9}".repeat(MAX_SYMLINK_LENGTH / 2 + 1);
    assert_eq!(
        fs.create_symlink(&link, &too_long).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    let longest = "\u{e9}".repeat(MAX_SYMLINK_LENGTH / 2);
    fs.create_symlink(&link, &longest).unwrap();
    assert_eq!(fs.read_link(&link).unwrap(), longest);
}

/// A file system on a storage that can be told to misbehave.
fn faulty_fs(
    options: CryptoFsOptions,
) -> (
    tempfile::TempDir,
    CryptoFs,
    Arc<crate::storage::testing::Faults>,
) {
    use crate::storage::testing::{virtual_root, TestStorage};
    let (dir, _, _) = testutil::new_vault(220);
    let backend = TestStorage::new(dir.path());
    let faults = backend.faults.clone();
    let opened = open_vault_with_key(
        &Storage::new(backend),
        &virtual_root(),
        testutil::masterkey(),
    )
    .unwrap();
    (dir, CryptoFs::open(opened, options), faults)
}

/// The directory stays because of the new entry, so it must stay complete.
#[test]
fn a_directory_that_gets_an_entry_while_it_is_deleted_keeps_its_id() {
    let (_dir, fs, faults) = faulty_fs(CryptoFsOptions::default());
    fs.create_dir(&path("/d")).unwrap();
    let dir = fs.mapper().ciphertext_dir(&path("/d")).unwrap();
    *faults.arrives_with_removed_dir_id.lock().unwrap() =
        Some(fs.mapper().ciphertext_file_name(&dir.dir_id, "new.txt"));
    assert_eq!(
        fs.delete(&path("/d")).unwrap_err().kind(),
        io::ErrorKind::DirectoryNotEmpty
    );
    assert_eq!(
        crate::fs::dir_id::read_dir_id_backup(&fs.storage, &fs.cryptor, &dir.path).unwrap(),
        dir.dir_id
    );
    assert_eq!(fs.read_dir(&path("/d")).unwrap().len(), 1);
}

#[test]
fn a_directory_kept_for_its_hidden_entries_is_reported() {
    let events = crate::fs::EventCollector::new();
    let (_dir, fs, _) = faulty_fs(CryptoFsOptions {
        events: events.sink(),
        ..Default::default()
    });
    fs.create_dir(&path("/d")).unwrap();
    let dir = fs.mapper().ciphertext_dir(&path("/d")).unwrap();
    let foreign = format!("{}.c9r", "A".repeat(24));
    fs.storage.write(dir.path.join(foreign), b"?").unwrap();
    fs.delete(&path("/d")).unwrap_err();
    assert_eq!(
        events.take(),
        vec![crate::fs::FilesystemEvent::HiddenEntriesKept {
            cleartext_path: "/d".into(),
            entries: 1
        }]
    );
}

/// Cryptomator for Android stores names as they come. A path never leads to such an entry, its node
/// does.
#[test]
fn entries_with_a_decomposed_name_are_reached_through_their_node() {
    let (_dir, fs) = test_fs(220, false);
    let root = fs.root_directory();
    fs.create_dir(&path("/caf\u{e9}")).unwrap();
    fs.write_file(&path("/caf\u{e9}/r\u{e9}sum\u{e9}"), b"text", false)
        .unwrap();
    let rename = |dir: &CiphertextDirectory, composed: &str, decomposed: &str| {
        let name = |n| {
            dir.path
                .join(fs.mapper().ciphertext_file_name(&dir.dir_id, n))
        };
        std::fs::rename(name(composed), name(decomposed)).unwrap();
    };
    let inner = fs.mapper().ciphertext_dir(&path("/caf\u{e9}")).unwrap();
    rename(&inner, "r\u{e9}sum\u{e9}", "re\u{301}sume\u{301}");
    rename(&root, "caf\u{e9}", "cafe\u{301}");

    let entries = fs.read_directory(&root, &CleartextPath::root()).unwrap();
    assert_eq!(entries[0].cleartext_name, "cafe\u{301}");
    let dir = fs.directory_of(&entries[0]).unwrap();
    let entries = fs.read_directory(&dir, &path("/caf\u{e9}")).unwrap();
    assert_eq!(entries[0].cleartext_name, "re\u{301}sume\u{301}");
    let file = fs.open_entry(&entries[0]).unwrap();
    let mut buf = [0; 4];
    file.read_exact_at(&mut buf, 0).unwrap();
    assert_eq!(&buf, b"text");
    assert_eq!(
        fs.directory_of(&entries[0]).unwrap_err().kind(),
        io::ErrorKind::NotADirectory
    );
}

/// A drive that is gone must not make directories disappear from a listing.
#[test]
fn a_storage_that_fails_is_an_error_and_not_an_empty_directory() {
    let (_dir, fs, faults) = faulty_fs(CryptoFsOptions::default());
    fs.write_file(&path("/f"), b"content", false).unwrap();
    faults.gone.store(true, std::sync::atomic::Ordering::SeqCst);
    fs.read_dir(&CleartextPath::root()).unwrap_err();
    faults
        .gone
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(fs.read_dir(&CleartextPath::root()).unwrap().len(), 1);
}
