use super::*;
use crate::constants::INFLATED_FILE_NAME;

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
    assert!(!content_dir.exists());
    assert_eq!(
        fs.mapper().ciphertext_file_type(&d).unwrap(),
        CiphertextFileType::Symlink
    );
    assert_eq!(fs.read_link(&d).unwrap(), "target");
    assert_ne!(fs.mapper().ciphertext_dir(&d).unwrap().path, content_dir);

    let e = CleartextPath::parse("/e");
    fs.create_dir(&e).unwrap();
    let e_content_dir = fs.mapper().ciphertext_dir(&e).unwrap().path;
    fs.copy(&d, &e, true).unwrap();
    assert!(!e_content_dir.exists());
    assert_eq!(fs.read_link(&e).unwrap(), "target");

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
