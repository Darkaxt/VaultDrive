use super::*;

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
fn opening_a_symlink_to_a_directory_is_a_directory() {
    let (_dir, fs) = test_fs(220, false);
    let d = CleartextPath::parse("/d");
    fs.create_dir(&d).unwrap();
    fs.create_symlink(&CleartextPath::parse("/link"), "d")
        .unwrap();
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
    std::fs::write(node.inflated_name_path(), b"").unwrap();
    std::fs::write(content_dir.join("desktop.ini"), b"x").unwrap();
    assert!(fs.read_dir(&d).unwrap().is_empty());
    for result in [fs.delete(&d), fs.delete_recursive(&d)] {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::DirectoryNotEmpty);
    }
    assert!(node.file_path().exists());
    assert!(content_dir.join("desktop.ini").exists(), "nothing is swept");
    assert!(content_dir.join(DIR_ID_BACKUP_FILE_NAME).exists());

    fs.write_file(&d.join("visible").unwrap(), b"1", false)
        .unwrap();
    fs.delete(&d).unwrap_err();
    assert!(node.file_path().exists());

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
    for replace in [false, true] {
        fs.rename(&link, &dst, replace).unwrap_err();
        assert!(d.raw_path().exists());
        assert_eq!(fs.read_link(&link).unwrap(), "target");
    }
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
