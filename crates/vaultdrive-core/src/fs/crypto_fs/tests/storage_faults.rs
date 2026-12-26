use super::*;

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
