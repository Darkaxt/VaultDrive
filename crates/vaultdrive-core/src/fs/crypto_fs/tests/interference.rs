//! Other files that appear under our names at a bad moment, and changes that fail half way.
use super::*;
use crate::fs::write_list::testing::MemoryWriteList;
use std::sync::atomic::Ordering;

fn draft(fs: &CryptoFs, p: &str, text: &[u8]) -> FileHandle {
    let handle = fs.open_file(&path(p), OpenOptions::write_new()).unwrap();
    handle.write_all_at(text, 0).unwrap();
    handle
}

fn write(fs: &CryptoFs, p: &str, text: &[u8]) {
    fs.write_file(&path(p), text, false).unwrap();
}

fn text(fs: &CryptoFs, p: &str) -> Vec<u8> {
    fs.read_file(&path(p)).unwrap()
}

fn names(fs: &CryptoFs, dir: &str) -> Vec<String> {
    let entries = fs.read_dir(&path(dir)).unwrap();
    entries.into_iter().map(|e| e.cleartext_name).collect()
}

/// Where a path of the made-up storage really is.
fn real(dir: &tempfile::TempDir, p: &Path) -> std::path::PathBuf {
    let root = crate::storage::testing::virtual_root();
    dir.path().join(p.strip_prefix(root).unwrap())
}

#[test]
fn a_file_that_took_the_temporary_name_is_never_published() {
    let list = Arc::new(MemoryWriteList::new());
    let (dir, fs, faults) = faulty_fs(CryptoFsOptions {
        write_list: list.clone(),
        ..Default::default()
    });
    let h = draft(&fs, "/a.txt", b"ours");
    let staged = fs.ciphertext_path(&path("/a.txt")).unwrap();
    let target = fs.mapper().ciphertext_file_path(&path("/a.txt")).unwrap();
    // After the last look at the open file.
    *faults.replaces_synced_draft.lock().unwrap() = Some(b"theirs".to_vec());
    h.cleanup().unwrap_err();
    assert!(!real(&dir, &target.file_path()).exists());
    assert_eq!(std::fs::read(real(&dir, &staged)).unwrap(), b"theirs");
    assert!(!list.is_empty());
    let _ = h.close();
}

#[test]
fn a_file_that_took_the_temporary_name_is_neither_deleted_nor_moved_over_another() {
    let (_dir, fs) = test_fs(220, false);
    write(&fs, "/target.txt", b"old");
    for change in ["delete", "replace"] {
        let h = draft(&fs, "/a.txt", b"ours");
        let staged = fs.ciphertext_path(&path("/a.txt")).unwrap();
        replace_on_disk(&fs, &path("/a.txt"), b"theirs");
        let theirs = std::fs::read(&staged).unwrap();
        if change == "delete" {
            let _ = fs.delete(&path("/a.txt"));
        } else {
            fs.rename(&path("/a.txt"), &path("/target.txt"), true)
                .unwrap_err();
        }
        assert_eq!(std::fs::read(&staged).unwrap(), theirs, "{change}");
        assert_eq!(text(&fs, "/target.txt"), b"old");
        let _ = h.close();
    }
}

#[test]
fn a_conflict_name_is_not_taken_from_another_draft() {
    let (_dir, fs) = test_fs(220, false);
    let a = draft(&fs, "/report.txt", b"first");
    let b = draft(&fs, "/report (1).txt", b"second");
    let target = fs
        .mapper()
        .ciphertext_file_path(&path("/report.txt"))
        .unwrap();
    let foreign = crate::encrypt_all(fs.cryptor_ref(), &mut OsRng, b"phone").unwrap();
    std::fs::write(target.file_path(), foreign).unwrap();
    a.close().unwrap();
    b.close().unwrap();
    assert_eq!(text(&fs, "/report.txt"), b"phone");
    assert_eq!(text(&fs, "/report (1).txt"), b"second");
    assert_eq!(text(&fs, "/report (2).txt"), b"first");
}

#[test]
fn a_file_moved_over_a_draft_stays_what_it_is() {
    for published in [true, false] {
        let (_dir, fs) = test_fs(220, false);
        let new = draft(&fs, "/new.txt", b"new");
        if published {
            new.cleanup().unwrap();
        }
        let old = draft(&fs, "/doc.txt", b"old draft");
        fs.rename(&path("/new.txt"), &path("/doc.txt"), true)
            .unwrap();
        assert_eq!(text(&fs, "/doc.txt"), b"new");
        let _ = old.write_all_at(b"late", 0); // to a file without a name
        let _ = old.close();
        new.close().unwrap();
        assert_eq!(text(&fs, "/doc.txt"), b"new");
        assert_eq!(names(&fs, "/"), ["doc.txt"]);
        assert!(fs.scan_leftovers().unwrap().is_empty());
    }
}

#[test]
fn a_draft_survives_a_failed_move_over_it() {
    for published in [true, false] {
        let (_dir, fs, faults) = faulty_fs(CryptoFsOptions::default());
        fs.create_dir(&path("/sub")).unwrap();
        let new = draft(&fs, "/sub/new.txt", b"new");
        if published {
            new.cleanup().unwrap();
        }
        let old = draft(&fs, "/doc.txt", b"old draft");
        faults.fail_renames.store(true, Ordering::SeqCst);
        fs.rename(&path("/sub/new.txt"), &path("/doc.txt"), true)
            .unwrap_err();
        faults.fail_renames.store(false, Ordering::SeqCst);
        old.write_all_at(b"OLD", 0).unwrap();
        old.close().unwrap();
        new.close().unwrap();
        assert_eq!(text(&fs, "/doc.txt"), b"OLD draft");
        assert_eq!(text(&fs, "/sub/new.txt"), b"new");
    }
}

#[test]
fn a_copy_over_a_draft_ends() {
    let (_dir, fs) = test_fs(220, false);
    write(&fs, "/a.txt", b"copied");
    let old = draft(&fs, "/b.txt", b"draft");
    let fs = Arc::new(fs);
    let (done, ended) = std::sync::mpsc::channel();
    let copying = fs.clone();
    std::thread::spawn(move || {
        let result = copying.copy(&path("/a.txt"), &path("/b.txt"), true);
        let _ = done.send(result);
    });
    ended
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the copy hangs")
        .unwrap();
    let _ = old.close();
    assert_eq!(text(&fs, "/b.txt"), b"copied");
    assert!(fs.scan_leftovers().unwrap().is_empty());
}

#[test]
fn a_file_with_unsaved_changes_is_on_the_write_list_under_both_names_while_it_moves() {
    let list = Arc::new(MemoryWriteList::new());
    let (_dir, fs, _faults) = faulty_fs(CryptoFsOptions {
        write_list: list.clone(),
        ..Default::default()
    });
    write(&fs, "/a.txt", b"text");
    let h = fs
        .open_file(&path("/a.txt"), OpenOptions::read_write())
        .unwrap();
    h.write_all_at(b"TEXT", 0).unwrap();

    list.fail_adds.store(true, Ordering::SeqCst);
    fs.rename(&path("/a.txt"), &path("/b.txt"), false)
        .unwrap_err();
    assert_eq!(names(&fs, "/"), ["a.txt"]);
    list.fail_adds.store(false, Ordering::SeqCst);

    let file = |p: &str| {
        let node = fs.mapper().ciphertext_file_path(&path(p)).unwrap();
        node.file_path()
    };
    list.log.lock().unwrap().clear();
    fs.rename(&path("/a.txt"), &path("/b.txt"), false).unwrap();
    assert_eq!(
        *list.log.lock().unwrap(),
        [(true, file("/b.txt")), (false, file("/a.txt"))]
    );
    h.close().unwrap();
    assert!(list.is_empty());
    assert_eq!(text(&fs, "/b.txt"), b"TEXT");
}

#[test]
fn a_node_with_the_rest_of_an_interrupted_write_is_not_deleted() {
    let (_dir, fs) = test_fs(220, false);
    let long = format!("/{}", "x".repeat(200));
    write(&fs, &long, b"text");
    let node = fs.mapper().ciphertext_file_path(&path(&long)).unwrap();
    assert!(node.is_shortened());
    let rest = node.raw_path().join(".0123abcd.vdtmp");
    std::fs::write(&rest, b"rest").unwrap();
    let entry = fs.read_dir(&path("/")).unwrap().remove(0);
    for result in [
        fs.assert_deletable(&entry, &path(&long)),
        fs.delete(&path(&long)),
    ] {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::DirectoryNotEmpty);
    }
    assert!(rest.exists());
    assert_eq!(text(&fs, &long), b"text");
}

#[test]
fn what_arrives_in_a_node_while_it_is_deleted_stays() {
    let (dir, fs, faults) = faulty_fs(CryptoFsOptions::default());
    let long = format!("/{}", "x".repeat(200));
    write(&fs, &long, b"text");
    let node = fs.mapper().ciphertext_file_path(&path(&long)).unwrap();
    *faults.arrives_when_removed.lock().unwrap() = Some(("contents.c9r", "arrived.c9r"));
    let _ = fs.delete(&path(&long));
    let arrived = real(&dir, node.raw_path()).join("arrived.c9r");
    assert_eq!(std::fs::read(arrived).unwrap(), b"new");
}

#[test]
fn a_directory_does_not_go_into_itself() {
    let (_dir, fs) = test_fs(220, false);
    fs.create_dir_all(&path("/a/b")).unwrap();
    write(&fs, "/a/b/f.txt", b"text");
    for dst in ["/a/c", "/a/b/c"] {
        fs.rename(&path("/a"), &path(dst), false).unwrap_err();
    }
    assert_eq!(text(&fs, "/a/b/f.txt"), b"text");
}

#[test]
fn what_was_to_be_replaced_is_still_there_after_a_failure() {
    // A short name fails at the move itself, a long one already at its name file.
    for name in ["old".to_string(), "o".repeat(200)] {
        let (_dir, fs, faults) = faulty_fs(CryptoFsOptions::default());
        fs.create_symlink(&path("/new link"), "new").unwrap();
        fs.create_dir(&path("/new dir")).unwrap();
        write(&fs, "/new dir/f.txt", b"text");
        let old = path(&format!("/{name}"));

        fs.create_symlink(&old, "old").unwrap();
        faults.renames_until_failure.store(1, Ordering::SeqCst);
        fs.rename(&path("/new link"), &old, true).unwrap_err();
        assert_eq!(fs.read_link(&old).unwrap(), "old");
        assert_eq!(fs.read_link(&path("/new link")).unwrap(), "new");
        fs.rename(&path("/new link"), &old, true).unwrap();
        assert_eq!(fs.read_link(&old).unwrap(), "new");
        fs.delete(&old).unwrap();

        fs.create_dir(&old).unwrap();
        faults.renames_until_failure.store(1, Ordering::SeqCst);
        fs.rename(&path("/new dir"), &old, true).unwrap_err();
        assert!(fs.read_dir(&old).unwrap().is_empty());
        assert_eq!(text(&fs, "/new dir/f.txt"), b"text");
        fs.rename(&path("/new dir"), &old, true).unwrap();
        assert_eq!(names(&fs, &format!("/{name}")), ["f.txt"]);
        assert!(fs.scan_leftovers().unwrap().is_empty());
    }
}

#[test]
fn the_name_of_a_new_file_that_could_not_be_saved_is_free_again() {
    let list = Arc::new(MemoryWriteList::new());
    let (_dir, fs, faults) = faulty_fs(CryptoFsOptions {
        write_list: list.clone(),
        ..Default::default()
    });
    fs.create_dir(&path("/sub")).unwrap();
    let h = draft(&fs, "/sub/a.txt", b"first");
    faults.writable_bytes.store(0, Ordering::SeqCst);
    h.cleanup().unwrap_err();
    assert_eq!(names(&fs, "/sub"), ["a.txt"], "still open");
    h.close().unwrap_err();
    faults
        .writable_bytes
        .store(crate::storage::testing::NO_LIMIT, Ordering::SeqCst);
    assert!(names(&fs, "/sub").is_empty());
    assert_eq!(list.snapshot().len(), 1);
    assert_eq!(fs.scan_leftovers().unwrap().len(), 1);
    write(&fs, "/sub/a.txt", b"second");
    assert_eq!(text(&fs, "/sub/a.txt"), b"second");
    fs.delete(&path("/sub/a.txt")).unwrap();
    assert!(names(&fs, "/sub").is_empty());
}

#[test]
fn a_folder_with_a_temporary_file_in_use_is_not_deleted() {
    let (_dir, fs) = test_fs(220, false);
    fs.create_dir(&path("/sub")).unwrap();
    let content = fs.mapper().ciphertext_dir(&path("/sub")).unwrap().path;
    let busy = content.join(".0123abcd.vdtmp");
    std::fs::write(&busy, b"a copy on its way").unwrap();
    fs.unpublished.track_staged(&busy);
    let err = fs.delete(&path("/sub")).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::DirectoryNotEmpty);
    assert!(busy.exists());
}
