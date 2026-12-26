//! Stage 4 core tests: staged new files (D1–D4), write list & sync (D5–D6),
//! node-based mutations (D7), cleanup/mmap lifecycle (D10), live sizes/times (D12),
//! and power-cut durability.
use super::*;
use crate::fs::events::{EventCollector, FilesystemEvent};
use crate::fs::unpublished::is_temp_name;
use crate::fs::write_list::testing::MemoryWriteList;
use std::sync::atomic::Ordering;

#[test]
fn d1_new_file_uses_staged_vdtmp_and_is_visible_everywhere_before_publish() {
    let (_dir, fs) = test_fs(220, false);
    let long = CleartextPath::root().join(&"L".repeat(200)).unwrap();
    let handle = fs.open_file(&long, OpenOptions::write_new()).unwrap();
    handle.write_all_at(b"hello stage 4", 0).unwrap();

    // Real `.c9s` node does not exist on disk yet; only `.vdtmp` does.
    let target = fs.mapper().ciphertext_file_path(&long).unwrap();
    assert!(!target.raw_path().exists(), "no .c9s dir before publish");
    let staged = fs.ciphertext_path(&long).unwrap();
    assert!(is_temp_name(staged.file_name().unwrap().to_str().unwrap()));

    // Visible in listings, metadata, and open by another handle immediately (D1, D12).
    let entries = fs.read_dir(&CleartextPath::root()).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].cleartext_name, "L".repeat(200));
    assert_eq!(entries[0].attributes.size, 13);
    assert_eq!(fs.metadata(&long).unwrap().size, 13);
    assert_eq!(fs.read_file(&long).unwrap(), b"hello stage 4");

    // Publishing on last close creates `.c9s` + `name.c9s` + `contents.c9r` and removes `.vdtmp`.
    handle.close().unwrap();
    assert!(target.raw_path().is_dir());
    assert!(target.inflated_name_path().is_file());
    assert!(target.file_path().is_file());
    assert!(!staged.exists());
    assert_eq!(fs.read_file(&long).unwrap(), b"hello stage 4");
}

#[test]
fn d2_publish_resolves_conflict_when_real_name_appeared_meanwhile() {
    let events = EventCollector::new();
    let (dir, _, _) = testutil::new_vault(220);
    let opened = open_vault_with_key(&Storage::local(), dir.path(), testutil::masterkey()).unwrap();
    let fs = CryptoFs::with_rng(
        opened,
        CryptoFsOptions {
            events: events.sink(),
            ..Default::default()
        },
        Box::new(DetRng::default()),
        Arc::new(|| Box::new(DetRng::default())),
    );
    let p = path("/report.txt");
    let handle = fs.open_file(&p, OpenOptions::write_new()).unwrap();
    handle.write_all_at(b"local version", 0).unwrap();

    // Another device syncs `/report.txt` while our handle is still open.
    let target = fs.mapper().ciphertext_file_path(&p).unwrap();
    let synced = crate::encrypt_all(fs.cryptor_ref(), &mut OsRng, b"phone version").unwrap();
    std::fs::write(target.file_path(), synced).unwrap();

    handle.cleanup().unwrap();
    handle.close().unwrap();

    // Original synced file is untouched; ours got a conflict name and emitted ConflictResolved.
    assert_eq!(fs.read_file(&p).unwrap(), b"phone version");
    assert_eq!(fs.read_file(&path("/report (1).txt")).unwrap(), b"local version");
    assert!(events.take().iter().any(|e| matches!(
        e,
        FilesystemEvent::ConflictResolved { resolved_cleartext_path, .. }
            if resolved_cleartext_path == "/report (1).txt"
    )));
}

#[test]
fn d3_rename_replace_and_delete_unpublished_files() {
    let (_dir, fs) = test_fs(220, false);
    fs.create_dir(&path("/sub")).unwrap();

    // Rename unpublished in same dir: table entry changes, same `.vdtmp` stays.
    let h = fs.open_file(&path("/a.txt"), OpenOptions::write_new()).unwrap();
    h.write_all_at(b"draft", 0).unwrap();
    let staged1 = fs.ciphertext_path(&path("/a.txt")).unwrap();
    fs.rename(&path("/a.txt"), &path("/b.txt"), false).unwrap();
    assert_eq!(fs.ciphertext_path(&path("/b.txt")).unwrap(), staged1);

    // Move unpublished across directories: `.vdtmp` moves to destination content dir.
    fs.rename(&path("/b.txt"), &path("/sub/b.txt"), false).unwrap();
    let staged2 = fs.ciphertext_path(&path("/sub/b.txt")).unwrap();
    assert_ne!(staged1, staged2);
    assert!(!staged1.exists() && staged2.exists());

    // Replace existing file by unpublished: publishes atomically.
    fs.write_file(&path("/sub/target.txt"), b"old", false).unwrap();
    fs.rename(&path("/sub/b.txt"), &path("/sub/target.txt"), true).unwrap();
    assert!(!staged2.exists());
    assert_eq!(fs.read_file(&path("/sub/target.txt")).unwrap(), b"draft");
    h.close().unwrap();

    // Delete unpublished file: removes `.vdtmp`.
    let d = fs.open_file(&path("/temp.txt"), OpenOptions::write_new()).unwrap();
    d.write_all_at(b"discard", 0).unwrap();
    let temp_staged = fs.ciphertext_path(&path("/temp.txt")).unwrap();
    fs.delete(&path("/temp.txt")).unwrap();
    assert!(!temp_staged.exists());
    assert_eq!(fs.metadata(&path("/temp.txt")).unwrap_err().kind(), io::ErrorKind::NotFound);
    d.close().unwrap();
}

#[test]
fn d4_leftover_scan_finds_foreign_vdtmp_and_ignores_active_ones() {
    let events = EventCollector::new();
    let (dir, _, _) = testutil::new_vault(220);
    let opened = open_vault_with_key(&Storage::local(), dir.path(), testutil::masterkey()).unwrap();
    let fs = CryptoFs::open(
        opened,
        CryptoFsOptions {
            events: events.sink(),
            ..Default::default()
        },
    );
    let active = fs.open_file(&path("/active.txt"), OpenOptions::write_new()).unwrap();
    active.write_all_at(b"live", 0).unwrap();

    let foreign = fs.root_directory().path.join(".deadbeef.vdtmp");
    std::fs::write(&foreign, b"partial").unwrap();

    let found = fs.scan_leftovers().unwrap();
    assert_eq!(found, vec![foreign.clone()]);
    assert!(foreign.exists(), "leftover is kept until owner decides");
    assert_eq!(events.kinds(), vec!["LEFTOVER_TEMP_FILE"]);
    active.close().unwrap();
}

#[test]
fn d5_d6_write_list_records_before_change_and_clears_after_sync() {
    let list = Arc::new(MemoryWriteList::new());
    let (_dir, fs, faults) = faulty_fs(CryptoFsOptions {
        write_list: list.clone(),
        ..Default::default()
    });
    fs.write_file(&path("/doc.txt"), b"v1", false).unwrap();
    assert!(list.is_empty(), "cleared after sync on close");

    // Failing write-list refuses any change.
    list.fail_adds.store(true, Ordering::SeqCst);
    let h = fs.open_file(&path("/doc.txt"), OpenOptions::read_write()).unwrap();
    assert!(h.write_at(b"v2", 0).is_err());
    assert!(list.is_empty());

    // Once list works again, change is recorded and stays until sync on close.
    list.fail_adds.store(false, Ordering::SeqCst);
    h.write_all_at(b"v2", 0).unwrap();
    assert_eq!(list.snapshot().len(), 1);
    let syncs_before = faults.syncs.load(Ordering::SeqCst);
    h.close().unwrap();
    assert!(faults.syncs.load(Ordering::SeqCst) > syncs_before);
    assert!(list.is_empty());
}

#[test]
fn d7_node_operations_work_on_non_nfc_names() {
    let (_dir, fs) = test_fs(220, false);
    let root = fs.root_directory();
    let decomposed = "re\u{301}sume\u{301}.txt";
    let (entry, handle) = fs
        .create_file_in(&root, &CleartextPath::root(), decomposed, OpenOptions::write_new())
        .unwrap();
    handle.write_all_at(b"v1", 0).unwrap();
    handle.close().unwrap();

    let listed = fs.read_directory(&root, &CleartextPath::root()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].cleartext_name, decomposed);
    assert_eq!(listed[0].ciphertext_path, entry.ciphertext_path);

    let rw = fs.open_entry_with(&listed[0], OpenOptions::read_write()).unwrap();
    rw.write_all_at(b"v2!", 0).unwrap();
    assert_eq!(fs.entry_metadata(&listed[0]).unwrap().size, 3);
    rw.close().unwrap();

    let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    fs.set_entry_times(&listed[0], Some(t), None).unwrap();
    assert_eq!(fs.entry_metadata(&listed[0]).unwrap().modified, Some(t));

    let dir_entry = fs
        .create_dir_in(&root, &CleartextPath::root(), "cafe\u{301}")
        .unwrap();
    let sub = fs.directory_of(&dir_entry).unwrap();
    fs.rename_entry(&root, &listed[0], &sub, &path("/caf\u{e9}"), decomposed, false)
        .unwrap();
    let sub_entries = fs.read_directory(&sub, &path("/caf\u{e9}")).unwrap();
    assert_eq!(sub_entries.len(), 1);
    fs.delete_entry(&sub_entries[0], &path("/caf\u{e9}")).unwrap();
    fs.delete_entry(&dir_entry, &CleartextPath::root()).unwrap();
    assert!(fs.read_directory(&root, &CleartextPath::root()).unwrap().is_empty());
}

#[test]
fn d10_cleanup_publishes_and_post_cleanup_write_syncs_on_close() {
    let list = Arc::new(MemoryWriteList::new());
    let (_dir, fs, faults) = faulty_fs(CryptoFsOptions {
        write_list: list.clone(),
        ..Default::default()
    });
    let p = path("/mmap.bin");
    let h = fs.open_file(&p, OpenOptions::write_new()).unwrap();
    h.write_all_at(b"first", 0).unwrap();
    h.cleanup().unwrap();
    assert!(list.is_empty(), "published and synced on cleanup");
    assert_eq!(fs.read_file(&p).unwrap(), b"first");

    // Memory-mapped write arriving after cleanup and before close.
    let syncs_before = faults.syncs.load(Ordering::SeqCst);
    h.write_all_at(b"second", 0).unwrap();
    assert_eq!(list.snapshot().len(), 1);
    h.close().unwrap();
    assert!(faults.syncs.load(Ordering::SeqCst) > syncs_before);
    assert!(list.is_empty());
    assert_eq!(fs.read_file(&p).unwrap(), b"second");
}

#[test]
fn power_cut_mid_write_preserves_closed_files_and_health() {
    let list = Arc::new(MemoryWriteList::new());
    let (dir, fs, faults) = faulty_fs(CryptoFsOptions {
        write_list: list.clone(),
        ..Default::default()
    });
    // Baseline files that must survive untouched.
    fs.create_dir(&path("/keep")).unwrap();
    fs.write_file(&path("/keep/safe.txt"), b"safe content", false).unwrap();
    fs.write_file(&path("/overwrite.bin"), &vec![1u8; 70_000], false).unwrap();
    fs.write_file(&path("/middle.bin"), &vec![2u8; 100_000], false).unwrap();

    // Start writing: a large new file, an overwritten file, and a middle edit.
    let new_h = fs.open_file(&path("/new-large.bin"), OpenOptions::write_new()).unwrap();
    new_h.write_all_at(&vec![9u8; 80_000], 0).unwrap();
    let over_h = fs.open_file(&path("/overwrite.bin"), OpenOptions::write_truncate()).unwrap();
    over_h.write_all_at(&vec![3u8; 40_000], 0).unwrap();
    let mid_h = fs.open_file(&path("/middle.bin"), OpenOptions::read_write()).unwrap();
    mid_h.write_all_at(&vec![4u8; 32_768], 32_768).unwrap();

    // All three in-flight writes are on the write list before power cut.
    assert_eq!(list.snapshot().len(), 3);

    // Sudden power cut: drop all unflushed writes, forget handles without closing.
    faults.power_cut();
    std::mem::forget((new_h, over_h, mid_h, fs));

    // Reopen vault: safe files intact, new partial file has NO real name, health is clean.
    let fs2 = reopen(dir.path());
    assert_eq!(fs2.read_file(&path("/keep/safe.txt")).unwrap(), b"safe content");
    assert_eq!(
        fs2.metadata(&path("/new-large.bin")).unwrap_err().kind(),
        io::ErrorKind::NotFound,
        "partial new file never got its real name"
    );
    assert_eq!(fs2.scan_leftovers().unwrap().len(), 1);
    let opened = open_vault_with_key(&Storage::local(), dir.path(), testutil::masterkey()).unwrap();
    let ctx = crate::health::CheckContext::from_opened(opened);
    let results = crate::health::run_checks(&crate::health::CHECK_IDS, &ctx, &mut |_| {}).unwrap();
    assert!(
        results
            .iter()
            .all(|r| r.severity == crate::health::Severity::Good),
        "health check must be clean: {results:?}"
    );
}
