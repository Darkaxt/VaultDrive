//! Another device changes the vault while it is shown.
#![cfg(windows)]
#[path = "../../vaultdrive-core/tests/common/mod.rs"]
mod common;

use common::open_fixture;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;
use vaultdrive_core::fs::{CryptoFs, CryptoFsOptions, EventCollector, OpenOptions};
use vaultdrive_core::{open_vault_with_key, CleartextPath, Masterkey, Storage};
use vaultdrive_host::changes::Refresher;
use vaultdrive_host::dir_watch::{DirWatch, Report};
use vaultdrive_host::session::Session;
use vaultdrive_host::view::{ChangeKind, Found, OpenNode, StoredChange, StoredKind, VaultView};

const LONG: Duration = Duration::from_secs(3600);
const PATIENCE: Duration = Duration::from_secs(60);

fn wide(path: &str) -> Vec<u16> {
    path.replace('/', "\\").encode_utf16().collect()
}

fn open_fs(vault: &Path, options: CryptoFsOptions) -> CryptoFs {
    let hex = common::fixture_meta(vault).masterkey_hex;
    let raw = data_encoding::HEXLOWER.decode(hex.as_bytes()).unwrap();
    let key = Masterkey::from_slice(&raw).unwrap();
    CryptoFs::open(
        open_vault_with_key(&Storage::local(), vault, key).unwrap(),
        options,
    )
}

/// A vault with `/shared/old.txt`, the other device, and what is shown here.
fn vault(ttl: Duration) -> (TempDir, CryptoFs, VaultView) {
    vault_with(ttl, CryptoFsOptions::default())
}

fn vault_with(ttl: Duration, options: CryptoFsOptions) -> (TempDir, CryptoFs, VaultView) {
    let (dir, opened) = open_fixture("nested");
    drop(opened);
    let other = open_fs(dir.path(), CryptoFsOptions::default());
    other.create_dir(&CleartextPath::parse("/shared")).unwrap();
    put(&other, "/shared/old.txt", "old");
    let shown = open_fs(dir.path(), options);
    let view = VaultView::new(shown, ttl);
    (dir, other, view)
}

fn put(fs: &CryptoFs, path: &str, text: &str) {
    fs.write_file(&CleartextPath::parse(path), text.as_bytes(), true)
        .unwrap();
}

fn names(view: &VaultView, path: &str) -> Vec<String> {
    let Found::Node(node) = view.find(&wide(path)).unwrap() else {
        panic!("{path} is missing");
    };
    let listing = view.list(&node).unwrap();
    let mut names: Vec<_> = listing
        .items
        .iter()
        .map(|i| String::from_utf16(&i.name).unwrap())
        .collect();
    names.sort();
    names
}

fn node_of(fs: &CryptoFs, path: &str) -> PathBuf {
    let path = CleartextPath::parse(path);
    let node = fs.mapper().ciphertext_file_path(&path).unwrap();
    node.raw_path().to_path_buf()
}

fn told(view: &VaultView) -> Vec<(String, ChangeKind)> {
    view.take_changes()
        .into_iter()
        .map(|c| (String::from_utf16(&c.path).unwrap(), c.kind))
        .collect()
}

/// Reports the change of one stored path and reads again what it concerns.
fn report(view: &VaultView, stored: &Path, kind: StoredKind) -> usize {
    let data = view.vault_path().join("d");
    let path = stored.strip_prefix(data).unwrap().to_path_buf();
    let affected = view.affected(&[StoredChange { path, kind }]);
    for dir in &affected {
        view.refresh(dir).unwrap();
    }
    affected.len()
}

#[test]
fn what_another_device_adds_and_removes_is_shown_and_told() {
    let (_dir, other, view) = vault(LONG);
    assert_eq!(names(&view, "/shared"), ["old.txt"]);
    put(&other, "/shared/new.txt", "new");
    assert_eq!(names(&view, "/shared"), ["old.txt"], "remembered");
    report(
        &view,
        &node_of(&other, "/shared/new.txt"),
        StoredKind::Appeared,
    );
    let added = ("\\shared\\new.txt".to_string(), ChangeKind::Added);
    assert_eq!(told(&view), [added]);
    assert_eq!(names(&view, "/shared"), ["new.txt", "old.txt"]);

    let old = node_of(&other, "/shared/old.txt");
    std::fs::remove_file(&old).unwrap();
    report(&view, &old, StoredKind::Gone);
    let removed = ("\\shared\\old.txt".to_string(), ChangeKind::Removed);
    assert_eq!(told(&view), [removed]);
}

#[test]
fn own_changes_make_no_news() {
    let (_dir, _other, view) = vault(LONG);
    names(&view, "/shared");
    let open = view.create_file(&wide("/shared/mine.txt"), true).unwrap();
    view.write(&open, b"mine", 0, false, false).unwrap();
    view.cleanup(&open).unwrap();
    view.close(&open);
    drop(view.create_dir(&wide("/shared/folder")).unwrap());
    let item = open.node().item.unwrap();
    assert_eq!(
        report(&view, item.ciphertext_path(), StoredKind::Appeared),
        1
    );
    assert_eq!(told(&view), []);
    // nor does a temporary file concern anybody
    let temporary = item.ciphertext_path().with_file_name(".a.vdtmp");
    assert_eq!(report(&view, &temporary, StoredKind::Appeared), 0);
}

#[test]
fn a_changed_file_is_told_with_its_new_size_even_to_who_has_it_open() {
    let (_dir, other, view) = vault(Duration::ZERO);
    names(&view, "/shared");
    let Found::Node(node) = view.find(&wide("/shared/old.txt")).unwrap() else {
        panic!("missing");
    };
    let open = view.open_node(node, false).unwrap();
    put(&other, "/shared/old.txt", "longer than before");
    // no report at all: noticed when the listing expires
    names(&view, "/shared");
    let changed = ("\\shared\\old.txt".to_string(), ChangeKind::Modified);
    assert_eq!(told(&view), [changed]);
    assert_eq!(view.file_info(&open).unwrap().size, 18);
}

/// The node, its id and the content directory of a folder arrive one after the other.
#[test]
fn a_folder_that_arrives_in_pieces_appears_when_it_is_complete() {
    let (_dir, other, view) = vault(LONG);
    let path = CleartextPath::parse("/shared/trip");
    other.create_dir(&path).unwrap();
    put(&other, "/shared/trip/ticket.txt", "ticket");
    let node = node_of(&other, "/shared/trip");
    let content = other.mapper().ciphertext_dir(&path).unwrap().path;
    let away = view.vault_path().join("away");
    std::fs::rename(&content, &away).unwrap();
    let id = std::fs::read(node.join("dir.c9r")).unwrap();
    std::fs::remove_file(node.join("dir.c9r")).unwrap();

    assert_eq!(names(&view, "/shared"), ["old.txt"]);
    std::fs::write(node.join("dir.c9r"), b"").unwrap();
    report(&view, &node.join("dir.c9r"), StoredKind::Appeared);
    assert_eq!(names(&view, "/shared"), ["old.txt"], "an empty id");
    std::fs::write(node.join("dir.c9r"), id).unwrap();
    report(&view, &node.join("dir.c9r"), StoredKind::Modified);
    assert_eq!(names(&view, "/shared"), ["old.txt"], "no contents");
    assert_eq!(told(&view), []);
    std::fs::rename(&away, &content).unwrap();
    report(&view, &content, StoredKind::Appeared);
    let added = ("\\shared\\trip".to_string(), ChangeKind::Added);
    assert_eq!(told(&view), [added]);
    assert_eq!(names(&view, "/shared/trip"), ["ticket.txt"]);

    // and goes with its contents
    std::fs::rename(&content, &away).unwrap();
    report(&view, &content, StoredKind::Gone);
    let removed = ("\\shared\\trip".to_string(), ChangeKind::Removed);
    assert_eq!(told(&view), [removed]);
}

/// Another device deletes a folder and makes one of the same name, which has another id.
#[test]
fn a_folder_that_was_replaced_shows_the_contents_of_the_new_one() {
    let (_dir, other, view) = vault(LONG);
    let trip = CleartextPath::parse("/shared/trip");
    other.create_dir(&trip).unwrap();
    put(&other, "/shared/trip/first.txt", "1");
    assert_eq!(names(&view, "/shared/trip"), ["first.txt"]);
    let node = node_of(&other, "/shared/trip");
    std::fs::remove_dir_all(&node).unwrap();
    let other = open_fs(view.vault_path(), CryptoFsOptions::default());
    other.create_dir(&trip).unwrap();
    put(&other, "/shared/trip/second.txt", "2");
    let Found::Node(folder) = view.find(&wide("/shared/trip")).unwrap() else {
        panic!("missing");
    };
    let open = view.open_node(folder, false).unwrap();
    told(&view);
    report(&view, &node.join("dir.c9r"), StoredKind::Modified);
    let path = "\\shared\\trip".to_string();
    let replaced = [
        (path.clone(), ChangeKind::Removed),
        (path, ChangeKind::Added),
    ];
    assert_eq!(told(&view), replaced);
    assert_eq!(names(&view, "/shared/trip"), ["second.txt"]);
    // Who had the first one open can do nothing to the second one.
    assert!(view.list(&open.node()).is_err());
    assert!(view.can_delete(&open).is_err() && view.delete(&open).is_err());
    assert!(view.rename(&open, &wide("/moved"), false).is_err());
    assert_eq!(names(&view, "/shared/trip"), ["second.txt"]);
}

/// The folder is replaced between the creation of a file in it and its first close, and the contents
/// of the old folder are still there.
#[test]
fn a_new_file_is_not_saved_into_a_folder_that_was_replaced_meanwhile() {
    for trust_folders_for in [Duration::ZERO, LONG] {
        let (_dir, other, view) = vault_with(
            LONG,
            CryptoFsOptions {
                trust_folders_for,
                ..CryptoFsOptions::default()
            },
        );
        let trip = CleartextPath::parse("/shared/trip");
        other.create_dir(&trip).unwrap();
        let old_contents = other.mapper().ciphertext_dir(&trip).unwrap().path;
        let new = view
            .create_file(&wide("/shared/trip/new.txt"), true)
            .unwrap();
        view.write(&new, b"new", 0, false, false).unwrap();
        let node = node_of(&other, "/shared/trip");
        std::fs::remove_dir_all(&node).unwrap();
        let other = open_fs(view.vault_path(), CryptoFsOptions::default());
        other.create_dir(&trip).unwrap();
        assert!(view.cleanup(&new).is_err(), "nobody would find it");
        view.close(&new);
        let left: Vec<_> = std::fs::read_dir(old_contents)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != "dirid.c9r")
            .collect();
        assert!(left.len() == 1 && left[0].ends_with(".vdtmp"), "{left:?}");
    }
}

/// The target is gone when the link is opened, and another file has its name before anybody reads.
#[test]
fn a_link_that_was_opened_in_vain_does_not_lead_to_what_comes_later() {
    let (_dir, other, view) = vault(LONG);
    let link = CleartextPath::parse("/link");
    other.create_symlink(&link, "shared/old.txt").unwrap();
    names(&view, "/");
    std::fs::remove_file(node_of(&other, "/shared/old.txt")).unwrap();
    let open = open(&view, "/link");
    put(&other, "/shared/old.txt", "another");
    assert!(view.read(&open, &mut [0; 9], 0).is_err());
    assert!(view.write(&open, b"X", 0, false, false).is_err());
    view.delete(&open).unwrap();
    assert!(!names(&view, "/").contains(&"link".to_string()));
    let kept = CleartextPath::parse("/shared/old.txt");
    assert_eq!(other.read_file(&kept).unwrap(), b"another");
}

/// The sizes and ids say nothing, and with a file that is written here nor does the time.
#[test]
fn contents_that_change_in_place_are_read_again() {
    for is_written_here in [false, true] {
        for is_reported in [false, true] {
            let (_dir, other, view) = vault(LONG);
            let path = CleartextPath::parse("/shared/old.txt");
            let file = open(&view, "/shared/old.txt");
            if is_written_here {
                view.write(&file, b"o", 0, false, false).unwrap();
                view.flush(&file).unwrap();
            }
            let read = || {
                let mut buf = [0; 9];
                let n = view.read(&file, &mut buf, 0).unwrap();
                buf[..n].to_vec()
            };
            assert_eq!(read(), b"old");
            let theirs = other.open_file(&path, OpenOptions::read_write()).unwrap();
            theirs.write_all_at(b"OLD", 0).unwrap();
            theirs.close().unwrap();
            if is_reported {
                report(
                    &view,
                    &node_of(&other, "/shared/old.txt"),
                    StoredKind::Modified,
                );
            } else {
                view.forget_all();
            }
            assert_eq!(read(), b"OLD", "{is_written_here} {is_reported}");
            view.close(&file);
        }
    }
}

/// Several look at the new size before anybody could be told.
#[test]
fn a_file_that_grows_elsewhere_while_it_is_written_here_is_told() {
    let (_dir, other, view) = vault(LONG);
    names(&view, "/shared");
    let file = open(&view, "/shared/old.txt");
    view.write(&file, b"O", 0, false, false).unwrap();
    view.flush(&file).unwrap();
    names(&view, "/shared");
    told(&view);
    let path = CleartextPath::parse("/shared/old.txt");
    let theirs = other.open_file(&path, OpenOptions::read_write()).unwrap();
    theirs.write_all_at(b"+theirs", 3).unwrap();
    theirs.close().unwrap();
    view.write(&file, b"L", 1, false, false).unwrap(); // finds the new size
    report(
        &view,
        &node_of(&other, "/shared/old.txt"),
        StoredKind::Modified,
    );
    let changed = ("\\shared\\old.txt".to_string(), ChangeKind::Modified);
    assert_eq!(told(&view), [changed]);
    report(
        &view,
        &node_of(&other, "/shared/old.txt"),
        StoredKind::Modified,
    );
    assert_eq!(told(&view), [], "only once");
    view.cleanup(&file).unwrap();
    view.close(&file);
    assert_eq!(text(&view, "/shared/old.txt"), "OLd+theirs");
}

/// Puts another file under the name, like a sync client.
fn replace(other: &CryptoFs, path: &str, text: &str) -> PathBuf {
    put(other, "/incoming", text);
    let node = node_of(other, path);
    std::fs::rename(node_of(other, "/incoming"), &node).unwrap();
    node
}

fn open(view: &VaultView, path: &str) -> OpenNode {
    let Found::Node(node) = view.find(&wide(path)).unwrap() else {
        panic!("{path} is missing");
    };
    view.open_node(node, true).unwrap()
}

fn text(view: &VaultView, path: &str) -> String {
    let (open, mut buf) = (open(view, path), [0u8; 100]);
    let n = view.read(&open, &mut buf, 0).unwrap();
    view.close(&open);
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

/// Neither before the report nor between it and reading the listing again.
#[test]
fn a_new_file_goes_into_the_folder_that_is_there_now() {
    for is_reported in [false, true] {
        let (_dir, other, view) = vault(LONG);
        let trip = CleartextPath::parse("/shared/trip");
        other.create_dir(&trip).unwrap();
        assert!(names(&view, "/shared/trip").is_empty());
        let node = node_of(&other, "/shared/trip");
        std::fs::remove_dir_all(&node).unwrap();
        let other = open_fs(view.vault_path(), CryptoFsOptions::default());
        other.create_dir(&trip).unwrap();
        if is_reported {
            let path = node.join("dir.c9r");
            let path = path.strip_prefix(view.vault_path().join("d")).unwrap();
            let kind = StoredKind::Appeared;
            view.affected(&[StoredChange {
                path: path.to_path_buf(),
                kind,
            }]);
        }
        let new = view
            .create_file(&wide("/shared/trip/new.txt"), true)
            .unwrap();
        view.write(&new, b"new", 0, false, false).unwrap();
        view.cleanup(&new).unwrap();
        view.close(&new);
        let saved = other.read_file(&CleartextPath::parse("/shared/trip/new.txt"));
        assert_eq!(saved.unwrap(), b"new", "reported: {is_reported}");
    }
}

#[test]
fn a_file_that_was_replaced_is_told_even_if_it_looks_the_same() {
    let (_dir, other, view) = vault(LONG);
    let old = CleartextPath::parse("/shared/old.txt");
    let time = SystemTime::now() - Duration::from_secs(100);
    other.set_times(&old, Some(time), None).unwrap();
    names(&view, "/shared");
    let reader = open(&view, "/shared/old.txt");
    assert_eq!(view.read(&reader, &mut [0; 9], 0).unwrap(), 3);
    let node = replace(&other, "/shared/old.txt", "new");
    let stored = std::fs::File::options().write(true).open(&node).unwrap();
    stored.set_modified(time).unwrap();
    drop(stored);
    report(&view, &node, StoredKind::Gone);
    report(&view, &node, StoredKind::Appeared);
    let changed = ("\\shared\\old.txt".to_string(), ChangeKind::Modified);
    assert_eq!(told(&view)[0], changed);
    assert!(view.read(&reader, &mut [0; 9], 0).is_err());
    view.close(&reader);
    assert_eq!(text(&view, "/shared/old.txt"), "new");
}

#[test]
fn who_opens_a_replaced_file_gets_the_new_one_while_somebody_reads_the_old() {
    let (_dir, other, view) = vault(LONG);
    let reader = open(&view, "/shared/old.txt");
    assert_eq!(view.read(&reader, &mut [0; 9], 0).unwrap(), 3);
    replace(&other, "/shared/old.txt", "a longer one");
    let second = open(&view, "/shared/old.txt");
    assert_eq!(view.file_info(&second).unwrap().size, 12);
    view.close(&second);
    assert_eq!(text(&view, "/shared/old.txt"), "a longer one");
    view.close(&reader);
}

/// Both write at the end of the same stored file.
#[test]
fn what_another_device_appended_survives_appending_and_resizing_here() {
    let (_dir, other, view) = vault(LONG);
    let extend = |text: &[u8]| {
        let path = CleartextPath::parse("/shared/old.txt");
        let file = other.open_file(&path, OpenOptions::read_write()).unwrap();
        file.write_all_at(text, file.size()).unwrap();
        file.close().unwrap();
    };
    let open = open(&view, "/shared/old.txt");
    assert_eq!(view.write(&open, b"", 0, false, false).unwrap(), 0);
    extend(b"+theirs");
    assert_eq!(view.write(&open, b"+mine", 0, true, false).unwrap(), 5);
    view.cleanup(&open).unwrap();
    assert_eq!(text(&view, "/shared/old.txt"), "old+theirs+mine");
    extend(b"+more");
    view.set_file_size(&open, 22, false).unwrap();
    view.cleanup(&open).unwrap();
    view.close(&open);
    assert_eq!(text(&view, "/shared/old.txt"), "old+theirs+mine+more\0\0");
}

/// The links in the folder lead somewhere else from its new place.
#[test]
fn a_folder_that_moved_elsewhere_is_read_again_with_everything_below_it() {
    let (_dir, other, view) = vault(LONG);
    for dir in ["/left", "/right", "/left/sub"] {
        other.create_dir(&CleartextPath::parse(dir)).unwrap();
    }
    put(&other, "/left/t.txt", "left");
    put(&other, "/right/t.txt", "right");
    let link = CleartextPath::parse("/left/sub/link");
    other.create_symlink(&link, "../t.txt").unwrap();
    assert_eq!(text(&view, "/left/sub/link"), "left");
    names(&view, "/right");
    let opened = open(&view, "/left/sub");
    let from = node_of(&other, "/left/sub");
    let new = CleartextPath::parse("/right/sub");
    let old = CleartextPath::parse("/left/sub");
    other.rename(&old, &new, false).unwrap();
    report(&view, &from, StoredKind::Gone);
    report(&view, &node_of(&other, "/right/sub"), StoredKind::Appeared);
    assert_eq!(names(&view, "/right/sub"), ["link"]);
    assert_eq!(text(&view, "/right/sub/link"), "right");
    assert!(names(&view, "/left") == ["t.txt"]);
    assert!(view.list(&opened.node()).is_err(), "gone from there");
}

/// Nobody has to come twice to be told everything.
#[test]
fn a_flood_of_changes_is_told_completely_and_in_order() {
    const MANY: usize = 20_001;
    let (_dir, other, view) = vault(LONG);
    names(&view, "/shared");
    let shared = CleartextPath::parse("/shared");
    let content = other.mapper().ciphertext_dir(&shared).unwrap();
    let empty = {
        put(&other, "/empty", "");
        std::fs::read(node_of(&other, "/empty")).unwrap()
    };
    for i in 0..MANY {
        let node = other.mapper().ciphertext_file_path_in(
            &content.path,
            &content.dir_id,
            &format!("{i:05}"),
        );
        std::fs::write(node.raw_path(), &empty).unwrap();
    }
    let first = node_of(&other, "/shared/00000");
    report(&view, &first, StoredKind::Appeared);
    let old = node_of(&other, "/shared/old.txt");
    std::fs::remove_file(&old).unwrap();
    report(&view, &old, StoredKind::Gone);
    let told = told(&view);
    assert_eq!(told.len(), MANY + 1);
    assert!(told[..MANY]
        .iter()
        .all(|(_, kind)| *kind == ChangeKind::Added));
    assert_eq!(told[MANY].1, ChangeKind::Removed);
}

/// A drive nobody looks at, on a storage that reports nothing.
#[test]
fn changes_nobody_reports_are_found_by_themselves() {
    let (_dir, other, view) = vault(Duration::from_millis(100));
    names(&view, "/shared");
    let path = CleartextPath::parse("/shared/trip");
    other.create_dir(&path).unwrap();
    let content = other.mapper().ciphertext_dir(&path).unwrap().path;
    let away = view.vault_path().join("away");
    std::fs::rename(&content, &away).unwrap();
    let session = Arc::new(Session::new(view));
    let _refresher = Refresher::start(session.clone());
    let mut all = Vec::new();
    let mut wait_for = |path: &str| {
        let until = Instant::now() + PATIENCE;
        while !all
            .iter()
            .any(|(p, k)| p == path && *k == ChangeKind::Added)
        {
            assert!(Instant::now() < until, "{path}: {all:?}");
            std::thread::sleep(Duration::from_millis(20));
            all.extend(session.with(|view| Ok(told(view))).unwrap());
        }
        all.iter().any(|(p, _)| p == "\\shared\\trip")
    };
    put(&other, "/shared/new.txt", "new");
    assert!(!wait_for("\\shared\\new.txt"), "not complete yet");
    std::fs::rename(&away, &content).unwrap();
    assert!(wait_for("\\shared\\trip"));
    assert!(session.lock(PATIENCE).keys_gone);
}

/// The sync client puts the file of the phone beside the one that is open here.
#[test]
fn a_file_the_phone_stores_under_an_open_name_is_kept_beside_it() {
    for name in ["note.txt".to_string(), format!("{}.txt", "n".repeat(200))] {
        let (_dir, other, view) = vault(LONG);
        let path = format!("/shared/{name}");
        names(&view, "/shared");
        let open = view.create_file(&wide(&path), true).unwrap();
        view.write(&open, b"here", 0, false, false).unwrap();
        view.cleanup(&open).unwrap(); // stored, and still open
        let node = node_of(&other, &path);
        let stored = node.file_name().unwrap().to_string_lossy().into_owned();
        let (base, extension) = stored.rsplit_once('.').unwrap();
        let copy = node.with_file_name(format!("{base} (1).{extension}"));
        put(&other, "/phone.txt", "from the phone");
        let phone = node_of(&other, "/phone.txt");
        if extension == "c9s" {
            std::fs::create_dir(&copy).unwrap();
            std::fs::copy(node.join("name.c9s"), copy.join("name.c9s")).unwrap();
            std::fs::rename(phone, copy.join("contents.c9r")).unwrap();
        } else {
            std::fs::rename(phone, &copy).unwrap();
        }
        report(&view, &copy, StoredKind::Appeared);
        let kept = name.replace(".txt", " (1).txt");
        let mut expected = vec![kept.clone(), name.clone(), "old.txt".into()];
        expected.sort();
        assert_eq!(names(&view, "/shared"), expected);
        assert_eq!(
            told(&view),
            [(format!("\\shared\\{kept}"), ChangeKind::Added)]
        );
        view.write(&open, b"HERE", 0, false, false).unwrap();
        view.cleanup(&open).unwrap();
        view.close(&open);
        assert_eq!(text(&view, &path), "HERE");
        assert_eq!(text(&view, &format!("/shared/{kept}")), "from the phone");
    }
}

#[test]
fn a_conflict_that_cannot_be_resolved_is_reported_once() {
    let (dir, other, _view) = vault(LONG);
    let node = node_of(&other, "/shared/old.txt");
    let name = node.file_name().unwrap().to_string_lossy().into_owned();
    std::fs::copy(&node, node.with_file_name(name.replace(".c9r", " (1).c9r"))).unwrap();
    let events = EventCollector::new();
    let options = CryptoFsOptions {
        read_only: true,
        events: events.sink(),
        ..CryptoFsOptions::default()
    };
    let view = VaultView::new(open_fs(dir.path(), options), Duration::ZERO);
    for _ in 0..3 {
        assert_eq!(names(&view, "/shared"), ["old.txt"]);
    }
    assert_eq!(events.kinds(), ["CONFLICT_RESOLUTION_FAILED"]);
}

#[test]
fn after_missed_changes_everything_is_compared_again() {
    let (_dir, other, view) = vault(LONG);
    names(&view, "/shared");
    put(&other, "/shared/new.txt", "new");
    put(&other, "/top.txt", "top");
    let all = view.forget_all();
    assert!(all.len() >= 2);
    for dir in all {
        view.refresh(&dir).unwrap();
    }
    let mut told = told(&view);
    told.sort_by(|a, b| a.0.cmp(&b.0));
    let added = |path: &str| (path.to_string(), ChangeKind::Added);
    assert_eq!(told, [added("\\shared\\new.txt"), added("\\top.txt")]);
}

/// Everything together, with the watch of the system and no expiry.
#[test]
fn a_watched_vault_keeps_up_by_itself() {
    let (dir, other, view) = vault(LONG);
    names(&view, "/shared");
    let session = Arc::new(Session::new(view));
    let refresher = Refresher::start(session.clone());
    let reports = refresher.reports();
    let _watch = DirWatch::start(&dir.path().join("d"), move |report| match report {
        Report::Changed(changes) => reports.changed(changes),
        _ => reports.missed(),
    })
    .unwrap();
    let wait_for = |path: &str, kind: ChangeKind| {
        let until = Instant::now() + PATIENCE;
        loop {
            let changes = session.with(|view| Ok(told(view))).unwrap();
            if changes.iter().any(|(p, k)| p == path && *k == kind) {
                return;
            }
            assert!(Instant::now() < until, "{path} {kind:?}: {changes:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    put(&other, "/shared/new.txt", "new");
    wait_for("\\shared\\new.txt", ChangeKind::Added);
    other.create_dir(&CleartextPath::parse("/later")).unwrap();
    wait_for("\\later", ChangeKind::Added);
    let new = CleartextPath::parse("/shared/new.txt");
    let time = SystemTime::now() - Duration::from_secs(100);
    other.set_times(&new, Some(time), None).unwrap();
    wait_for("\\shared\\new.txt", ChangeKind::Modified);
    std::fs::remove_file(node_of(&other, "/shared/new.txt")).unwrap();
    wait_for("\\shared\\new.txt", ChangeKind::Removed);
    assert!(session.lock(PATIENCE).keys_gone);
}
