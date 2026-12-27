//! Two devices have the same vault open and tell each other what they do.
#![cfg(windows)]
#[path = "../../vaultdrive-core/tests/common/mod.rs"]
mod common;

use common::open_fixture;
use std::cell::Cell;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use vaultdrive_core::fs::{new_beacon_id, Beacon, CryptoFs, CryptoFsOptions, EventCollector};
use vaultdrive_core::{open_vault_with_key, CleartextPath, Masterkey, Storage};
use vaultdrive_host::announcer::Announcer;
use vaultdrive_host::changes::Refresher;
use vaultdrive_host::dir_watch::{DirWatch, Report};
use vaultdrive_host::session::Session;
use vaultdrive_host::view::{
    ChangeKind, Found, Item, OpenNode, StoredChange, StoredKind, VaultView,
};

const LONG: Duration = Duration::from_secs(3600);
const PATIENCE: Duration = Duration::from_secs(60);
const OLD: &str = "\\shared\\old.txt";

fn wide(path: &str) -> Vec<u16> {
    path.encode_utf16().collect()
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

fn view(vault: &Path) -> VaultView {
    VaultView::new(open_fs(vault, CryptoFsOptions::default()), LONG)
}

/// A vault with `\shared\old.txt`, seen from here and from there.
fn devices() -> (TempDir, VaultView, VaultView) {
    let (dir, opened) = open_fixture("nested");
    drop(opened);
    let fs = open_fs(dir.path(), CryptoFsOptions::default());
    fs.create_dir(&CleartextPath::parse("/shared")).unwrap();
    fs.write_file(&CleartextPath::parse("/shared/old.txt"), b"old", true)
        .unwrap();
    let (here, there) = (view(dir.path()), view(dir.path()));
    assert_eq!(names(&here), ["old.txt"]);
    assert_eq!(names(&there), ["old.txt"]);
    (dir, here, there)
}

fn names(view: &VaultView) -> Vec<String> {
    let Found::Node(node) = view.find(&wide("\\shared")).unwrap() else {
        panic!("the folder is missing");
    };
    let listing = view.list(&node).unwrap();
    let name = |i: &Arc<Item>| String::from_utf16(&i.name).unwrap();
    let mut names: Vec<_> = listing.items.iter().map(name).collect();
    names.sort();
    names
}

fn open(view: &VaultView, path: &str) -> OpenNode {
    let Found::Node(node) = view.find(&wide(path)).unwrap() else {
        panic!("{path} is missing");
    };
    view.open_node(node, true).unwrap()
}

fn finish(view: &VaultView, open: &OpenNode) {
    view.cleanup(open).unwrap();
    view.close(open);
}

fn write(view: &VaultView, path: &str, text: &str) {
    let open = open(view, path);
    view.write(&open, text.as_bytes(), 0, false, false).unwrap();
    finish(view, &open);
}

fn text(view: &VaultView, path: &str) -> String {
    let open = open(view, path);
    let mut buf = [0; 64];
    let n = view.read(&open, &mut buf, 0).unwrap();
    view.close(&open);
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

fn node(view: &VaultView, path: &str) -> PathBuf {
    let item = open(view, path).node().item.unwrap();
    item.ciphertext_path().to_path_buf()
}

/// `node` as beacons call it.
fn place(view: &VaultView, node: &Path) -> String {
    let relative = node.strip_prefix(view.vault_path().join("d")).unwrap();
    relative.to_str().unwrap().replace('\\', "/")
}

thread_local!(static LATER: Cell<Duration> = const { Cell::new(Duration::ZERO) });

/// `from` writes its beacon, some seconds after the last one, and `to` reads it.
fn tell(from: &VaultView, to: &VaultView) {
    let later = LATER.get() + Duration::from_secs(6);
    LATER.set(later);
    from.send_beacon(Instant::now() + later).unwrap();
    hear(to);
}

fn hear(view: &VaultView) {
    for dir in view.look_at_beacons().unwrap() {
        view.refresh(&dir).unwrap();
    }
}

fn told(view: &VaultView) -> Vec<(String, ChangeKind)> {
    let mut told: Vec<_> = view
        .take_changes()
        .into_iter()
        .map(|c| (String::from_utf16(&c.path).unwrap(), c.kind))
        .collect();
    told.sort_by(|a, b| a.0.cmp(&b.0));
    told
}

fn change(path: &str, kind: ChangeKind) -> (String, ChangeKind) {
    (path.to_string(), kind)
}

/// Nothing gives it away: size, time and file are the same, right after it was saved here.
#[test]
fn a_change_that_does_not_show_is_told() {
    let (_dir, here, there) = devices();
    write(&here, OLD, "one");
    let stored = node(&here, OLD);
    let time = std::fs::metadata(&stored).unwrap().modified().unwrap();
    assert_eq!(text(&there, OLD), "one");

    let opened = open(&there, OLD);
    there.write(&opened, b"two", 0, false, false).unwrap();
    there.set_times(&opened, Some(time), None).unwrap();
    finish(&there, &opened);
    assert_eq!(
        std::fs::metadata(&stored).unwrap().modified().unwrap(),
        time
    );

    let relative = stored.strip_prefix(here.vault_path().join("d")).unwrap();
    let change_of = |path: &Path| StoredChange {
        path: path.to_path_buf(),
        kind: StoredKind::Modified,
    };
    for dir in here.affected(&[change_of(relative)]) {
        here.refresh(&dir).unwrap();
    }
    assert_eq!(told(&here), [], "without the beacon it looks like our own");
    tell(&there, &here);
    assert_eq!(told(&here), [change(OLD, ChangeKind::Modified)]);
    assert_eq!(text(&here, OLD), "two");

    // It may also arrive only after the beacon.
    for dir in here.affected(&[change_of(relative)]) {
        here.refresh(&dir).unwrap();
    }
    assert_eq!(told(&here), [change(OLD, ChangeKind::Modified)]);
}

/// Written while the file stays open for long, and into a file that is open here.
#[test]
fn a_change_of_a_file_that_is_open_on_both_sides_is_told() {
    let (_dir, here, there) = devices();
    let (reader, writer) = (open(&here, OLD), open(&there, OLD));
    let mut buf = [0; 3];
    here.read(&reader, &mut buf, 0).unwrap();
    there.write(&writer, b"new", 0, false, false).unwrap();
    there.flush(&writer).unwrap();
    tell(&there, &here);
    assert_eq!(told(&here), [change(OLD, ChangeKind::Modified)]);
    here.read(&reader, &mut buf, 0).unwrap();
    assert_eq!(&buf, b"new");
}

#[test]
fn every_kind_of_change_is_told_by_the_beacon_alone() {
    let (_dir, here, there) = devices();
    let new = there.create_file(&wide("\\shared\\new.txt"), true).unwrap();
    there.write(&new, b"new", 0, false, false).unwrap();
    finish(&there, &new);
    there.close(&there.create_dir(&wide("\\shared\\trip")).unwrap());
    tell(&there, &here);
    let added = |path| change(path, ChangeKind::Added);
    assert_eq!(
        told(&here),
        [added("\\shared\\new.txt"), added("\\shared\\trip")]
    );

    let opened = open(&there, "\\shared\\new.txt");
    there
        .rename(&opened, &wide("\\shared\\moved.txt"), false)
        .unwrap();
    there.close(&opened);
    tell(&there, &here);
    let removed = |path| change(path, ChangeKind::Removed);
    assert_eq!(
        told(&here),
        [added("\\shared\\moved.txt"), removed("\\shared\\new.txt")]
    );

    let opened = open(&there, "\\shared\\moved.txt");
    there.set_file_size(&opened, 1, false).unwrap();
    finish(&there, &opened);
    let time = UNIX_EPOCH + LONG;
    let opened = open(&there, OLD);
    there.set_times(&opened, Some(time), None).unwrap();
    finish(&there, &opened);
    tell(&there, &here);
    let modified = |path| change(path, ChangeKind::Modified);
    assert_eq!(
        told(&here),
        [modified("\\shared\\moved.txt"), modified(OLD)]
    );

    // One file takes the place of another.
    let opened = open(&there, "\\shared\\moved.txt");
    there.rename(&opened, &wide(OLD), true).unwrap();
    there.close(&opened);
    tell(&there, &here);
    assert_eq!(told(&here), [removed("\\shared\\moved.txt"), modified(OLD)]);
    let opened = open(&there, OLD);
    there.can_delete(&opened).unwrap();
    there.delete(&opened).unwrap();
    tell(&there, &here);
    assert_eq!(told(&here), [removed(OLD)]);
    assert_eq!(names(&here), ["trip"]);
}

#[test]
fn a_file_that_is_open_for_writing_elsewhere_can_only_be_read() {
    let (dir, _, there) = devices();
    let events = EventCollector::new();
    let options = CryptoFsOptions {
        events: events.sink(),
        ..CryptoFsOptions::default()
    };
    let here = VaultView::new(open_fs(dir.path(), options), LONG);
    let writer = open(&there, OLD);
    there.hold(&writer).unwrap();
    tell(&there, &here);
    let mine = open(&here, OLD);
    let stored = node(&here, OLD);
    assert!(here.is_in_use_elsewhere(&stored));
    let busy = |result: std::io::Result<()>| {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::ResourceBusy);
    };
    busy(here.hold(&mine));
    busy(here.assert_free(&mine));
    busy(here.can_delete(&mine));
    busy(here.rename(&mine, &wide("\\shared\\mine.txt"), false));
    let other = here
        .create_file(&wide("\\shared\\other.txt"), true)
        .unwrap();
    finish(&here, &other);
    let other = open(&here, "\\shared\\other.txt");
    busy(here.rename(&other, &wide(OLD), true));
    assert_eq!(text(&here, OLD), "old");
    assert_eq!(events.kinds(), ["IN_USE_ELSEWHERE"; 5]);

    finish(&there, &writer);
    tell(&there, &here);
    here.hold(&mine).unwrap();
    here.can_delete(&mine).unwrap();
}

/// Both opened it before they could know of each other. One has to be able to save.
#[test]
fn of_two_who_opened_the_same_file_one_may_go_on() {
    let (_dir, here, there) = devices();
    let (mine, theirs) = (open(&here, OLD), open(&there, OLD));
    here.hold(&mine).unwrap();
    there.hold(&theirs).unwrap();
    tell(&here, &there);
    tell(&there, &here);
    let results = [here.assert_free(&mine), there.assert_free(&theirs)];
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    // Who comes later has to wait for both.
    let third = view(here.vault_path());
    hear(&third);
    assert!(third.hold(&open(&third, OLD)).is_err());
}

fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_millis() as u64
}

#[test]
fn a_beacon_that_is_left_behind_or_damaged_or_gone_is_in_nobodys_way() {
    let (dir, here, there) = devices();
    let fs = open_fs(dir.path(), CryptoFsOptions::default());
    let stored = node(&here, OLD);
    let beacon = |beat, written| Beacon {
        id: new_beacon_id(),
        beat,
        written,
        open: vec![place(&here, &stored)],
        ..Beacon::default()
    };
    // Its device went away an hour ago.
    fs.write_beacon(&beacon(1, now() - LONG.as_millis() as u64))
        .unwrap();
    hear(&here);
    assert!(!here.is_in_use_elsewhere(&stored));
    // The clock of this one is an hour ahead.
    let ahead = beacon(1, now() + LONG.as_millis() as u64);
    fs.write_beacon(&ahead).unwrap();
    hear(&here);
    assert!(here.is_in_use_elsewhere(&stored));
    // Half of it is missing, nothing is known from it, and what was known stays.
    let file = dir
        .path()
        .join("beacons")
        .join(format!("{}.lock", ahead.id));
    let bytes = std::fs::read(&file).unwrap();
    std::fs::write(&file, &bytes[..bytes.len() / 2]).unwrap();
    hear(&here);
    hear(&there);
    assert!(here.is_in_use_elsewhere(&stored));
    assert!(!there.is_in_use_elsewhere(&stored));
    std::fs::write(&file, &bytes).unwrap();
    hear(&there);
    assert!(there.is_in_use_elsewhere(&stored));
    // Put there by somebody else under another name.
    std::fs::copy(
        &file,
        file.with_file_name(format!("{}.lock", new_beacon_id())),
    )
    .unwrap();
    std::fs::copy(&file, file.with_file_name(format!("{} (1).lock", ahead.id))).unwrap();
    std::fs::remove_file(&file).unwrap();
    hear(&here);
    assert!(!here.is_in_use_elsewhere(&stored));
    // Places that are none.
    let strange = Beacon {
        changes: ["../../x", "C:/a/b", "AA", "AA/B/C/D", "AA/../masterkey.c9r"]
            .iter()
            .zip(1..)
            .map(|(place, number)| (number, place.to_string()))
            .collect(),
        ..beacon(1, now())
    };
    fs.write_beacon(&strange).unwrap();
    assert!(here.look_at_beacons().unwrap().is_empty());
    assert_eq!(told(&here), []);
}

#[test]
fn if_changes_are_not_mentioned_any_more_everything_that_is_known_counts() {
    let (dir, here, _) = devices();
    let fs = open_fs(dir.path(), CryptoFsOptions::default());
    let beacon = Beacon {
        id: new_beacon_id(),
        beat: 7,
        written: now(),
        since: 5,
        ..Beacon::default()
    };
    fs.write_beacon(&beacon).unwrap();
    hear(&here);
    let told = told(&here);
    assert!(told.contains(&change(OLD, ChangeKind::Modified)));
    assert!(told.iter().all(|(_, kind)| *kind == ChangeKind::Modified));
}

#[test]
fn a_beacon_gives_nothing_away_and_a_reader_writes_none() {
    let (dir, here, there) = devices();
    let read_only = CryptoFsOptions {
        read_only: true,
        ..CryptoFsOptions::default()
    };
    let reader = VaultView::new(open_fs(dir.path(), read_only), LONG);
    reader.send_beacon(Instant::now()).unwrap();
    reader.end_beacon().unwrap();
    here.send_beacon(Instant::now()).unwrap();
    here.end_beacon().unwrap();
    let beacons = dir.path().join("beacons");
    assert!(!beacons.exists(), "nothing was done");

    write(&there, OLD, "new");
    tell(&there, &reader);
    let files: Vec<_> = std::fs::read_dir(&beacons).unwrap().collect();
    assert_eq!(files.len(), 1);
    let bytes = std::fs::read(files[0].as_ref().unwrap().path()).unwrap();
    let node = node(&there, OLD);
    let name = node.file_name().unwrap().to_str().unwrap();
    for secret in [&name[..12], "changes", there.beacon_id()] {
        let is_there = bytes.windows(secret.len()).any(|w| w == secret.as_bytes());
        assert!(!is_there, "{secret}");
    }
}

/// The real thing: nobody but the threads of the program does anything about beacons.
#[test]
fn two_running_programs_hear_of_each_other() {
    let (dir, here, there) = devices();
    let stored = node(&here, OLD);
    let (here, there) = (Arc::new(Session::new(here)), Arc::new(Session::new(there)));
    let refresher = Refresher::start(here.clone());
    let reports = refresher.reports();
    let _watch = DirWatch::start(dir.path(), move |report| match report {
        Report::Changed(changes) => reports.changed_in_vault(changes),
        _ => reports.missed(),
    })
    .unwrap();
    let _announcer = Announcer::start(there.clone());
    let wait_until = |in_use: bool| {
        let until = Instant::now() + PATIENCE;
        while here
            .with(|view| Ok(view.is_in_use_elsewhere(&stored)))
            .unwrap()
            != in_use
        {
            assert!(Instant::now() < until, "in use: {in_use}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let _writer = there
        .with(|view| {
            let writer = open(view, OLD);
            view.hold(&writer)?;
            Ok(writer)
        })
        .unwrap();
    wait_until(true);
    // Locking says that nothing is open any more.
    assert!(there.lock(PATIENCE).keys_gone);
    wait_until(false);
}

/// A program that ended without locking, and the next one on the same device.
#[test]
fn the_next_program_ends_the_beacon_of_the_one_before() {
    let (dir, here, there) = devices();
    let writer = open(&there, OLD);
    there.hold(&writer).unwrap();
    tell(&there, &here);
    let stored = node(&here, OLD);
    assert!(here.is_in_use_elsewhere(&stored));
    let next = view(dir.path());
    next.end_beacon_of(there.beacon_id()).unwrap();
    hear(&here);
    assert!(!here.is_in_use_elsewhere(&stored));
    assert!(next.end_beacon_of(&new_beacon_id()).is_err(), "none");
}
