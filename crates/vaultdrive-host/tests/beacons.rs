//! Two devices have the same vault open and tell each other what they do.
#![cfg(windows)]
#[path = "../../vaultdrive-core/tests/common/mod.rs"]
mod common;

use common::open_fixture;
use std::cell::Cell;
use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use vaultdrive_core::fs::{
    new_beacon_id, Beacon, Change, CryptoFs, CryptoFsOptions, EventCollector,
};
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
    let look = view.look_at_beacons(&HashSet::new(), true).unwrap();
    refresh(view, look.affected);
}

fn refresh(view: &VaultView, affected: HashSet<PathBuf>) {
    for dir in affected {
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
    busy(here.write(&mine, b"x", 0, false, false).map(|_| ()));
    busy(here.set_file_size(&mine, 0, false));
    busy(here.can_delete(&mine));
    busy(here.rename(&mine, &wide("\\shared\\mine.txt"), false));
    let other = here
        .create_file(&wide("\\shared\\other.txt"), true)
        .unwrap();
    finish(&here, &other);
    let other = open(&here, "\\shared\\other.txt");
    busy(here.rename(&other, &wide(OLD), true));
    assert_eq!(text(&here, OLD), "old");
    assert_eq!(events.kinds(), ["IN_USE_ELSEWHERE"; 6]);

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
    let results = [
        here.write(&mine, b"here", 0, false, false),
        there.write(&theirs, b"over there", 0, false, false),
    ];
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let resized = [
        here.set_file_size(&mine, 1, false),
        there.set_file_size(&theirs, 1, false),
    ];
    assert_eq!(
        results.map(|r| r.is_ok()),
        resized.map(|r| r.is_ok()),
        "the same one"
    );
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
    // Half of it is missing: it locks nothing until the rest is there again.
    let file = dir
        .path()
        .join("beacons")
        .join(format!("{}.lock", ahead.id));
    let bytes = std::fs::read(&file).unwrap();
    std::fs::write(&file, &bytes[..bytes.len() / 2]).unwrap();
    for view in [&here, &there] {
        let look = view.look_at_beacons(&HashSet::new(), true).unwrap();
        assert!(look.is_unsettled);
        assert!(!view.is_in_use_elsewhere(&stored));
    }
    std::fs::write(&file, &bytes).unwrap();
    for view in [&here, &there] {
        hear(view);
        assert!(view.is_in_use_elsewhere(&stored));
    }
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
            .map(|(place, number)| Change {
                number,
                place: place.to_string(),
                mark: None,
            })
            .collect(),
        last: 5,
        ..beacon(1, now())
    };
    fs.write_beacon(&strange).unwrap();
    let look = here.look_at_beacons(&HashSet::new(), true).unwrap();
    assert!(look.affected.is_empty());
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
        last: 4,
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

/// The beacon is there first, and what it speaks of follows without a trace.
#[test]
fn a_change_that_arrives_later_and_does_not_show_is_told_when_it_is_there() {
    let (_dir, here, there) = devices();
    let stored = node(&here, OLD);
    let time = std::fs::metadata(&stored).unwrap().modified().unwrap();
    let arrive = |bytes: &[u8]| {
        let file = std::fs::OpenOptions::new().write(true).open(&stored);
        let mut file = file.unwrap();
        std::io::Write::write_all(&mut file, bytes).unwrap();
        file.set_modified(time).unwrap();
    };
    let before = std::fs::read(&stored).unwrap();
    write(&there, OLD, "new");
    let after = std::fs::read(&stored).unwrap();
    assert_eq!(before.len(), after.len());

    arrive(&before);
    tell(&there, &here);
    assert_eq!(told(&here), [change(OLD, ChangeKind::Modified)]);
    assert_eq!(text(&here, OLD), "old");
    let later = |seconds| Instant::now() + Duration::from_secs(seconds);
    refresh(&here, here.look_at_pending(later(6)));
    assert_eq!(told(&here), []);
    arrive(&after);
    refresh(&here, here.look_at_pending(later(60)));
    assert_eq!(told(&here), [change(OLD, ChangeKind::Modified)]);
    assert_eq!(text(&here, OLD), "new");
    refresh(&here, here.look_at_pending(later(120)));
    assert_eq!(told(&here), []);
}

/// Setting a time here says nothing about contents that are still on their way.
#[test]
fn what_is_done_here_does_not_shorten_the_search_for_a_change() {
    let (_dir, here, there) = devices();
    let stored = node(&here, OLD);
    let time = std::fs::metadata(&stored).unwrap().modified().unwrap();
    let arrive = |bytes: &[u8]| {
        let file = std::fs::OpenOptions::new().write(true).open(&stored);
        let mut file = file.unwrap();
        std::io::Write::write_all(&mut file, bytes).unwrap();
        file.set_modified(time).unwrap();
    };
    let before = std::fs::read(&stored).unwrap();
    write(&there, OLD, "new");
    let after = std::fs::read(&stored).unwrap();
    arrive(&before);
    tell(&there, &here);
    told(&here);

    let toucher = open(&here, OLD);
    let accessed = Some(SystemTime::now());
    here.set_times(&toucher, None, accessed).unwrap();
    finish(&here, &toucher);
    here.send_beacon(Instant::now()).unwrap();
    told(&here);
    let start = Instant::now();
    for minute in 1..=15 {
        let now = start + Duration::from_secs(60 * minute);
        refresh(&here, here.look_at_pending(now));
        assert_eq!(told(&here), [], "nothing arrived by minute {minute}");
    }
    arrive(&after);
    refresh(
        &here,
        here.look_at_pending(start + Duration::from_secs(20 * 60)),
    );
    assert_eq!(told(&here), [change(OLD, ChangeKind::Modified)]);
    assert_eq!(text(&here, OLD), "new");
}

/// It becomes known only after the system was told that the file may be deleted.
#[test]
fn a_file_that_is_in_use_by_now_is_neither_deleted_nor_replaced() {
    let (_dir, here, there) = devices();
    let mine = open(&here, OLD);
    here.can_delete(&mine).unwrap();
    let writer = open(&there, OLD);
    there.hold(&writer).unwrap();
    // And one that is not listed here yet.
    let new = there.create_file(&wide("\\shared\\new.txt"), true).unwrap();
    there.hold_new(&new);
    there.write(&new, b"new", 0, false, false).unwrap();
    there.flush(&new).unwrap();
    let later = LATER.get() + Duration::from_secs(6);
    LATER.set(later);
    there.send_beacon(Instant::now() + later).unwrap();
    here.look_at_beacons(&HashSet::new(), true).unwrap();
    let busy = |result: std::io::Result<()>| {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::ResourceBusy);
    };
    busy(here.delete(&mine));
    let other = here
        .create_file(&wide("\\shared\\other.txt"), true)
        .unwrap();
    finish(&here, &other);
    let other = open(&here, "\\shared\\other.txt");
    busy(here.rename(&other, &wide("\\shared\\new.txt"), true));
    assert_eq!(text(&here, OLD), "old");
}

#[test]
fn a_file_that_is_replaced_in_two_steps_is_told() {
    let (_dir, here, there) = devices();
    let new = there.create_file(&wide("\\shared\\new.txt"), true).unwrap();
    there.write(&new, b"new", 0, false, false).unwrap();
    finish(&there, &new);
    tell(&there, &here);
    here.take_changes();
    let new = open(&there, "\\shared\\new.txt");
    there
        .rename(&new, &wide("\\shared\\OLD.txt"), true)
        .unwrap();
    tell(&there, &here);
    assert_eq!(names(&here), ["OLD.txt"]);
    let told = told(&here);
    assert!(told.contains(&change("\\shared\\OLD.txt", ChangeKind::Added)));
    assert!(told.contains(&change(OLD, ChangeKind::Removed)));
}

#[test]
fn the_time_of_a_folder_is_told_if_somebody_set_it() {
    let (_dir, here, there) = devices();
    let Found::Node(root) = here.find(&wide("\\")).unwrap() else {
        panic!("no root");
    };
    here.list(&root).unwrap();
    let folder = open(&there, "\\shared");
    there
        .set_times(&folder, Some(UNIX_EPOCH + LONG), None)
        .unwrap();
    tell(&there, &here);
    assert_eq!(told(&here), [change("\\shared", ChangeKind::Modified)]);
}

/// What was not saved yet when the vault was locked.
#[test]
fn the_last_words_mention_what_locking_saved() {
    let (_dir, here, there) = devices();
    let there = Session::new(there);
    there
        .with(|view| {
            let writer = open(view, OLD);
            view.hold(&writer)?;
            view.write(&writer, b"new", 0, false, false)
        })
        .unwrap();
    let locked = there.lock(PATIENCE);
    assert!(locked.saved.is_ok() && locked.keys_gone);
    hear(&here);
    assert_eq!(told(&here), [change(OLD, ChangeKind::Modified)]);
    assert!(!here.is_in_use_elsewhere(&node(&here, OLD)));
    assert_eq!(text(&here, OLD), "new");
}

/// Two beacons that look the same from outside.
#[test]
fn a_beacon_is_read_again_although_it_looks_the_same() {
    let (dir, here, _) = devices();
    let fs = open_fs(dir.path(), CryptoFsOptions::default());
    let stored = node(&here, OLD);
    let id = new_beacon_id();
    let time = SystemTime::now();
    let say = |beat, open: &str| {
        let beacon = Beacon {
            id: id.clone(),
            beat,
            written: now(),
            open: vec![open.to_string()],
            ..Beacon::default()
        };
        fs.write_beacon(&beacon).unwrap();
        let path = dir.path().join("beacons").join(format!("{id}.lock"));
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(time).unwrap();
        file.metadata().unwrap().len()
    };
    let place = place(&here, &stored);
    let (folder, name) = place.rsplit_once('/').unwrap();
    let other = format!(
        "{folder}/{}{}",
        if name.starts_with('x') { 'y' } else { 'x' },
        &name[1..]
    );
    let length = say(1, &other);
    hear(&here);
    for (beat, all, reported) in [(2, true, false), (4, false, true)] {
        assert_eq!(say(beat, &place), length);
        here.look_at_beacons(&HashSet::new(), false).unwrap();
        assert!(!here.is_in_use_elsewhere(&stored), "nothing to see");
        let reported = if reported { vec![id.clone()] } else { vec![] };
        let reported = reported.into_iter().collect();
        here.look_at_beacons(&reported, all).unwrap();
        assert!(here.is_in_use_elsewhere(&stored));
        say(beat + 1, &other);
        hear(&here);
    }
}

/// Another program rewrites the file between its opening and the first read.
#[test]
fn who_opened_a_file_never_gets_the_contents_of_another_one() {
    let (_dir, here, there) = devices();
    let stored = node(&here, OLD);
    let other = there
        .create_file(&wide("\\shared\\other.txt"), true)
        .unwrap();
    there.write(&other, b"new", 0, false, false).unwrap();
    finish(&there, &other);
    let other = std::fs::read(node(&there, "\\shared\\other.txt")).unwrap();
    let reader = open(&here, OLD);
    here.open_contents(&reader).unwrap();
    std::fs::write(&stored, other).unwrap(); // the same file, with another header
    let mut buf = [0; 3];
    assert!(here.read(&reader, &mut buf, 0).is_err());
    here.close(&reader);
    assert_eq!(text(&here, OLD), "new");
}

/// Two devices that opened `OLD` for writing before they knew of each other; the first one wins.
fn rivals() -> (TempDir, [(VaultView, OpenNode); 2]) {
    let (dir, here, there) = devices();
    let mut both = [here, there].map(|view| {
        let writer = open(&view, OLD);
        view.hold(&writer).unwrap();
        (view, writer)
    });
    both.sort_by(|(a, _), (b, _)| a.beacon_id().cmp(b.beacon_id()));
    (dir, both)
}

fn is_busy(result: std::io::Result<()>) -> bool {
    result.is_err_and(|e| e.kind() == ErrorKind::ResourceBusy)
}

/// Both saved in turn. After they heard of each other, the next save of one of them would cut off
/// what the other one just wrote.
#[test]
fn who_has_to_wait_does_not_begin_another_save() {
    let (_dir, [(first, winner), (second, loser)]) = rivals();
    second.write(&loser, b"bbb", 0, false, false).unwrap();
    second.flush(&loser).unwrap();
    first.write(&winner, b"AAA", 0, false, false).unwrap();
    first.flush(&winner).unwrap();
    tell(&first, &second);
    assert!(is_busy(second.set_file_size(&loser, 0, false)));
    assert!(is_busy(
        second.write(&loser, b"b", 0, false, false).map(|_| ())
    ));
    tell(&second, &first);
    first.write(&winner, b"AAAA", 0, false, false).unwrap();
    finish(&first, &winner);
    second.close(&loser);
    assert_eq!(text(&second, OLD), "AAAA");
}

#[test]
fn a_save_is_not_stopped_halfway_but_nothing_else_counts_as_one() {
    let (_dir, [(first, _winner), (second, loser)]) = rivals();
    // None of this changes the contents.
    second.set_file_size(&loser, 100, true).unwrap();
    second.write(&loser, b"", 0, false, false).unwrap();
    tell(&first, &second);
    assert!(is_busy(
        second.write(&loser, b"b", 0, false, false).map(|_| ())
    ));

    let (_dir, [(first, _winner), (second, loser)]) = rivals();
    second.set_file_size(&loser, 0, false).unwrap();
    tell(&first, &second);
    second.write(&loser, b"all of", 0, false, false).unwrap();
    second.write(&loser, b" it", 6, false, false).unwrap();
    second.flush(&loser).unwrap();
    assert!(is_busy(second.set_file_size(&loser, 0, false)));
    assert_eq!(text(&second, OLD), "all of it");
}

/// A handle that is closed without a flush leaves nothing behind for the next one to go on with.
#[test]
fn a_save_belongs_to_who_makes_it() {
    let (_dir, [(first, winner), (second, loser)]) = rivals();
    let other = open(&second, OLD);
    second.hold(&other).unwrap();
    second.open_contents(&other).unwrap();
    second.write(&loser, b"bbb", 0, false, false).unwrap();
    finish(&second, &loser);
    first.write(&winner, b"AAA", 0, false, false).unwrap();
    first.flush(&winner).unwrap();
    tell(&first, &second);
    assert!(is_busy(second.set_file_size(&other, 0, false)));
    assert!(is_busy(
        second.write(&other, b"b", 0, false, false).map(|_| ())
    ));
    second.close(&other);
    assert_eq!(text(&second, OLD), "AAA");
}

/// Nor does somebody else's flush stop it halfway.
#[test]
fn a_save_is_neither_shared_nor_ended_by_another_handle() {
    let (_dir, [(first, _winner), (second, loser)]) = rivals();
    let other = open(&second, OLD);
    second.hold(&other).unwrap();
    second.open_contents(&other).unwrap();
    second.set_file_size(&loser, 0, false).unwrap();
    tell(&first, &second);
    assert!(is_busy(
        second.write(&other, b"b", 0, false, false).map(|_| ())
    ));
    second.flush(&other).unwrap();
    second.write(&loser, b"all", 0, false, false).unwrap();
    second.flush(&loser).unwrap();
    assert!(is_busy(second.set_file_size(&loser, 0, false)));
    assert_eq!(text(&second, OLD), "all");
}

/// Somebody is still at it when the vault is locked, and gets it done just before the time is up.
#[test]
fn the_last_words_come_after_the_last_change() {
    let (_dir, here, there) = devices();
    let there = Arc::new(Session::new(there));
    let patience = Duration::from_secs(8);
    let (inside, is_inside) = std::sync::mpsc::channel();
    let late = {
        let there = there.clone();
        std::thread::spawn(move || {
            let _ = there.with(|view| {
                inside.send(()).unwrap();
                std::thread::sleep(patience * 13 / 16);
                view.create_dir(&wide("\\shared\\late")).map(|_| ())
            });
        })
    };
    is_inside.recv_timeout(PATIENCE).unwrap();
    let locked = there.lock(patience);
    late.join().unwrap();
    assert!(locked.saved.is_ok() && locked.keys_gone);
    hear(&here);
    let late = change("\\shared\\late", ChangeKind::Added);
    assert_eq!(told(&here), [late]);
}
