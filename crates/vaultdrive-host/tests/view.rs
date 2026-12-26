//! What the drive shows and how it is taken away, without a drive.
#[path = "../../vaultdrive-core/tests/common/mod.rs"]
mod common;

use common::{expected_entries, open_fixture, FIXTURE_NAMES};
use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Barrier};
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use vaultdrive_core::fs::{CryptoFs, CryptoFsOptions};
use vaultdrive_core::{open_vault_with_key, CleartextPath, Masterkey, Storage};
use vaultdrive_host::session::Session;
use vaultdrive_host::view::{Found, LinkTarget, Node, OpenNode, VaultView};
use vaultdrive_host::watch::StorageWatch;
use vaultdrive_host::write_list::HostWriteList;

const LONG: Duration = Duration::from_secs(3600);
const PATIENCE: Duration = Duration::from_secs(60);

fn wide(path: &str) -> Vec<u16> {
    path.replace('/', "\\").encode_utf16().collect()
}

fn text(name: &[u16]) -> String {
    String::from_utf16(name).unwrap()
}

fn open_again(vault: &Path, options: CryptoFsOptions) -> CryptoFs {
    let key = common::fixture_meta(vault).masterkey_hex;
    let key = data_encoding::HEXLOWER.decode(key.as_bytes()).unwrap();
    let key = Masterkey::from_slice(&key).unwrap();
    CryptoFs::open(
        open_vault_with_key(&Storage::local(), vault, key).unwrap(),
        options,
    )
}

/// Like Windows, which has no capital for `ß`.
fn in_capitals(path: &str) -> String {
    let capital = |c: char| {
        let mut upper = c.to_uppercase();
        let first = upper.next().unwrap();
        upper.next().map_or(first, |_| c)
    };
    path.chars().map(capital).collect()
}

/// A fixture after `change`, seen read-only.
fn changed(name: &str, ttl: Duration, change: impl FnOnce(&CryptoFs)) -> (TempDir, VaultView) {
    let (dir, opened) = open_fixture(name);
    change(&CryptoFs::open(opened, CryptoFsOptions::default()));
    let options = CryptoFsOptions {
        read_only: true,
        ..CryptoFsOptions::default()
    };
    let view = VaultView::new(open_again(dir.path(), options), ttl);
    (dir, view)
}

fn view(name: &str) -> (TempDir, VaultView) {
    changed(name, LONG, |_| {})
}

fn node(view: &VaultView, path: &str) -> Node {
    match view.find(&wide(path)).unwrap() {
        Found::Node(node) => node,
        other => panic!("{path}: {other:?}"),
    }
}

fn read_all(view: &VaultView, open: &OpenNode) -> io::Result<Vec<u8>> {
    let (mut all, mut buf) = (Vec::new(), vec![0; 50_000]);
    loop {
        match view.read(open, &mut buf, all.len() as u64)? {
            0 => return Ok(all),
            n => all.extend_from_slice(&buf[..n]),
        }
    }
}

fn read(view: &VaultView, path: &str) -> io::Result<Vec<u8>> {
    let open = OpenNode::from(node(view, path));
    let data = read_all(view, &open);
    view.close(&open);
    data
}

fn names(view: &VaultView, dir: &str) -> Vec<(String, bool)> {
    view.list(&node(view, dir))
        .unwrap()
        .items
        .iter()
        .map(|i| (text(&i.name), i.aliased))
        .collect()
}

#[test]
fn every_fixture_is_shown_as_it_was_written() {
    for fixture in FIXTURE_NAMES {
        let (dir, view) = view(fixture);
        let expected = expected_entries(dir.path());
        for entry in &expected {
            let path = &entry.path;
            let found = node(&view, path);
            assert_eq!(text(&found.path), path.replace('/', "\\"), "{fixture}");
            let item = found.item.clone().unwrap();
            assert!(!item.aliased, "{fixture}{path}");
            assert_eq!(item.is_directory(), entry.kind == "dir", "{fixture}{path}");
            assert_eq!(
                item.link.is_some(),
                entry.kind == "symlink",
                "{fixture}{path}"
            );
            if entry.kind == "file" {
                assert_eq!(Some(item.attributes.size), entry.size, "{fixture}{path}");
                let hash = Sha256::digest(read(&view, path).unwrap());
                let hash = data_encoding::HEXLOWER.encode(&hash);
                assert_eq!(Some(hash), entry.sha256, "{fixture}{path}");
            }
            let shouted = node(&view, &in_capitals(path));
            assert_eq!(shouted.path, found.path, "{fixture}{path}");
        }
        // and nothing else
        let mut dirs = vec!["\\".to_string()];
        let mut shown = 0;
        while let Some(path) = dirs.pop() {
            for item in &view.list(&node(&view, &path)).unwrap().items {
                shown += 1;
                if item.is_directory() {
                    dirs.push(format!("{path}{}\\", text(&item.name)));
                }
            }
        }
        assert_eq!(shown, expected.len(), "{fixture}");
        assert_eq!(view.open_files(), 0);
    }
}

#[test]
fn missing_names_and_missing_folders_are_told_apart() {
    let (_dir, view) = view("symlinks");
    let find = |path: &str| view.find(&wide(path)).unwrap();
    assert!(matches!(find("\\nothing"), Found::NoSuchName));
    assert!(matches!(find("\\nothing\\below"), Found::NoSuchPath));
    assert!(matches!(find("\\target.txt\\below"), Found::NoSuchPath));
    assert!(matches!(
        view.find(&[b'\\' as u16, 0xd800]).unwrap(),
        Found::NoSuchName
    ));
    let root = node(&view, "\\");
    assert!(root.item.is_none() && root.is_directory());
    assert!(read(&view, "\\sub").is_err());
}

/// Names another client stored: impossible on Windows, equal but for case, or not composed.
#[test]
fn every_stored_name_is_listed_once_and_opens_its_own_file() {
    const DECOMPOSED: &str = "re\u{301}sume\u{301}.txt";
    let (_dir, view) = changed("nested", LONG, |fs| {
        let odd = CleartextPath::parse("/odd");
        fs.create_dir(&odd).unwrap();
        for name in [
            "a:b.txt", "a?b.txt", "CON", "end.", "Twin.txt", "twin.txt", "stand-in",
        ] {
            fs.write_file(&odd.join(name).unwrap(), name.as_bytes(), false)
                .unwrap();
        }
        fs.create_dir(&odd.join("dir:").unwrap()).unwrap();
        let below = odd.join("dir:").unwrap().join("below").unwrap();
        fs.write_file(&below, b"below", false).unwrap();
        // the core composes names, so this one is made by renaming its node
        let dir = fs.mapper().ciphertext_dir(&odd).unwrap();
        let from = fs.ciphertext_path(&odd.join("stand-in").unwrap()).unwrap();
        let name = fs.mapper().ciphertext_file_name(&dir.dir_id, DECOMPOSED);
        std::fs::rename(from, dir.path.join(name)).unwrap();
    });
    let listed = names(&view, "\\odd");
    assert_eq!(listed.len(), 8, "{listed:?}");
    let aliased = listed.iter().filter(|(_, aliased)| *aliased).count();
    assert_eq!(aliased, 6, "{listed:?}");
    let mut contents = Vec::new();
    for (name, _) in listed.iter().filter(|(name, _)| !name.starts_with("dir_")) {
        contents.push(text_of(&view, &format!("\\odd\\{name}")));
    }
    contents.sort();
    assert_eq!(
        contents,
        ["CON", "Twin.txt", "a:b.txt", "a?b.txt", "end.", "stand-in", "twin.txt"]
    );
    assert_eq!(text_of(&view, "\\odd\\TWIN.TXT"), "Twin.txt");
    for name in [DECOMPOSED, "r\u{e9}sum\u{e9}.txt", "R\u{c9}SUM\u{c9}.TXT"] {
        assert_eq!(text_of(&view, &format!("\\odd\\{name}")), "stand-in");
    }
    let dir = &listed
        .iter()
        .find(|(n, _)| n.starts_with("dir_"))
        .unwrap()
        .0;
    assert_eq!(text_of(&view, &format!("\\odd\\{dir}\\below")), "below");
}

fn text_of(view: &VaultView, path: &str) -> String {
    String::from_utf8(read(view, path).unwrap()).unwrap()
}

#[test]
fn links_to_files_are_followed_and_others_say_why_not() {
    let (_dir, view) = view("symlinks");
    let link = |name: &str| node(&view, name).item.unwrap().link;
    for name in ["\\relative-link", "\\absolute-link"] {
        assert_eq!(link(name), Some(LinkTarget::File));
        assert_eq!(node(&view, name).item.unwrap().attributes.size, 12);
        assert_eq!(
            read(&view, name).unwrap(),
            read(&view, "\\target.txt").unwrap()
        );
    }
    assert_eq!(link("\\dir-link"), Some(LinkTarget::Directory));
    let e = read(&view, "\\dir-link").unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::Unsupported);
    assert_eq!(link("\\dangling"), Some(LinkTarget::Broken));
    let e = read(&view, "\\dangling").unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotFound);
}

/// The name of a link and its folder, and what is below it, only exist decomposed; next to each is
/// something else under the composed name.
#[test]
fn links_with_decomposed_names_do_not_lead_to_composed_siblings() {
    const FOLDER: (&str, &str) = ("\u{e9}", "e\u{301}");
    let (_dir, view) = changed("nested", LONG, |fs| {
        let path = |p: &str| CleartextPath::parse(p);
        let decompose = |parent: &str, stand_in: &str, name: &str| {
            let dir = fs.mapper().ciphertext_dir(&path(parent)).unwrap();
            let from = fs.mapper().ciphertext_file_path(&path(stand_in)).unwrap();
            let name = fs.mapper().ciphertext_file_name(&dir.dir_id, name);
            std::fs::rename(from.raw_path(), dir.path.join(name)).unwrap();
        };
        for (folder, text) in [("/stand-in", "right"), ("/\u{e9}", "wrong")] {
            fs.create_dir(&path(folder)).unwrap();
            let file = path(&format!("{folder}/file"));
            fs.write_file(&file, text.as_bytes(), false).unwrap();
        }
        fs.write_file(&path("/stand-in/\u{e9}"), b"wrong", false)
            .unwrap();
        fs.create_symlink(&path("/stand-in/link"), "./file")
            .unwrap();
        decompose("/stand-in", "/stand-in/link", FOLDER.1);
        decompose("/", "/stand-in", FOLDER.1);
        let through = format!("/{}/../{0}/{0}", FOLDER.1);
        fs.create_symlink(&path("/through"), &through).unwrap();
        fs.create_symlink(&path("/composed"), "/\u{e9}/file")
            .unwrap();
        fs.create_symlink(&path("/loop"), "loop").unwrap();
    });
    // The composed folder comes first or second, but only one of the two keeps the name.
    let folders: Vec<String> = names(&view, "\\")
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| name.starts_with(FOLDER.0) || name.starts_with(FOLDER.1))
        .collect();
    assert_eq!(folders.len(), 2);
    let mut found = Vec::new();
    for folder in &folders {
        for (name, _) in names(&view, &format!("\\{folder}")) {
            let path = format!("\\{folder}\\{name}");
            if node(&view, &path).item.unwrap().link.is_some() {
                found.push(text_of(&view, &path));
            }
        }
    }
    assert_eq!(found, ["right"]);
    assert_eq!(text_of(&view, "\\through"), "right");
    assert_eq!(text_of(&view, "\\composed"), "wrong");
    let looped = node(&view, "\\loop").item.unwrap();
    assert_eq!(looped.link, Some(LinkTarget::Broken));
    assert!(looped.file().is_err());
}

/// The decomposed target is there but damaged; the link must not open the composed file instead.
#[test]
fn a_link_to_a_damaged_file_leads_nowhere_else() {
    let (_dir, view) = changed("nested", LONG, |fs| {
        let path = |p: &str| CleartextPath::parse(p);
        fs.write_file(&path("/\u{e9}"), b"another file", false)
            .unwrap();
        let root = fs.root_directory();
        let name = fs.mapper().ciphertext_file_name(&root.dir_id, "e\u{301}");
        std::fs::create_dir(root.path.join(name)).unwrap(); // a node without any type file
        fs.create_symlink(&path("/link"), "e\u{301}").unwrap();
    });
    let link = node(&view, "\\link").item.unwrap();
    assert_eq!(link.link, Some(LinkTarget::Broken));
    assert!(read(&view, "\\link").is_err());
}

#[test]
fn looking_at_a_file_does_not_open_it() {
    let (_dir, view) = view("symlinks");
    let open = OpenNode::from(node(&view, "\\target.txt"));
    assert_eq!(view.file_info(&open).unwrap().size, 12);
    assert_eq!(view.open_files(), 0);
    let again = OpenNode::from(node(&view, "\\target.txt"));
    assert_eq!(read_all(&view, &open).unwrap().len(), 12);
    assert_eq!(read_all(&view, &again).unwrap().len(), 12);
    assert_eq!(view.open_files(), 2);
    assert_eq!(view.file_info(&open).unwrap().size, 12);
    view.close(&open);
    view.close(&open);
    assert_eq!(view.open_files(), 1);
    assert_eq!(read_all(&view, &again).unwrap().len(), 12);
}

#[test]
fn a_listing_is_kept_for_its_time_and_then_read_again() {
    for (ttl, sees_it) in [(LONG, false), (Duration::ZERO, true)] {
        let (dir, view) = changed("symlinks", ttl, |_| {});
        let before = names(&view, "\\").len();
        open_again(dir.path(), CryptoFsOptions::default())
            .write_file(&CleartextPath::parse("/new"), b"new", false)
            .unwrap();
        assert_eq!(names(&view, "\\").len() > before, sees_it);
        let new = view.find(&wide("\\new")).unwrap();
        assert_eq!(matches!(new, Found::Node(_)), sees_it);
    }
}

#[test]
fn locking_takes_the_vault_from_everybody_who_reads() {
    let (_dir, view) = view("sizes");
    let session = Arc::new(Session::new(view));
    let reads = Arc::new(AtomicUsize::new(0));
    let (reading, started) = mpsc::channel();
    // Everybody has opened the file before the lock: the reads are what it interrupts.
    let all_open = Arc::new(Barrier::new(5));
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let (session, reads, reading) = (session.clone(), reads.clone(), reading.clone());
            let all_open = all_open.clone();
            std::thread::spawn(move || {
                let largest = |view: &VaultView| {
                    let listing = view.list(&node(view, "\\"))?;
                    let item = listing.items.iter().max_by_key(|i| i.attributes.size);
                    Ok(node(view, &format!("\\{}", text(&item.unwrap().name))))
                };
                let open = OpenNode::from(session.with(largest).unwrap());
                all_open.wait();
                loop {
                    match session.with(|view| read_all(view, &open)) {
                        Ok(_) => {
                            reads.fetch_add(1, Ordering::SeqCst);
                            let _ = reading.send(());
                        }
                        Err(e) => return e.kind(),
                    }
                }
            })
        })
        .collect();
    all_open.wait();
    for _ in 0..8 {
        started.recv_timeout(PATIENCE).unwrap();
    }
    let locked = session.lock(PATIENCE);
    assert!(locked.keys_gone);
    locked.saved.unwrap();
    for reader in readers {
        assert_eq!(reader.join().unwrap(), io::ErrorKind::NotConnected);
    }
    assert!(session.is_locked());
    assert!(session.lock(Duration::ZERO).keys_gone, "again");
}

#[test]
fn locking_does_not_wait_forever_for_a_read_that_hangs() {
    let (_dir, view) = view("symlinks");
    let session = Arc::new(Session::new(view));
    let (inside, is_inside) = mpsc::channel();
    let (go_on, may_go_on) = mpsc::channel::<()>();
    let hanging = {
        let session = session.clone();
        std::thread::spawn(move || {
            session.with(|_| {
                inside.send(()).unwrap();
                let _ = may_go_on.recv();
                Ok(())
            })
        })
    };
    is_inside.recv_timeout(PATIENCE).unwrap();
    let locked = session.lock(Duration::from_millis(100));
    assert!(!locked.keys_gone);
    assert!(session.with(|_| Ok(())).is_err());
    drop(go_on);
    let late = hanging.join().unwrap().unwrap_err();
    assert_eq!(late.kind(), io::ErrorKind::NotConnected, "nothing gets out");
}

#[test]
fn a_failure_finds_out_that_the_storage_is_gone() {
    let (dir, view) = changed("nested", Duration::ZERO, |_| {});
    let session = Session::new(view);
    let root_file = dir.path().join("vault.cryptomator");
    let (lost, noticed) = mpsc::channel();
    let watch = StorageWatch::start(
        LONG,
        move || root_file.exists(),
        move || {
            lost.send(()).unwrap();
        },
    );
    session.report_failures_to(watch.poke());
    let list = || session.with(|view| view.list(&node(view, "\\")).map(|_| ()));
    list().unwrap();
    std::fs::remove_dir_all(dir.path()).unwrap();
    list().unwrap_err();
    noticed.recv_timeout(PATIENCE).unwrap();
    assert!(session.lock(PATIENCE).keys_gone);
}

fn writable_view(name: &str, change: impl FnOnce(&CryptoFs)) -> (TempDir, VaultView) {
    let (dir, opened) = open_fixture(name);
    change(&CryptoFs::open(opened, CryptoFsOptions::default()));
    let view = VaultView::new(open_again(dir.path(), CryptoFsOptions::default()), LONG);
    (dir, view)
}

#[test]
fn d9_aliased_entries_refuse_changes_while_inside_aliased_folder_works() {
    let (_dir, view) = writable_view("nested", |fs| {
        let odd = CleartextPath::parse("/odd");
        fs.create_dir(&odd).unwrap();
        fs.write_file(&odd.join("a:b.txt").unwrap(), b"orig", false)
            .unwrap();
        fs.create_dir(&odd.join("dir:").unwrap()).unwrap();
    });
    let listed = names(&view, "\\odd");
    let aliased_file = &listed
        .iter()
        .find(|(n, a)| *a && n.starts_with("a_b"))
        .unwrap()
        .0;
    let aliased_dir = &listed
        .iter()
        .find(|(n, a)| *a && n.starts_with("dir_"))
        .unwrap()
        .0;

    let open = OpenNode::from(node(&view, &format!("\\odd\\{aliased_file}")));
    assert_eq!(
        view.write(&open, b"x", 0, false, false).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        view.set_file_size(&open, 0, false).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        view.set_times(&open, Some(SystemTime::now()), None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        view.can_delete(&open).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        view.delete(&open).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        view.rename(&open, &wide("\\odd\\clean.txt"), false)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    view.close(&open);

    // New names that would need an alias cannot be created.
    for bad in ["\\odd\\x:y.txt", "\\odd\\CON", "\\odd\\dot."] {
        assert_eq!(
            view.create_file(&wide(bad), true).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
            "{bad}"
        );
    }

    // Entries inside an aliased folder can be created, written, renamed and deleted.
    let inside = format!("\\odd\\{aliased_dir}\\note.txt");
    let created = view.create_file(&wide(&inside), true).unwrap();
    view.write(&created, b"inside", 0, false, false).unwrap();
    view.cleanup(&created).unwrap();
    view.close(&created);
    assert_eq!(text_of(&view, &inside), "inside");

    let moved_from = OpenNode::from(node(&view, &inside));
    let moved_to = format!("\\odd\\{aliased_dir}\\renamed.txt");
    view.rename(&moved_from, &wide(&moved_to), false).unwrap();
    view.delete(&moved_from).unwrap();
    assert!(matches!(
        view.find(&wide(&moved_to)).unwrap(),
        Found::NoSuchName
    ));
}

#[test]
fn d9_file_links_write_through_and_rename_or_delete_the_link_itself() {
    let (_dir, view) = writable_view("symlinks", |_| {});
    let link = OpenNode::from(node(&view, "\\relative-link"));
    view.write(&link, b"updated", 0, false, false).unwrap();
    view.cleanup(&link).unwrap();
    view.close(&link);
    assert!(text_of(&view, "\\target.txt").starts_with("updated"));

    let link2 = OpenNode::from(node(&view, "\\relative-link"));
    view.rename(&link2, &wide("\\moved-link"), false).unwrap();
    assert!(matches!(
        view.find(&wide("\\relative-link")).unwrap(),
        Found::NoSuchName
    ));
    assert!(text_of(&view, "\\moved-link").starts_with("updated"));
    // also when the contents were read through it before
    view.read(&link2, &mut [0; 4], 0).unwrap();
    view.delete(&link2).unwrap();
    assert!(matches!(
        view.find(&wide("\\moved-link")).unwrap(),
        Found::NoSuchName
    ));
    assert!(text_of(&view, "\\target.txt").starts_with("updated"));
}

#[test]
fn d12_unsaved_sizes_and_times_show_in_listings_and_other_handles() {
    let (_dir, view) = writable_view("nested", |_| {});
    let writer = view.create_file(&wide("\\live.bin"), true).unwrap();
    view.write(&writer, b"1234567890", 0, false, false).unwrap();

    // Listing reflects unsaved size immediately.
    let listing = view.list(&node(&view, "\\")).unwrap();
    let item = listing
        .items
        .iter()
        .find(|i| text(&i.name) == "live.bin")
        .unwrap();
    assert_eq!(item.attributes.size, 10);

    // A second handle that never read or wrote sees the live size and mtime.
    let observer = OpenNode::from(node(&view, "\\live.bin"));
    assert_eq!(view.file_info(&observer).unwrap().size, 10);
    let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    view.set_times(&writer, Some(t), None).unwrap();
    assert_eq!(view.file_info(&observer).unwrap().modified, Some(t));

    view.close(&observer);
    view.cleanup(&writer).unwrap();
    view.close(&writer);
    assert_eq!(text_of(&view, "\\live.bin"), "1234567890");
}

#[test]
fn d7_d10_create_rename_truncate_delete_and_decomposed_names() {
    const DECOMPOSED: &str = "re\u{301}sume\u{301}.txt";
    let (_dir, view) = writable_view("nested", |fs| {
        fs.write_file(&CleartextPath::parse("/stand-in"), b"old", false)
            .unwrap();
        let root = fs.root_directory();
        let from = fs
            .ciphertext_path(&CleartextPath::parse("/stand-in"))
            .unwrap();
        let name = fs.mapper().ciphertext_file_name(&root.dir_id, DECOMPOSED);
        std::fs::rename(from, root.path.join(name)).unwrap();
    });

    // Decomposed name can be modified and renamed through its node.
    let dec = OpenNode::from(node(&view, "\\r\u{e9}sum\u{e9}.txt"));
    view.write(&dec, b"new!", 0, false, false).unwrap();
    view.cleanup(&dec).unwrap();
    view.close(&dec);
    assert_eq!(text_of(&view, &format!("\\{DECOMPOSED}")), "new!");

    // Case-only rename, truncate, extend, and directory delete checks.
    let dir_node = view.create_dir(&wide("\\work")).unwrap();
    let f = view.create_file(&wide("\\work\\a.txt"), true).unwrap();
    view.write(&f, b"abcdef", 0, false, false).unwrap();
    view.set_file_size(&f, 3, false).unwrap();
    view.cleanup(&f).unwrap();
    view.close(&f);
    assert_eq!(text_of(&view, "\\work\\a.txt"), "abc");

    let f2 = OpenNode::from(node(&view, "\\work\\a.txt"));
    view.rename(&f2, &wide("\\work\\A.txt"), false).unwrap();
    assert_eq!(text(&node(&view, "\\work\\a.txt").path), "\\work\\A.txt");
    assert_eq!(
        view.can_delete(&dir_node).unwrap_err().kind(),
        io::ErrorKind::DirectoryNotEmpty
    );
    view.delete(&f2).unwrap();
    view.can_delete(&dir_node).unwrap();
    view.delete(&dir_node).unwrap();
}

#[test]
fn d14_forced_lock_with_vanished_storage_keeps_unsaved_on_write_list() {
    let (dir, opened) = open_fixture("nested");
    drop(opened);
    let list_dir = TempDir::new().unwrap();
    let (list, check) = HostWriteList::in_dir(list_dir.path(), dir.path()).unwrap();
    assert_eq!(check, 0);
    let list = Arc::new(list);
    let fs = open_again(
        dir.path(),
        CryptoFsOptions {
            write_list: list.clone(),
            ..CryptoFsOptions::default()
        },
    );
    let session = Session::new(VaultView::new(fs, LONG));
    let open = session
        .with(|v| v.create_file(&wide("\\in-flight.bin"), true))
        .unwrap();
    session
        .with(|v| v.write(&open, b"unsaved", 0, false, false))
        .unwrap();
    assert_eq!(list.remaining(), 1);

    // Storage vanishes while the write is open; forced lock cannot save it, so it stays listed.
    std::fs::remove_dir_all(dir.path()).unwrap();
    let locked = session.lock(PATIENCE);
    assert!(locked.keys_gone);
    assert!(locked.saved.is_err());
    assert_eq!(list.remaining(), 1);
}
