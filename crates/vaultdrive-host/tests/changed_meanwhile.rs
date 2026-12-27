//! What is opened on the drive is one file, whatever happens to its name meanwhile, and links lead
//! where they lead now.
#[path = "../../vaultdrive-core/tests/common/mod.rs"]
mod common;

use common::open_fixture;
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use vaultdrive_core::fs::{CryptoFs, CryptoFsOptions};
use vaultdrive_core::{encrypt_all, open_vault_with_key, CleartextPath, Masterkey, OsRng, Storage};
use vaultdrive_host::session::unsaved_message;
use vaultdrive_host::view::{Found, LinkTarget, Node, OpenNode, VaultView};

fn wide(path: &str) -> Vec<u16> {
    path.replace('/', "\\").encode_utf16().collect()
}

fn vault(fill: impl FnOnce(&CryptoFs)) -> (TempDir, VaultView) {
    let (dir, opened) = open_fixture("nested");
    drop(opened);
    fill(&open_fs(dir.path()));
    let view = VaultView::new(open_fs(dir.path()), Duration::from_secs(3600));
    (dir, view)
}

fn open_fs(vault: &Path) -> CryptoFs {
    let hex = common::fixture_meta(vault).masterkey_hex;
    let raw = data_encoding::HEXLOWER.decode(hex.as_bytes()).unwrap();
    let key = Masterkey::from_slice(&raw).unwrap();
    let opened = open_vault_with_key(&Storage::local(), vault, key).unwrap();
    CryptoFs::open(opened, CryptoFsOptions::default())
}

fn put(fs: &CryptoFs, path: &str, text: &str) {
    fs.write_file(&CleartextPath::parse(path), text.as_bytes(), false)
        .unwrap();
}

fn node(view: &VaultView, path: &str) -> Node {
    match view.find(&wide(path)).unwrap() {
        Found::Node(n) => n,
        other => panic!("{path}: {other:?}"),
    }
}

fn open(view: &VaultView, path: &str) -> OpenNode {
    view.open_node(node(view, path), true).unwrap()
}

fn read(view: &VaultView, open: &OpenNode) -> String {
    let mut buf = [0u8; 4096];
    let n = view.read(open, &mut buf, 0).unwrap();
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

fn text(view: &VaultView, path: &str) -> String {
    let open = OpenNode::from(node(view, path));
    let text = read(view, &open);
    view.close(&open);
    text
}

/// Puts another file under the name of what is open, like a sync client.
fn replace(dir: &TempDir, open: &OpenNode, text: &str) {
    let target = open.node().item.unwrap().ciphertext_path().to_path_buf();
    let fs = open_fs(dir.path());
    let incoming = dir.path().join("incoming");
    let bytes = encrypt_all(fs.cryptor_ref(), &mut OsRng, text.as_bytes()).unwrap();
    std::fs::write(&incoming, bytes).unwrap();
    std::fs::rename(&incoming, target).unwrap();
}

fn is_denied(result: io::Result<()>) -> bool {
    result.is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
}

#[test]
fn nothing_is_done_to_a_file_that_was_not_opened() {
    type Change = fn(&VaultView, &OpenNode) -> io::Result<()>;
    let changes: [(&str, Change); 6] = [
        ("read", |v, o| v.read(o, &mut [0; 9], 0).map(drop)),
        ("write", |v, o| v.write(o, b"X", 0, false, false).map(drop)),
        ("resize", |v, o| v.set_file_size(o, 1, false)),
        ("times", |v, o| {
            v.set_times(o, Some(SystemTime::UNIX_EPOCH), None)
        }),
        ("rename", |v, o| v.rename(o, &wide("/other.txt"), false)),
        ("delete", |v, o| v.delete(o)),
    ];
    for read_first in [false, true] {
        for (what, change) in changes {
            let (dir, view) = vault(|fs| put(fs, "/f.txt", "first"));
            let file = open(&view, "/f.txt");
            if read_first {
                assert_eq!(read(&view, &file), "first");
                std::thread::sleep(Duration::from_millis(150)); // until a read looks again
            }
            replace(&dir, &file, "theirs");
            let stored = file.node().item.unwrap().ciphertext_path().to_path_buf();
            let before = std::fs::read(&stored).unwrap();
            let time = std::fs::metadata(&stored).unwrap().modified().unwrap();
            let result = change(&view, &file);
            assert!(result.is_err(), "{what}, read first: {read_first}");
            let _ = view.cleanup(&file);
            view.close(&file);
            assert_eq!(std::fs::read(&stored).unwrap(), before, "{what}");
            let after = std::fs::metadata(&stored).unwrap().modified().unwrap();
            assert_eq!(after, time, "{what}");
        }
    }
}

#[test]
fn a_rename_is_known_to_everybody_who_has_the_file_open() {
    let (_dir, view) = vault(|fs| put(fs, "/f.txt", "first"));
    let (a, b, c) = (
        open(&view, "/f.txt"),
        open(&view, "/f.txt"),
        open(&view, "/f.txt"),
    );
    view.rename(&a, &wide("/g.txt"), false).unwrap();
    assert_eq!(b.node().path, wide("/g.txt"));
    view.write(&b, b"F", 0, false, false).unwrap();
    view.cleanup(&b).unwrap();
    view.close(&b);
    assert_eq!(text(&view, "/g.txt"), "First");
    // A new file under the old name is not the one that is still open.
    let new = view.create_file(&wide("/f.txt"), true).unwrap();
    view.cleanup(&new).unwrap();
    view.close(&new);
    view.delete(&c).unwrap();
    assert!(matches!(
        view.find(&wide("/g.txt")).unwrap(),
        Found::NoSuchName
    ));
    assert!(matches!(
        view.find(&wide("/f.txt")).unwrap(),
        Found::Node(_)
    ));
}

#[test]
fn a_link_leads_where_it_leads_from_its_new_place() {
    let (_dir, view) = vault(|fs| {
        fs.create_dir(&CleartextPath::parse("/sub")).unwrap();
        put(fs, "/t.txt", "above");
        put(fs, "/sub/t.txt", "below");
        fs.create_symlink(&CleartextPath::parse("/link"), "t.txt")
            .unwrap();
        fs.create_symlink(&CleartextPath::parse("/into"), "sub/t.txt")
            .unwrap();
    });
    assert_eq!(text(&view, "/link"), "above");
    assert_eq!(text(&view, "/into"), "below");
    let link = open(&view, "/link");
    view.rename(&link, &wide("/sub/link"), false).unwrap();
    view.close(&link);
    assert_eq!(text(&view, "/sub/link"), "below");

    let sub = open(&view, "/sub");
    view.rename(&sub, &wide("/gone"), false).unwrap();
    view.close(&sub);
    let into = node(&view, "/into").item.unwrap();
    assert_ne!(into.link, Some(LinkTarget::File));
}

#[test]
fn an_aliased_file_is_not_changed_through_a_link() {
    let (_dir, view) = vault(|fs| {
        put(fs, "/A.txt", "upper");
        put(fs, "/a.txt", "lower");
        fs.create_symlink(&CleartextPath::parse("/link"), "a.txt")
            .unwrap();
        fs.create_symlink(&CleartextPath::parse("/good"), "A.txt")
            .unwrap();
    });
    let link = open(&view, "/link");
    assert!(is_denied(view.assert_modifiable(&link)));
    assert!(is_denied(
        view.write(&link, b"X", 0, false, false).map(drop)
    ));
    assert!(is_denied(view.set_file_size(&link, 0, false)));
    assert!(is_denied(view.set_times(
        &link,
        Some(SystemTime::now()),
        None
    )));
    view.close(&link);
    assert_eq!(text(&view, "/link"), "lower");

    // The link itself is not aliased.
    let link = open(&view, "/link");
    view.rename(&link, &wide("/moved"), false).unwrap();
    view.can_delete(&link).unwrap();
    view.delete(&link).unwrap();

    let good = open(&view, "/good");
    view.write(&good, b"U", 0, false, false).unwrap();
    view.cleanup(&good).unwrap();
    view.close(&good);
    assert_eq!(text(&view, "/A.txt"), "Upper");
}

#[test]
fn a_directory_is_neither_moved_into_itself_nor_replaced() {
    let (_dir, view) = vault(|fs| {
        fs.create_dir_all(&CleartextPath::parse("/a/b")).unwrap();
        put(fs, "/a/b/f.txt", "text");
        fs.create_dir(&CleartextPath::parse("/empty")).unwrap();
    });
    let a = open(&view, "/a");
    for new in ["/a/c", "/a/b/c", "/A/B/c", "/empty"] {
        assert!(is_denied(view.rename(&a, &wide(new), true)), "{new}");
    }
    view.close(&a);
    assert_eq!(text(&view, "/a/b/f.txt"), "text");
    assert!(node(&view, "/empty").is_directory());
}

#[test]
fn a_failed_last_save_does_not_print_a_name() {
    let err = io::Error::other("/private/letter.txt: write failed");
    let message = unsaved_message(&err);
    assert!(message.contains("may be lost"));
    assert!(!message.contains("letter"), "{message}");
}

#[test]
fn a_file_that_took_the_place_of_a_link_in_another_case_can_be_written() {
    let (_dir, view) = vault(|fs| {
        put(fs, "/target.txt", "target");
        put(fs, "/new.txt", "new");
        fs.create_symlink(&CleartextPath::parse("/Report.txt"), "target.txt")
            .unwrap();
    });
    let file = open(&view, "/new.txt");
    view.write(&file, b"N", 0, false, false).unwrap();
    view.rename(&file, &wide("/report.txt"), true).unwrap();
    view.write(&file, b"E", 1, false, false).unwrap();
    view.cleanup(&file).unwrap();
    view.close(&file);
    let shown = node(&view, "/report.txt").item.unwrap();
    assert_eq!(shown.name, "report.txt".encode_utf16().collect::<Vec<_>>());
    assert_eq!(text(&view, "/report.txt"), "NEw");
    assert_eq!(text(&view, "/target.txt"), "target");
}
