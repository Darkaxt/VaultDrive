//! Regression tests for Stage 4 round-1 corrections (Points 1, 4, 5, 8, 9, 12).
#[path = "../../vaultdrive-core/tests/common/mod.rs"]
mod common;

use common::open_fixture;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use vaultdrive_core::fs::{CryptoFs, CryptoFsOptions, EventCollector};
use vaultdrive_core::storage::{
    DirEntry, FileId, FileTimes, LocalStorage, Metadata, OpenFlags, Storage, StorageBackend,
    StorageFile,
};
use vaultdrive_core::{open_vault_with_key, CleartextPath, Masterkey};
use vaultdrive_host::view::{Found, Node, OpenNode, VaultView};
use vaultdrive_host::write_list::HostWriteList;

const LONG: Duration = Duration::from_secs(3600);

fn wide(path: &str) -> Vec<u16> {
    path.replace('/', "\\").encode_utf16().collect()
}

fn text(name: &[u16]) -> String {
    String::from_utf16(name).unwrap()
}

fn masterkey(vault: &Path) -> Masterkey {
    let hex = common::fixture_meta(vault).masterkey_hex;
    let raw = data_encoding::HEXLOWER.decode(hex.as_bytes()).unwrap();
    Masterkey::from_slice(&raw).unwrap()
}

fn open_view(vault: &Path, storage: Storage, options: CryptoFsOptions) -> VaultView {
    let opened = open_vault_with_key(&storage, vault, masterkey(vault)).unwrap();
    VaultView::new(CryptoFs::open(opened, options), LONG)
}

fn node(view: &VaultView, path: &str) -> Node {
    match view.find(&wide(path)).unwrap() {
        Found::Node(n) => n,
        other => panic!("{path}: {other:?}"),
    }
}

fn read_text(view: &VaultView, path: &str) -> String {
    let open = OpenNode::from(node(view, path));
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = view.read(&open, &mut buf, out.len() as u64).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    view.close(&open);
    String::from_utf8(out).unwrap()
}

#[test]
fn p1_deleting_unpublished_file_never_publishes_over_or_deletes_foreign_file() {
    let (dir, opened) = open_fixture("nested");
    let cryptor = opened.cryptor;
    drop(opened.masterkey);
    let list_dir = TempDir::new().unwrap();
    let (list, _) = HostWriteList::in_dir(list_dir.path(), dir.path()).unwrap();
    let list = Arc::new(list);
    let view = open_view(
        dir.path(),
        Storage::local(),
        CryptoFsOptions {
            write_list: list.clone(),
            ..Default::default()
        },
    );

    let open = view.create_file(&wide("\\race.txt"), true).unwrap();
    view.write(&open, b"ours", 0, false, false).unwrap();

    // Foreign device puts a file at the real ciphertext path while ours is unpublished.
    let target = open.node().item.unwrap().ciphertext_path().to_path_buf();
    let foreign =
        vaultdrive_core::encrypt_all(&cryptor, &mut vaultdrive_core::OsRng, b"theirs").unwrap();
    std::fs::write(&target, foreign).unwrap();

    // Deleting through the view removes only our `.vdtmp`, leaving the foreign file intact.
    view.delete(&open).unwrap();
    assert_eq!(read_text(&view, "\\race.txt"), "theirs");
    assert!(matches!(
        view.find(&wide("\\race (1).txt")).unwrap(),
        Found::NoSuchName
    ));
    assert_eq!(list.remaining(), 0);
    assert_eq!(view.scan_leftovers().unwrap(), 0);
}

#[test]
fn p4_replacing_case_or_composition_differing_file_replaces_in_place() {
    let (dir, opened) = open_fixture("nested");
    let fs = CryptoFs::open(opened, CryptoFsOptions::default());
    fs.write_file(&CleartextPath::parse("/Report.txt"), b"old", false)
        .unwrap();
    fs.close().unwrap();

    let view = open_view(dir.path(), Storage::local(), CryptoFsOptions::default());
    let tmp = view.create_file(&wide("\\new.tmp"), true).unwrap();
    view.write(&tmp, b"fresh", 0, false, false).unwrap();
    view.cleanup(&tmp).unwrap();
    view.rename(&tmp, &wide("\\report.txt"), true).unwrap();
    view.close(&tmp);

    let items: Vec<(String, bool)> = view
        .list(&node(&view, "\\"))
        .unwrap()
        .items
        .iter()
        .filter(|i| {
            text(&i.name).eq_ignore_ascii_case("report.txt")
                || text(&i.name).to_ascii_lowercase().starts_with("report")
        })
        .map(|i| (text(&i.name), i.aliased))
        .collect();
    assert_eq!(items, vec![("report.txt".to_string(), false)]);
    assert_eq!(read_text(&view, "\\report.txt"), "fresh");
}

#[test]
fn p4_case_rename_refuses_to_overwrite_aliased_twin() {
    let (dir, opened) = open_fixture("nested");
    let fs = CryptoFs::open(opened, CryptoFsOptions::default());
    fs.write_file(&CleartextPath::parse("/A.txt"), b"upper", false)
        .unwrap();
    fs.write_file(&CleartextPath::parse("/a.txt"), b"lower", false)
        .unwrap();
    fs.close().unwrap();

    let view = open_view(dir.path(), Storage::local(), CryptoFsOptions::default());
    // "A.txt" sorts before "a.txt", so "A.txt" keeps its name and "a.txt" is aliased.
    let upper = OpenNode::from(node(&view, "\\A.txt"));
    let err = view.rename(&upper, &wide("\\a.txt"), true).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    view.close(&upper);
    assert_eq!(read_text(&view, "\\A.txt"), "upper");
}

/// Storage wrapper that caps each `write_at` to 7 bytes and counts `read_dir` calls (Points 5, 12).
#[derive(Debug)]
struct CountingShortWriteStorage {
    read_dirs: Arc<AtomicUsize>,
    max_write: usize,
}

struct ShortWriteFile {
    inner: Box<dyn StorageFile>,
    max_write: usize,
}

impl StorageFile for ShortWriteFile {
    fn read_at(&self, buf: &mut [u8], pos: u64) -> io::Result<usize> {
        self.inner.read_at(buf, pos)
    }
    fn write_at(&self, buf: &[u8], pos: u64) -> io::Result<usize> {
        self.inner
            .write_at(&buf[..buf.len().min(self.max_write)], pos)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }
    fn sync_all(&self) -> io::Result<()> {
        self.inner.sync_all()
    }
    fn sync_data(&self) -> io::Result<()> {
        self.inner.sync_data()
    }
    fn metadata(&self) -> io::Result<Metadata> {
        self.inner.metadata()
    }
    fn set_times(&self, times: FileTimes) -> io::Result<()> {
        self.inner.set_times(times)
    }
    fn file_id(&self) -> io::Result<Option<FileId>> {
        self.inner.file_id()
    }
}

impl StorageBackend for CountingShortWriteStorage {
    fn metadata(&self, p: &Path) -> io::Result<Metadata> {
        LocalStorage.metadata(p)
    }
    fn symlink_metadata(&self, p: &Path) -> io::Result<Metadata> {
        LocalStorage.symlink_metadata(p)
    }
    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        self.read_dirs.fetch_add(1, Ordering::SeqCst);
        LocalStorage.read_dir(p)
    }
    fn create_dir(&self, p: &Path) -> io::Result<()> {
        LocalStorage.create_dir(p)
    }
    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        LocalStorage.create_dir_all(p)
    }
    fn remove_dir(&self, p: &Path) -> io::Result<()> {
        LocalStorage.remove_dir(p)
    }
    fn remove_file(&self, p: &Path) -> io::Result<()> {
        LocalStorage.remove_file(p)
    }
    fn remove_dir_all(&self, p: &Path) -> io::Result<()> {
        LocalStorage.remove_dir_all(p)
    }
    fn rename(&self, f: &Path, t: &Path) -> io::Result<()> {
        LocalStorage.rename(f, t)
    }
    fn rename_noreplace(&self, f: &Path, t: &Path) -> io::Result<()> {
        LocalStorage.rename_noreplace(f, t)
    }
    fn copy(&self, f: &Path, t: &Path) -> io::Result<()> {
        LocalStorage.copy(f, t)
    }
    fn open(&self, p: &Path, flags: OpenFlags) -> io::Result<Box<dyn StorageFile>> {
        Ok(Box::new(ShortWriteFile {
            inner: LocalStorage.open(p, flags)?,
            max_write: self.max_write,
        }))
    }
    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        LocalStorage.sync_dir(p)
    }
    fn set_times(&self, p: &Path, t: FileTimes) -> io::Result<()> {
        LocalStorage.set_times(p, t)
    }
    fn file_id(&self, p: &Path) -> io::Result<Option<FileId>> {
        LocalStorage.file_id(p)
    }
}

#[test]
fn p5_write_writes_all_bytes_even_when_storage_short_writes() {
    let (dir, opened) = open_fixture("nested");
    drop(opened);
    let backend = CountingShortWriteStorage {
        read_dirs: Arc::new(AtomicUsize::new(0)),
        max_write: 7,
    };
    let view = open_view(
        dir.path(),
        Storage::new(backend),
        CryptoFsOptions::default(),
    );
    let f = view.create_file(&wide("\\short.bin"), true).unwrap();
    let payload = vec![b'A'; 100];
    let n = view.write(&f, &payload, 0, false, false).unwrap();
    assert_eq!(n, 100);
    view.cleanup(&f).unwrap();
    view.close(&f);
    assert_eq!(read_text(&view, "\\short.bin").len(), 100);
}

#[test]
fn p8_view_composes_new_file_dir_and_rename_names_to_nfc() {
    let (dir, opened) = open_fixture("nested");
    drop(opened);
    let view = open_view(dir.path(), Storage::local(), CryptoFsOptions::default());

    let d = view.create_dir(&wide("\\cafe\u{301}")).unwrap();
    assert_eq!(text(&d.node().path), "\\caf\u{e9}");

    let f = view
        .create_file(&wide("\\caf\u{e9}\\re\u{301}sume\u{301}.txt"), true)
        .unwrap();
    assert_eq!(text(&f.node().path), "\\caf\u{e9}\\r\u{e9}sum\u{e9}.txt");
    view.write(&f, b"hi", 0, false, false).unwrap();
    view.cleanup(&f).unwrap();
    // Creating the decomposed name while the composed one exists is a collision.
    assert_eq!(
        view.create_file(&wide("\\caf\u{e9}\\re\u{301}sume\u{301}.txt"), true)
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    view.rename(&f, &wide("\\caf\u{e9}\\e\u{301}te\u{301}.txt"), false)
        .unwrap();
    assert_eq!(text(&f.node().path), "\\caf\u{e9}\\\u{e9}t\u{e9}.txt");
    view.close(&f);
}

#[test]
fn p9_delete_failure_reports_delete_failed_event() {
    let (dir, opened) = open_fixture("nested");
    drop(opened);
    let events = EventCollector::new();
    let view = open_view(
        dir.path(),
        Storage::local(),
        CryptoFsOptions {
            events: events.sink(),
            ..Default::default()
        },
    );
    let d = view.create_dir(&wide("\\nonempty")).unwrap();
    view.report_delete_failed(&d, &io::Error::from(io::ErrorKind::DirectoryNotEmpty));
    assert_eq!(events.kinds(), vec!["DELETE_FAILED"]);
}

#[test]
fn p12_300_creates_and_writes_keep_read_dir_count_constant() {
    let (dir, opened) = open_fixture("nested");
    drop(opened);
    let read_dirs = Arc::new(AtomicUsize::new(0));
    let backend = CountingShortWriteStorage {
        read_dirs: read_dirs.clone(),
        max_write: usize::MAX,
    };
    let view = open_view(
        dir.path(),
        Storage::new(backend),
        CryptoFsOptions::default(),
    );
    let _folder = view.create_dir(&wide("\\bulk")).unwrap();
    let before = read_dirs.load(Ordering::SeqCst);

    for i in 0..300 {
        let f = view
            .create_file(&wide(&format!("\\bulk\\file_{i:03}.bin")), true)
            .unwrap();
        view.write(&f, b"hello", 0, false, false).unwrap();
        view.cleanup(&f).unwrap();
        view.close(&f);
    }
    let delta = read_dirs.load(Ordering::SeqCst) - before;
    assert!(
        delta <= 2,
        "expected constant read_dir calls for 300 creates+writes, got {delta}"
    );
    assert_eq!(view.list(&node(&view, "\\bulk")).unwrap().items.len(), 300);
}
