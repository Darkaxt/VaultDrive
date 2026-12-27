use super::*;
use crate::constants::{DIR_FILE_NAME, SYMLINK_FILE_NAME};
use crate::crypto::rng::DetRng;
use crate::crypto::stream::encrypt_all;
use crate::fs::dir_id::DirIdLoader;
use crate::fs::events::{EventCollector, FilesystemEvent};
use crate::fs::testutil::new_vault;
use crate::fs::{CleartextPath, CryptoPathMapper};
use std::sync::Arc;

struct Fx {
    _dir: tempfile::TempDir,
    cryptor: Arc<Cryptor>,
    mapper: CryptoPathMapper,
    events: EventCollector,
}

fn fx(threshold: u32) -> Fx {
    let (dir, cryptor, config) = new_vault(threshold);
    let events = EventCollector::new();
    let mapper = CryptoPathMapper::new(
        Storage::local(),
        dir.path(),
        cryptor.clone(),
        Arc::new(DirIdLoader::new(Storage::local(), events.sink())),
        config.shortening_threshold,
        events.sink(),
    );
    Fx {
        _dir: dir,
        cryptor,
        mapper,
        events,
    }
}

impl Fx {
    fn write_file(&self, name: &str, content: &[u8]) -> PathBuf {
        let p = self
            .mapper
            .ciphertext_file_path(&CleartextPath::root().join(name).unwrap())
            .unwrap();
        if p.is_shortened() {
            std::fs::create_dir_all(p.raw_path()).unwrap();
            p.persist_long_file_name(&Storage::local()).unwrap();
        }
        std::fs::write(
            p.file_path(),
            encrypt_all(&self.cryptor, &mut DetRng::default(), content).unwrap(),
        )
        .unwrap();
        p.raw_path().to_path_buf()
    }
    fn make_dir(&self, name: &str, dir_id: &str) -> PathBuf {
        let p = self
            .mapper
            .ciphertext_file_path(&CleartextPath::root().join(name).unwrap())
            .unwrap();
        std::fs::create_dir_all(p.raw_path()).unwrap();
        std::fs::write(p.dir_file_path(), dir_id).unwrap();
        let content = self.mapper.resolve_directory_id(dir_id);
        std::fs::create_dir_all(&content.path).unwrap();
        p.raw_path().to_path_buf()
    }
    fn names(&self, read_only: bool) -> Vec<String> {
        let lister = DirectoryLister {
            mapper: &self.mapper,
            cryptor: &self.cryptor,
            events: &self.events.sink(),
            read_only,
            open_files: None,
            unpublished: None,
            outstanding: None,
        };
        lister
            .list(&CleartextPath::root())
            .unwrap()
            .into_iter()
            .map(|e| e.cleartext_name)
            .collect()
    }
}

#[test]
fn pattern_filter() {
    assert!(matches_encrypted_content_pattern(&format!(
        "{}.c9r",
        "a".repeat(24)
    )));
    assert!(matches_encrypted_content_pattern(&format!(
        "{}.c9s",
        "a".repeat(24)
    )));
    assert!(matches_encrypted_content_pattern(&format!(
        "{}.c9u",
        "a".repeat(24)
    )));
    assert!(!matches_encrypted_content_pattern("dirid.c9r"));
    assert!(!matches_encrypted_content_pattern(&format!(
        "{}.txt",
        "a".repeat(30)
    )));
}

#[test]
fn lists_plain_shortened_dirs_and_skips_others() {
    let fx = fx(220);
    fx.write_file("b.txt", b"b");
    fx.write_file(&"x".repeat(200), b"long");
    fx.make_dir("a-dir", "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f");
    let root = fx.mapper.root().path.clone();
    std::fs::write(root.join("random.txt"), b"?").unwrap();
    std::fs::write(root.join(format!("{}.c9u", "A".repeat(30))), b"inuse").unwrap();
    // renamed in-use marker: skipped, never touched
    assert_eq!(
        fx.names(false),
        vec!["a-dir".to_string(), "b.txt".into(), "x".repeat(200)]
    );
    assert!(root.join(format!("{}.c9u", "A".repeat(30))).exists());
    assert!(fx.events.take().is_empty());
}

#[test]
fn broken_directories_are_filtered() {
    let fx = fx(220);
    // a readable dir.c9r whose content directory is gone
    fx.make_dir("d", "aaaaaaaa-0b8a-4e6f-9c5d-1a2b3c4d5e6f");
    std::fs::remove_dir_all(
        fx.mapper
            .resolve_directory_id("aaaaaaaa-0b8a-4e6f-9c5d-1a2b3c4d5e6f")
            .path,
    )
    .unwrap();
    assert!(fx.names(false).is_empty());
    assert!(fx.events.take().is_empty());
    // an unreadable (empty) dir.c9r, on a node whose id `DirIdLoader` has not cached yet
    let node = fx.make_dir("e", "bbbbbbbb-0b8a-4e6f-9c5d-1a2b3c4d5e6f");
    std::fs::write(node.join(DIR_FILE_NAME), b"").unwrap();
    assert!(fx.names(false).is_empty());
    assert_eq!(fx.events.kinds(), vec!["BROKEN_DIR_FILE"]);
}

#[test]
fn a_node_without_a_type_file_is_reported_and_not_listed() {
    let fx = fx(220);
    let node = fx.make_dir("d", "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f");
    std::fs::remove_file(node.join(DIR_FILE_NAME)).unwrap();
    assert!(fx.names(false).is_empty());
    assert_eq!(fx.events.kinds(), vec!["BROKEN_FILE_NODE"]);
    // and is back as soon as the file is there
    std::fs::write(
        node.join(DIR_FILE_NAME),
        "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f",
    )
    .unwrap();
    assert_eq!(fx.names(false), vec!["d"]);
}

#[test]
fn entries_say_what_they_are_and_how_big() {
    let fx = fx(220);
    fx.write_file("plain", &[1; 40_000]);
    fx.write_file(&"x".repeat(200), b"long");
    fx.make_dir("dir", "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f");
    let events = fx.events.sink();
    let lister = DirectoryLister {
        mapper: &fx.mapper,
        cryptor: &fx.cryptor,
        events: &events,
        read_only: false,
        open_files: None,
        unpublished: None,
        outstanding: None,
    };
    let entries = lister.list(&CleartextPath::root()).unwrap();
    let [dir, plain, long] = &entries[..] else {
        panic!("{entries:?}");
    };
    assert!(dir.attributes.is_dir());
    assert_eq!(
        dir.directory.as_ref().unwrap().dir_id,
        "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f"
    );
    assert!(plain.attributes.is_file() && plain.attributes.modified.is_some());
    assert_eq!(plain.attributes.size, 40_000);
    assert!(long.attributes.is_file());
    assert_eq!(long.attributes.size, 4);
}

#[test]
fn conflict_without_canonical_file_is_renamed_back() {
    let fx = fx(220);
    let canonical = fx.write_file("hello.txt", b"hi");
    let name = canonical
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let conflicting = canonical.with_file_name(name.replace(".c9r", " (conflicted copy).c9r"));
    std::fs::rename(&canonical, &conflicting).unwrap();
    assert_eq!(fx.names(false), vec!["hello.txt"]);
    assert!(canonical.exists() && !conflicting.exists());
    assert!(fx.events.take().is_empty());
}

#[test]
fn conflicting_copy_gets_the_conflict_suffix_then_numbers() {
    let fx = fx(220);
    let canonical = fx.write_file("hello.txt", b"hi");
    let name = canonical
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let conflicting = canonical.with_file_name(name.replace(".c9r", " (1).c9r"));
    std::fs::copy(&canonical, &conflicting).unwrap();
    assert_eq!(fx.names(false), vec!["hello (1).txt", "hello.txt"]);
    assert!(!conflicting.exists());
    assert!(
        matches!(&fx.events.take()[..], [FilesystemEvent::ConflictResolved { resolved_cleartext_path, .. }] if resolved_cleartext_path == "/hello (1).txt")
    );
    // a second conflict with the same suffix falls back to " (1)", " (2)", …
    std::fs::copy(&canonical, &conflicting).unwrap();
    assert_eq!(
        fx.names(false),
        vec!["hello (1).txt", "hello (2).txt", "hello.txt"]
    );
    // hidden files are ignored, not resolved
    let hidden = canonical.with_file_name(format!(".{name}"));
    std::fs::copy(&canonical, &hidden).unwrap();
    assert_eq!(fx.names(false).len(), 3);
    assert!(hidden.exists());
}

#[test]
fn identical_conflicting_directory_and_symlink_are_removed() {
    let fx = fx(220);
    let dir_node = fx.make_dir("d", "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f");
    let dup = dir_node.with_file_name(format!(
        "{} (1).c9r",
        dir_node
            .file_name()
            .unwrap()
            .to_string_lossy()
            .trim_end_matches(".c9r")
    ));
    std::fs::create_dir(&dup).unwrap();
    std::fs::copy(dir_node.join(DIR_FILE_NAME), dup.join(DIR_FILE_NAME)).unwrap();
    let link = fx
        .mapper
        .ciphertext_file_path(&CleartextPath::parse("/l"))
        .unwrap();
    std::fs::create_dir(link.raw_path()).unwrap();
    std::fs::write(link.symlink_file_path(), b"target").unwrap();
    let link_dup = link.raw_path().with_file_name(format!(
        "{} (1).c9r",
        link.raw_path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .trim_end_matches(".c9r")
    ));
    std::fs::create_dir(&link_dup).unwrap();
    std::fs::write(link_dup.join(SYMLINK_FILE_NAME), b"target").unwrap();
    assert_eq!(fx.names(false), vec!["d", "l"]);
    assert!(!dup.exists() && !link_dup.exists());
}

/// A copy of a shortened node as the sync client names it.
fn copy_node(node: &std::path::Path) -> PathBuf {
    let name = node.file_name().unwrap().to_string_lossy().into_owned();
    copy_as(node, &name.replace(".c9s", " (1).c9s"))
}

fn copy_as(node: &std::path::Path, name: &str) -> PathBuf {
    let copy = node.with_file_name(name);
    if node.is_file() {
        std::fs::copy(node, &copy).unwrap();
        return copy;
    }
    std::fs::create_dir(&copy).unwrap();
    for file in std::fs::read_dir(node).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), copy.join(file.file_name())).unwrap();
    }
    copy
}

fn long(suffix: &str) -> String {
    format!("{}{suffix}.txt", "x".repeat(200))
}

#[test]
fn a_conflicting_copy_of_a_long_name_gets_a_long_name_of_its_own() {
    let fx = fx(220);
    let canonical = fx.write_file(&long(""), b"mine");
    let copy = copy_node(&canonical);
    assert_eq!(fx.names(false), vec![long(" (1)"), long("")]);
    assert!(canonical.exists() && !copy.exists());
    assert_eq!(fx.events.kinds(), vec!["CONFLICT_RESOLVED"]);
    // stored the way everybody finds it
    let own = CleartextPath::root().join(&long(" (1)")).unwrap();
    let own = fx.mapper.ciphertext_file_path(&own).unwrap();
    assert!(own.is_shortened() && own.file_path().exists());
    copy_node(&canonical);
    assert_eq!(fx.names(false), vec![long(" (1)"), long(" (2)"), long("")]);
    assert_eq!(fx.names(false).len(), 3);
}

/// The new name was written, but the node not renamed any more.
#[test]
fn an_interrupted_rename_of_a_long_name_is_finished() {
    let fx = fx(220);
    let canonical = fx.write_file(&long(""), b"mine");
    let copy = copy_node(&canonical);
    let own = CleartextPath::root().join(&long(" (1)")).unwrap();
    let own = fx.mapper.ciphertext_file_path(&own).unwrap();
    let other = fx.write_file(&long(" (1)"), b"");
    std::fs::copy(other.join("name.c9s"), copy.join("name.c9s")).unwrap();
    std::fs::remove_dir_all(&other).unwrap();
    assert_eq!(fx.names(false), vec![long(" (1)"), long("")]);
    assert!(own.file_path().exists() && !copy.exists());
}

#[test]
fn a_copied_long_directory_goes_and_a_different_one_stays() {
    let fx = fx(220);
    let name = "d".repeat(200);
    let node = fx.make_dir(&name, "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f");
    let deflated = fx
        .mapper
        .ciphertext_file_path(&CleartextPath::root().join(&name).unwrap())
        .unwrap();
    deflated.persist_long_file_name(&Storage::local()).unwrap();
    let copy = copy_node(&node);
    assert_eq!(fx.names(false), vec![name.clone()]);
    assert!(node.exists() && !copy.exists());
    let copy = copy_node(&node);
    let other = "aaaaaaaa-0b8a-4e6f-9c5d-1a2b3c4d5e6f";
    std::fs::create_dir_all(fx.mapper.resolve_directory_id(other).path).unwrap();
    std::fs::write(copy.join(DIR_FILE_NAME), other).unwrap();
    assert_eq!(fx.names(false), vec![name.clone(), format!("{name} (1)")]);
    // moved back if nothing else has the name
    std::fs::rename(&node, &copy).unwrap();
    assert_eq!(fx.names(false).len(), 2);
    assert!(node.exists() && !copy.exists());
}

#[test]
fn a_read_only_vault_shows_a_long_name_once_and_changes_nothing() {
    let fx = fx(220);
    let canonical = fx.write_file(&long(""), b"mine");
    let copy = copy_node(&canonical);
    assert_eq!(fx.names(true), vec![long("")]);
    assert!(copy.exists());
    assert_eq!(fx.events.take().len(), 1);
    std::fs::remove_dir_all(&canonical).unwrap();
    assert_eq!(fx.names(true), vec![long("")]);
    assert!(copy.exists() && fx.events.take().is_empty());
}

#[test]
fn a_long_copy_that_arrives_in_pieces_is_moved_when_it_is_complete() {
    let fx = fx(220);
    let canonical = fx.write_file(&long(""), b"mine");
    let copy = copy_node(&canonical);
    let contents = std::fs::read(copy.join(CONTENTS_FILE_NAME)).unwrap();
    std::fs::remove_file(copy.join(CONTENTS_FILE_NAME)).unwrap();
    assert_eq!(fx.names(false), vec![long("")]);
    assert!(copy.join("name.c9s").exists(), "where the rest will arrive");
    std::fs::write(copy.join(CONTENTS_FILE_NAME), contents).unwrap();
    assert_eq!(fx.names(false), vec![long(" (1)"), long("")]);
    assert!(!copy.exists());
}

#[test]
fn one_of_two_copies_is_shown_if_a_read_only_vault_has_nothing_else() {
    for (name, extension) in [("a.txt".to_string(), ".c9r"), (long(""), ".c9s")] {
        let fx = fx(220);
        let node = fx.write_file(&name, b"mine");
        for i in 1..3 {
            let stored = node.file_name().unwrap().to_string_lossy().into_owned();
            let copy = stored.replace(extension, &format!(" ({i}){extension}"));
            copy_as(&node, &copy);
        }
        if node.is_dir() {
            std::fs::remove_dir_all(&node).unwrap();
        } else {
            std::fs::remove_file(&node).unwrap();
        }
        assert_eq!(fx.names(true), vec![name]);
        assert_eq!(fx.events.kinds(), ["CONFLICT_RESOLUTION_FAILED"]);
    }
}

#[test]
fn a_listing_says_whether_something_is_still_missing() {
    let fx = fx(220);
    let events = fx.events.sink();
    let lister = DirectoryLister {
        mapper: &fx.mapper,
        cryptor: &fx.cryptor,
        events: &events,
        read_only: false,
        open_files: None,
        unpublished: None,
        outstanding: None,
    };
    let incomplete = || {
        let root = fx.mapper.root();
        let contents = lister.list_ciphertext_dir(&CleartextPath::root(), root);
        contents.unwrap().incomplete
    };
    let node = fx.make_dir("d", "2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f");
    fx.write_file(&long(""), b"");
    assert!(!incomplete());
    let content = fx
        .mapper
        .resolve_directory_id("2f3a8f2e-0b8a-4e6f-9c5d-1a2b3c4d5e6f")
        .path;
    std::fs::remove_dir(&content).unwrap();
    assert!(incomplete(), "no content directory");
    std::fs::create_dir(&content).unwrap();
    assert!(!incomplete());
    fx.mapper.dir_ids.forget_all_read();
    std::fs::remove_file(node.join(DIR_FILE_NAME)).unwrap();
    assert!(incomplete(), "no type file");
    std::fs::remove_dir(&node).unwrap();
    std::fs::create_dir(node.with_file_name(format!("{}.c9s", "A".repeat(28)))).unwrap();
    assert!(incomplete(), "no long name");
}

#[test]
fn read_only_skips_conflicts_and_reports() {
    let fx = fx(220);
    let canonical = fx.write_file("hello.txt", b"hi");
    let name = canonical
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let conflicting = canonical.with_file_name(name.replace(".c9r", " (1).c9r"));
    std::fs::copy(&canonical, &conflicting).unwrap();
    assert_eq!(fx.names(true), vec!["hello.txt"]);
    assert!(conflicting.exists());
    assert_eq!(fx.events.kinds(), vec!["CONFLICT_RESOLUTION_FAILED"]);
}

#[test]
fn narrowing_finds_the_ciphertext_inside_sync_suffixes() {
    let fx = fx(220);
    let canonical = fx.write_file("a.txt", b"a");
    let name = canonical
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    // suffix made of base64 characters glued directly to the ciphertext: only narrowing can find it
    let conflicting = canonical.with_file_name(name.replace(".c9r", "_conflict-2024.c9r"));
    std::fs::copy(&canonical, &conflicting).unwrap();
    let names = fx.names(false);
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"a.txt".to_string()));
    assert!(
        names
            .iter()
            .any(|n| n.starts_with("a_conflict-2024") || n == "a (1).txt"),
        "{names:?}"
    );
}

#[test]
fn narrowing_terminates_on_a_pathological_name() {
    let fx = fx(220);
    fx.write_file("sibling.txt", b"s");
    // every `-` is a narrowing delimiter: without memoisation the search tree is exponential
    let root = fx.mapper.root().path.clone();
    std::fs::write(root.join(format!("{}.c9r", "-".repeat(220))), b"?").unwrap();
    let started = std::time::Instant::now();
    let names = fx.names(false);
    let elapsed = started.elapsed();
    assert_eq!(names, vec!["sibling.txt".to_string()]);
    assert!(
        elapsed < std::time::Duration::from_secs(60),
        "listing took {elapsed:?}"
    );
}

#[test]
fn out_of_range_shortening_threshold_does_not_underflow() {
    let (dir, cryptor, _config) = new_vault(36);
    let events = EventCollector::new();
    // a threshold below 25 underflows `(t - 4) / 4 * 3 - 16` unless the subtraction saturates
    let mapper = CryptoPathMapper::new(
        Storage::local(),
        dir.path(),
        cryptor.clone(),
        Arc::new(DirIdLoader::new(Storage::local(), events.sink())),
        20,
        events.sink(),
    );
    let lister = DirectoryLister {
        mapper: &mapper,
        cryptor: &cryptor,
        events: &events.sink(),
        read_only: false,
        open_files: None,
        unpublished: None,
        outstanding: None,
    };
    assert!(lister.list(&CleartextPath::root()).unwrap().is_empty());
}
