//! Directory listing pipeline (`dir/*`): filter → `C9rDecryptor` → `C9rConflictResolver` /
//! `C9sInflator` → `BrokenDirectoryFilter`. `.c9u` in-use markers (Hub) are never listed.
use super::attrs::{attributes_from, FileAttributes};
use super::ciphertext_path::{CiphertextDirectory, CiphertextFileType};
use super::conflict_resolver::{ConflictResolver, Resolution};
use super::events::{EventSink, FilesystemEvent};
use super::long_names::inflate;
use super::open_files::OpenCryptoFiles;
use super::path::{child_display, CleartextPath};
use super::path_mapper::CryptoPathMapper;
use super::unpublished::Unpublished;
use crate::constants::{
    CONTENTS_FILE_NAME, CRYPTOMATOR_FILE_SUFFIX, DEFLATED_FILE_SUFFIX, DIR_FILE_NAME,
    INUSE_FILE_SUFFIX, MIN_CIPHER_NAME_LENGTH, SYMLINK_FILE_NAME,
};
use crate::storage::{FileId, Metadata, Storage};
use crate::Cryptor;
use regex::Regex;
use std::cell::Cell;
use std::collections::HashSet;
use std::io;
use std::path::PathBuf;
use std::sync::LazyLock;

/// `Constants.BASE64_PATTERN`
static BASE64_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9_-]{20}(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-]{4}|[A-Za-z0-9_-]{3}=|[A-Za-z0-9_-]{2}==)")
        .expect("valid regex")
});

/// A node whose name is known but not yet what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NamedNode {
    pub cleartext_name: String,
    pub ciphertext_path: PathBuf,
    pub extracted_ciphertext: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub cleartext_name: String,
    /// The node: `.c9r` file, `.c9r` node directory or `.c9s` directory.
    pub ciphertext_path: PathBuf,
    /// The base64 part of the canonical name.
    pub extracted_ciphertext: String,
    /// As stored; a file that is open here may already have another size and time.
    pub attributes: FileAttributes,
    /// The content directory of a directory, if its id could be read.
    pub directory: Option<CiphertextDirectory>,
    /// Which file (or link) a change is meant for, if the caller has to know: once another one has
    /// the name, changes by this entry are refused. A listing leaves it open.
    pub identity: Option<FileId>,
}

/// What a directory holds at one moment.
#[derive(Debug, Clone)]
pub struct DirContents {
    /// Sorted by name.
    pub entries: Vec<DirEntry>,
    /// Something in it is not shown, because a part of it is missing that may still arrive.
    pub incomplete: bool,
}

/// `DirectoryStreamFactory.matchesEncryptedContentPattern`
pub fn matches_encrypted_content_pattern(name: &str) -> bool {
    name.chars().count() >= MIN_CIPHER_NAME_LENGTH
        && [
            CRYPTOMATOR_FILE_SUFFIX,
            DEFLATED_FILE_SUFFIX,
            INUSE_FILE_SUFFIX,
        ]
        .iter()
        .any(|s| name.ends_with(s))
}

pub struct DirectoryLister<'a> {
    pub mapper: &'a CryptoPathMapper,
    pub cryptor: &'a Cryptor,
    pub events: &'a EventSink,
    pub read_only: bool,
    pub open_files: Option<&'a OpenCryptoFiles>,
    pub unpublished: Option<&'a Unpublished>,
}

impl std::fmt::Debug for DirectoryLister<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectoryLister")
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

impl DirectoryLister<'_> {
    pub fn list(&self, cleartext_dir: &CleartextPath) -> io::Result<Vec<DirEntry>> {
        let dir = self.mapper.ciphertext_dir(cleartext_dir)?;
        Ok(self.list_ciphertext_dir(cleartext_dir, &dir)?.entries)
    }

    pub fn list_ciphertext_dir(
        &self,
        cleartext_dir: &CleartextPath,
        dir: &CiphertextDirectory,
    ) -> io::Result<DirContents> {
        let mut nodes: Vec<(String, PathBuf, Metadata)> = self
            .mapper
            .storage
            .read_dir(&dir.path)?
            .into_iter()
            .filter_map(|entry| {
                let name = entry.file_name().to_str()?.to_owned();
                matches_encrypted_content_pattern(&name)
                    .then(|| (name, entry.path(), entry.metadata().clone()))
            })
            .collect();
        nodes.sort_by(|a, b| a.0.cmp(&b.0));
        let ctx = self.context(cleartext_dir, dir);
        let mut out: Vec<DirEntry> = nodes
            .into_iter()
            .filter_map(|(name, path, meta)| ctx.process(&name, path, &meta))
            .collect();
        self.overlay_open_files(&mut out);
        self.append_unpublished(dir, &mut out);
        out.sort_by(|a, b| a.cleartext_name.cmp(&b.cleartext_name));
        Ok(DirContents {
            entries: out,
            incomplete: ctx.incomplete.get(),
        })
    }

    /// Updates listed file entries with unsaved size and mtime from open handles (D12).
    fn overlay_open_files(&self, entries: &mut [DirEntry]) {
        let Some(open_files) = self.open_files else {
            return;
        };
        for entry in entries {
            if entry.attributes.file_type != CiphertextFileType::File {
                continue;
            }
            let file_path = ciphertext_file_path_of(&entry.ciphertext_path);
            if let Some(open) = open_files.get_cached(&file_path) {
                let open = super::lock(&open);
                entry.attributes.size = open.size();
                entry.attributes.modified = open.reported_modified(entry.attributes.modified);
            }
        }
    }

    /// Includes unpublished new files in this directory with their live attributes (D1, D12).
    fn append_unpublished(&self, dir: &CiphertextDirectory, out: &mut Vec<DirEntry>) {
        let Some(unpublished) = self.unpublished else {
            return;
        };
        for u in unpublished.in_dir(&dir.path) {
            if out.iter().any(|e| e.ciphertext_path == u.target.raw_path()) {
                continue;
            }
            out.push(self.unpublished_dir_entry(&u));
        }
    }

    fn unpublished_dir_entry(&self, u: &super::unpublished::UnpublishedEntry) -> DirEntry {
        let meta = self.mapper.storage.metadata(&u.staged_path).ok();
        let mut attributes = match &meta {
            Some(m) => attributes_from(m, CiphertextFileType::File, self.cryptor, self.read_only),
            None => FileAttributes {
                file_type: CiphertextFileType::File,
                size: 0,
                modified: None,
                accessed: None,
                created: None,
                read_only: self.read_only,
            },
        };
        if let Some(open) = self
            .open_files
            .and_then(|of| of.get_cached(&u.target.file_path()))
        {
            let open = super::lock(&open);
            attributes.size = open.size();
            attributes.modified = open.reported_modified(attributes.modified);
        }
        DirEntry {
            cleartext_name: u.cleartext_name.clone(),
            ciphertext_path: u.target.raw_path().to_path_buf(),
            extracted_ciphertext: u.extracted_ciphertext.clone(),
            attributes,
            directory: None,
            identity: None,
        }
    }

    /// The entry stored under exactly this name, without listing the directory. `None` only if there
    /// is no such node; one that cannot be read is an error, so that nobody takes another instead.
    pub fn find(&self, dir: &CiphertextDirectory, name: &str) -> io::Result<Option<DirEntry>> {
        let path = self
            .mapper
            .ciphertext_file_path_in(&dir.path, &dir.dir_id, name);
        let meta = match self.mapper.storage.symlink_metadata(path.raw_path()) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Some(u) = self.unpublished.and_then(|u| u.get(&path.file_path())) {
                    return Ok(Some(self.unpublished_dir_entry(&u)));
                }
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let encrypted = self.mapper.ciphertext_file_name(&dir.dir_id, name);
        let node = NamedNode {
            cleartext_name: name.to_string(),
            ciphertext_path: path.raw_path().to_path_buf(),
            extracted_ciphertext: encrypted
                .trim_end_matches(CRYPTOMATOR_FILE_SUFFIX)
                .to_string(),
        };
        // only names the parent in events
        let shown_as = CleartextPath::root();
        match self.context(&shown_as, dir).describe(node, &meta) {
            Some(mut entry) => {
                self.overlay_open_files(std::slice::from_mut(&mut entry));
                Ok(Some(entry))
            }
            None => Err(super::invalid_data("the entry cannot be read")),
        }
    }

    fn context<'a>(
        &'a self,
        cleartext_dir: &'a CleartextPath,
        dir: &'a CiphertextDirectory,
    ) -> NodeContext<'a> {
        NodeContext {
            lister: self,
            dir_id: &dir.dir_id,
            cleartext_dir,
            max_cleartext_file_name_length: super::capabilities::max_cleartext_file_name_length(
                self.mapper.shortening_threshold(),
            ),
            incomplete: Cell::new(false),
        }
    }
}

fn ciphertext_file_path_of(node: &std::path::Path) -> PathBuf {
    if node.to_string_lossy().ends_with(DEFLATED_FILE_SUFFIX) {
        node.join(CONTENTS_FILE_NAME)
    } else {
        node.to_path_buf()
    }
}

struct NodeContext<'a> {
    lister: &'a DirectoryLister<'a>,
    dir_id: &'a str,
    cleartext_dir: &'a CleartextPath,
    /// math from `FileSystemCapabilityChecker.determineSupportedCleartextFileNameLength`
    max_cleartext_file_name_length: usize,
    /// See [`DirContents::incomplete`].
    incomplete: Cell<bool>,
}

impl NodeContext<'_> {
    fn cryptor(&self) -> &Cryptor {
        self.lister.cryptor
    }

    fn storage(&self) -> &Storage {
        &self.lister.mapper.storage
    }

    /// `NodeProcessor.process`
    fn process(&self, name: &str, path: PathBuf, meta: &Metadata) -> Option<DirEntry> {
        let node = if name.ends_with(CRYPTOMATOR_FILE_SUFFIX) {
            self.process_c9r(name, path)
        } else if name.ends_with(DEFLATED_FILE_SUFFIX) {
            self.process_c9s(name, path)
        } else {
            None // `.c9u`: in-use markers are skipped (Hub-only; never created by us)
        };
        self.describe(node?, meta)
    }

    /// `C9rProcessor`: decrypt (with narrowing) then resolve conflicts.
    fn process_c9r(&self, name: &str, path: PathBuf) -> Option<NamedNode> {
        let basename = name.strip_suffix(CRYPTOMATOR_FILE_SUFFIX).unwrap_or(name);
        let (cleartext_name, extracted) =
            self.extract_ciphertext(basename, 0, basename.len(), &mut HashSet::new())?;
        let node = NamedNode {
            cleartext_name,
            ciphertext_path: path,
            extracted_ciphertext: extracted,
        };
        self.resolve_conflict(|resolver| resolver.process(node, name))
    }

    fn resolve_conflict(
        &self,
        process: impl FnOnce(&ConflictResolver<'_>) -> Resolution,
    ) -> Option<NamedNode> {
        let encrypt_name = |name: &str| {
            self.cryptor()
                .file_name_cryptor()
                .encrypt_filename(name, &[self.dir_id.as_bytes()])
        };
        let resolver = ConflictResolver {
            storage: self.storage(),
            events: self.lister.events,
            cleartext_dir: self.cleartext_dir,
            max_cleartext_name_length: self.max_cleartext_file_name_length,
            shortening_threshold: self.lister.mapper.shortening_threshold(),
            read_only: self.lister.read_only,
            encrypt_name: &encrypt_name,
        };
        match process(&resolver) {
            Resolution::Listed(node) => Some(node),
            // The canonical node is in the listing itself; its name must not appear twice.
            Resolution::DuplicateOf(_) => None,
            Resolution::Hidden => self.not_yet(),
        }
    }

    /// `C9rDecryptor.extractCiphertext`: the first base64 run that decrypts; on failure narrow the
    /// search region at the `_`/`-` delimiters, first from the start, then from the end.
    ///
    /// The result only depends on `(start, end)`, so `visited` records the regions already explored.
    /// Without it the two recursive calls shrink the region by as little as one byte each and the
    /// call tree grows exponentially — a name of 220 `-` characters would never finish. A region is
    /// only re-entered after it yielded `None` (a hit short-circuits all the way out), so skipping
    /// it returns exactly what the unmemoized search would.
    fn extract_ciphertext(
        &self,
        basename: &str,
        start: usize,
        end: usize,
        visited: &mut HashSet<(usize, usize)>,
    ) -> Option<(String, String)> {
        if !visited.insert((start, end)) {
            return None;
        }
        let m = BASE64_PATTERN.find(&basename[start..end])?;
        let (m_start, m_end) = (start + m.start(), start + m.end());
        let valid = &basename[m_start..m_end];
        match self
            .cryptor()
            .file_name_cryptor()
            .decrypt_filename(valid, &[self.dir_id.as_bytes()])
        {
            Ok(cleartext) => Some((cleartext, valid.to_string())),
            Err(_) => {
                let first_delim = valid.find(['_', '-'])?; // fail fast: no other subsequence possible
                let last_delim = valid.rfind(['_', '-']).unwrap_or(first_delim);
                let new_start = m_start + first_delim.max(1);
                if let Some(found) = self.extract_ciphertext(basename, new_start, end, visited) {
                    return Some(found);
                }
                let delim_distance_from_end = valid.len() - last_delim;
                let new_end = m_end - delim_distance_from_end.max(1);
                self.extract_ciphertext(basename, start, new_end, visited)
            }
        }
    }

    /// Leaves a node out of the listing that may be complete later.
    fn not_yet<T>(&self) -> Option<T> {
        self.incomplete.set(true);
        None
    }

    /// `C9sInflator.process`: undecryptable or uninflatable `.c9s` nodes are skipped. Then the
    /// conflicts are resolved, see [`ConflictResolver::process_shortened`].
    fn process_c9s(&self, name: &str, path: PathBuf) -> Option<NamedNode> {
        let Ok(c9r_name) = inflate(self.storage(), &path) else {
            return self.not_yet();
        };
        let extracted = c9r_name
            .strip_suffix(CRYPTOMATOR_FILE_SUFFIX)
            .unwrap_or(&c9r_name)
            .to_string();
        let cleartext_name = self
            .cryptor()
            .file_name_cryptor()
            .decrypt_filename(&extracted, &[self.dir_id.as_bytes()])
            .ok()?;
        let node = NamedNode {
            cleartext_name,
            ciphertext_path: path,
            extracted_ciphertext: extracted,
        };
        self.resolve_conflict(|resolver| resolver.process_shortened(node, name))
    }

    /// What a node is, asking the storage as little as possible: a plain file nothing, a directory
    /// for its id and its content directory.
    ///
    /// `BrokenDirectoryFilter`: a directory whose id is unusable or whose content directory is
    /// missing is not listed. Unlike in cryptofs neither is a node without any type file: nobody
    /// could open it, and the file may still arrive. A directory that merely cannot be read right now
    /// (no connection) stays in the listing.
    fn describe(&self, node: NamedNode, meta: &Metadata) -> Option<DirEntry> {
        use CiphertextFileType::{Directory, File, Symlink};
        if !meta.is_dir() {
            return Some(self.entry(node, File, meta, None));
        }
        match self
            .lister
            .mapper
            .resolve_existing_directory(&node.ciphertext_path.join(DIR_FILE_NAME))
        {
            Ok(dir) => {
                return match self.storage().metadata(&dir.path) {
                    Ok(content) if content.is_dir() => {
                        Some(self.entry(node, Directory, &content, Some(dir)))
                    }
                    Err(e) if e.kind() != io::ErrorKind::NotFound => {
                        Some(self.entry(node, Directory, meta, Some(dir)))
                    }
                    _ => self.not_yet(),
                }
            }
            Err(e) => match e.kind() {
                io::ErrorKind::NotFound => {} // some other kind of node
                io::ErrorKind::InvalidData => return self.not_yet(), // empty so far, or broken
                _ => return Some(self.entry(node, Directory, meta, None)),
            },
        }
        let type_file = |name: &str| self.storage().metadata(node.ciphertext_path.join(name));
        if let Ok(link) = type_file(SYMLINK_FILE_NAME) {
            return Some(self.entry(node, Symlink, &link, None));
        }
        let shortened = node
            .ciphertext_path
            .extension()
            .is_some_and(|e| DEFLATED_FILE_SUFFIX.ends_with(&*e.to_string_lossy()));
        if shortened {
            if let Ok(contents) = type_file(CONTENTS_FILE_NAME) {
                return Some(self.entry(node, File, &contents, None));
            }
        }
        (self.lister.events)(FilesystemEvent::BrokenFileNode {
            cleartext_path: child_display(self.cleartext_dir, &node.cleartext_name),
            ciphertext_path: node.ciphertext_path,
        });
        self.not_yet()
    }

    fn entry(
        &self,
        node: NamedNode,
        file_type: CiphertextFileType,
        meta: &Metadata,
        directory: Option<CiphertextDirectory>,
    ) -> DirEntry {
        DirEntry {
            cleartext_name: node.cleartext_name,
            ciphertext_path: node.ciphertext_path,
            extracted_ciphertext: node.extracted_ciphertext,
            attributes: attributes_from(meta, file_type, self.cryptor(), self.lister.read_only),
            directory,
            identity: None,
        }
    }
}

#[cfg(test)]
mod tests {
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
        let copy = node.with_file_name(name.replace(".c9s", " (1).c9s"));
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
        };
        assert!(lister.list(&CleartextPath::root()).unwrap().is_empty());
    }
}
