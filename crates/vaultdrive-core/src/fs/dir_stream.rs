//! Directory listing pipeline (`dir/*`): filter → `C9rDecryptor` → `C9rConflictResolver` /
//! `C9sInflator` → `BrokenDirectoryFilter`. `.c9u` in-use markers (Hub) are never listed.
use super::attrs::{attributes_from, FileAttributes};
use super::ciphertext_path::{CiphertextDirectory, CiphertextFileType};
use super::conflict_resolver::{ConflictResolver, Resolution};
use super::events::{EventSink, FilesystemEvent, Outstanding};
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
use std::cell::{Cell, RefCell};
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
    /// Nodes of files that are open here and were found to be changed by somebody else.
    pub changed_elsewhere: Vec<PathBuf>,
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
    pub outstanding: Option<&'a Outstanding>,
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
        let pass = self.outstanding.map(|o| o.begin());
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
        if let (Some(outstanding), Some(pass)) = (self.outstanding, pass) {
            outstanding.end(&dir.path, pass);
        }
        let changed_elsewhere = self.overlay_open_files(&mut out);
        if let Some(open_files) = self.open_files {
            for node in &changed_elsewhere {
                open_files.told(&ciphertext_file_path_of(node));
            }
        }
        self.append_unpublished(dir, &mut out);
        out.sort_by(|a, b| a.cleartext_name.cmp(&b.cleartext_name));
        Ok(DirContents {
            entries: out,
            incomplete: ctx.incomplete.get(),
            changed_elsewhere,
        })
    }

    /// Updates listed file entries with unsaved size and mtime from open handles (D12). A file that is
    /// open for reading only has nothing unsaved. Returns the nodes of open files that somebody else
    /// changed: one whose name leads to another file by now does not count as open any more.
    fn overlay_open_files(&self, entries: &mut [DirEntry]) -> Vec<PathBuf> {
        let mut changed = Vec::new();
        let Some(open_files) = self.open_files else {
            return changed;
        };
        for entry in entries {
            if entry.attributes.file_type != CiphertextFileType::File {
                continue;
            }
            let file_path = ciphertext_file_path_of(&entry.ciphertext_path);
            if open_files.look_again(&file_path).unwrap_or(false) {
                changed.push(entry.ciphertext_path.clone());
            }
            if let Some(open) = open_files.get_cached(&file_path) {
                let mut open = super::lock(&open);
                open.forget_read(); // nobody says when contents change in place
                if open.is_writable() {
                    entry.attributes.size = open.size();
                    entry.attributes.modified = open.reported_modified(entry.attributes.modified);
                }
            }
        }
        changed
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
            stand_ins: RefCell::default(),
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
    /// The names that copies are shown for, see [`Resolution::InPlaceOf`].
    stand_ins: RefCell<HashSet<PathBuf>>,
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
        let resolution = if name.ends_with(CRYPTOMATOR_FILE_SUFFIX) {
            self.process_c9r(name, path)
        } else if name.ends_with(DEFLATED_FILE_SUFFIX) {
            self.process_c9s(name, path)
        } else {
            None // `.c9u`: in-use markers are skipped (Hub-only; never created by us)
        };
        match resolution? {
            Resolution::Listed(node) => self.describe(node, meta),
            // The canonical node is in the listing itself; its name must not appear twice.
            Resolution::DuplicateOf(_) => None,
            Resolution::InPlaceOf(node, name) => {
                if self.stand_ins.borrow().contains(&name) {
                    self.with_resolver(|resolver| resolver.unresolved(&node));
                    return None;
                }
                let entry = self.describe(node, meta)?;
                self.stand_ins.borrow_mut().insert(name);
                Some(entry)
            }
            Resolution::Hidden => self.not_yet(),
        }
    }

    /// `C9rProcessor`: decrypt (with narrowing) then resolve conflicts.
    fn process_c9r(&self, name: &str, path: PathBuf) -> Option<Resolution> {
        let basename = name.strip_suffix(CRYPTOMATOR_FILE_SUFFIX).unwrap_or(name);
        let (cleartext_name, extracted) =
            self.extract_ciphertext(basename, 0, basename.len(), &mut HashSet::new())?;
        let node = NamedNode {
            cleartext_name,
            ciphertext_path: path,
            extracted_ciphertext: extracted,
        };
        Some(self.with_resolver(|resolver| resolver.process(node, name)))
    }

    fn with_resolver(
        &self,
        process: impl FnOnce(&ConflictResolver<'_>) -> Resolution,
    ) -> Resolution {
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
            claims: &self.lister.mapper.conflicts,
            encrypt_name: &encrypt_name,
        };
        process(&resolver)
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
    fn process_c9s(&self, name: &str, path: PathBuf) -> Option<Resolution> {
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
        Some(self.with_resolver(|resolver| resolver.process_shortened(node, name)))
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
mod tests;
