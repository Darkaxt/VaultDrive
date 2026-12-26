//! New files before their first close (D1–D4).
//!
//! A newly created file is written to a temporary ciphertext file (`.<uuid>.vdtmp`) in its parent
//! content directory so no sync client ever sees a half-written file under its real name. Until
//! the last handle cleans it up, this table maps its real ciphertext file path to the temporary
//! file and its cleartext metadata, so listings, opens, renames, deletes and times all see it
//! immediately.
use super::capabilities::max_cleartext_file_name_length;
use super::ciphertext_path::CiphertextFilePath;
use super::events::{EventSink, FilesystemEvent};
use super::path::{child_display, CleartextPath};
use super::path_mapper::CryptoPathMapper;
use crate::constants::DEFLATED_FILE_SUFFIX;
use crate::storage::{NodeType, Storage};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Suffix of temporary files written by VaultDrive.
pub const TEMP_SUFFIX: &str = ".vdtmp";

#[derive(Debug, Clone)]
pub struct UnpublishedEntry {
    /// Parent content directory (`d/XX/YYYY`), normalized.
    pub parent_dir: PathBuf,
    /// Parent directory id (for conflict naming on publish).
    pub parent_dir_id: String,
    /// Intended ciphertext node (`.c9r` file or `.c9s` directory).
    pub target: CiphertextFilePath,
    /// Cleartext file name (single component).
    pub cleartext_name: String,
    /// Base64 part of the encrypted name.
    pub extracted_ciphertext: String,
    /// Best-effort cleartext parent path for events.
    pub cleartext_dir: CleartextPath,
    /// Temporary ciphertext path on disk (`<parent_dir>/.<uuid>.vdtmp`).
    pub staged_path: PathBuf,
}

#[derive(Debug, Default)]
struct State {
    /// Keyed by normalized real ciphertext file path (`target.file_path()`).
    by_real: HashMap<PathBuf, UnpublishedEntry>,
    /// All `.vdtmp` paths created by this process (active unpublished files and in-flight copies).
    own_staged: HashSet<PathBuf>,
}

/// One per [`CryptoFs`](super::CryptoFs); never held across storage I/O.
#[derive(Debug, Default)]
pub struct Unpublished {
    state: Mutex<State>,
}

/// Normalized path key matching `open_files::normalize`.
pub(crate) fn normalize(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

impl Unpublished {
    pub fn insert(&self, real_file_path: PathBuf, entry: UnpublishedEntry) {
        let key = normalize(&real_file_path);
        let staged = normalize(&entry.staged_path);
        let mut state = super::lock(&self.state);
        state.own_staged.insert(staged);
        state.by_real.insert(key, entry);
    }

    pub fn get(&self, real_file_path: &Path) -> Option<UnpublishedEntry> {
        let key = normalize(real_file_path);
        super::lock(&self.state).by_real.get(&key).cloned()
    }

    pub fn contains(&self, real_file_path: &Path) -> bool {
        let key = normalize(real_file_path);
        super::lock(&self.state).by_real.contains_key(&key)
    }

    pub fn remove(&self, real_file_path: &Path) -> Option<UnpublishedEntry> {
        let key = normalize(real_file_path);
        let mut state = super::lock(&self.state);
        let removed = state.by_real.remove(&key);
        if let Some(entry) = &removed {
            state.own_staged.remove(&normalize(&entry.staged_path));
        }
        removed
    }

    /// Moves an unpublished entry to a new real path (and possibly a new staged path).
    pub fn rename(&self, old_real: &Path, new_real: PathBuf, updated: UnpublishedEntry) {
        let old_key = normalize(old_real);
        let new_key = normalize(&new_real);
        let new_staged = normalize(&updated.staged_path);
        let mut state = super::lock(&self.state);
        if let Some(prev) = state.by_real.remove(&old_key) {
            state.own_staged.remove(&normalize(&prev.staged_path));
        }
        state.own_staged.insert(new_staged);
        state.by_real.insert(new_key, updated);
    }

    pub fn in_dir(&self, parent_dir: &Path) -> Vec<UnpublishedEntry> {
        let dir = normalize(parent_dir);
        super::lock(&self.state)
            .by_real
            .values()
            .filter(|e| e.parent_dir == dir)
            .cloned()
            .collect()
    }

    pub fn has_entries_in(&self, parent_dir: &Path) -> bool {
        let dir = normalize(parent_dir);
        super::lock(&self.state)
            .by_real
            .values()
            .any(|e| e.parent_dir == dir)
    }

    pub fn track_staged(&self, path: &Path) {
        super::lock(&self.state)
            .own_staged
            .insert(normalize(path));
    }

    pub fn untrack_staged(&self, path: &Path) {
        super::lock(&self.state)
            .own_staged
            .remove(&normalize(path));
    }

    pub fn is_own_staged(&self, path: &Path) -> bool {
        super::lock(&self.state)
            .own_staged
            .contains(&normalize(path))
    }

    /// Scans `data_root` (`<vault>/d`) for `.vdtmp` files not created by this process (D4).
    /// Reports each via `events` and returns their paths without deleting them.
    pub fn scan_leftovers(
        &self,
        storage: &Storage,
        data_root: &Path,
        events: &EventSink,
    ) -> io::Result<Vec<PathBuf>> {
        let mut found = Vec::new();
        let top = match storage.read_dir(data_root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(found),
            Err(e) => return Err(e),
        };
        for bucket in top {
            if bucket.node_type() != NodeType::Dir {
                continue;
            }
            let dirs = match storage.read_dir(bucket.path()) {
                Ok(entries) => entries,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for content_dir in dirs {
                if content_dir.node_type() != NodeType::Dir {
                    continue;
                }
                self.scan_dir(storage, &content_dir.path(), events, &mut found)?;
            }
        }
        Ok(found)
    }

    fn scan_dir(
        &self,
        storage: &Storage,
        dir: &Path,
        events: &EventSink,
        found: &mut Vec<PathBuf>,
    ) -> io::Result<()> {
        let entries = match storage.read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        for entry in entries {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let path = entry.path();
            if is_temp_name(name) && !self.is_own_staged(&path) {
                events(FilesystemEvent::LeftoverTempFile {
                    ciphertext_path: path.clone(),
                });
                found.push(path);
            } else if entry.node_type() == NodeType::Dir && name.ends_with(DEFLATED_FILE_SUFFIX) {
                self.scan_c9s(storage, &path, events, found)?;
            }
        }
        Ok(())
    }

    fn scan_c9s(
        &self,
        storage: &Storage,
        c9s_dir: &Path,
        events: &EventSink,
        found: &mut Vec<PathBuf>,
    ) -> io::Result<()> {
        let entries = match storage.read_dir(c9s_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        for entry in entries {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let path = entry.path();
            if is_temp_name(name) && !self.is_own_staged(&path) {
                events(FilesystemEvent::LeftoverTempFile {
                    ciphertext_path: path.clone(),
                });
                found.push(path);
            }
        }
        Ok(())
    }
}

pub fn is_temp_name(name: &str) -> bool {
    name.starts_with('.') && name.ends_with(TEMP_SUFFIX)
}

/// Publishes `entry.staged_path` to `entry.target` without ever overwriting an existing file (D2).
///
/// If the real name appeared meanwhile, renames to a conflict name following `conflict_resolver`'s
/// rules and emits `ConflictResolved`. Returns the final ciphertext file path on disk.
pub(crate) fn publish_staged(
    storage: &Storage,
    mapper: &CryptoPathMapper,
    events: &EventSink,
    entry: &UnpublishedEntry,
) -> io::Result<PathBuf> {
    match try_publish_to(storage, &entry.staged_path, &entry.target) {
        Ok(()) => {
            let _ = storage.sync_dir(&entry.parent_dir);
            return Ok(entry.target.file_path());
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    publish_with_conflict_name(storage, mapper, events, entry)
}

fn try_publish_to(
    storage: &Storage,
    staged: &Path,
    target: &CiphertextFilePath,
) -> io::Result<()> {
    if !target.is_shortened() {
        return storage.rename_noreplace(staged, target.file_path());
    }
    storage.create_dir(target.raw_path())?;
    let res = target
        .persist_long_file_name(storage)
        .and_then(|()| storage.rename_noreplace(staged, target.file_path()));
    if res.is_err() {
        let _ = storage.remove_dir_all(target.raw_path());
    }
    res
}

fn publish_with_conflict_name(
    storage: &Storage,
    mapper: &CryptoPathMapper,
    events: &EventSink,
    entry: &UnpublishedEntry,
) -> io::Result<PathBuf> {
    let cleartext = entry.cleartext_name.as_str();
    let (basename, ext) = match cleartext.rfind('.') {
        Some(i) if i > 0 => cleartext.split_at(i),
        _ => (cleartext, ""),
    };
    let max_len = max_cleartext_file_name_length(mapper.shortening_threshold());
    let available = max_len.saturating_sub(ext.len());
    let base_prefix = if cleartext.len() > max_len {
        prefix(basename, available.saturating_sub(4))
    } else {
        basename
    };
    for i in 1..10 {
        let candidate_name = format!("{base_prefix} ({i}){ext}");
        let candidate =
            mapper.ciphertext_file_path_in(&entry.parent_dir, &entry.parent_dir_id, &candidate_name);
        match try_publish_to(storage, &entry.staged_path, &candidate) {
            Ok(()) => {
                let _ = storage.sync_dir(&entry.parent_dir);
                events(FilesystemEvent::ConflictResolved {
                    canonical_cleartext_path: child_display(&entry.cleartext_dir, cleartext),
                    conflicting_ciphertext_path: entry.staged_path.clone(),
                    resolved_cleartext_path: child_display(&entry.cleartext_dir, &candidate_name),
                    resolved_ciphertext_path: candidate.raw_path().to_path_buf(),
                });
                return Ok(candidate.file_path());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    events(FilesystemEvent::ConflictResolutionFailed {
        canonical_cleartext_path: child_display(&entry.cleartext_dir, cleartext),
        conflicting_ciphertext_path: entry.staged_path.clone(),
        reason: "all conflict names are taken".into(),
    });
    Err(super::already_exists(&entry.cleartext_name))
}

fn prefix(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
