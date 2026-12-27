//! `dir/C9rConflictResolver` of cryptofs 2.13: what to do with a `.c9r` node whose name a sync
//! client changed ("… (1).c9r", "… (conflicted copy).c9r").
//!
//! Deviations from cryptofs: a vault opened read-only is never changed; a duplicate directory that
//! was removed is reported as such, because the canonical one is in the listing anyway; alternative
//! names are limited by their UTF-8 length, which is what decides the length of the encrypted name;
//! copies of shortened nodes ("… (1).c9s") are resolved too, which cryptofs lists twice.
use super::dir_stream::NamedNode;
use super::events::{EventSink, FilesystemEvent};
use super::long_names::deflate;
use super::path::{child_display, CleartextPath};
use crate::constants::{
    CONTENTS_FILE_NAME, CRYPTOMATOR_FILE_SUFFIX, DEFLATED_FILE_SUFFIX, DIR_FILE_NAME,
    INFLATED_FILE_NAME, SYMLINK_FILE_NAME,
};
use crate::storage::Storage;
use std::io;
use std::path::{Path, PathBuf};

/// `Constants.MAX_DIR_ID_LENGTH`: a directory id is a UUID.
const DIR_ID_LENGTH: usize = 36;
/// `Constants.MAX_SYMLINK_LENGTH`
const MAX_SYMLINK_LENGTH: usize = 32_767;
/// What a file system usually allows; a name that is longer already may stay as long as it is.
const MAX_LONG_NAME_LENGTH: usize = 255;

pub(crate) struct ConflictResolver<'a> {
    pub storage: &'a Storage,
    pub events: &'a EventSink,
    pub cleartext_dir: &'a CleartextPath,
    pub max_cleartext_name_length: usize,
    pub shortening_threshold: usize,
    pub read_only: bool,
    /// Encrypts a cleartext name for this directory, without the `.c9r` suffix.
    pub encrypt_name: &'a dyn Fn(&str) -> String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// The node, possibly under a new name.
    Listed(NamedNode),
    /// The node was a copy of this canonical one and is gone.
    DuplicateOf(NamedNode),
    /// Left alone and not shown (yet).
    Hidden,
}

enum Trivial {
    MovedToCanonical,
    RemovedDuplicate,
    /// Both nodes are different things: the conflicting one needs a name of its own.
    Different,
    /// At least one node is not complete yet. Renaming would be irreversible, so wait.
    Postponed,
}

/// `TypeFileComparison`
struct Comparison {
    conflicting_known: bool,
    canonical_known: bool,
    same: bool,
}

impl Comparison {
    fn both_known(&self) -> bool {
        self.conflicting_known && self.canonical_known
    }
}

impl ConflictResolver<'_> {
    /// `C9rConflictResolver.process`; `full_name` is the file name of `node`.
    pub fn process(&self, node: NamedNode, full_name: &str) -> Resolution {
        let canonical_name = format!("{}{CRYPTOMATOR_FILE_SUFFIX}", node.extracted_ciphertext);
        if full_name == canonical_name {
            return Resolution::Listed(node);
        }
        if full_name.starts_with('.') {
            return Resolution::Hidden;
        }
        let resolved = if self.read_only {
            Err(io::Error::other("vault is opened read-only"))
        } else {
            let canonical = node.ciphertext_path.with_file_name(canonical_name);
            self.resolve(&node, full_name, &canonical, Self::rename_conflicting)
        };
        self.settle(&node, resolved)
    }

    /// The same for a `.c9s` directory. The name inside of it is `node.extracted_ciphertext`, and
    /// `full_name` should be the hash of that.
    pub fn process_shortened(&self, node: NamedNode, full_name: &str) -> Resolution {
        let long_name = format!("{}{CRYPTOMATOR_FILE_SUFFIX}", node.extracted_ciphertext);
        let canonical = deflate(&node.ciphertext_path.with_file_name(long_name)).c9s_path;
        if canonical == node.ciphertext_path {
            return Resolution::Listed(node);
        }
        if full_name.starts_with('.') {
            return Resolution::Hidden;
        }
        let resolved = if !self.read_only {
            self.resolve(&node, full_name, &canonical, Self::rename_shortened)
        } else if self.storage.symlink_metadata(&canonical).is_ok() {
            Err(io::Error::other("vault is opened read-only"))
        } else {
            return Resolution::Listed(node); // nothing else has the name
        };
        self.settle(&node, resolved)
    }

    fn settle(&self, node: &NamedNode, resolved: io::Result<Resolution>) -> Resolution {
        resolved.unwrap_or_else(|e| {
            (self.events)(FilesystemEvent::ConflictResolutionFailed {
                canonical_cleartext_path: child_display(self.cleartext_dir, &node.cleartext_name),
                conflicting_ciphertext_path: node.ciphertext_path.clone(),
                reason: e.to_string(),
            });
            Resolution::Hidden
        })
    }

    fn resolve(
        &self,
        conflicting: &NamedNode,
        full_name: &str,
        canonical: &Path,
        rename: impl Fn(&Self, &NamedNode, &str) -> io::Result<Resolution>,
    ) -> io::Result<Resolution> {
        let canonical_node = || NamedNode {
            ciphertext_path: canonical.to_path_buf(),
            ..conflicting.clone()
        };
        Ok(
            match self.resolve_trivially(&conflicting.ciphertext_path, canonical)? {
                Trivial::MovedToCanonical => Resolution::Listed(canonical_node()),
                Trivial::RemovedDuplicate => Resolution::DuplicateOf(canonical_node()),
                Trivial::Different => rename(self, conflicting, full_name)?,
                Trivial::Postponed => Resolution::Hidden,
            },
        )
    }

    /// `resolveConflictTrivially`
    fn resolve_trivially(&self, conflicting: &Path, canonical: &Path) -> io::Result<Trivial> {
        match self.storage.rename_noreplace(conflicting, canonical) {
            Ok(()) => return Ok(Trivial::MovedToCanonical),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        if !self.storage.is_dir(conflicting) || !self.storage.is_dir(canonical) {
            return Ok(Trivial::Different);
        }
        let dirs = self.compare(conflicting, canonical, DIR_FILE_NAME, DIR_ID_LENGTH, true)?;
        let links = if dirs.both_known() {
            None
        } else {
            Some(self.compare(
                conflicting,
                canonical,
                SYMLINK_FILE_NAME,
                MAX_SYMLINK_LENGTH,
                false,
            )?)
        };
        let decisive = links.as_ref().filter(|l| l.both_known()).unwrap_or(&dirs);
        if decisive.both_known() {
            if !decisive.same {
                return Ok(Trivial::Different);
            }
            return match self.storage.remove_dir_all(conflicting) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(Trivial::RemovedDuplicate),
            };
        }
        // Not two nodes of the same type. If each type is known they are different things.
        let known = |node: &Path, of: fn(&Comparison) -> bool| {
            of(&dirs) || links.as_ref().is_some_and(of) || self.is_shortened_file(node)
        };
        if known(conflicting, |c| c.conflicting_known) && known(canonical, |c| c.canonical_known) {
            Ok(Trivial::Different)
        } else {
            Ok(Trivial::Postponed)
        }
    }

    fn is_shortened_file(&self, node: &Path) -> bool {
        node.to_string_lossy().ends_with(DEFLATED_FILE_SUFFIX)
            && self
                .storage
                .symlink_metadata(node.join(CONTENTS_FILE_NAME))
                .is_ok()
    }

    /// `compareTypeFile`: a file that is missing or shorter than it must be says nothing.
    fn compare(
        &self,
        conflicting: &Path,
        canonical: &Path,
        file_name: &str,
        max_len: usize,
        fixed_len: bool,
    ) -> io::Result<Comparison> {
        let read = |dir: &Path| match self.storage.read_up_to(dir.join(file_name), max_len) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            other => other,
        };
        let (a, b) = (read(conflicting)?, read(canonical)?);
        let min_len = if fixed_len { max_len } else { 1 };
        Ok(Comparison {
            conflicting_known: a.len() >= min_len,
            canonical_known: b.len() >= min_len,
            same: a == b,
        })
    }

    /// `renameConflictingFile`: keeps the sync client's suffix if possible, else numbers the copy.
    fn rename_conflicting(&self, node: &NamedNode, full_name: &str) -> io::Result<Resolution> {
        // assume the conflict suffix was put between the ciphertext and .c9r
        let conflict_suffix = full_name
            .split_once(&node.extracted_ciphertext)
            .and_then(|(_, rest)| rest.strip_suffix(CRYPTOMATOR_FILE_SUFFIX))
            .unwrap_or("");
        let max = self.max_cleartext_name_length;
        for new_cleartext in alternatives(&node.cleartext_name, conflict_suffix, max) {
            let new_ciphertext = (self.encrypt_name)(&new_cleartext);
            let new_path = node
                .ciphertext_path
                .with_file_name(format!("{new_ciphertext}{CRYPTOMATOR_FILE_SUFFIX}"));
            match self
                .storage
                .rename_noreplace(&node.ciphertext_path, &new_path)
            {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
            return Ok(self.renamed(node, new_cleartext, new_path, new_ciphertext));
        }
        Ok(Resolution::Hidden) // no free name: keep the original
    }

    /// Gives a shortened node another name that is long as well. The name inside goes first: if it
    /// ends there, the next listing finds the node under a wrong hash and only has to move it.
    fn rename_shortened(&self, node: &NamedNode, full_name: &str) -> io::Result<Resolution> {
        let hash = deflate(Path::new(&format!(
            "{}{CRYPTOMATOR_FILE_SUFFIX}",
            node.extracted_ciphertext
        )))
        .c9s_path;
        let hash = hash.to_string_lossy();
        let conflict_suffix = full_name
            .strip_prefix(hash.trim_end_matches(DEFLATED_FILE_SUFFIX))
            .and_then(|rest| rest.strip_suffix(DEFLATED_FILE_SUFFIX))
            .unwrap_or("");
        let max = node.cleartext_name.len().max(MAX_LONG_NAME_LENGTH);
        for new_cleartext in alternatives(&node.cleartext_name, conflict_suffix, max) {
            let new_ciphertext = (self.encrypt_name)(&new_cleartext);
            let long_name = format!("{new_ciphertext}{CRYPTOMATOR_FILE_SUFFIX}");
            let new_path = deflate(&node.ciphertext_path.with_file_name(&long_name)).c9s_path;
            if long_name.len() <= self.shortening_threshold
                || self.storage.symlink_metadata(&new_path).is_ok()
            {
                continue;
            }
            self.storage.write_atomic(
                node.ciphertext_path.join(INFLATED_FILE_NAME),
                long_name.as_bytes(),
            )?;
            match self
                .storage
                .rename_noreplace(&node.ciphertext_path, &new_path)
            {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
            return Ok(self.renamed(node, new_cleartext, new_path, new_ciphertext));
        }
        Ok(Resolution::Hidden)
    }

    fn renamed(
        &self,
        node: &NamedNode,
        cleartext_name: String,
        ciphertext_path: PathBuf,
        extracted_ciphertext: String,
    ) -> Resolution {
        (self.events)(FilesystemEvent::ConflictResolved {
            canonical_cleartext_path: child_display(self.cleartext_dir, &node.cleartext_name),
            conflicting_ciphertext_path: node.ciphertext_path.clone(),
            resolved_cleartext_path: child_display(self.cleartext_dir, &cleartext_name),
            resolved_ciphertext_path: ciphertext_path.clone(),
        });
        Resolution::Listed(NamedNode {
            cleartext_name,
            ciphertext_path,
            extracted_ciphertext,
        })
    }
}

/// Names for a copy of `cleartext` of at most `max` bytes: with the suffix of the sync client, then
/// with numbers.
fn alternatives(
    cleartext: &str,
    conflict_suffix: &str,
    max: usize,
) -> impl Iterator<Item = String> {
    let (basename, ext) = match cleartext.rfind('.') {
        Some(i) if i > 0 => cleartext.split_at(i),
        _ => (cleartext, ""),
    };
    let available = max.saturating_sub(ext.len());
    let conflict_suffix = prefix(conflict_suffix, available / 2);
    // room for a numerical " (9)" at least
    let basename = prefix(
        basename,
        available.saturating_sub(conflict_suffix.len().max(4)),
    )
    .to_string();
    let ext = ext.to_string();
    std::iter::once(conflict_suffix.to_string())
        .chain((1..10).map(|i| format!(" ({i})")))
        .map(move |suffix| format!("{basename}{suffix}{ext}"))
}

/// The longest prefix of at most `max` bytes.
fn prefix(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// `C9rConflictResolverTest`, one test per Java test.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::EventCollector;
    use crate::storage::testing::{virtual_root, Faults, TestStorage};
    use std::cell::Cell;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    const DIR_ID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const OTHER_DIR_ID: &str = "11111111-2222-3333-4444-555555555555";

    struct Fixture {
        dir: tempfile::TempDir,
        storage: Storage,
        faults: Arc<Faults>,
        events: EventCollector,
        /// What the encryption returns, call by call; the last one repeats.
        encrypted: Vec<&'static str>,
        encryptions: Cell<usize>,
    }

    impl Fixture {
        fn new(encrypted: &[&'static str]) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let backend = TestStorage::new(dir.path());
            let faults = backend.faults.clone();
            Self {
                dir,
                storage: Storage::new(backend),
                faults,
                events: EventCollector::new(),
                encrypted: encrypted.to_vec(),
                encryptions: Cell::new(0),
            }
        }
        fn real(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }
        fn file(&self, name: &str) {
            std::fs::write(self.real(name), b"").unwrap();
        }
        /// A node directory with one type file.
        fn node(&self, name: &str, type_file: &str, content: &str) {
            std::fs::create_dir_all(self.real(name)).unwrap();
            std::fs::write(self.real(name).join(type_file), content).unwrap();
        }
        fn exists(&self, name: &str) -> bool {
            self.real(name).exists()
        }
        fn content(&self, name: &str) -> String {
            std::fs::read_to_string(self.real(name)).unwrap()
        }
        fn process(&self, file_name: &str, cleartext_name: &str) -> Resolution {
            let encrypt = |_: &str| {
                let call = self.encryptions.get();
                self.encryptions.set(call + 1);
                self.encrypted[call.min(self.encrypted.len() - 1)].to_string()
            };
            ConflictResolver {
                storage: &self.storage,
                events: &self.events.sink(),
                cleartext_dir: &CleartextPath::root(),
                // threshold 84
                max_cleartext_name_length: 44,
                shortening_threshold: 84,
                read_only: false,
                encrypt_name: &encrypt,
            }
            .process(node(file_name, cleartext_name, "foo"), file_name)
        }
    }

    fn node(file_name: &str, cleartext_name: &str, extracted: &str) -> NamedNode {
        NamedNode {
            cleartext_name: cleartext_name.into(),
            ciphertext_path: virtual_root().join(file_name),
            extracted_ciphertext: extracted.into(),
        }
    }

    #[test]
    fn resolve_non_conflicting_node() {
        let x = Fixture::new(&[]);
        assert_eq!(
            x.process("foo.c9r", "bar"),
            Resolution::Listed(node("foo.c9r", "bar", "foo"))
        );
    }

    #[test]
    fn resolve_hidden_node() {
        let x = Fixture::new(&[]);
        assert_eq!(x.process("._foo.c9r", "bar"), Resolution::Hidden);
        assert_eq!(x.process(".foo.c9r", "bar"), Resolution::Hidden);
    }

    #[test]
    fn resolve_conflicting_file_by_choosing_new_name() {
        let x = Fixture::new(&["baz"]);
        x.file("foo (Created by Alice).c9r");
        x.file("foo.c9r");
        assert_eq!(
            x.process("foo (Created by Alice).c9r", "bar.txt"),
            Resolution::Listed(node("baz.c9r", "bar (Created by Alice).txt", "baz"))
        );
        assert!(x.exists("baz.c9r") && x.exists("foo.c9r"));
        assert!(!x.exists("foo (Created by Alice).c9r"));
    }

    #[test]
    fn resolve_conflicting_file_by_adding_numeric_suffix() {
        let x = Fixture::new(&["baz", "qux"]);
        x.file("foo (Created by Alice).c9r");
        x.file("foo.c9r");
        x.file("baz.c9r");
        assert_eq!(
            x.process("foo (Created by Alice).c9r", "bar.txt"),
            Resolution::Listed(node("qux.c9r", "bar (1).txt", "qux"))
        );
        assert!(x.exists("qux.c9r"));
        assert!(!x.exists("foo (Created by Alice).c9r"));
        assert_eq!(x.events.kinds(), ["CONFLICT_RESOLVED"]);
    }

    #[test]
    fn resolve_conflicting_file_by_choosing_new_length_limited_name() {
        let x = Fixture::new(&["baz"]);
        let conflicting = "foo (Created by Alice on 2024-01-31).c9r";
        x.file(conflicting);
        x.file("foo.c9r");
        assert_eq!(
            x.process(conflicting, "this is a rather long file name.txt"),
            Resolution::Listed(node(
                "baz.c9r",
                "this is a rather lon (Created by Alice o.txt",
                "baz"
            ))
        );
        assert!(x.exists("baz.c9r") && !x.exists(conflicting));
        assert_eq!(x.events.kinds(), ["CONFLICT_RESOLVED"]);
    }

    #[test]
    fn resolve_conflict_failed_alternative_names_reserved() {
        let x = Fixture::new(&["baz"]);
        let conflicting = "foo (Created by Alice on 2024-01-31).c9r";
        x.file(conflicting);
        x.file("foo.c9r");
        x.file("baz.c9r");
        assert_eq!(
            x.process(conflicting, "this is a rather long file name.txt"),
            Resolution::Hidden
        );
        assert!(x.exists(conflicting));
        assert_eq!(x.encryptions.get(), 10);
    }

    #[test]
    fn resolve_conflicting_file_trivially() {
        let x = Fixture::new(&[]);
        x.file("foo (1).c9r");
        assert_eq!(
            x.process("foo (1).c9r", "bar"),
            Resolution::Listed(node("foo.c9r", "bar", "foo"))
        );
        assert!(x.exists("foo.c9r") && !x.exists("foo (1).c9r"));
    }

    #[test]
    fn resolve_conflicting_dir_trivially() {
        let x = Fixture::new(&[]);
        x.node("foo (1).c9r", DIR_FILE_NAME, DIR_ID);
        x.node("foo.c9r", DIR_FILE_NAME, DIR_ID);
        assert_eq!(
            x.process("foo (1).c9r", "bar"),
            Resolution::DuplicateOf(node("foo.c9r", "bar", "foo"))
        );
        assert!(x.exists("foo.c9r") && !x.exists("foo (1).c9r"));
    }

    #[test]
    fn resolve_conflicting_dir_trivially_despite_trailing_bytes() {
        let x = Fixture::new(&[]);
        x.node("foo (1).c9r", DIR_FILE_NAME, &format!("{DIR_ID}\n"));
        x.node("foo.c9r", DIR_FILE_NAME, DIR_ID);
        assert_eq!(
            x.process("foo (1).c9r", "bar"),
            Resolution::DuplicateOf(node("foo.c9r", "bar", "foo"))
        );
        assert!(!x.exists("foo (1).c9r"));
        assert_eq!(x.encryptions.get(), 0);
    }

    #[test]
    fn resolve_conflicting_dir_with_different_dir_id() {
        let x = Fixture::new(&["baz"]);
        x.node("foo (1).c9r", DIR_FILE_NAME, OTHER_DIR_ID);
        x.node("foo.c9r", DIR_FILE_NAME, DIR_ID);
        assert_eq!(
            x.process("foo (1).c9r", "bar"),
            Resolution::Listed(node("baz.c9r", "bar (1)", "baz"))
        );
        assert!(!x.exists("foo (1).c9r"));
        assert_eq!(x.content("baz.c9r/dir.c9r"), OTHER_DIR_ID);
        assert_eq!(x.content("foo.c9r/dir.c9r"), DIR_ID);
    }

    #[test]
    fn postpone_conflict_resolution_for_incomplete_conflicting_dir() {
        let x = Fixture::new(&[]);
        std::fs::create_dir(x.real("foo (1).c9r")).unwrap();
        x.node("foo.c9r", DIR_FILE_NAME, DIR_ID);
        assert_eq!(x.process("foo (1).c9r", "bar"), Resolution::Hidden);
        assert!(x.exists("foo (1).c9r") && x.exists("foo.c9r"));
        assert_eq!(x.encryptions.get(), 0);
    }

    #[test]
    fn postpone_conflict_resolution_for_empty_dir_file() {
        let x = Fixture::new(&[]);
        x.node("foo (1).c9r", DIR_FILE_NAME, "");
        x.node("foo.c9r", DIR_FILE_NAME, DIR_ID);
        assert_eq!(x.process("foo (1).c9r", "bar"), Resolution::Hidden);
        assert!(x.exists("foo (1).c9r/dir.c9r"));
        assert_eq!(x.encryptions.get(), 0);
    }

    #[test]
    fn postpone_conflict_resolution_for_truncated_dir_file() {
        let x = Fixture::new(&[]);
        x.node("foo (1).c9r", DIR_FILE_NAME, &DIR_ID[..20]);
        x.node("foo.c9r", DIR_FILE_NAME, DIR_ID);
        assert_eq!(x.process("foo (1).c9r", "bar"), Resolution::Hidden);
        assert!(x.exists("foo (1).c9r"));
        assert_eq!(x.encryptions.get(), 0);
    }

    #[test]
    fn postpone_conflict_resolution_for_incomplete_canonical_dir() {
        let x = Fixture::new(&[]);
        x.node("foo (1).c9r", DIR_FILE_NAME, DIR_ID);
        std::fs::create_dir(x.real("foo.c9r")).unwrap();
        assert_eq!(x.process("foo (1).c9r", "bar"), Resolution::Hidden);
        assert_eq!(x.content("foo (1).c9r/dir.c9r"), DIR_ID);
        assert_eq!(x.encryptions.get(), 0);
    }

    /// <https://github.com/cryptomator/cryptofs/issues/355>
    #[test]
    fn postponed_conflict_is_resolved_once_dir_file_exists() {
        let x = Fixture::new(&[]);
        std::fs::create_dir(x.real("foo (1).c9r")).unwrap();
        x.node("foo.c9r", DIR_FILE_NAME, DIR_ID);
        assert_eq!(x.process("foo (1).c9r", "bar"), Resolution::Hidden);
        x.node("foo (1).c9r", DIR_FILE_NAME, DIR_ID); // the copy is complete now
        assert_eq!(
            x.process("foo (1).c9r", "bar"),
            Resolution::DuplicateOf(node("foo.c9r", "bar", "foo"))
        );
        assert!(!x.exists("foo (1).c9r"));
        assert_eq!(x.content("foo.c9r/dir.c9r"), DIR_ID);
        assert_eq!(x.encryptions.get(), 0);
    }

    #[test]
    fn resolve_conflicting_symlink_and_dir_by_choosing_new_name() {
        let x = Fixture::new(&["baz"]);
        x.node("foo (1).c9r", SYMLINK_FILE_NAME, "linktarget");
        x.node("foo.c9r", DIR_FILE_NAME, DIR_ID);
        assert_eq!(
            x.process("foo (1).c9r", "bar"),
            Resolution::Listed(node("baz.c9r", "bar (1)", "baz"))
        );
        assert!(x.exists("baz.c9r/symlink.c9r") && x.exists("foo.c9r/dir.c9r"));
    }

    #[test]
    fn resolve_conflicting_symlink_trivially() {
        let x = Fixture::new(&[]);
        x.node("foo (1).c9r", SYMLINK_FILE_NAME, "linktarget");
        x.node("foo.c9r", SYMLINK_FILE_NAME, "linktarget");
        assert_eq!(
            x.process("foo (1).c9r", "bar"),
            Resolution::DuplicateOf(node("foo.c9r", "bar", "foo"))
        );
        assert!(x.exists("foo.c9r") && !x.exists("foo (1).c9r"));
    }

    #[test]
    fn conflict_resolution_fails() {
        let x = Fixture::new(&["baz"]);
        x.file("foo (1).c9r");
        x.file("foo.c9r");
        x.faults.fail_renames.store(true, Ordering::SeqCst);
        assert_eq!(x.process("foo (1).c9r", "bar.txt"), Resolution::Hidden);
        assert!(x.exists("foo (1).c9r") && x.exists("foo.c9r"));
        assert_eq!(x.events.kinds(), ["CONFLICT_RESOLUTION_FAILED"]);
    }

    /// Not in Java: 40 umlauts have 80 bytes, so their encrypted name would exceed the threshold.
    #[test]
    fn alternative_names_are_limited_by_their_encoded_length() {
        let x = Fixture::new(&["baz"]);
        x.file("foo (1).c9r");
        x.file("foo.c9r");
        let Resolution::Listed(entry) =
            x.process("foo (1).c9r", &format!("{}.txt", "\u{e4}".repeat(40)))
        else {
            panic!("not renamed");
        };
        assert_eq!(
            entry.cleartext_name,
            format!("{} (1).txt", "\u{e4}".repeat(18))
        );
    }
}
