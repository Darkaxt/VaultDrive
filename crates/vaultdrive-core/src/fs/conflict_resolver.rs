//! `dir/C9rConflictResolver` of cryptofs 2.13: what to do with a `.c9r` node whose name a sync
//! client changed ("… (1).c9r", "… (conflicted copy).c9r").
//!
//! Deviations from cryptofs: a vault opened read-only is never changed; a duplicate directory that
//! was removed is reported as such, because the canonical one is in the listing anyway; alternative
//! names are limited by their UTF-8 length, which is what decides the length of the encrypted name;
//! copies of shortened nodes ("… (1).c9s") are resolved too, which cryptofs lists twice. A node is
//! moved only when it is complete, because its other parts still arrive under its old name. A
//! duplicate has exactly the same id or target, and is removed member by member, only if there is
//! nothing else in it. Whatever changes
//! while it is being looked at is left for the next listing.
use super::claims::Claims;
use super::dir_id::MAX_DIR_FILE_LENGTH;
use super::dir_stream::NamedNode;
use super::events::{EventSink, FilesystemEvent};
use super::long_names::deflate;
use super::path::{child_display, CleartextPath};
use crate::constants::{
    CONTENTS_FILE_NAME, CRYPTOMATOR_FILE_SUFFIX, DEFLATED_FILE_SUFFIX, DIR_FILE_NAME,
    INFLATED_FILE_NAME, SYMLINK_FILE_NAME,
};
use crate::storage::{FileId, Storage};
use std::ffi::OsString;
use std::io;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

/// `Constants.MAX_DIR_ID_LENGTH`: a directory id is a UUID. Others that are longer are accepted.
const DIR_ID_LENGTHS: RangeInclusive<usize> = 36..=MAX_DIR_FILE_LENGTH as usize;
/// `Constants.MAX_SYMLINK_LENGTH`
const SYMLINK_LENGTHS: RangeInclusive<usize> = 1..=32_767;
/// How much is read of a type file or long name at most: enough to see that it is too long.
const MAX_TEXT: usize = *SYMLINK_LENGTHS.end() + 1;
/// What a file system usually allows; a name that is longer already may stay as long as it is.
const MAX_LONG_NAME_LENGTH: usize = 255;

pub(crate) struct ConflictResolver<'a> {
    pub storage: &'a Storage,
    pub events: &'a EventSink,
    pub cleartext_dir: &'a CleartextPath,
    pub max_cleartext_name_length: usize,
    pub shortening_threshold: usize,
    pub read_only: bool,
    /// Directories in which somebody resolves conflicts.
    pub claims: &'a Claims,
    /// Encrypts a cleartext name for this directory, without the `.c9r` suffix.
    pub encrypt_name: &'a dyn Fn(&str) -> String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// The node, possibly under a new name.
    Listed(NamedNode),
    /// The node was a copy of this canonical one and is gone.
    DuplicateOf(NamedNode),
    /// The node cannot be renamed, but nothing else has its real name, which is this one.
    InPlaceOf(NamedNode, PathBuf),
    /// Left alone and not shown (yet).
    Hidden,
}

enum Trivial {
    MovedToCanonical,
    RemovedDuplicate,
    /// Both nodes are different things: the conflicting one needs a name of its own.
    Different,
    /// At least one node is not complete yet, or is being changed. Renaming would be irreversible, so
    /// wait.
    Postponed,
}

/// What a node consists of, to notice that it is not the same any more.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Observed {
    id: Option<FileId>,
    /// `None` for a file. By name.
    members: Option<Vec<Member>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Member {
    name: OsString,
    id: Option<FileId>,
    length: u64,
    /// What is in it, unless it is the contents of a file or something unknown.
    text: Vec<u8>,
}

impl Observed {
    fn member(&self, name: &str) -> Option<&Member> {
        self.members.iter().flatten().find(|m| m.name == name)
    }

    /// The id or target in a type file that has a possible length.
    fn known(&self, type_file: &str, lengths: &RangeInclusive<usize>) -> Option<&[u8]> {
        let text = &self.member(type_file)?.text;
        lengths.contains(&text.len()).then_some(text)
    }

    /// Whether it is clear what the node is: it has one type file, and that is not cut off.
    fn is_complete(&self) -> bool {
        let types = [DIR_FILE_NAME, SYMLINK_FILE_NAME, CONTENTS_FILE_NAME];
        self.members.is_none()
            || types.iter().filter(|t| self.member(t).is_some()).count() == 1
                && (self.known(DIR_FILE_NAME, &DIR_ID_LENGTHS).is_some()
                    || self.known(SYMLINK_FILE_NAME, &SYMLINK_LENGTHS).is_some()
                    || self.member(CONTENTS_FILE_NAME).is_some())
    }

    /// Whether a shortened node still says that it has this long name.
    fn is_named(&self, long_name: &str) -> bool {
        let name = self.member(INFLATED_FILE_NAME);
        name.is_some_and(|m| m.text == long_name.as_bytes())
    }

    /// Whether only the file with the long name is another one.
    fn is_renamed(&self, other: &Self) -> bool {
        let rest = |o: &Self| {
            let members = o.members.clone().unwrap_or_default();
            let rest = members.into_iter().filter(|m| m.name != INFLATED_FILE_NAME);
            rest.collect::<Vec<_>>()
        };
        self.id == other.id && rest(self) == rest(other)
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
        let canonical = node.ciphertext_path.with_file_name(canonical_name);
        if self.read_only {
            return self.stand_in(node, canonical);
        }
        let resolved = self.resolve(&node, full_name, &canonical, None);
        self.settle(&node, resolved)
    }

    /// The same for a `.c9s` directory. The name inside of it is `node.extracted_ciphertext`, and
    /// `full_name` should be the hash of that.
    pub fn process_shortened(&self, node: NamedNode, full_name: &str) -> Resolution {
        let long_name = format!("{}{CRYPTOMATOR_FILE_SUFFIX}", node.extracted_ciphertext);
        let canonical = deflate(&node.ciphertext_path.with_file_name(&long_name)).c9s_path;
        if canonical == node.ciphertext_path {
            return Resolution::Listed(node);
        }
        if full_name.starts_with('.') {
            return Resolution::Hidden;
        }
        if self.read_only {
            return self.stand_in(node, canonical);
        }
        let resolved = self.resolve(&node, full_name, &canonical, Some(&long_name));
        self.settle(&node, resolved)
    }

    /// A copy in a vault that may not be changed: it is shown if there is nothing under its real name.
    fn stand_in(&self, node: NamedNode, canonical: PathBuf) -> Resolution {
        match self.storage.symlink_metadata(&canonical) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Resolution::InPlaceOf(node, canonical),
            Err(e) => self.settle(&node, Err(e)),
            Ok(_) => self.unresolved(&node),
        }
    }

    /// Reports a copy that has to stay as it is, because the vault is opened read-only.
    pub fn unresolved(&self, node: &NamedNode) -> Resolution {
        self.settle(node, Err(io::Error::other("vault is opened read-only")))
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

    /// `None` if nothing is there.
    fn observe(&self, node: &Path) -> io::Result<Option<Observed>> {
        let look = || -> io::Result<Observed> {
            let is_dir = self.storage.symlink_metadata(node)?.is_dir();
            let id = self.storage.file_id(node)?;
            let mut members = Vec::new();
            if is_dir {
                for entry in self.storage.read_dir(node)? {
                    let name = entry.file_name();
                    let is_short = [DIR_FILE_NAME, SYMLINK_FILE_NAME, INFLATED_FILE_NAME]
                        .iter()
                        .any(|short| name == *short);
                    let text = if is_short {
                        self.storage.read_up_to(entry.path(), MAX_TEXT)?
                    } else {
                        Vec::new()
                    };
                    members.push(Member {
                        id: self.storage.file_id(entry.path())?,
                        length: entry.metadata().len,
                        name,
                        text,
                    });
                }
                members.sort_by(|a, b| a.name.cmp(&b.name));
            }
            Ok(Observed {
                id,
                members: is_dir.then_some(members),
            })
        };
        match look() {
            Ok(observed) => Ok(Some(observed)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn resolve(
        &self,
        conflicting: &NamedNode,
        full_name: &str,
        canonical: &Path,
        long_name: Option<&str>,
    ) -> io::Result<Resolution> {
        // Two listings at once would each find a name for the same copy.
        let dir = canonical.parent().unwrap_or(canonical);
        let _claim = self.claims.claim(&[dir]);
        let source = self.observe(&conflicting.ciphertext_path)?;
        let Some(source) = source.filter(Observed::is_complete) else {
            return Ok(Resolution::Hidden);
        };
        // A long name was read before this directory was claimed; another copy may be there by now.
        if long_name.is_some_and(|name| !source.is_named(name)) {
            return Ok(Resolution::Hidden);
        }
        let canonical_node = || NamedNode {
            ciphertext_path: canonical.to_path_buf(),
            ..conflicting.clone()
        };
        Ok(
            match self.resolve_trivially(
                &conflicting.ciphertext_path,
                &source,
                canonical,
                long_name,
            )? {
                Trivial::MovedToCanonical => Resolution::Listed(canonical_node()),
                Trivial::RemovedDuplicate => Resolution::DuplicateOf(canonical_node()),
                Trivial::Different if long_name.is_some() => {
                    self.rename_shortened(conflicting, full_name, source)?
                }
                Trivial::Different => self.rename_conflicting(conflicting, full_name)?,
                Trivial::Postponed => Resolution::Hidden,
            },
        )
    }

    /// `resolveConflictTrivially`
    fn resolve_trivially(
        &self,
        conflicting: &Path,
        source: &Observed,
        canonical: &Path,
        long_name: Option<&str>,
    ) -> io::Result<Trivial> {
        match self.storage.rename_noreplace(conflicting, canonical) {
            Ok(()) => return Ok(Trivial::MovedToCanonical),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let Some(kept) = self.observe(canonical)? else {
            return Ok(Trivial::Postponed);
        };
        if source.members.is_none() || kept.members.is_none() {
            return Ok(Trivial::Different);
        }
        let ids = |o: &Observed| o.known(DIR_FILE_NAME, &DIR_ID_LENGTHS).map(<[u8]>::to_vec);
        let targets = |o: &Observed| {
            o.known(SYMLINK_FILE_NAME, &SYMLINK_LENGTHS)
                .map(<[u8]>::to_vec)
        };
        let is_same = match (ids(source), ids(&kept), targets(source), targets(&kept)) {
            (Some(copy), Some(kept), ..) | (_, _, Some(copy), Some(kept)) => copy == kept,
            _ => false,
        };
        if !kept.is_complete() {
            Ok(Trivial::Postponed)
        } else if !is_same {
            Ok(Trivial::Different)
        } else if long_name.is_some() && kept.member(INFLATED_FILE_NAME).is_none() {
            Ok(Trivial::Postponed) // without its name nobody would find it
        } else if long_name.is_some_and(|name| !kept.is_named(name)) {
            Ok(Trivial::Different)
        } else if self.observe(canonical)?.as_ref() != Some(&kept) {
            Ok(Trivial::Postponed) // the one that would be left
        } else {
            self.remove_duplicate(conflicting, source)
        }
    }

    /// Removes a copy that was compared as `seen`, but nothing that is not known to be in the other one
    /// as well, or that arrives meanwhile.
    fn remove_duplicate(&self, node: &Path, seen: &Observed) -> io::Result<Trivial> {
        let members = seen.members.iter().flatten();
        let mut names = members.clone().map(|m| &m.name);
        if names.any(|n| n != DIR_FILE_NAME && n != SYMLINK_FILE_NAME && n != INFLATED_FILE_NAME) {
            return Err(io::Error::other("the copy also holds something else"));
        }
        if self.observe(node)?.as_ref() != Some(seen) {
            return Ok(Trivial::Postponed);
        }
        for Member { name, id, .. } in members {
            let member = node.join(name);
            if self.storage.file_id(&member)? != *id {
                return Ok(Trivial::Postponed);
            }
            self.storage.remove_file(member)?;
        }
        self.storage.remove_dir(node)?;
        Ok(Trivial::RemovedDuplicate)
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
    /// ends there, the next listing finds the node under a wrong hash and only has to move it. `source`
    /// is the node that was found to need one; no other may get the name.
    fn rename_shortened(
        &self,
        node: &NamedNode,
        full_name: &str,
        mut source: Observed,
    ) -> io::Result<Resolution> {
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
            if self.observe(&node.ciphertext_path)?.as_ref() != Some(&source) {
                return Ok(Resolution::Hidden);
            }
            self.storage.write_atomic(
                node.ciphertext_path.join(INFLATED_FILE_NAME),
                long_name.as_bytes(),
            )?;
            match self.observe(&node.ciphertext_path)? {
                Some(now) if now.is_renamed(&source) && now.is_named(&long_name) => source = now,
                _ => return Ok(Resolution::Hidden),
            }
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
    use std::cell::{Cell, RefCell};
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
        /// Done by somebody else while the first new name is being made.
        meanwhile: RefCell<Option<Box<dyn FnOnce()>>>,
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
                meanwhile: RefCell::default(),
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
            self.with_resolver(|r| r.process(node(file_name, cleartext_name, "foo"), file_name))
        }
        fn with_resolver(
            &self,
            work: impl FnOnce(&ConflictResolver<'_>) -> Resolution,
        ) -> Resolution {
            let encrypt = |_: &str| {
                if let Some(meanwhile) = self.meanwhile.take() {
                    meanwhile();
                }
                let call = self.encryptions.get();
                self.encryptions.set(call + 1);
                self.encrypted[call.min(self.encrypted.len() - 1)].to_string()
            };
            work(&ConflictResolver {
                storage: &self.storage,
                events: &self.events.sink(),
                cleartext_dir: &CleartextPath::root(),
                // threshold 84
                max_cleartext_name_length: 44,
                shortening_threshold: 84,
                read_only: false,
                claims: &Claims::default(),
                encrypt_name: &encrypt,
            })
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

    /// `resolveConflictingDirTriviallyDespiteTrailingBytes`, but the other way round: an id with a line
    /// end is another id and has contents of its own.
    #[test]
    fn a_dir_whose_id_has_trailing_bytes_is_a_different_one() {
        let x = Fixture::new(&["baz"]);
        x.node("foo (1).c9r", DIR_FILE_NAME, &format!("{DIR_ID}\n"));
        x.node("foo.c9r", DIR_FILE_NAME, DIR_ID);
        assert_eq!(
            x.process("foo (1).c9r", "bar"),
            Resolution::Listed(node("baz.c9r", "bar (1)", "baz"))
        );
        assert_eq!(x.content("baz.c9r/dir.c9r"), format!("{DIR_ID}\n"));
    }

    #[test]
    fn a_copy_with_a_second_type_file_is_left_alone() {
        let x = Fixture::new(&[]);
        x.node("foo (1).c9r", DIR_FILE_NAME, DIR_ID);
        x.node("foo (1).c9r", SYMLINK_FILE_NAME, "");
        x.node("foo.c9r", DIR_FILE_NAME, DIR_ID);
        assert_eq!(x.process("foo (1).c9r", "bar"), Resolution::Hidden);
        assert!(x.exists("foo (1).c9r/dir.c9r") && x.exists("foo (1).c9r/symlink.c9r"));
    }

    /// Its name was read, and then another copy took its place.
    #[test]
    fn a_long_copy_that_says_another_name_by_now_keeps_it() {
        let x = Fixture::new(&[]);
        let hash = deflate(Path::new("long.c9r")).c9s_path;
        let copy = hash.to_str().unwrap().replace(".c9s", " (1).c9s");
        x.node(&copy, INFLATED_FILE_NAME, "other.c9r");
        x.node(&copy, CONTENTS_FILE_NAME, "one");
        for is_taken in [false, true] {
            if is_taken {
                x.node(hash.to_str().unwrap(), INFLATED_FILE_NAME, "long.c9r");
                x.node(hash.to_str().unwrap(), CONTENTS_FILE_NAME, "two");
            }
            let read_before = node(&copy, "bar", "long");
            let result = x.with_resolver(|r| r.process_shortened(read_before, &copy));
            assert_eq!(result, Resolution::Hidden);
            assert_eq!(x.content(&format!("{copy}/name.c9s")), "other.c9r");
        }
    }

    /// The copy is the only one that still has its name.
    #[test]
    fn a_long_copy_stays_if_the_other_one_lost_its_name() {
        for named in [None, Some("other.c9r"), Some("long.c9r")] {
            let long = "x".repeat(300);
            let x = Fixture::new(&[Box::leak(long.into_boxed_str())]);
            let hash = deflate(Path::new("long.c9r")).c9s_path;
            let hash = hash.to_str().unwrap();
            let copy = hash.replace(".c9s", " (1).c9s");
            for name in [hash, copy.as_str()] {
                x.node(name, DIR_FILE_NAME, DIR_ID);
            }
            x.node(&copy, INFLATED_FILE_NAME, "long.c9r");
            if let Some(name) = named {
                x.node(hash, INFLATED_FILE_NAME, name);
            }
            let result =
                x.with_resolver(|r| r.process_shortened(node(&copy, "bar", "long"), &copy));
            let is_merged = named == Some("long.c9r");
            assert_eq!(matches!(result, Resolution::DuplicateOf(_)), is_merged);
            assert_eq!(named.is_none(), result == Resolution::Hidden);
            assert_eq!(x.exists(&copy), named.is_none(), "{named:?}");
            assert!(x.exists(&format!("{hash}/dir.c9r")));
            if let Resolution::Listed(other) = result {
                let name = other.ciphertext_path.file_name().unwrap().to_str();
                assert!(x.exists(name.unwrap()));
            }
        }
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

    /// Not in Java, which deletes the whole copy.
    #[test]
    fn a_duplicate_that_holds_something_else_is_kept() {
        let x = Fixture::new(&[]);
        x.node("foo (1).c9r", DIR_FILE_NAME, DIR_ID);
        x.node("foo (1).c9r", ".a.vdtmp", "unsaved");
        x.node("foo.c9r", DIR_FILE_NAME, DIR_ID);
        assert_eq!(x.process("foo (1).c9r", "bar"), Resolution::Hidden);
        assert_eq!(x.content("foo (1).c9r/.a.vdtmp"), "unsaved");
        assert!(x.exists("foo (1).c9r/dir.c9r"));
        assert_eq!(x.events.kinds(), ["CONFLICT_RESOLUTION_FAILED"]);
    }

    #[test]
    fn what_arrives_in_a_duplicate_while_it_is_removed_is_kept() {
        let x = Fixture::new(&[]);
        x.node("foo (1).c9r", DIR_FILE_NAME, DIR_ID);
        x.node("foo.c9r", DIR_FILE_NAME, DIR_ID);
        *x.faults.arrives_when_removed.lock().unwrap() = Some((DIR_FILE_NAME, "late"));
        assert_eq!(x.process("foo (1).c9r", "bar"), Resolution::Hidden);
        assert_eq!(x.content("foo (1).c9r/late"), "new");
        assert_eq!(x.content("foo.c9r/dir.c9r"), DIR_ID);
    }

    #[test]
    fn a_long_copy_that_changes_before_it_is_renamed_is_left_alone() {
        const NEW_NAME: &str = "nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn";
        let x = Fixture::new(&[NEW_NAME]);
        let hash = deflate(Path::new("long.c9r")).c9s_path;
        let hash = hash.to_str().unwrap().to_string();
        let copy = hash.replace(".c9s", " (1).c9s");
        for name in [&hash, &copy] {
            x.node(name, INFLATED_FILE_NAME, "long.c9r");
            x.node(name, CONTENTS_FILE_NAME, "one");
        }
        let (incoming, target) = (x.real("incoming"), x.real(&copy).join(CONTENTS_FILE_NAME));
        *x.meanwhile.borrow_mut() = Some(Box::new(move || {
            std::fs::write(&incoming, "two").unwrap();
            std::fs::rename(&incoming, &target).unwrap();
        }));
        let process =
            || x.with_resolver(|r| r.process_shortened(node(&copy, "bar", "long"), &copy));
        assert_eq!(process(), Resolution::Hidden);
        assert_eq!(x.content(&format!("{copy}/name.c9s")), "long.c9r");
        // the next listing finds it as it is by then
        assert!(matches!(process(), Resolution::Listed(n) if n.extracted_ciphertext == NEW_NAME));
        assert!(!x.exists(&copy) && x.exists(&hash));
    }
}
