//! `org.cryptomator.cryptofs.event.*` (`InUseElsewhere` stands for `FileIsInUseEvent`,
//! whose `.c9u` markers exist only with Hub).
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilesystemEvent {
    DecryptionFailed {
        ciphertext_path: PathBuf,
        reason: String,
    },
    ConflictResolved {
        canonical_cleartext_path: String,
        conflicting_ciphertext_path: PathBuf,
        resolved_cleartext_path: String,
        resolved_ciphertext_path: PathBuf,
    },
    ConflictResolutionFailed {
        canonical_cleartext_path: String,
        conflicting_ciphertext_path: PathBuf,
        reason: String,
    },
    BrokenDirFile {
        ciphertext_path: PathBuf,
    },
    /// Somebody else changed or replaced a file that is open here with changes of its own. Those
    /// changes are refused; what the other writer stored stays.
    FileWriteConflict {
        cleartext_path: Option<String>,
        ciphertext_path: PathBuf,
    },
    BrokenFileNode {
        cleartext_path: String,
        ciphertext_path: PathBuf,
    },
    /// A directory that looks empty was not deleted, because it holds encrypted entries that cannot
    /// be shown.
    HiddenEntriesKept {
        cleartext_path: String,
        entries: usize,
    },
    /// A `.vdtmp` file left behind by a previous run (crash or interrupted copy).
    LeftoverTempFile {
        ciphertext_path: PathBuf,
    },
    /// Unsaved changes could not be written, synced or published on cleanup or close.
    SaveFailed {
        ciphertext_path: PathBuf,
        reason: String,
    },
    /// A file or directory marked for deletion could not be deleted on cleanup.
    DeleteFailed {
        ciphertext_path: PathBuf,
        reason: String,
    },
    /// Something was refused because another device has the file open for writing.
    InUseElsewhere {
        ciphertext_path: PathBuf,
    },
}

impl FilesystemEvent {
    pub fn kind(&self) -> &'static str {
        match self {
            FilesystemEvent::DecryptionFailed { .. } => "DECRYPTION_FAILED",
            FilesystemEvent::ConflictResolved { .. } => "CONFLICT_RESOLVED",
            FilesystemEvent::ConflictResolutionFailed { .. } => "CONFLICT_RESOLUTION_FAILED",
            FilesystemEvent::BrokenDirFile { .. } => "BROKEN_DIR_FILE",
            FilesystemEvent::FileWriteConflict { .. } => "FILE_WRITE_CONFLICT",
            FilesystemEvent::BrokenFileNode { .. } => "BROKEN_FILE_NODE",
            FilesystemEvent::HiddenEntriesKept { .. } => "HIDDEN_ENTRIES_KEPT",
            FilesystemEvent::LeftoverTempFile { .. } => "LEFTOVER_TEMP_FILE",
            FilesystemEvent::SaveFailed { .. } => "SAVE_FAILED",
            FilesystemEvent::DeleteFailed { .. } => "DELETE_FAILED",
            FilesystemEvent::InUseElsewhere { .. } => "IN_USE_ELSEWHERE",
        }
    }
}

impl FilesystemEvent {
    /// What an event is about that every listing of a content directory finds again, as long as nobody
    /// repairs it: that directory and the path.
    fn found_by_listing(&self) -> Option<(&Path, &Path)> {
        let (path, node) = match self {
            FilesystemEvent::ConflictResolutionFailed {
                conflicting_ciphertext_path: path,
                ..
            }
            | FilesystemEvent::BrokenFileNode {
                ciphertext_path: path,
                ..
            } => (path, path.as_path()),
            FilesystemEvent::BrokenDirFile {
                ciphertext_path: path,
            } => (path, path.parent()?),
            _ => return None,
        };
        Some((node.parent()?, path))
    }
}

impl fmt::Display for FilesystemEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FilesystemEvent::DecryptionFailed {
                ciphertext_path,
                reason,
            } => {
                write!(
                    f,
                    "decryption of {} failed: {reason}",
                    ciphertext_path.display()
                )
            }
            FilesystemEvent::ConflictResolved {
                canonical_cleartext_path,
                resolved_cleartext_path,
                ..
            } => {
                write!(
                    f,
                    "conflicting copy of {canonical_cleartext_path} renamed to {resolved_cleartext_path}"
                )
            }
            FilesystemEvent::ConflictResolutionFailed {
                canonical_cleartext_path,
                reason,
                ..
            } => {
                write!(
                    f,
                    "conflict for {canonical_cleartext_path} could not be resolved: {reason}"
                )
            }
            FilesystemEvent::BrokenDirFile { ciphertext_path } => {
                write!(f, "broken directory file {}", ciphertext_path.display())
            }
            FilesystemEvent::FileWriteConflict {
                cleartext_path,
                ciphertext_path,
            } => {
                let ciphertext = ciphertext_path.display().to_string();
                write!(
                    f,
                    "{} was changed elsewhere while it was open; the changes made here were not saved",
                    cleartext_path.as_deref().unwrap_or(&ciphertext)
                )
            }
            FilesystemEvent::BrokenFileNode {
                cleartext_path,
                ciphertext_path,
            } => {
                write!(
                    f,
                    "{cleartext_path}: ciphertext node {} has no dir.c9r, symlink.c9r or contents.c9r",
                    ciphertext_path.display()
                )
            }
            FilesystemEvent::HiddenEntriesKept {
                cleartext_path,
                entries,
            } => {
                write!(
                    f,
                    "{cleartext_path} looks empty but holds {entries} encrypted entries that cannot \
                     be shown; it is not deleted"
                )
            }
            FilesystemEvent::LeftoverTempFile { ciphertext_path } => {
                write!(f, "leftover temporary file {}", ciphertext_path.display())
            }
            FilesystemEvent::SaveFailed {
                ciphertext_path,
                reason,
            } => {
                write!(
                    f,
                    "changes to {} could not be saved: {reason}",
                    ciphertext_path.display()
                )
            }
            FilesystemEvent::DeleteFailed {
                ciphertext_path,
                reason,
            } => {
                write!(
                    f,
                    "{} could not be deleted: {reason}",
                    ciphertext_path.display()
                )
            }
            FilesystemEvent::InUseElsewhere { ciphertext_path } => {
                write!(
                    f,
                    "{} is open for writing on another device",
                    ciphertext_path.display()
                )
            }
        }
    }
}

/// Called while file system locks are held: a sink must not call back into the file system, or it
/// deadlocks.
pub type EventSink = Arc<dyn Fn(FilesystemEvent) + Send + Sync>;

/// What listings found wrong and nobody has repaired yet, by content directory. Each of these is
/// passed on once, and again if it comes back after a listing that did not find it. A folder that is
/// only half there may just be arriving, or being made or deleted here at this moment, so that is only
/// passed on if it is found again after some time.
#[derive(Debug, Default)]
pub struct Outstanding {
    found: Mutex<Found>,
    patience: Duration,
}

#[derive(Debug, Default)]
struct Found {
    /// How many listings were begun.
    passes: u64,
    conditions: HashMap<PathBuf, HashMap<(&'static str, PathBuf), Condition>>,
}

#[derive(Debug)]
struct Condition {
    /// The number of the last listing that was begun when it was found.
    pass: u64,
    since: Instant,
    is_told: bool,
}

impl Outstanding {
    pub(crate) fn with_patience(patience: Duration) -> Self {
        Self {
            patience,
            ..Self::default()
        }
    }

    pub(crate) fn filter(self: &Arc<Self>, events: EventSink) -> EventSink {
        let outstanding = self.clone();
        Arc::new(move |event| {
            if let Some((dir, path)) = event.found_by_listing() {
                let mut found = super::lock(&outstanding.found);
                let pass = found.passes;
                let conditions = found.conditions.entry(dir.to_path_buf()).or_default();
                let condition = conditions
                    .entry((event.kind(), path.to_path_buf()))
                    .or_insert_with(|| Condition {
                        pass,
                        since: Instant::now(),
                        is_told: false,
                    });
                condition.pass = pass;
                let is_early = matches!(
                    event,
                    FilesystemEvent::BrokenDirFile { .. } | FilesystemEvent::BrokenFileNode { .. }
                ) && condition.since.elapsed() < outstanding.patience;
                if condition.is_told || is_early {
                    return;
                }
                condition.is_told = true;
            }
            events(event);
        })
    }

    /// A listing begins. Its number is for [`end`](Self::end).
    pub(crate) fn begin(&self) -> u64 {
        let mut found = super::lock(&self.found);
        found.passes += 1;
        found.passes
    }

    /// A listing of all of `dir` is complete: what it did not find is not there any more.
    pub(crate) fn end(&self, dir: &Path, pass: u64) {
        let mut found = super::lock(&self.found);
        if let Some(conditions) = found.conditions.get_mut(dir) {
            conditions.retain(|_, condition| condition.pass >= pass);
            if conditions.is_empty() {
                found.conditions.remove(dir);
            }
        }
    }
}

pub fn discard_events() -> EventSink {
    Arc::new(|_| {})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_every_listing_finds_again_is_passed_on_once() {
        let collected = EventCollector::new();
        let outstanding = Arc::new(Outstanding::default());
        let events = outstanding.filter(collected.sink());
        for path in ["x/a/dir.c9r", "x/a/dir.c9r", "x/b/dir.c9r"] {
            events(FilesystemEvent::BrokenDirFile {
                ciphertext_path: path.into(),
            });
            events(FilesystemEvent::SaveFailed {
                ciphertext_path: path.into(),
                reason: String::new(),
            });
        }
        let kinds = collected.kinds();
        let count = |kind| kinds.iter().filter(|k| **k == kind).count();
        assert_eq!((count("BROKEN_DIR_FILE"), count("SAVE_FAILED")), (2, 3));
    }

    #[test]
    fn a_folder_that_is_half_there_is_only_told_if_it_stays_like_that() {
        let collected = EventCollector::new();
        let patience = Duration::from_millis(200);
        let outstanding = Arc::new(Outstanding::with_patience(patience));
        let events = outstanding.filter(collected.sink());
        let list = |is_broken: bool| {
            let pass = outstanding.begin();
            if is_broken {
                events(FilesystemEvent::BrokenDirFile {
                    ciphertext_path: "x/a/dir.c9r".into(),
                });
                events(FilesystemEvent::BrokenFileNode {
                    cleartext_path: "b".into(),
                    ciphertext_path: "x/b".into(),
                });
            }
            outstanding.end(Path::new("x"), pass);
            collected.take().len()
        };
        assert_eq!(list(true), 0);
        std::thread::sleep(patience);
        assert_eq!(list(false), 0, "it was only arriving");
        assert_eq!(list(true), 0, "and this is another time");
        std::thread::sleep(patience);
        assert_eq!(list(true), 2);
        assert_eq!(list(true), 0);
    }

    #[test]
    fn many_conditions_are_remembered_and_one_that_was_repaired_is_told_again() {
        let collected = EventCollector::new();
        let outstanding = Arc::new(Outstanding::default());
        let events = outstanding.filter(collected.sink());
        let list = |broken: std::ops::Range<usize>| {
            let pass = outstanding.begin();
            for i in broken {
                events(FilesystemEvent::ConflictResolutionFailed {
                    canonical_cleartext_path: String::new(),
                    conflicting_ciphertext_path: format!("dir/{i}").into(),
                    reason: String::new(),
                });
            }
            outstanding.end(Path::new("dir"), pass);
            collected.take().len()
        };
        assert_eq!(list(0..10_001), 10_001);
        assert_eq!(list(0..10_001), 0);
        assert_eq!(list(1..10_001), 0);
        assert_eq!(list(0..10_001), 1);
        assert_eq!(list(0..0), 0);
        assert!(crate::fs::lock(&outstanding.found).conditions.is_empty());
    }
}

/// Collects events for assertions.
#[derive(Clone, Debug, Default)]
pub struct EventCollector {
    events: Arc<Mutex<Vec<FilesystemEvent>>>,
}

impl EventCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sink(&self) -> EventSink {
        let events = self.events.clone();
        Arc::new(move |event| super::lock(&events).push(event))
    }

    pub fn take(&self) -> Vec<FilesystemEvent> {
        std::mem::take(&mut *super::lock(&self.events))
    }

    pub fn kinds(&self) -> Vec<&'static str> {
        super::lock(&self.events)
            .iter()
            .map(FilesystemEvent::kind)
            .collect()
    }
}
