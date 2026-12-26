//! `org.cryptomator.cryptofs.event.*` (without `FileIsInUseEvent`: `.c9u` markers exist only with Hub).
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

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
        }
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
                write!(
                    f,
                    "leftover temporary file {}",
                    ciphertext_path.display()
                )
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
        }
    }
}

/// Called while file system locks are held: a sink must not call back into the file system, or it
/// deadlocks.
pub type EventSink = Arc<dyn Fn(FilesystemEvent) + Send + Sync>;

pub fn discard_events() -> EventSink {
    Arc::new(|_| {})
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
