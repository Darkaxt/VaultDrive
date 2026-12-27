//! Remembers what this program changes in a folder of the storage, for other devices to be told. It is
//! done here, below everything else, so that whatever comes of an operation above, nothing that
//! happened to a file is missing.
use super::{
    DirEntry, FileId, FileTimes, Metadata, OpenFlags, Storage, StorageBackend, StorageFile,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

/// If nobody asks for so long that there are more, only that something changed is remembered.
const MAX_PATHS: usize = 20_000;
const MARK: usize = 16;

/// A few bytes by which it can be seen whether a change has arrived: the end of what was written last.
/// In a file of a vault that is an authentication tag, which no two writes share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Mark {
    pub offset: u64,
    pub bytes: [u8; MARK],
}

/// What a change means for the contents of a file. The later one says more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Contents {
    /// They are what they were.
    Same,
    /// They may be others, and nothing tells them apart.
    Unmarked,
    Marked(Mark),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// There were too many.
    pub everything: bool,
    pub paths: HashMap<PathBuf, Contents>,
}

/// What was changed below a folder since it was last [taken](Self::take).
#[derive(Debug)]
pub(crate) struct Recorder {
    folder: PathBuf,
    /// The same from the root, if it is not.
    whole: Option<PathBuf>,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    changes: Changes,
    /// Where the files are that are open for writing. One that lost its place is not here.
    files: HashMap<u64, PathBuf>,
    last_file: u64,
}

impl State {
    fn note(&mut self, path: PathBuf, contents: Contents) {
        if self.changes.everything {
            return;
        }
        let known = self.changes.paths.entry(path).or_insert(contents);
        if contents != Contents::Same {
            *known = contents;
        }
        if self.changes.paths.len() > MAX_PATHS {
            self.changes = Changes {
                everything: true,
                paths: HashMap::new(),
            };
        }
    }
}

/// `path`, which is `from` or below it, after that became `to`.
fn moved(path: &Path, from: &Path, to: &Path) -> Option<PathBuf> {
    let rest = path.strip_prefix(from).ok()?;
    Some(if rest.as_os_str().is_empty() {
        to.to_path_buf()
    } else {
        to.join(rest)
    })
}

impl Recorder {
    pub fn new(folder: PathBuf) -> Self {
        let whole = folder.is_relative().then(|| std::path::absolute(&folder));
        Self {
            whole: whole.and_then(io::Result::ok),
            folder,
            state: Mutex::default(),
        }
    }

    pub fn take(&self) -> Changes {
        std::mem::take(&mut self.state().changes)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `path` as it is noted, or `None` if it is not in the folder. If that was given by a relative path,
    /// some of its files are known by their whole one.
    fn inside(&self, path: &Path) -> Option<PathBuf> {
        if path.starts_with(&self.folder) {
            return Some(path.to_path_buf());
        }
        moved(path, self.whole.as_ref()?, &self.folder)
    }

    pub fn note(&self, path: &Path, contents: Contents) {
        if let Some(path) = self.inside(path) {
            self.state().note(path, contents);
        }
    }

    /// What was at `path` and below is gone. Who still has it open changes nothing there any more.
    fn note_gone(&self, path: &Path) {
        let Some(path) = self.inside(path) else {
            return;
        };
        let mut state = self.state();
        state.files.retain(|_, file| !file.starts_with(&path));
        state.changes.paths.retain(|p, _| !p.starts_with(&path));
        state.note(path, Contents::Unmarked);
    }

    fn note_moved(&self, from: &Path, to: &Path) {
        let (from, to) = match (self.inside(from), self.inside(to)) {
            (Some(from), Some(to)) => (from, to),
            (Some(gone), None) => return self.note_gone(&gone),
            (None, Some(new)) => return self.note(&new, Contents::Unmarked),
            (None, None) => return,
        };
        let mut state = self.state();
        state.files.retain(|_, file| !file.starts_with(&to));
        for file in state.files.values_mut() {
            if let Some(path) = moved(file, &from, &to) {
                *file = path;
            }
        }
        // What was just written is under the new name now.
        let written: Vec<_> = state
            .changes
            .paths
            .iter()
            .filter_map(|(path, contents)| Some((moved(path, &from, &to)?, *contents)))
            .collect();
        state.changes.paths.retain(|p, _| !p.starts_with(&from));
        state.note(from, Contents::Unmarked);
        state.note(to, Contents::Unmarked);
        for (path, contents) in written {
            state.note(path, contents.max(Contents::Unmarked));
        }
    }

    fn opened(&self, path: &Path) -> Option<u64> {
        let path = self.inside(path)?;
        let mut state = self.state();
        state.last_file += 1;
        let number = state.last_file;
        state.files.insert(number, path);
        Some(number)
    }

    fn note_file(&self, number: u64, contents: impl FnOnce(Option<Contents>) -> Contents) {
        let mut state = self.state();
        if let Some(path) = state.files.get(&number).cloned() {
            let contents = contents(state.changes.paths.get(&path).copied());
            state.note(path, contents);
        }
    }
}

/// The storage below with a [`Recorder`]. Something that failed is noted only if a part of it may have
/// been done.
#[derive(Debug)]
pub(crate) struct Recording {
    pub below: Storage,
    pub recorder: Arc<Recorder>,
}

impl Recording {
    fn noted(&self, path: &Path, result: io::Result<()>) -> io::Result<()> {
        if result.is_ok() {
            self.recorder.note(path, Contents::Unmarked);
        }
        result
    }
}

impl StorageBackend for Recording {
    fn metadata(&self, path: &Path) -> io::Result<Metadata> {
        self.below.metadata(path)
    }
    fn symlink_metadata(&self, path: &Path) -> io::Result<Metadata> {
        self.below.symlink_metadata(path)
    }
    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        self.below.read_dir(path)
    }
    fn create_dir(&self, path: &Path) -> io::Result<()> {
        self.noted(path, self.below.create_dir(path))
    }
    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        self.noted(path, self.below.create_dir_all(path))
    }
    fn remove_dir(&self, path: &Path) -> io::Result<()> {
        self.below.remove_dir(path)?;
        self.recorder.note_gone(path);
        Ok(())
    }
    fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.below.remove_file(path)?;
        self.recorder.note_gone(path);
        Ok(())
    }
    fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        let removed = self.below.remove_dir_all(path);
        match &removed {
            Ok(()) => self.recorder.note_gone(path),
            Err(_) => self.recorder.note(path, Contents::Unmarked),
        }
        removed
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.below.rename(from, to)?;
        self.recorder.note_moved(from, to);
        Ok(())
    }
    fn rename_noreplace(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.below.rename_noreplace(from, to)?;
        self.recorder.note_moved(from, to);
        Ok(())
    }
    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        let copied = self.below.copy(from, to);
        self.recorder.note(to, Contents::Unmarked);
        copied
    }
    fn open(&self, path: &Path, flags: OpenFlags) -> io::Result<Box<dyn StorageFile>> {
        let below = self.below.open(path, flags)?;
        if flags.create || flags.create_new {
            self.recorder.note(path, Contents::Unmarked);
        }
        let changes = flags.write || flags.create || flags.create_new;
        let number = changes.then(|| self.recorder.opened(path)).flatten();
        Ok(match number {
            Some(number) => Box::new(RecordingFile {
                below,
                number,
                recorder: self.recorder.clone(),
            }),
            None => below,
        })
    }
    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        self.below.sync_dir(path)
    }
    fn set_times(&self, path: &Path, times: FileTimes) -> io::Result<()> {
        self.below.set_times(path, times)?;
        self.recorder.note(path, Contents::Same);
        Ok(())
    }
    fn file_id(&self, path: &Path) -> io::Result<Option<FileId>> {
        self.below.file_id(path)
    }
}

struct RecordingFile {
    below: Box<dyn StorageFile>,
    number: u64,
    recorder: Arc<Recorder>,
}

impl Drop for RecordingFile {
    fn drop(&mut self) {
        self.recorder.state().files.remove(&self.number);
    }
}

impl StorageFile for RecordingFile {
    fn read_at(&self, buf: &mut [u8], position: u64) -> io::Result<usize> {
        self.below.read_at(buf, position)
    }
    fn write_at(&self, buf: &[u8], position: u64) -> io::Result<usize> {
        let written = self.below.write_at(buf, position);
        let mark = written.as_ref().ok().and_then(|n| {
            let start = n.checked_sub(MARK)?;
            Some(Mark {
                offset: position + start as u64,
                bytes: buf[start..*n].try_into().ok()?,
            })
        });
        self.recorder.note_file(self.number, |_| {
            mark.map_or(Contents::Unmarked, Contents::Marked)
        });
        written
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        let result = self.below.set_len(len);
        self.recorder.note_file(self.number, |known| match known {
            Some(Contents::Marked(mark)) if mark.offset + MARK as u64 <= len => Contents::Same,
            _ => Contents::Unmarked,
        });
        result
    }
    fn sync_all(&self) -> io::Result<()> {
        self.below.sync_all()
    }
    fn sync_data(&self) -> io::Result<()> {
        self.below.sync_data()
    }
    fn metadata(&self) -> io::Result<Metadata> {
        self.below.metadata()
    }
    fn set_times(&self, times: FileTimes) -> io::Result<()> {
        self.below.set_times(times)?;
        self.recorder.note_file(self.number, |_| Contents::Same);
        Ok(())
    }
    fn file_id(&self) -> io::Result<Option<FileId>> {
        self.below.file_id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::write_all_at;

    fn recording() -> (tempfile::TempDir, Storage, Arc<Recorder>) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        let recorder = Arc::new(Recorder::new(dir.path().join("d")));
        let storage = Storage::new(Recording {
            below: Storage::local(),
            recorder: recorder.clone(),
        });
        (dir, storage, recorder)
    }

    fn mark(offset: u64, byte: u8) -> Contents {
        Contents::Marked(Mark {
            offset,
            bytes: [byte; MARK],
        })
    }

    /// What was noted, by the names below the folder.
    fn taken(dir: &tempfile::TempDir, recorder: &Recorder) -> Vec<(String, Contents)> {
        let mut taken: Vec<_> = recorder
            .take()
            .paths
            .into_iter()
            .map(|(path, contents)| {
                let path = path.strip_prefix(dir.path().join("d")).unwrap();
                (path.to_str().unwrap().replace('\\', "/"), contents)
            })
            .collect();
        taken.sort();
        taken
    }

    #[test]
    fn a_file_is_followed_to_its_new_name_and_marked_by_what_was_written_last() {
        let (dir, storage, recorder) = recording();
        let path = |name: &str| dir.path().join("d").join(name);
        storage.create_dir(path("a")).unwrap();
        storage.create_dir(path("b")).unwrap();
        let flags = OpenFlags {
            create_new: true,
            ..OpenFlags::WRITE
        };
        let file = storage.open(path("a/new"), flags).unwrap();
        write_all_at(&*file, &[1; 40], 0).unwrap();
        write_all_at(&*file, &[2; 40], 40).unwrap();
        storage.rename(path("a/new"), path("b/new")).unwrap();
        let name = |name: &str| name.to_string();
        assert_eq!(
            taken(&dir, &recorder),
            [
                (name("a"), Contents::Unmarked),
                (name("a/new"), Contents::Unmarked),
                (name("b"), Contents::Unmarked),
                (name("b/new"), mark(64, 2)),
            ]
        );
        file.set_times(FileTimes::default()).unwrap();
        assert_eq!(taken(&dir, &recorder), [(name("b/new"), Contents::Same)]);
        write_all_at(&*file, &[3; 40], 0).unwrap();
        file.set_len(40).unwrap();
        assert_eq!(taken(&dir, &recorder), [(name("b/new"), mark(24, 3))]);
        write_all_at(&*file, &[4; 40], 0).unwrap();
        file.set_len(39).unwrap();
        assert_eq!(
            taken(&dir, &recorder),
            [(name("b/new"), Contents::Unmarked)]
        );
        write_all_at(&*file, &[5; 40], 0).unwrap();
        drop(file);
        storage.rename(path("b"), path("c")).unwrap();
        assert_eq!(
            taken(&dir, &recorder),
            [
                (name("b"), Contents::Unmarked),
                (name("c"), Contents::Unmarked),
                (name("c/new"), mark(24, 5)),
            ]
        );
    }

    #[test]
    fn who_lost_its_place_changes_nothing_there() {
        let (dir, storage, recorder) = recording();
        let path = |name: &str| dir.path().join("d").join(name);
        storage.write(path("old"), [1; 20]).unwrap();
        storage.write(path("new"), [2; 20]).unwrap();
        let old = storage.open(path("old"), OpenFlags::WRITE).unwrap();
        recorder.take();
        storage.rename(path("new"), path("old")).unwrap();
        recorder.take();
        write_all_at(&*old, &[3; 20], 0).unwrap();
        assert_eq!(taken(&dir, &recorder), []);
        storage.remove_file(path("old")).unwrap();
        assert_eq!(
            taken(&dir, &recorder),
            [("old".to_string(), Contents::Unmarked)]
        );
    }

    #[test]
    fn what_failed_or_is_somewhere_else_is_not_noted_and_too_much_is_summed_up() {
        let (dir, storage, recorder) = recording();
        let path = |name: &str| dir.path().join("d").join(name);
        storage.write(dir.path().join("beside"), b"x").unwrap();
        assert!(storage.create_dir(path("x/y")).is_err());
        assert!(storage.rename(path("x"), path("y")).is_err());
        assert!(storage.remove_file(path("x")).is_err());
        assert_eq!(recorder.take(), Changes::default());
        for i in 0..=MAX_PATHS {
            recorder.note(&path(&i.to_string()), Contents::Same);
        }
        let changes = recorder.take();
        assert!(changes.everything && changes.paths.is_empty());
        assert_eq!(recorder.take(), Changes::default());
    }
}
