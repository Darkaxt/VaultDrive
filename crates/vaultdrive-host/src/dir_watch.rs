//! Reports of a folder and everything below it, from `ReadDirectoryChangesW`.
#![allow(unsafe_code)]
use crate::view::{StoredChange, StoredKind};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use windows::Win32::Foundation::{
    ERROR_NOTIFY_ENUM_DIR, HANDLE, WAIT_EVENT, WAIT_OBJECT_0, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    ReadDirectoryChangesW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_DIR_NAME,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, INFINITE,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

/// 64 KiB, the most a folder on a network can be watched with. In units of four bytes, because the
/// reports have to be aligned.
const BUFFER_UNITS: usize = 16 * 1024;
/// How long to wait before a folder that cannot be watched any more is tried again.
const RETRY: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    Changed(Vec<StoredChange>),
    /// Changes may have been missed: too many at once, the watch has only begun, or the folder was away
    /// for a while.
    Missed,
    /// The folder cannot be watched right now. It is tried again, and `Missed` follows.
    Failed,
}

/// Watches until it is dropped.
#[derive(Debug)]
pub struct DirWatch {
    stop: Arc<OwnedHandle>,
}

impl DirWatch {
    /// Watches everything below `dir`. Does not wait until that has begun, because the storage may
    /// hang: once it has, `Missed` is reported, and nothing is missed without a report from then on.
    /// `report` is called on a thread of its own.
    pub fn start(dir: &Path, report: impl Fn(Report) + Send + 'static) -> io::Result<Self> {
        let stop = Arc::new(new_event()?);
        let (dir, stopped) = (dir.to_path_buf(), stop.clone());
        std::thread::spawn(move || {
            let mut state = State::Beginning;
            while watch(&dir, &stopped, &report, &mut state).is_err() {
                if state != State::Failing {
                    state = State::Failing;
                    report(Report::Failed);
                }
                if wait_for(&[raw(&stopped)], RETRY.as_millis() as u32) == WAIT_OBJECT_0 {
                    return;
                }
            }
        });
        Ok(Self { stop })
    }
}

impl Drop for DirWatch {
    /// Does not wait for the thread: the storage may hang.
    fn drop(&mut self) {
        // SAFETY: the event is open as long as `self.stop`.
        let _ = unsafe { SetEvent(raw(&self.stop)) };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Beginning,
    Watching,
    Failing,
}

/// Returns without an error when the watch is stopped.
fn watch(
    dir: &Path,
    stop: &OwnedHandle,
    report: &impl Fn(Report),
    state: &mut State,
) -> io::Result<()> {
    let folder = std::fs::OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY.0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED).0)
        .open(dir)?;
    let done = new_event()?;
    let mut buffer = vec![0u32; BUFFER_UNITS];
    loop {
        let request = Request::start(&folder, &done, &mut buffer)?;
        if std::mem::replace(state, State::Watching) != State::Watching {
            report(Report::Missed);
        }
        if wait_for(&[raw(stop), raw(&done)], INFINITE) == WAIT_OBJECT_0 {
            return Ok(()); // dropping the request cancels it
        }
        match request.finish() {
            Ok(0) => report(Report::Missed),
            Err(e) if WIN32_ERROR::from_error(&e) == Some(ERROR_NOTIFY_ENUM_DIR) => {
                report(Report::Missed);
            }
            Err(e) => return Err(e.into()),
            Ok(length) => {
                let bytes: Vec<u8> = buffer.iter().flat_map(|unit| unit.to_ne_bytes()).collect();
                report(Report::Changed(parse(&bytes[..length.min(bytes.len())])));
            }
        }
    }
}

/// A request the system may still be answering: it writes to the buffer until it is done or
/// cancelled, so nothing it refers to is given back before.
struct Request<'a> {
    folder: &'a File,
    overlapped: Box<OVERLAPPED>,
    finished: bool,
    _buffer: std::marker::PhantomData<&'a mut [u32]>,
}

impl<'a> Request<'a> {
    fn start(folder: &'a File, done: &'a OwnedHandle, buffer: &'a mut [u32]) -> io::Result<Self> {
        let mut overlapped = Box::new(OVERLAPPED {
            hEvent: raw(done),
            ..OVERLAPPED::default()
        });
        // SAFETY: the handles are open, the buffer is aligned and as long as stated, and both it and
        // the boxed structure stay where they are until `finish` or `drop` saw the end of it.
        unsafe {
            ResetEvent(raw(done))?;
            ReadDirectoryChangesW(
                HANDLE(folder.as_raw_handle()),
                buffer.as_mut_ptr().cast(),
                size_of_val(buffer) as u32,
                true,
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_DIR_NAME
                    | FILE_NOTIFY_CHANGE_SIZE
                    | FILE_NOTIFY_CHANGE_LAST_WRITE,
                None,
                Some(&mut *overlapped),
                None,
            )?;
        }
        Ok(Self {
            folder,
            overlapped,
            finished: false,
            _buffer: std::marker::PhantomData,
        })
    }

    /// Waits for the answer and returns its length.
    fn finish(mut self) -> windows::core::Result<usize> {
        self.end()
    }

    fn end(&mut self) -> windows::core::Result<usize> {
        self.finished = true;
        let mut length = 0;
        // SAFETY: the handle and the structure are those of the request.
        unsafe {
            GetOverlappedResult(
                HANDLE(self.folder.as_raw_handle()),
                &*self.overlapped,
                &mut length,
                true,
            )?;
        }
        Ok(length as usize)
    }
}

impl Drop for Request<'_> {
    fn drop(&mut self) {
        if !self.finished {
            // SAFETY: as in `end`, which then waits until the system has let go of the buffer.
            let _ =
                unsafe { CancelIoEx(HANDLE(self.folder.as_raw_handle()), Some(&*self.overlapped)) };
            let _ = self.end();
        }
    }
}

/// A list of `FILE_NOTIFY_INFORMATION`: offset of the next one, action, length of the name in
/// bytes, name.
fn parse(mut bytes: &[u8]) -> Vec<StoredChange> {
    let mut changes = Vec::new();
    loop {
        let number = |at: usize| {
            let field = bytes.get(at..at + 4)?;
            Some(u32::from_ne_bytes(field.try_into().ok()?))
        };
        let (Some(next), Some(action), Some(length)) = (number(0), number(4), number(8)) else {
            return changes;
        };
        let Some(name) = bytes.get(12..12 + length as usize) else {
            return changes;
        };
        let name: Vec<u16> = name
            .chunks_exact(2)
            .map(|unit| u16::from_ne_bytes([unit[0], unit[1]]))
            .collect();
        let kind = [
            (FILE_ACTION_ADDED, StoredKind::Appeared),
            (FILE_ACTION_RENAMED_NEW_NAME, StoredKind::Appeared),
            (FILE_ACTION_REMOVED, StoredKind::Gone),
            (FILE_ACTION_RENAMED_OLD_NAME, StoredKind::Gone),
            (FILE_ACTION_MODIFIED, StoredKind::Modified),
        ]
        .into_iter()
        .find(|(known, _)| known.0 == action);
        if let Some((_, kind)) = kind {
            changes.push(StoredChange {
                path: PathBuf::from(std::ffi::OsString::from_wide(&name)),
                kind,
            });
        }
        match bytes.get(next as usize..) {
            Some(rest) if next > 0 => bytes = rest,
            _ => return changes,
        }
    }
}

fn raw(handle: &OwnedHandle) -> HANDLE {
    HANDLE(handle.as_raw_handle())
}

fn new_event() -> io::Result<OwnedHandle> {
    // SAFETY: the new handle belongs to nobody else.
    unsafe {
        let event = CreateEventW(None, true, false, None)?;
        Ok(OwnedHandle::from_raw_handle(event.0))
    }
}

fn wait_for(handles: &[HANDLE], milliseconds: u32) -> WAIT_EVENT {
    // SAFETY: the handles are open.
    unsafe { WaitForMultipleObjects(handles, false, milliseconds) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;

    const LONG: Duration = Duration::from_secs(60);

    #[test]
    fn a_cut_off_report_ends_the_list() {
        let entry = |next: u32, action: u32, name: &str| {
            let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_ne_bytes).collect();
            let mut entry = Vec::new();
            for number in [next, action, name.len() as u32] {
                entry.extend(number.to_ne_bytes());
            }
            entry.extend(name);
            entry
        };
        let first = entry(16, FILE_ACTION_ADDED.0, "ab");
        let all = [first, entry(0, FILE_ACTION_REMOVED.0, "c\\d")].concat();
        let changes = parse(&all);
        let paths: Vec<_> = changes.iter().map(|c| c.path.to_str().unwrap()).collect();
        assert_eq!(paths, ["ab", "c\\d"]);
        assert_eq!(changes[1].kind, StoredKind::Gone);
        assert_eq!(parse(&all[..all.len() - 1]).len(), 1);
        assert!(parse(&[]).is_empty());
    }

    #[test]
    fn everything_below_the_folder_is_reported_until_the_watch_ends() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let (send, reports) = channel();
        let watch = DirWatch::start(dir.path(), move |r| {
            let _ = send.send(r);
        })
        .unwrap();
        assert_eq!(reports.recv_timeout(LONG).unwrap(), Report::Missed);
        let expect = |path: &str, kind| loop {
            let Report::Changed(changes) = reports.recv_timeout(LONG).unwrap() else {
                panic!("changes were missed");
            };
            let path = PathBuf::from(path);
            if changes.iter().any(|c| c.path == path && c.kind == kind) {
                return;
            }
        };
        let file = dir.path().join("sub").join("a");
        std::fs::write(&file, "x").unwrap();
        expect("sub\\a", StoredKind::Appeared);
        std::fs::rename(&file, dir.path().join("b")).unwrap();
        expect("b", StoredKind::Appeared);
        std::fs::remove_file(dir.path().join("b")).unwrap();
        expect("b", StoredKind::Gone);
        drop(watch);
        while reports.recv_timeout(LONG).is_ok() {} // ends when the thread has ended
    }

    #[test]
    fn a_folder_that_is_missing_is_watched_once_it_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("later");
        let (send, reports) = channel();
        let _watch = DirWatch::start(&folder, move |r| {
            let _ = send.send(r);
        })
        .unwrap();
        assert_eq!(reports.recv_timeout(LONG).unwrap(), Report::Failed);
        std::fs::create_dir(&folder).unwrap();
        assert_eq!(reports.recv_timeout(LONG).unwrap(), Report::Missed);
    }

    /// The buffer of the system is small on purpose: nobody takes the reports out meanwhile.
    #[test]
    fn too_many_changes_at_once_are_reported_as_missed() {
        let dir = tempfile::tempdir().unwrap();
        let (send, reports) = channel();
        let (go_on, may_go_on) = channel::<()>();
        let _watch = DirWatch::start(dir.path(), move |r| {
            let _ = send.send(r);
            let _ = may_go_on.recv(); // busy until the test ends or says so
        })
        .unwrap();
        assert_eq!(reports.recv_timeout(LONG).unwrap(), Report::Missed); // it has begun
        let name = "n".repeat(200);
        for i in 0..1000 {
            std::fs::write(dir.path().join(format!("{name}{i}")), "").unwrap();
        }
        drop(go_on);
        while reports.recv_timeout(LONG).unwrap() != Report::Missed {}
    }
}
