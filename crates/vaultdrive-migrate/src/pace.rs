//! Keeps the copy from running ahead of the upload: Drive for Desktop holds everything on its cache
//! disk until it is sent.
use crate::error::{Error, Result};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// What the pacing looks at; exchangeable for tests.
pub trait Gauge {
    /// Free bytes on the cache disk and its size.
    fn space(&mut self) -> std::result::Result<(u64, u64), String>;
    /// Changes that are not in the cloud yet.
    fn pending(&mut self) -> std::result::Result<u64, String>;
    fn wait(&mut self);
}

pub struct Limits {
    pub reserve: u64,
    pub max_pending: u64,
}

pub enum Pacer {
    /// The target needs no upload.
    Off,
    On {
        limits: Limits,
        gauge: Box<dyn Gauge>,
        /// So many bytes may be written before the next look.
        granted: u64,
    },
}

/// The disk is looked at again after this many bytes, also in the middle of a file.
const CHECK_EVERY: u64 = 64 << 20;
/// What encrypting adds to a piece, generously. With pieces of 1 MiB less than 1% in all.
const PIECE_OVERHEAD: u64 = 4 << 10;

impl Pacer {
    pub fn on(limits: Limits, gauge: Box<dyn Gauge>) -> Self {
        Self::On {
            limits,
            gauge,
            granted: 0,
        }
    }

    /// Before `upcoming` bytes are written: waits until they fit.
    pub fn before(&mut self, upcoming: u64) -> Result<()> {
        let Self::On {
            limits,
            gauge,
            granted,
        } = self
        else {
            return Ok(());
        };
        let mut waiting = false;
        let mut told = String::new();
        loop {
            // once it had to wait, it lets the upload get well ahead
            let ceiling = if waiting {
                limits.max_pending / 2
            } else {
                limits.max_pending
            };
            let reason = match (gauge.space(), gauge.pending()) {
                (Ok((_, size)), _) if limits.reserve.saturating_add(upcoming) > size => {
                    return Err(Error::new(format!(
                        "{upcoming} bytes can never fit on the cache disk next to the reserve"
                    )))
                }
                (Ok((free, _)), _) if free < limits.reserve.saturating_add(upcoming) => {
                    "too little free space on the cache disk"
                }
                (_, Ok(pending)) if pending > ceiling => "the upload is behind",
                (Ok((free, _)), Ok(_)) => {
                    *granted = (free - limits.reserve).min(CHECK_EVERY);
                    return Ok(());
                }
                (Err(e), _) | (_, Err(e)) => &format!("the state of the upload is unknown: {e}"),
            };
            if told != reason {
                eprintln!("Waiting: {reason}.");
                told = reason.to_owned();
            }
            waiting = true;
            gauge.wait();
        }
    }

    /// Before each piece of a file is written.
    pub fn writing(&mut self, bytes: u64) -> Result<()> {
        let cost = bytes + bytes / 256 + PIECE_OVERHEAD;
        // not more than this piece: an open file cannot be uploaded, so waiting for room for more
        // than it still needs could wait for ever
        if matches!(self, Self::On { granted, .. } if *granted < cost) {
            self.before(cost)?;
        }
        if let Self::On { granted, .. } = self {
            *granted = granted.saturating_sub(cost);
        }
        Ok(())
    }
}

/// Lets everything through to the target at the pace of the upload. What the pacing has to say is an
/// [`Error`] inside the I/O error.
pub struct Paced<'a, W> {
    pub inner: W,
    pub pacer: &'a mut Pacer,
}

impl<W: Write> Write for Paced<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pacer
            .writing(buf.len() as u64)
            .map_err(io::Error::other)?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Reads the state of Google Drive for Desktop.
pub struct DriveForDesktop {
    /// On the disk with the content cache.
    pub cache: PathBuf,
    /// Drive's own folder, with one folder per account.
    pub accounts: PathBuf,
    last: Option<(Instant, std::result::Result<u64, String>)>,
}

impl DriveForDesktop {
    pub fn new(cache: PathBuf, accounts: PathBuf) -> Self {
        Self {
            cache,
            accounts,
            last: None,
        }
    }

    fn count(&self) -> std::result::Result<u64, String> {
        let folders = std::fs::read_dir(&self.accounts).map_err(|e| e.to_string())?;
        let mut found = false;
        let mut sum = 0;
        for folder in folders {
            let database = folder
                .map_err(|e| e.to_string())?
                .path()
                .join("metadata_sqlite_db");
            if database.is_file() {
                found = true;
                sum += sqlite::count(&database, "operations")?;
            }
        }
        if found {
            Ok(sum)
        } else {
            Err(format!("no Drive account in {}", self.accounts.display()))
        }
    }
}

impl Gauge for DriveForDesktop {
    fn space(&mut self) -> std::result::Result<(u64, u64), String> {
        crate::win::disk_space(&self.cache).map_err(|e| e.to_string())
    }

    fn pending(&mut self) -> std::result::Result<u64, String> {
        if let Some((at, answer)) = &self.last {
            if at.elapsed() < Duration::from_secs(5) {
                return answer.clone();
            }
        }
        let answer = self.count();
        self.last = Some((Instant::now(), answer.clone()));
        answer
    }

    fn wait(&mut self) {
        std::thread::sleep(Duration::from_secs(15));
    }
}

/// Counts rows in a database that belongs to a running program, with the SQLite that is part of
/// Windows. It is opened read-only.
pub mod sqlite {
    use std::ffi::{c_char, c_int, c_void, CString};
    use std::path::Path;
    use std::ptr::null_mut;

    #[link(name = "winsqlite3", kind = "raw-dylib")]
    extern "system" {
        fn sqlite3_open_v2(
            name: *const c_char,
            db: *mut *mut c_void,
            flags: c_int,
            vfs: *const c_char,
        ) -> c_int;
        fn sqlite3_busy_timeout(db: *mut c_void, ms: c_int) -> c_int;
        fn sqlite3_prepare_v2(
            db: *mut c_void,
            sql: *const c_char,
            len: c_int,
            statement: *mut *mut c_void,
            tail: *mut *const c_char,
        ) -> c_int;
        fn sqlite3_step(statement: *mut c_void) -> c_int;
        fn sqlite3_column_int64(statement: *mut c_void, column: c_int) -> i64;
        fn sqlite3_finalize(statement: *mut c_void) -> c_int;
        fn sqlite3_close(db: *mut c_void) -> c_int;
    }

    const READ_ONLY: c_int = 1;
    const ROW: c_int = 100;

    /// `table` must be a plain name.
    pub fn count(database: &Path, table: &str) -> Result<u64, String> {
        let name =
            CString::new(database.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
        let sql =
            CString::new(format!("SELECT COUNT(*) FROM {table}")).map_err(|e| e.to_string())?;
        // SAFETY: the strings live until the end; the statement is finalised and the database closed
        // on every way out, both of which accept null.
        unsafe {
            let mut db = null_mut();
            let mut statement = null_mut();
            let mut code = sqlite3_open_v2(name.as_ptr(), &mut db, READ_ONLY, std::ptr::null());
            if code == 0 {
                sqlite3_busy_timeout(db, 5000);
                code = sqlite3_prepare_v2(db, sql.as_ptr(), -1, &mut statement, null_mut());
            }
            if code == 0 {
                code = sqlite3_step(statement);
            }
            let result = if code == ROW {
                Ok(sqlite3_column_int64(statement, 0).max(0) as u64)
            } else {
                Err(format!("SQLite error {code}"))
            };
            sqlite3_finalize(statement);
            sqlite3_close(db);
            result
        }
    }
}

/// Where Drive for Desktop keeps its accounts unless told otherwise.
pub fn default_accounts() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|l| Path::new(&l).join(r"Google\DriveFS"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    type Reading = (
        std::result::Result<(u64, u64), String>,
        std::result::Result<u64, String>,
    );

    /// Plays readings back; each wait goes on to the next.
    struct Script(Rc<RefCell<VecDeque<Reading>>>);

    impl Gauge for Script {
        fn space(&mut self) -> std::result::Result<(u64, u64), String> {
            self.0.borrow()[0].0.clone()
        }
        fn pending(&mut self) -> std::result::Result<u64, String> {
            self.0.borrow()[0].1.clone()
        }
        fn wait(&mut self) {
            self.0.borrow_mut().pop_front();
        }
    }

    fn pacer(readings: Vec<Reading>) -> (Pacer, Rc<RefCell<VecDeque<Reading>>>) {
        let left = Rc::new(RefCell::new(VecDeque::from(readings)));
        let limits = Limits {
            reserve: 50,
            max_pending: 10,
        };
        (Pacer::on(limits, Box::new(Script(left.clone()))), left)
    }

    #[test]
    fn waits_until_space_and_upload_have_recovered() {
        let (mut pacer, left) = pacer(vec![
            (Ok((69, 1000)), Ok(0)),     // 20 more bytes would touch the reserve
            (Ok((500, 1000)), Ok(11)),   // upload behind
            (Ok((500, 1000)), Ok(6)),    // better, but not half yet
            (Err("gone".into()), Ok(0)), // Drive is restarting
            (Ok((500, 1000)), Err("locked".into())),
            (Ok((70, 1000)), Ok(5)),
        ]);
        pacer.before(20).unwrap();
        assert_eq!(left.borrow().len(), 1, "went on at the last reading only");
    }

    #[test]
    fn does_not_wait_without_need_or_without_hope() {
        let (mut ready, left) = pacer(vec![(Ok((70, 1000)), Ok(10))]);
        ready.before(20).unwrap();
        assert_eq!(left.borrow().len(), 1);
        let (mut hopeless, _) = pacer(vec![(Ok((70, 100)), Ok(0))]);
        hopeless.before(51).unwrap_err();
        Pacer::Off.before(u64::MAX).unwrap();
    }

    #[test]
    fn a_large_file_is_checked_on_the_way() {
        const MIB: u64 = 1 << 20;
        let free = |above_reserve| (Ok((50 + above_reserve, 1 << 40)), Ok(0));
        let (mut pacer, left) = pacer(vec![
            free(70 * MIB),
            free(6 * MIB),
            free(10), // the next piece would touch the reserve
            free(2 * MIB),
        ]);
        pacer.before(65 * MIB).unwrap();
        for _ in 0..63 {
            pacer.writing(MIB).unwrap();
        }
        // a new look: what is left of the file fits, although not another 64 MiB
        left.borrow_mut().pop_front();
        for _ in 0..5 {
            pacer.writing(MIB).unwrap();
        }
        assert_eq!(left.borrow().len(), 3, "there was no need to wait");
        left.borrow_mut().pop_front();
        pacer.writing(MIB).unwrap();
        assert_eq!(left.borrow().len(), 1);
    }
}
