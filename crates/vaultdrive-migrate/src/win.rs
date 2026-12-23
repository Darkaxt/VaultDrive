//! The few things the standard library does not offer.
use std::fs::{File, FileTimes, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, FILETIME, SYSTEMTIME};
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, MoveFileExW, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES,
};
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};

/// Seconds between 1601 and 1970.
const EPOCH_DIFFERENCE: u64 = 11_644_473_600;
/// Windows file times count units of 100 ns.
pub const TICKS_PER_SECOND: u64 = 10_000_000;

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// The `\\?\` form of a path, which has no length limit and takes every name as it is, also those
/// that end in a dot or a space.
pub fn verbatim(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return Ok(path);
    };
    let text = path.as_os_str().to_os_string();
    let mut out = std::ffi::OsString::new();
    match prefix.kind() {
        Prefix::Disk(_) => {
            out.push(r"\\?\");
            out.push(text);
        }
        Prefix::UNC(server, share) => {
            out.push(r"\\?\UNC\");
            out.push(server);
            out.push(r"\");
            out.push(share);
            out.push(r"\");
            out.push(path.components().skip(2).collect::<PathBuf>());
        }
        _ => return Ok(path),
    }
    Ok(out.into())
}

/// Bytes the current user can still write to the volume of `path`, and the size of the volume.
pub fn disk_space(path: &Path) -> io::Result<(u64, u64)> {
    let (mut free, mut total) = (0u64, 0u64);
    let path = wide(path);
    // SAFETY: `path` ends with a zero and the pointers are to live variables.
    check(unsafe {
        GetDiskFreeSpaceExW(path.as_ptr(), &mut free, &mut total, std::ptr::null_mut())
    })?;
    Ok((free, total))
}

/// Renames and fails if something with the new name exists.
pub fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = (wide(from), wide(to));
    // SAFETY: both strings end with a zero.
    check(unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) })
}

pub fn system_time(file_time: u64) -> SystemTime {
    let since_1601 = Duration::new(
        file_time / TICKS_PER_SECOND,
        (file_time % TICKS_PER_SECOND) as u32 * 100,
    );
    let epoch = Duration::from_secs(EPOCH_DIFFERENCE);
    if since_1601 >= epoch {
        UNIX_EPOCH + (since_1601 - epoch)
    } else {
        UNIX_EPOCH - (epoch - since_1601)
    }
}

/// Seconds since 1970, if they fit the field zip files have for them.
pub fn unix_seconds(file_time: u64) -> Option<i32> {
    let seconds = (file_time / TICKS_PER_SECOND) as i64 - EPOCH_DIFFERENCE as i64;
    seconds.try_into().ok()
}

pub fn set_modified(path: &Path, file_time: u64) -> io::Result<()> {
    let file: File = OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES)
        .open(path)?;
    file.set_times(FileTimes::new().set_modified(system_time(file_time)))
}

/// 2 January 1980, which every file system can store: some count from the 1st, in local time.
const YEAR_1980: u64 = (EPOCH_DIFFERENCE + 315_532_800 + 86_400) * TICKS_PER_SECOND;

/// Like `set_modified`, but a file from before 1980 is dated 1980 where the drive refuses its real
/// time, as Windows does for every WebDAV drive. Returns the time the file has got.
pub fn set_modified_or_1980(path: &Path, file_time: u64) -> io::Result<u64> {
    or_1980(file_time, |time| set_modified(path, time))
}

fn or_1980(wanted: u64, set: impl Fn(u64) -> io::Result<()>) -> io::Result<u64> {
    match set(wanted) {
        Err(e)
            if wanted < YEAR_1980 && e.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) =>
        {
            set(YEAR_1980).map(|()| YEAR_1980)
        }
        result => result.map(|()| wanted),
    }
}

/// The local wall clock time, as the old time field of zip files wants it.
pub fn local_time(file_time: u64) -> Option<SYSTEMTIME> {
    let ft = FILETIME {
        dwLowDateTime: file_time as u32,
        dwHighDateTime: (file_time >> 32) as u32,
    };
    // SAFETY: SYSTEMTIME is plain data, for which zeroes are valid.
    let (mut utc, mut local): (SYSTEMTIME, SYSTEMTIME) = unsafe { std::mem::zeroed() };
    // SAFETY: all pointers are to live variables; a null time zone means the current one.
    let ok = unsafe {
        FileTimeToSystemTime(&ft, &mut utc) != 0
            && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) != 0
    };
    ok.then_some(local)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbatim_paths() {
        let v = |p: &str| verbatim(Path::new(p)).unwrap();
        assert_eq!(v(r"C:\a\b"), Path::new(r"\\?\C:\a\b"));
        assert_eq!(v(r"C:\"), Path::new(r"\\?\C:\"));
        assert_eq!(v(r"\\?\C:\a "), Path::new(r"\\?\C:\a "));
        assert_eq!(v(r"\\host\share\a\b"), Path::new(r"\\?\UNC\host\share\a\b"));
    }

    #[test]
    fn file_times() {
        let t = (EPOCH_DIFFERENCE + 5) * TICKS_PER_SECOND + 3;
        assert_eq!(
            system_time(t),
            UNIX_EPOCH + Duration::from_secs(5) + Duration::from_nanos(300)
        );
        assert_eq!(unix_seconds(t), Some(5));
        assert!(system_time(0) < UNIX_EPOCH);
        assert_eq!(unix_seconds(0), None);
    }

    #[test]
    fn only_a_refused_time_from_before_1980_is_replaced() {
        let refuse = |code: u32, before: u64| {
            move |time| match time < before {
                true => Err(io::Error::from_raw_os_error(code as i32)),
                false => Ok(()),
            }
        };
        let old = YEAR_1980 - 3600 * TICKS_PER_SECOND;
        let webdav = || refuse(ERROR_INVALID_PARAMETER, YEAR_1980);
        assert_eq!(or_1980(old, webdav()).unwrap(), YEAR_1980);
        assert_eq!(or_1980(YEAR_1980 + 1, webdav()).unwrap(), YEAR_1980 + 1);
        assert_eq!(or_1980(old, |_| Ok(())).unwrap(), old);
        assert!(or_1980(old, refuse(5, YEAR_1980)).is_err());
        assert!(or_1980(YEAR_1980 + 1, refuse(ERROR_INVALID_PARAMETER, u64::MAX)).is_err());
    }

    #[test]
    fn a_rename_never_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&a, "a").unwrap();
        std::fs::write(&b, "b").unwrap();
        assert_eq!(
            rename_noreplace(&a, &b).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&b).unwrap(), b"b");
    }
}
