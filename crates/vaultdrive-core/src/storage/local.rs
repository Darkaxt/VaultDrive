//! [`StorageBackend`] on `std::fs`. The only module of the core with platform-specific code.
use super::{
    DirEntry, FileId, FileTimes, Metadata, NodeType, OpenFlags, StorageBackend, StorageFile,
};
use std::fs::File;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, Copy, Default)]
pub struct LocalStorage;

struct LocalFile(File);

fn node_type(t: std::fs::FileType) -> NodeType {
    if t.is_symlink() {
        NodeType::Symlink
    } else if t.is_dir() {
        NodeType::Dir
    } else if t.is_file() {
        NodeType::File
    } else {
        NodeType::Other
    }
}

fn convert(meta: std::fs::Metadata) -> Metadata {
    Metadata {
        node_type: node_type(meta.file_type()),
        len: meta.len(),
        modified: meta.modified().ok(),
        accessed: meta.accessed().ok(),
        created: meta.created().ok(),
        read_only: meta.permissions().readonly(),
    }
}

fn std_times(times: FileTimes) -> std::fs::FileTimes {
    let mut out = std::fs::FileTimes::new();
    if let Some(t) = times.modified {
        out = out.set_modified(t);
    }
    if let Some(t) = times.accessed {
        out = out.set_accessed(t);
    }
    out
}

impl StorageFile for LocalFile {
    fn read_at(&self, buf: &mut [u8], position: u64) -> io::Result<usize> {
        platform::read_at(&self.0, buf, position)
    }
    fn write_at(&self, buf: &[u8], position: u64) -> io::Result<usize> {
        platform::write_at(&self.0, buf, position)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.0.set_len(len)
    }
    fn sync_all(&self) -> io::Result<()> {
        self.0.sync_all()
    }
    fn sync_data(&self) -> io::Result<()> {
        self.0.sync_data()
    }
    fn metadata(&self) -> io::Result<Metadata> {
        self.0.metadata().map(convert)
    }
    fn set_times(&self, times: FileTimes) -> io::Result<()> {
        self.0.set_times(std_times(times))
    }
    fn file_id(&self) -> io::Result<Option<FileId>> {
        platform::file_id(&self.0)
    }
}

impl StorageBackend for LocalStorage {
    fn metadata(&self, path: &Path) -> io::Result<Metadata> {
        std::fs::metadata(path).map(convert)
    }
    fn symlink_metadata(&self, path: &Path) -> io::Result<Metadata> {
        std::fs::symlink_metadata(path).map(convert)
    }
    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>> {
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            // part of the listing on Windows, a query of its own elsewhere
            match entry.metadata() {
                Ok(meta) => entries.push(DirEntry::new(entry.path(), convert(meta))),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {} // gone since it was listed
                Err(e) => return Err(e),
            }
        }
        Ok(entries)
    }
    fn create_dir(&self, path: &Path) -> io::Result<()> {
        platform::retry_denied(|| std::fs::create_dir(path))
    }
    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        platform::retry_denied(|| std::fs::create_dir_all(path))
    }
    fn remove_dir(&self, path: &Path) -> io::Result<()> {
        platform::retry_denied(|| std::fs::remove_dir(path))
    }
    fn remove_file(&self, path: &Path) -> io::Result<()> {
        platform::retry_denied(|| std::fs::remove_file(path))
    }
    fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        platform::retry_denied(|| std::fs::remove_dir_all(path))
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        platform::retry_denied(|| std::fs::rename(from, to))
    }
    fn rename_noreplace(&self, from: &Path, to: &Path) -> io::Result<()> {
        platform::retry_denied(|| platform::rename_noreplace(from, to))
    }
    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::copy(from, to).map(|_| ())
    }
    fn open(&self, path: &Path, flags: OpenFlags) -> io::Result<Box<dyn StorageFile>> {
        let open = || {
            std::fs::OpenOptions::new()
                .read(true)
                .write(flags.write)
                .create(flags.create)
                .create_new(flags.create_new)
                .truncate(false)
                .open(path)
        };
        let file = if flags.create || flags.create_new {
            platform::retry_denied(open)?
        } else {
            open()?
        };
        Ok(Box::new(LocalFile(file)))
    }
    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        // Checked on its own: Windows answers a write open of a missing or wrong node differently.
        if !std::fs::metadata(path)?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                format!("{} is not a directory", path.display()),
            ));
        }
        platform::sync_dir(path)
    }
    fn set_times(&self, path: &Path, times: FileTimes) -> io::Result<()> {
        platform::open_for_times(path)?.set_times(std_times(times))
    }
    fn file_id(&self, path: &Path) -> io::Result<Option<FileId>> {
        platform::file_id_at(path)
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::os::windows::fs::{FileExt, OpenOptionsExt};
    use std::path::{Component, PathBuf, Prefix};
    use std::time::{Duration, Instant};

    /// How long a denied query is repeated before the denial counts as an answer. A virus scanner or
    /// a sync client holds a file for moments; a deleted file stays denied.
    const DENIED_PATIENCE: Duration = Duration::from_secs(3);

    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    /// Without this flag Windows refuses to open a directory.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    pub fn retry_denied<T>(mut ask: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        ask()
    }

    pub fn read_at(file: &File, buf: &mut [u8], position: u64) -> io::Result<usize> {
        file.seek_read(buf, position)
    }

    pub fn write_at(file: &File, buf: &[u8], position: u64) -> io::Result<usize> {
        file.seek_write(buf, position)
    }

    fn open(path: &Path, access: u32) -> io::Result<File> {
        std::fs::OpenOptions::new()
            .access_mode(access)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }

    pub fn open_for_attributes(path: &Path) -> io::Result<File> {
        open(path, FILE_READ_ATTRIBUTES)
    }

    pub fn open_for_times(path: &Path) -> io::Result<File> {
        open(path, FILE_WRITE_ATTRIBUTES)
    }

    pub fn file_id(file: &File) -> io::Result<Option<FileId>> {
        let info = winapi_util::file::information(file)?;
        let id = FileId {
            volume: info.volume_serial_number(),
            index: info.file_index(),
        };
        Ok((id.index != 0).then_some(id))
    }

    /// A file deleted while somebody has it open keeps its name on some drives (Google Drive for
    /// Desktop) until the last handle is closed, and opening it is denied. Nothing else denies
    /// reading attributes in a readable directory for long, so a lasting denial counts as "not there".
    pub fn file_id_at(path: &Path) -> io::Result<Option<FileId>> {
        match while_denied(DENIED_PATIENCE, || open_for_attributes(path)) {
            Ok(file) => file_id(&file),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} is being deleted", path.display()),
            )),
            Err(e) => Err(e),
        }
    }

    /// Brief retry for recreate-after-delete denials on streaming drives.
    pub fn retry_denied<T>(ask: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        while_denied(Duration::from_millis(500), ask)
    }

    /// Repeats `ask` as long as it is denied, but not longer than `patience`.
    pub(super) fn while_denied<T>(
        patience: Duration,
        mut ask: impl FnMut() -> io::Result<T>,
    ) -> io::Result<T> {
        let started = Instant::now();
        loop {
            match ask() {
                Err(e)
                    if e.kind() == io::ErrorKind::PermissionDenied
                        && started.elapsed() < patience =>
                {
                    std::thread::sleep(Duration::from_millis(50));
                }
                other => return other,
            }
        }
    }

    /// Flushing a directory is a courtesy of the file system: network shares and virtual drives
    /// refuse it, and there is nothing a caller could do about that.
    pub fn sync_dir(path: &Path) -> io::Result<()> {
        const ERROR_INVALID_FUNCTION: i32 = 1;
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_INVALID_HANDLE: i32 = 6;
        const ERROR_NOT_SUPPORTED: i32 = 50;
        const ERROR_INVALID_PARAMETER: i32 = 87;
        match open(path, GENERIC_WRITE).and_then(|dir| dir.sync_all()) {
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(
                        ERROR_INVALID_FUNCTION
                            | ERROR_ACCESS_DENIED
                            | ERROR_INVALID_HANDLE
                            | ERROR_NOT_SUPPORTED
                            | ERROR_INVALID_PARAMETER
                    )
                ) =>
            {
                Ok(())
            }
            other => other,
        }
    }

    pub fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
        atomicwrites::move_atomic(&verbatim(from)?, &verbatim(to)?)
    }

    /// `\\?\` form of a path. `std` adds it by itself for paths beyond 260 characters, which
    /// ciphertext paths often are; `atomicwrites` does not.
    fn verbatim(path: &Path) -> io::Result<PathBuf> {
        let path = std::path::absolute(path)?;
        let Some(Component::Prefix(prefix)) = path.components().next() else {
            return Ok(path);
        };
        let text = path.as_os_str();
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
                let mut rest = path.components();
                rest.next();
                rest.next();
                out.push(rest.as_path());
            }
            _ => return Ok(path),
        }
        Ok(PathBuf::from(out))
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{FileExt, MetadataExt};

    pub fn retry_denied<T>(mut ask: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        ask()
    }

    pub fn read_at(file: &File, buf: &mut [u8], position: u64) -> io::Result<usize> {
        file.read_at(buf, position)
    }

    pub fn write_at(file: &File, buf: &[u8], position: u64) -> io::Result<usize> {
        file.write_at(buf, position)
    }

    pub fn open_for_attributes(path: &Path) -> io::Result<File> {
        File::open(path)
    }

    pub fn open_for_times(path: &Path) -> io::Result<File> {
        File::open(path)
    }

    pub fn file_id(file: &File) -> io::Result<Option<FileId>> {
        let meta = file.metadata()?;
        Ok(Some(FileId {
            volume: meta.dev(),
            index: meta.ino(),
        }))
    }

    pub fn file_id_at(path: &Path) -> io::Result<Option<FileId>> {
        file_id(&open_for_attributes(path)?)
    }

    pub fn sync_dir(path: &Path) -> io::Result<()> {
        match File::open(path)?.sync_all() {
            // SMB shares and several FUSE file systems do not sync directories at all.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                ) =>
            {
                Ok(())
            }
            other => other,
        }
    }

    /// Checked first, then renamed: std has no exclusive rename. The window between the two only
    /// matters to another process creating exactly this ciphertext name.
    pub fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
        match std::fs::symlink_metadata(to) {
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} already exists", to.display()),
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => std::fs::rename(from, to),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn a_passing_denial_is_waited_out_and_a_lasting_one_is_not() {
        use std::time::Duration;
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        let mut asked = 0;
        let answer = platform::while_denied(Duration::from_secs(60), || {
            asked += 1;
            if asked < 4 {
                Err(denied())
            } else {
                Ok(asked)
            }
        });
        assert_eq!(answer.unwrap(), 4);
        let lasting = platform::while_denied(Duration::from_millis(120), || Err::<(), _>(denied()));
        assert_eq!(lasting.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        // any other error is an answer at once
        let mut asked = 0;
        let other = platform::while_denied(Duration::from_secs(60), || {
            asked += 1;
            Err::<(), _>(io::Error::other("sharing violation"))
        });
        assert_eq!(other.unwrap_err().kind(), io::ErrorKind::Other);
        assert_eq!(asked, 1);
    }

    #[test]
    fn a_listing_says_what_the_entries_are() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f"), b"12345").unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        let mut entries = LocalStorage.read_dir(dir.path()).unwrap();
        entries.sort_by_key(DirEntry::file_name);
        assert!(entries[0].metadata().is_dir());
        assert!(entries[1].metadata().is_file());
        assert_eq!(entries[1].metadata().len, 5);
        assert!(entries[1].metadata().modified.is_some());
    }
    use crate::storage::Storage;
    use std::time::{Duration, SystemTime};

    fn setup() -> (tempfile::TempDir, Storage) {
        (tempfile::tempdir().unwrap(), Storage::local())
    }

    #[test]
    fn a_move_without_replace_refuses_files_and_directories() {
        let (dir, storage) = setup();
        let p = |n: &str| dir.path().join(n);
        storage.write(p("a"), b"a").unwrap();
        storage.write(p("b"), b"b").unwrap();
        storage.create_dir(p("d1")).unwrap();
        storage.create_dir(p("d2")).unwrap();
        for (from, to) in [("a", "b"), ("d1", "d2"), ("a", "d1"), ("d1", "a")] {
            let err = storage.rename_noreplace(p(from), p(to)).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::AlreadyExists,
                "{from} -> {to}: {err}"
            );
        }
        storage.rename_noreplace(p("a"), p("c")).unwrap();
        storage.rename_noreplace(p("d1"), p("d3")).unwrap();
        assert_eq!(storage.read(p("c")).unwrap(), b"a");
        assert!(storage.is_dir(p("d3")) && !storage.exists(p("d1")));
        assert_eq!(
            storage
                .rename_noreplace(p("nope"), p("x"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn paths_beyond_260_characters_work_everywhere() {
        let (dir, storage) = setup();
        let deep = dir.path().join("d".repeat(120)).join("e".repeat(120));
        storage.create_dir_all(&deep).unwrap();
        let (a, b) = (deep.join("a".repeat(200)), deep.join("b".repeat(200)));
        storage.write(&a, b"x").unwrap();
        storage.rename_noreplace(&a, &b).unwrap();
        assert!(storage.file_id(&b).unwrap().is_some());
        storage.sync_dir(&deep).unwrap();
        assert_eq!(storage.read_dir(&deep).unwrap().len(), 1);
    }

    #[test]
    fn file_ids_follow_the_file_and_tell_a_replacement() {
        let (dir, storage) = setup();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        storage.write(&a, b"a").unwrap();
        storage.write(&b, b"b").unwrap();
        let open = storage.open(&a, OpenFlags::default()).unwrap();
        let id = open.file_id().unwrap().unwrap();
        // As in real use, where the header is read first: Google Drive for Desktop answers no more
        // questions about a replaced file nothing was read from.
        let mut buf = [0u8; 1];
        assert_eq!(open.read_at(&mut buf, 0).unwrap(), 1);
        assert_eq!(storage.file_id(&a).unwrap(), Some(id));
        assert_ne!(storage.file_id(&b).unwrap(), Some(id));
        // what a sync client does to a file that is open here
        storage.rename(&b, &a).unwrap();
        assert_ne!(storage.file_id(&a).unwrap(), Some(id));
        assert_eq!(open.file_id().unwrap(), Some(id));
        assert_eq!(open.read_at(&mut buf, 0).unwrap(), 1);
        assert_eq!(&buf, b"a", "the open file keeps its content");
    }

    #[test]
    fn times_can_be_set_on_files_and_directories() {
        let (dir, storage) = setup();
        let file = dir.path().join("f");
        storage.write(&file, b"x").unwrap();
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        for path in [&file, &dir.path().to_path_buf()] {
            let times = FileTimes {
                modified: Some(t),
                accessed: None,
            };
            storage.set_times(path, times).unwrap();
            assert_eq!(storage.metadata(path).unwrap().modified, Some(t));
        }
    }

    #[test]
    fn helpers_create_overwrite_and_limit_reads() {
        let (dir, storage) = setup();
        let f = dir.path().join("f");
        storage.write_new_synced(&f, b"0123456789").unwrap();
        assert_eq!(
            storage.write_new(&f, b"x").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(storage.read_up_to(&f, 4).unwrap(), b"0123");
        storage.write(&f, b"ab").unwrap();
        assert_eq!(storage.read_to_string(&f).unwrap(), "ab");
        let big = vec![7u8; 20_000];
        storage.write(&f, &big).unwrap();
        assert_eq!(storage.read(&f).unwrap(), big);
    }
}
