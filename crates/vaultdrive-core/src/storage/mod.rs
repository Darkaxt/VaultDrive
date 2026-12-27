//! Where the ciphertext lives. The core reaches a vault only through [`Storage`], so the same code
//! runs on a local folder today and on another back end (Drive API, Android SAF) later.
//!
//! Paths are plain keys below whatever root the back end defines; the core only joins and splits
//! them. Errors are [`io::Error`]s, and the core relies on the kinds `NotFound`, `AlreadyExists`,
//! `DirectoryNotEmpty` and `NotADirectory`.
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::SystemTime;

static ACTIVE_STAGED: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Mutex::default);

struct ActiveStagedGuard(PathBuf);

impl ActiveStagedGuard {
    fn track(path: &Path) -> Self {
        let key = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        ACTIVE_STAGED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone());
        Self(key)
    }
}

impl Drop for ActiveStagedGuard {
    fn drop(&mut self) {
        ACTIVE_STAGED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// Whether `path` is an in-flight temporary file created by `write_atomic` in this process.
pub(crate) fn is_active_staged(path: &Path) -> bool {
    let key = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    ACTIVE_STAGED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&key)
}

pub mod local;
pub(crate) mod recording;
#[cfg(test)]
pub(crate) mod testing;

pub use local::LocalStorage;
pub use recording::{Contents, Mark};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeType {
    File,
    Dir,
    /// A link of the storage itself, never followed. (A vault's own symlinks are ordinary files.)
    Symlink,
    Other,
}

impl NodeType {
    pub fn is_dir(self) -> bool {
        self == NodeType::Dir
    }
    pub fn is_file(self) -> bool {
        self == NodeType::File
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub node_type: NodeType,
    pub len: u64,
    pub modified: Option<SystemTime>,
    pub accessed: Option<SystemTime>,
    pub created: Option<SystemTime>,
    pub read_only: bool,
}

impl Metadata {
    pub fn is_dir(&self) -> bool {
        self.node_type.is_dir()
    }
    pub fn is_file(&self) -> bool {
        self.node_type.is_file()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    path: PathBuf,
    metadata: Metadata,
}

impl DirEntry {
    pub fn new(path: PathBuf, metadata: Metadata) -> Self {
        Self { path, metadata }
    }
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }
    pub fn file_name(&self) -> OsString {
        self.path
            .file_name()
            .map(OsStr::to_os_string)
            .unwrap_or_default()
    }
    pub fn node_type(&self) -> NodeType {
        self.metadata.node_type
    }
    /// What the listing said about the node itself (a link is not followed). The size of a file that
    /// is being written may lag behind.
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }
}

/// Identifies a file independently of its name, so a file that was replaced under the same name
/// can be told from the one that is open. Never stored; only compared while a vault is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId {
    pub volume: u64,
    pub index: u64,
}

/// Times to change; `None` leaves a time as it is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileTimes {
    pub modified: Option<SystemTime>,
    pub accessed: Option<SystemTime>,
}

/// How to open a file. Every file is opened for reading.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenFlags {
    pub write: bool,
    pub create: bool,
    /// Fails with `AlreadyExists` instead of opening an existing file.
    pub create_new: bool,
}

impl OpenFlags {
    pub const READ: Self = Self {
        write: false,
        create: false,
        create_new: false,
    };
    pub const WRITE: Self = Self {
        write: true,
        create: false,
        create_new: false,
    };
}

/// An open ciphertext file. It must stay usable after the file is renamed, replaced or deleted.
pub trait StorageFile: Send + Sync {
    /// May return fewer bytes than asked for; 0 means end of file.
    fn read_at(&self, buf: &mut [u8], position: u64) -> io::Result<usize>;
    /// May write fewer bytes than given.
    fn write_at(&self, buf: &[u8], position: u64) -> io::Result<usize>;
    fn set_len(&self, len: u64) -> io::Result<()>;
    fn sync_all(&self) -> io::Result<()>;
    fn sync_data(&self) -> io::Result<()>;
    fn metadata(&self) -> io::Result<Metadata>;
    fn set_times(&self, times: FileTimes) -> io::Result<()>;
    /// `None` if the storage has no stable file ids.
    fn file_id(&self) -> io::Result<Option<FileId>>;
}

/// What a back end provides. Callers use [`Storage`], which adds the convenience methods.
pub trait StorageBackend: Send + Sync + fmt::Debug {
    fn metadata(&self, path: &Path) -> io::Result<Metadata>;
    /// Like `metadata`, without following a link.
    fn symlink_metadata(&self, path: &Path) -> io::Result<Metadata>;
    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntry>>;
    fn create_dir(&self, path: &Path) -> io::Result<()>;
    fn create_dir_all(&self, path: &Path) -> io::Result<()>;
    fn remove_dir(&self, path: &Path) -> io::Result<()>;
    fn remove_file(&self, path: &Path) -> io::Result<()>;
    fn remove_dir_all(&self, path: &Path) -> io::Result<()>;
    /// Replaces an existing file at `to`.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    /// Fails with `AlreadyExists` if anything is at `to`.
    fn rename_noreplace(&self, from: &Path, to: &Path) -> io::Result<()>;
    fn copy(&self, from: &Path, to: &Path) -> io::Result<()>;
    fn open(&self, path: &Path, flags: OpenFlags) -> io::Result<Box<dyn StorageFile>>;
    /// Makes creations and renames inside `path` durable, as far as the storage can.
    fn sync_dir(&self, path: &Path) -> io::Result<()>;
    fn set_times(&self, path: &Path, times: FileTimes) -> io::Result<()>;
    fn file_id(&self, path: &Path) -> io::Result<Option<FileId>>;
}

/// A cheap-to-clone handle on a [`StorageBackend`], with the method names of `std::fs`.
#[derive(Clone)]
pub struct Storage(Arc<dyn StorageBackend>);

impl fmt::Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Storage {
    pub fn new(backend: impl StorageBackend + 'static) -> Self {
        Self(Arc::new(backend))
    }

    /// The local file system.
    pub fn local() -> Self {
        Self::new(LocalStorage)
    }

    pub fn metadata(&self, path: impl AsRef<Path>) -> io::Result<Metadata> {
        self.0.metadata(path.as_ref())
    }
    pub fn symlink_metadata(&self, path: impl AsRef<Path>) -> io::Result<Metadata> {
        self.0.symlink_metadata(path.as_ref())
    }
    pub fn read_dir(&self, path: impl AsRef<Path>) -> io::Result<Vec<DirEntry>> {
        self.0.read_dir(path.as_ref())
    }
    pub fn create_dir(&self, path: impl AsRef<Path>) -> io::Result<()> {
        self.0.create_dir(path.as_ref())
    }
    pub fn create_dir_all(&self, path: impl AsRef<Path>) -> io::Result<()> {
        self.0.create_dir_all(path.as_ref())
    }
    pub fn remove_dir(&self, path: impl AsRef<Path>) -> io::Result<()> {
        self.0.remove_dir(path.as_ref())
    }
    pub fn remove_file(&self, path: impl AsRef<Path>) -> io::Result<()> {
        self.0.remove_file(path.as_ref())
    }
    pub fn remove_dir_all(&self, path: impl AsRef<Path>) -> io::Result<()> {
        self.0.remove_dir_all(path.as_ref())
    }
    pub fn rename(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
        self.0.rename(from.as_ref(), to.as_ref())
    }
    pub fn rename_noreplace(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
        self.0.rename_noreplace(from.as_ref(), to.as_ref())
    }
    pub fn copy(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
        self.0.copy(from.as_ref(), to.as_ref())
    }
    pub fn open(
        &self,
        path: impl AsRef<Path>,
        flags: OpenFlags,
    ) -> io::Result<Box<dyn StorageFile>> {
        self.0.open(path.as_ref(), flags)
    }
    pub fn sync_dir(&self, path: impl AsRef<Path>) -> io::Result<()> {
        self.0.sync_dir(path.as_ref())
    }
    pub fn set_times(&self, path: impl AsRef<Path>, times: FileTimes) -> io::Result<()> {
        self.0.set_times(path.as_ref(), times)
    }
    pub fn file_id(&self, path: impl AsRef<Path>) -> io::Result<Option<FileId>> {
        self.0.file_id(path.as_ref())
    }

    /// Whether something is there; an unreadable node counts as absent, like `Path::exists`.
    pub fn exists(&self, path: impl AsRef<Path>) -> bool {
        self.metadata(path).is_ok()
    }
    pub fn is_dir(&self, path: impl AsRef<Path>) -> bool {
        self.metadata(path).is_ok_and(|m| m.is_dir())
    }
    pub fn is_file(&self, path: impl AsRef<Path>) -> bool {
        self.metadata(path).is_ok_and(|m| m.is_file())
    }

    pub fn read(&self, path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
        self.read_up_to(path, usize::MAX)
    }

    /// The first `max` bytes of a file, or all of it if it is shorter.
    pub fn read_up_to(&self, path: impl AsRef<Path>, max: usize) -> io::Result<Vec<u8>> {
        let file = self.open(path, OpenFlags::READ)?;
        let mut out = Vec::new();
        let mut block = [0u8; 8192];
        while out.len() < max {
            let want = block.len().min(max - out.len());
            match read_fully_at(&*file, &mut block[..want], out.len() as u64)? {
                n if n < want => {
                    out.extend_from_slice(&block[..n]);
                    break; // that was the end
                }
                _ => out.extend_from_slice(&block[..want]),
            }
        }
        Ok(out)
    }

    pub fn read_to_string(&self, path: impl AsRef<Path>) -> io::Result<String> {
        String::from_utf8(self.read(path)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "file is not valid UTF-8"))
    }

    /// Creates or overwrites a file.
    pub fn write(&self, path: impl AsRef<Path>, bytes: impl AsRef<[u8]>) -> io::Result<()> {
        let flags = OpenFlags {
            write: true,
            create: true,
            create_new: false,
        };
        let file = self.open(path, flags)?;
        file.set_len(0)?;
        write_all_at(&*file, bytes.as_ref(), 0)
    }

    /// Creates or replaces a file in one step: there is the old or the new content at every moment,
    /// never a part of it.
    pub fn write_atomic(&self, path: impl AsRef<Path>, bytes: impl AsRef<[u8]>) -> io::Result<()> {
        let path = path.as_ref();
        let staged = staged_path(path);
        let _guard = ActiveStagedGuard::track(&staged);
        self.write_new_synced(&staged, bytes)
            .and_then(|()| self.rename(&staged, path))
            .inspect_err(|_| {
                let _ = self.remove_file(&staged);
            })
    }

    /// Creates a file that must not exist yet.
    pub fn write_new(&self, path: impl AsRef<Path>, bytes: impl AsRef<[u8]>) -> io::Result<()> {
        self.create_new(path.as_ref(), bytes.as_ref()).map(|_| ())
    }

    /// Like [`Storage::write_new`], and the contents are durable when it returns.
    pub fn write_new_synced(
        &self,
        path: impl AsRef<Path>,
        bytes: impl AsRef<[u8]>,
    ) -> io::Result<()> {
        self.create_new(path.as_ref(), bytes.as_ref())?.sync_all()
    }

    fn create_new(&self, path: &Path, bytes: &[u8]) -> io::Result<Box<dyn StorageFile>> {
        let flags = OpenFlags {
            write: true,
            create: false,
            create_new: true,
        };
        let file = self.open(path, flags)?;
        write_all_at(&*file, bytes, 0)?;
        Ok(file)
    }
}

/// A temporary name next to `path`. It has no vault suffix, so no client takes it for a vault file.
pub(crate) fn staged_path(path: &Path) -> PathBuf {
    path.with_file_name(format!(".{}.vdtmp", uuid::Uuid::new_v4()))
}

/// Reads until `buf` is full or the file ends; returns the number of bytes read.
pub fn read_fully_at(file: &dyn StorageFile, buf: &mut [u8], position: u64) -> io::Result<usize> {
    read_to_end_at(file, buf, position, None)
}

/// The same for a file that is thought to end at `end`. A read that gets less than it wants and stops
/// right there was at the end, so nobody asks once more only to hear that nothing follows.
pub(crate) fn read_to_end_at(
    file: &dyn StorageFile,
    buf: &mut [u8],
    position: u64,
    end: Option<u64>,
) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match file.read_at(&mut buf[total..], position + total as u64) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if end == Some(position + total as u64) {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

pub fn write_all_at(file: &dyn StorageFile, buf: &[u8], position: u64) -> io::Result<()> {
    write_counting_at(file, buf, position).1
}

/// Writes `buf` and also says how many bytes were completed when it fails.
pub(crate) fn write_counting_at(
    file: &dyn StorageFile,
    buf: &[u8],
    position: u64,
) -> (usize, io::Result<()>) {
    let mut done = 0;
    while done < buf.len() {
        match file.write_at(&buf[done..], position + done as u64) {
            Ok(0) => {
                return (
                    done,
                    Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "the storage accepts no more bytes",
                    )),
                )
            }
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return (done, Err(e)),
        }
    }
    (done, Ok(()))
}
