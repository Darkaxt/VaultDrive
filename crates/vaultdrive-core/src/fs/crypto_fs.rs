//! `CryptoFileSystemImpl`: the cleartext view of a vault. Every method takes `&self`; the caches
//! and open files are protected by mutexes so the same instance can serve a FUSE session.
use super::attrs::{attributes_of, FileAttributes};
use super::ciphertext_path::{CiphertextDirectory, CiphertextFileType};
use super::dir_id::{encrypt_dir_id, DirIdLoader};
use super::dir_stream::{DirEntry, DirectoryLister};
use super::events::{discard_events, EventSink, Outstanding};
use super::open_file::OpenOptions;
use super::open_files::{FileHandle, OpenCryptoFiles, PublishContext, RngFactory};
use super::path::CleartextPath;
use super::path_mapper::CryptoPathMapper;
use super::stats::CryptoFsStats;
use super::symlinks::Symlinks;
use super::unpublished::Unpublished;
use super::write_list::{noop_write_list, WriteList};
use crate::constants::{DATA_DIR_NAME, DIR_ID_BACKUP_FILE_NAME};
use crate::crypto::rng::{OsRng, Rng};
use crate::storage::recording::{Recorder, Recording};
use crate::storage::{staged_path, FileTimes, OpenFlags, Storage};
use crate::vault::open::OpenedVault;
use crate::{Cryptor, VaultConfig};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use replace::Destination;

mod beacon;
mod changes;
mod delete;
mod links;
mod nodes;
mod replace;

pub use beacon::{new_beacon_id, Beacon, BeaconFile, Change};
pub use changes::{is_node_name, OwnChanges};
pub use links::LinkEnd;

/// `CryptoFileSystemProperties.DEFAULT_MAX_CLEARTEXT_NAME_LENGTH`
pub const DEFAULT_MAX_CLEARTEXT_NAME_LENGTH: usize = 10 * 1024;

#[derive(Clone)]
pub struct CryptoFsOptions {
    pub read_only: bool,
    pub max_cleartext_name_length: usize,
    pub events: EventSink,
    pub write_list: Arc<dyn WriteList>,
    /// For how long a read relies on the last check that a file still has its name: not at all unless
    /// set. Asking costs more than reading on a streaming drive. Opening and saving always ask, and
    /// whatever says that something changed ends it at once.
    pub trust_checks_for: Duration,
    /// The same for folders on the way to a new file. The one it is in is always asked for right before
    /// the file gets its name.
    pub trust_folders_for: Duration,
    /// How long a folder may be half there before that is reported.
    pub arriving_takes: Duration,
}

impl Default for CryptoFsOptions {
    fn default() -> Self {
        Self {
            read_only: false,
            max_cleartext_name_length: DEFAULT_MAX_CLEARTEXT_NAME_LENGTH,
            events: discard_events(),
            write_list: noop_write_list(),
            trust_checks_for: Duration::ZERO,
            trust_folders_for: Duration::ZERO,
            arriving_takes: Duration::ZERO,
        }
    }
}

impl std::fmt::Debug for CryptoFsOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CryptoFsOptions")
            .field("read_only", &self.read_only)
            .field("max_cleartext_name_length", &self.max_cleartext_name_length)
            .finish_non_exhaustive()
    }
}

pub struct CryptoFs {
    storage: Storage,
    vault_path: PathBuf,
    cryptor: Arc<Cryptor>,
    config: VaultConfig,
    dir_ids: Arc<DirIdLoader>,
    mapper: Arc<CryptoPathMapper>,
    open_files: Arc<OpenCryptoFiles>,
    unpublished: Arc<Unpublished>,
    symlinks: Symlinks,
    stats: Arc<CryptoFsStats>,
    options: CryptoFsOptions,
    outstanding: Arc<Outstanding>,
    /// What was changed below `d`.
    recorder: Arc<Recorder>,
    /// RNG for `dirid.c9r` backups (file content uses the per-file RNG from `open_files`).
    rng: Mutex<Box<dyn Rng + Send>>,
}

// M4 puts this facade behind `fuser::Filesystem`, which requires both.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CryptoFs>();
};

impl std::fmt::Debug for CryptoFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CryptoFs")
            .field("vault_path", &self.vault_path)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl CryptoFs {
    pub fn open(vault: OpenedVault, options: CryptoFsOptions) -> Self {
        Self::with_rng(
            vault,
            options,
            Box::new(OsRng),
            Arc::new(|| Box::new(OsRng)),
        )
    }

    /// Like [`open`](Self::open) with explicit RNGs (deterministic tests). The masterkey inside
    /// `vault` is dropped (zeroised) here; only the derived `Cryptor` lives on.
    pub fn with_rng(
        vault: OpenedVault,
        mut options: CryptoFsOptions,
        rng: Box<dyn Rng + Send>,
        rng_factory: RngFactory,
    ) -> Self {
        let outstanding = Arc::new(Outstanding::with_patience(options.arriving_takes));
        options.events = outstanding.filter(options.events);
        let OpenedVault {
            storage,
            path,
            config,
            cryptor,
            masterkey,
        } = vault;
        drop(masterkey);
        let recorder = Arc::new(Recorder::new(path.join(DATA_DIR_NAME)));
        let storage = Storage::new(Recording {
            below: storage,
            recorder: recorder.clone(),
        });
        let cryptor = Arc::new(cryptor);
        let stats = Arc::new(CryptoFsStats::default());
        let dir_ids = DirIdLoader::new(storage.clone(), options.events.clone());
        let dir_ids = Arc::new(dir_ids.trust_for(options.trust_folders_for));
        let mapper = Arc::new(CryptoPathMapper::new(
            storage.clone(),
            &path,
            cryptor.clone(),
            dir_ids.clone(),
            config.shortening_threshold,
            options.events.clone(),
        ));
        let unpublished = Arc::new(Unpublished::default());
        let publisher = Arc::new(PublishContext {
            storage: storage.clone(),
            mapper: mapper.clone(),
            events: options.events.clone(),
            unpublished: unpublished.clone(),
        });
        let open_files = OpenCryptoFiles::with_write_safety(
            storage.clone(),
            cryptor.clone(),
            stats.clone(),
            options.events.clone(),
            options.write_list.clone(),
            rng_factory,
            Some(publisher),
        );
        let open_files = Arc::new(open_files.trust_checks_for(options.trust_checks_for));
        let symlinks = Symlinks::new(mapper.clone(), open_files.clone(), options.read_only);
        Self {
            storage,
            vault_path: path,
            cryptor,
            config,
            dir_ids,
            mapper,
            open_files,
            unpublished,
            symlinks,
            stats,
            options,
            outstanding,
            recorder,
            rng: Mutex::new(rng),
        }
    }

    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }
    pub fn config(&self) -> &VaultConfig {
        &self.config
    }
    pub fn is_read_only(&self) -> bool {
        self.options.read_only
    }
    /// The longest cleartext name this file system accepts; FUSE reports it as `statfs.namelen`.
    pub fn max_cleartext_name_length(&self) -> usize {
        self.options.max_cleartext_name_length
    }
    pub fn stats(&self) -> &CryptoFsStats {
        &self.stats
    }
    pub fn mapper(&self) -> &CryptoPathMapper {
        &self.mapper
    }
    pub fn cryptor_ref(&self) -> &Cryptor {
        &self.cryptor
    }

    fn assert_writable(&self) -> io::Result<()> {
        if self.options.read_only {
            Err(super::read_only_fs())
        } else {
            Ok(())
        }
    }

    /// Whether a cleartext name fits the vault's shortening scheme, without touching the disk.
    ///
    /// This is the same check [`Self::open_file`], [`Self::create_dir`], [`Self::rename`] and
    /// [`Self::copy`] run on the write path (`assertCleartextNameLengthAllowed`, chars like Java's
    /// `String.length()` for BMP names) before they report a generic `InvalidInput`. It is `pub`
    /// so an adapter that wants to reject an over-long name early -- with its own, more specific
    /// error -- can call the vault's actual policy instead of reimplementing it and drifting from
    /// it silently.
    pub fn check_cleartext_name(&self, name: &str) -> io::Result<()> {
        if name.chars().count() > self.options.max_cleartext_name_length {
            return Err(super::name_too_long(
                name,
                self.options.max_cleartext_name_length,
            ));
        }
        Ok(())
    }

    /// `assertCleartextNameLengthAllowed` applied to `path`'s last component; a path with none
    /// (the root) trivially fits.
    fn assert_cleartext_name_length_allowed(&self, path: &CleartextPath) -> io::Result<()> {
        let Some(name) = path.file_name() else {
            return Ok(());
        };
        self.check_cleartext_name(name)
    }

    /// Scans the vault's content directories for `.vdtmp` files not created by this process (D4).
    pub fn scan_leftovers(&self) -> io::Result<Vec<PathBuf>> {
        self.unpublished.scan_leftovers(
            &self.storage,
            &self.vault_path.join(DATA_DIR_NAME),
            &self.options.events,
        )
    }

    fn lister(&self) -> DirectoryLister<'_> {
        DirectoryLister {
            mapper: &self.mapper,
            cryptor: &self.cryptor,
            events: &self.options.events,
            read_only: self.options.read_only,
            open_files: Some(&self.open_files),
            unpublished: Some(&self.unpublished),
            outstanding: Some(&self.outstanding),
        }
    }

    pub(super) fn file_type(&self, path: &CleartextPath) -> io::Result<CiphertextFileType> {
        match self.mapper.ciphertext_file_type(path) {
            Ok(t) => Ok(t),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Ok(ct) = self.mapper.ciphertext_file_path(path) {
                    if self.unpublished.contains(&ct.file_path()) {
                        return Ok(CiphertextFileType::File);
                    }
                }
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    fn assert_non_existing(&self, path: &CleartextPath) -> io::Result<()> {
        self.mapper.assert_non_existing(path)?;
        if let Ok(ct) = self.mapper.ciphertext_file_path(path) {
            if self.unpublished.contains(&ct.file_path()) {
                return Err(super::already_exists(path));
            }
        }
        Ok(())
    }

    /// Sorted cleartext listing; `NotADirectory` for files and symlinks.
    pub fn read_dir(&self, dir: &CleartextPath) -> io::Result<Vec<DirEntry>> {
        if self.mapper.ciphertext_file_type(dir)? != CiphertextFileType::Directory {
            return Err(super::not_a_directory(dir));
        }
        self.stats.increment_accesses();
        self.lister().list(dir)
    }

    /// Attributes following symlinks.
    pub fn metadata(&self, path: &CleartextPath) -> io::Result<FileAttributes> {
        self.attributes(path, true)
    }

    /// Attributes of the node itself (a symlink's size is the length of its target).
    pub fn symlink_metadata(&self, path: &CleartextPath) -> io::Result<FileAttributes> {
        self.attributes(path, false)
    }

    fn attributes(&self, path: &CleartextPath, follow_links: bool) -> io::Result<FileAttributes> {
        self.stats.increment_accesses();
        let mut path = path.clone();
        let mut file_type = self.file_type(&path)?;
        if file_type == CiphertextFileType::Symlink && follow_links {
            path = self.symlinks.resolve_recursively(&path)?;
            file_type = self.file_type(&path)?;
        }
        let ciphertext_path = self.ciphertext_path_for(&path, file_type)?;
        let open_file = match file_type {
            CiphertextFileType::Directory => None,
            _ => self.open_files.get(&ciphertext_path)?,
        };
        let disk_path = if file_type == CiphertextFileType::File {
            self.unpublished
                .get(&ciphertext_path)
                .map_or(ciphertext_path, |u| u.staged_path)
        } else {
            ciphertext_path
        };
        attributes_of(
            &self.storage,
            &disk_path,
            file_type,
            &self.cryptor,
            open_file,
            self.options.read_only,
        )
    }

    fn ciphertext_path_for(
        &self,
        path: &CleartextPath,
        file_type: CiphertextFileType,
    ) -> io::Result<PathBuf> {
        Ok(match file_type {
            CiphertextFileType::Directory => self.mapper.ciphertext_dir(path)?.path,
            CiphertextFileType::Symlink => {
                self.mapper.ciphertext_file_path(path)?.symlink_file_path()
            }
            CiphertextFileType::File => self.mapper.ciphertext_file_path(path)?.file_path(),
        })
    }

    /// `CryptoFileSystem.getCiphertextPath`: content dir for directories, `symlink.c9r` for links,
    /// the ciphertext file (or `contents.c9r`, or `.vdtmp` while unpublished) for files.
    pub fn ciphertext_path(&self, path: &CleartextPath) -> io::Result<PathBuf> {
        let file_type = self.file_type(path)?;
        let ct = self.ciphertext_path_for(path, file_type)?;
        if file_type == CiphertextFileType::File {
            if let Some(u) = self.unpublished.get(&ct) {
                return Ok(u.staged_path);
            }
        }
        Ok(ct)
    }

    /// `newFileChannel`: symlinks are followed; directories cannot be opened.
    pub fn open_file(&self, path: &CleartextPath, options: OpenOptions) -> io::Result<FileHandle> {
        let options = options.normalized();
        if options.write {
            self.assert_writable()?;
        }
        match self.file_type_for_open(path, options)? {
            CiphertextFileType::Symlink => {
                let resolved = self.symlinks.resolve_recursively(path)?;
                self.open_link_target(&resolved, options)
            }
            CiphertextFileType::File => self.open_regular_file(path, options),
            CiphertextFileType::Directory => Err(super::is_a_directory(path)),
        }
    }

    /// The node a fully resolved symlink points at. `resolve_recursively` already followed every
    /// link (and detected loops), so this never resolves again and cannot recurse; a link that ends
    /// on a directory is rejected like the directory itself.
    fn open_link_target(
        &self,
        path: &CleartextPath,
        options: OpenOptions,
    ) -> io::Result<FileHandle> {
        match self.file_type_for_open(path, options)? {
            CiphertextFileType::Directory => Err(super::is_a_directory(path)),
            _ => self.open_regular_file(path, options),
        }
    }

    /// The ciphertext type of `path`; a missing node counts as a file when it is about to be created.
    fn file_type_for_open(
        &self,
        path: &CleartextPath,
        options: OpenOptions,
    ) -> io::Result<CiphertextFileType> {
        match self.file_type(path) {
            Ok(t) => Ok(t),
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    && (options.create || options.create_new) =>
            {
                Ok(CiphertextFileType::File)
            }
            Err(e) => Err(e),
        }
    }

    fn open_regular_file(
        &self,
        path: &CleartextPath,
        options: OpenOptions,
    ) -> io::Result<FileHandle> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(super::is_a_directory(path));
        };
        let parent_dir = self.mapper.ciphertext_dir(&parent)?;
        let (_, handle) = self.create_file_in(&parent_dir, &parent, name, options)?;
        Ok(handle)
    }

    pub fn read_file(&self, path: &CleartextPath) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.copy_to_writer(path, &mut out)?;
        Ok(out)
    }

    /// Streams the cleartext to `out` in chunk-sized pieces; returns the number of bytes copied.
    pub fn copy_to_writer(&self, path: &CleartextPath, out: &mut dyn Write) -> io::Result<u64> {
        let handle = self.open_file(path, OpenOptions::read_only())?;
        let mut buf = vec![0u8; self.cryptor.file_content_cryptor().cleartext_chunk_size() * 4];
        let mut position = 0u64;
        loop {
            let n = handle.read_at(&mut buf, position)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            position += n as u64;
        }
        handle.close()?;
        out.flush()?;
        Ok(position)
    }

    pub fn write_file(&self, path: &CleartextPath, data: &[u8], overwrite: bool) -> io::Result<()> {
        self.write_from_reader(path, &mut &data[..], overwrite)
            .map(|_| ())
    }

    /// Encrypts everything read from `input` into a new (or, with `overwrite`, truncated) file.
    pub fn write_from_reader(
        &self,
        path: &CleartextPath,
        input: &mut dyn Read,
        overwrite: bool,
    ) -> io::Result<u64> {
        let options = if overwrite {
            OpenOptions::write_truncate()
        } else {
            OpenOptions::write_new()
        };
        let handle = self.open_file(path, options)?;
        let mut buf = vec![0u8; self.cryptor.file_content_cryptor().cleartext_chunk_size() * 4];
        let mut position = 0u64;
        loop {
            let n = match input.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            handle.write_all_at(&buf[..n], position)?;
            position += n as u64;
        }
        // `close()` flushes -- it encrypts and writes every dirty chunk -- but it does not sync,
        // and `crypto fs put` renames this file over its target the moment this returns. Without
        // the fsync the rename can outlive the contents across a power cut, leaving a file that
        // exists, has the right size and decrypts to nothing.
        //
        // `sync(false)` is `fsync`-without-metadata (`fdatasync`): it puts the ciphertext and the
        // size needed to read it back on the platter, while the mtime -- the only metadata that
        // matters here -- is restored by `close()` right after, so syncing it now would be work
        // done twice.
        handle.sync(false)?;
        handle.close()?;
        Ok(position)
    }

    /// `createDirectory`: node dir + `dir.c9r`, then the content dir with its `dirid.c9r`.
    pub fn create_dir(&self, dir: &CleartextPath) -> io::Result<()> {
        self.assert_writable()?;
        let Some(parent) = dir.parent() else {
            return Err(super::already_exists(dir));
        };
        let Some(name) = dir.file_name() else {
            return Err(super::already_exists(dir));
        };
        let parent_dir = self.mapper.ciphertext_dir(&parent)?;
        self.create_dir_in(&parent_dir, &parent, name).map(|_| ())
    }

    /// The random numbers are drawn first, so a slow storage holds up nobody else who needs some.
    fn write_dir_id_backup(&self, dir: &CiphertextDirectory) -> io::Result<()> {
        let backup = {
            let mut rng = super::lock(&self.rng);
            encrypt_dir_id(&self.cryptor, dir, rng.as_mut())?
        };
        self.storage
            .write_new_synced(dir.path.join(DIR_ID_BACKUP_FILE_NAME), backup)
    }

    /// `Files.createDirectories`: creates every missing ancestor; an existing non-directory is `NotADirectory`.
    pub fn create_dir_all(&self, dir: &CleartextPath) -> io::Result<()> {
        let mut current = CleartextPath::root();
        for element in dir.elements() {
            current = current
                .join(element)
                .map_err(|e| super::invalid_input(e.to_string()))?;
            match self.file_type(&current) {
                Ok(CiphertextFileType::Directory) => {}
                Ok(_) => return Err(super::not_a_directory(&current)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => self.create_dir(&current)?,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn create_symlink(&self, path: &CleartextPath, target: &str) -> io::Result<()> {
        self.assert_writable()?;
        self.assert_cleartext_name_length_allowed(path)?;
        self.symlinks.create_symbolic_link(path, target)
    }

    pub fn read_link(&self, path: &CleartextPath) -> io::Result<String> {
        self.symlinks.read_symbolic_link(path)
    }

    /// Saves every open file and takes it from whoever still has a handle, and reports the first
    /// error while doing so.
    pub fn close(self) -> io::Result<()> {
        self.revoke_all()
    }

    /// Saves what is unsaved in every open file. All of them stay open and usable.
    ///
    /// # Errors
    /// The first error any of the flushes reports; the remaining files are still flushed.
    pub fn flush_all(&self) -> io::Result<()> {
        self.open_files.flush_all()
    }

    /// Takes the vault away from everybody who still uses it: see [`OpenCryptoFiles::revoke_all`].
    /// The keys go when this file system and the last handle are dropped.
    pub fn revoke_all(&self) -> io::Result<()> {
        self.open_files.revoke_all()
    }

    /// Ends reading ahead: waits for what still holds a ciphertext file, however long the storage
    /// takes, and lets nothing new begin.
    pub fn end_reads_ahead(&self) {
        self.open_files.reads_ahead().end();
    }
}

impl Drop for CryptoFs {
    /// The safety net under [`CryptoFs::close`]: whoever just drops the file system must not lose
    /// what is still buffered. The error can only be logged. After a `close` nothing is left to do.
    fn drop(&mut self) {
        if let Err(err) = self.open_files.revoke_all() {
            log::warn!(
                "flushing the open files failed: {}",
                err.kind() // its text has names from the vault
            );
        }
    }
}

/// `DeletingFileVisitor` without the DOS/POSIX write-protection dance.
fn remove_recursively(storage: &Storage, path: &Path) -> io::Result<()> {
    match storage.symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(meta) if meta.is_dir() => storage.remove_dir_all(path),
        Ok(_) => storage.remove_file(path),
    }
}

fn remove_file_if_exists(storage: &Storage, path: &Path) -> io::Result<()> {
    match storage.remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

fn is_not_empty_error(e: &io::Error) -> bool {
    // ENOTEMPTY, or EEXIST on some platforms
    matches!(
        e.kind(),
        io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::AlreadyExists
    )
}

impl CryptoFs {
    /// `move`: renames the ciphertext node; directories keep their content dir.
    pub fn rename(
        &self,
        src: &CleartextPath,
        dst: &CleartextPath,
        replace_existing: bool,
    ) -> io::Result<()> {
        self.assert_writable()?;
        self.assert_cleartext_name_length_allowed(dst)?;
        if src.is_root() {
            return Err(super::invalid_input("Filesystem root cannot be moved."));
        }
        if dst.is_root() {
            return Err(super::already_exists(dst));
        }
        if src == dst {
            return Ok(());
        }
        let file_type = self.file_type(src)?;
        if !replace_existing {
            self.assert_non_existing(dst)?;
        }
        if file_type == CiphertextFileType::Directory && dst.starts_with(src) {
            return Err(super::invalid_input(
                "a directory cannot be moved into itself",
            ));
        }
        let (Some(sp), Some(dp), Some(name)) = (src.parent(), dst.parent(), dst.file_name()) else {
            return Err(super::invalid_input("invalid rename path"));
        };
        let from = self.mapper.ciphertext_file_path(src)?;
        let src_parent = self.mapper.ciphertext_dir(&sp)?;
        let dst_parent = self.mapper.ciphertext_dir(&dp)?;
        let node = self.mapper.ciphertext_file_path(dst)?;
        let to = Destination {
            node: &node,
            existing: self.node_type_at(&node, &dst.to_string())?,
            shown_parent: &dp,
            name,
            replace: replace_existing,
        };
        let from = from.raw_path();
        match file_type {
            CiphertextFileType::File => {
                self.rename_file_node(&src_parent, from, None, &dst_parent, &to)
            }
            CiphertextFileType::Symlink => self.rename_symlink_node(from, None, &to),
            CiphertextFileType::Directory => self.rename_dir_node(from, &to),
        }
    }

    /// Copies a ciphertext file under a temporary name and then renames it, so that neither a crash
    /// nor a full disk leaves half a file at `to`.
    fn copy_ciphertext(&self, from: &Path, to: &Path, replace: bool) -> io::Result<()> {
        let staged = staged_path(to);
        self.unpublished.track_staged(&staged);
        let result = self
            .storage
            .copy(from, &staged)
            .and_then(|()| match self.storage.open(&staged, OpenFlags::WRITE) {
                Ok(file) => file.sync_all(),
                // a copy of a write-protected file is write-protected as well
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(()),
                Err(e) => Err(e),
            })
            .and_then(|()| {
                if replace {
                    self.storage.rename(&staged, to)
                } else {
                    self.storage.rename_noreplace(&staged, to)
                }
            })
            .inspect_err(|_| {
                let _ = remove_file_if_exists(&self.storage, &staged);
            });
        self.unpublished.untrack_staged(&staged);
        result
    }

    /// `copy` (non-recursive for directories, like `Files.copy`): ciphertext files are copied as
    /// they are (same key, same header), symlinks copy their `symlink.c9r`.
    pub fn copy(
        &self,
        src: &CleartextPath,
        dst: &CleartextPath,
        replace_existing: bool,
    ) -> io::Result<()> {
        self.assert_writable()?;
        self.assert_cleartext_name_length_allowed(dst)?;
        if src == dst {
            return Ok(());
        }
        if dst.is_root() {
            return Err(super::invalid_input(
                "The filesystem root cannot be replaced.",
            ));
        }
        let file_type = self.file_type(src)?;
        if !replace_existing {
            self.assert_non_existing(dst)?;
        }
        let s = self.mapper.ciphertext_file_path(src)?;
        let d = self.mapper.ciphertext_file_path(dst)?;
        let (Some(dst_parent), Some(name)) = (dst.parent(), dst.file_name()) else {
            return Err(super::already_exists(dst));
        };
        let mut to = Destination {
            node: &d,
            existing: None,
            shown_parent: &dst_parent,
            name,
            replace: replace_existing,
        };
        match file_type {
            CiphertextFileType::File => {
                to.existing = self.node_type_at(&d, &dst.to_string())?;
                let src_disk = self
                    .unpublished
                    .get(&s.file_path())
                    .map_or_else(|| s.file_path(), |u| u.staged_path);
                self.open_files
                    .copy_file(&s.file_path(), &d.file_path(), || {
                        self.put_file_node(&to, |target, replace| {
                            self.copy_ciphertext(&src_disk, target, replace)
                        })
                    })
            }
            CiphertextFileType::Symlink => {
                to.existing = self.node_type_at(&d, &dst.to_string())?;
                self.copy_symlink_node(&s.symlink_file_path(), &to)
            }
            CiphertextFileType::Directory => {
                if self.storage.symlink_metadata(d.raw_path()).is_err() {
                    self.create_dir(dst)
                } else if self.read_dir(dst)?.is_empty() {
                    Ok(()) // keep the existing empty directory
                } else {
                    Err(super::directory_not_empty(dst))
                }
            }
        }
    }

    /// `setTimes` (follows symlinks). For an open file the times go through its handle, which then
    /// treats the modification time as its own.
    pub fn set_times(
        &self,
        path: &CleartextPath,
        modified: Option<SystemTime>,
        accessed: Option<SystemTime>,
    ) -> io::Result<()> {
        self.assert_writable()?;
        let resolved = self.symlinks.resolve_recursively(path)?;
        let file_type = self.file_type(&resolved)?;
        let ciphertext_path = self.ciphertext_path_for(&resolved, file_type)?;
        let times = FileTimes { modified, accessed };
        if file_type == CiphertextFileType::Directory {
            self.storage.set_times(ciphertext_path, times)
        } else {
            self.open_files.set_times(&ciphertext_path, None, times)
        }
    }
}

#[cfg(test)]
mod tests;
