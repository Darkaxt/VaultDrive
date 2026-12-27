//! The drive: answers WinFsp from a [`Session`] (D9–D13).
use crate::lock;
use crate::names::same_but_for_case;
use crate::session::Session;
use crate::sys;
use crate::view::{ChangeKind, DriveChange, Found, Item, Listing, Node, OpenNode};
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use vaultdrive_core::FileAttributes;
use windows::Win32::Foundation::{
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_DEVICE_NOT_READY,
    STATUS_DIRECTORY_NOT_EMPTY, STATUS_DISK_FULL, STATUS_END_OF_FILE, STATUS_FILE_CORRUPT_ERROR,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_IO_DEVICE_ERROR, STATUS_MEDIA_WRITE_PROTECTED,
    STATUS_NOT_A_DIRECTORY, STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_SHARING_VIOLATION,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED, FILE_ATTRIBUTE_ARCHIVE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
};
use winfsp::constants::FspCleanupFlags;
use winfsp::filesystem::{
    DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, ModificationDescriptor,
    OpenFileInfo, VolumeInfo, WideNameInfo,
};
use winfsp::host::{FileSystemHost, FileSystemParams, VolumeParams};
use winfsp::notify::{Notifier, NotifyInfo, NotifyingFileSystemContext};
use winfsp::{FspError, U16CStr};

/// How long the kernel may answer from memory, in milliseconds. Finite, so that it lets go of what
/// changed on another device.
const KERNEL_CACHE_MS: u32 = 5_000;
/// How often the system is told what other devices changed, in milliseconds. Also how long that waits
/// for a rename that is going on.
const TELL_MS: u32 = 250;
/// The longest path the system is told about.
const MAX_TOLD_PATH: usize = 4096;
const SECTOR: u16 = 4096;
/// `FILE_DIRECTORY_FILE` and `FILE_NON_DIRECTORY_FILE` of the create options.
const WANTS_DIRECTORY: u32 = 0x1;
const WANTS_FILE: u32 = 0x40;
/// `FILE_READ_DATA` and `FILE_EXECUTE` of the access rights.
const READS_DATA: u32 = 0x1 | 0x20;
/// `FILE_WRITE_DATA` and `FILE_APPEND_DATA`.
const WRITES_DATA: u32 = 0x2 | 0x4;
/// Any access right that mutates data, attributes or deletes (`WRITE_DATA | APPEND_DATA | WRITE_ATTRIBUTES | DELETE`).
const MODIFIES: u32 = 0x2 | 0x4 | 0x100 | 0x1_0000;
const UNIX_EPOCH_FILETIME: i128 = 116_444_736_000_000_000;

/// A mounted vault. The drive goes when this is dropped.
pub struct Mount {
    host: FileSystemHost<Drive>,
}

impl std::fmt::Debug for Mount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mount").finish_non_exhaustive()
    }
}

impl Mount {
    /// Shows the vault of `session` as `drive`, for example `V:`. [`sys::load_winfsp`] must have
    /// succeeded before.
    pub fn new(session: Arc<Session>, drive: &str) -> io::Result<Self> {
        winfsp::winfsp_init().map_err(|e| io::Error::other(format!("WinFsp: {e:?}")))?;
        let (vault, read_only) =
            session.with(|view| Ok((view.vault_path().to_path_buf(), view.is_read_only())))?;
        let mut params = VolumeParams::new();
        params
            .sector_size(SECTOR)
            .sectors_per_allocation_unit(1)
            .max_component_length(crate::names::MAX_NAME_UNITS as u16)
            .volume_creation_time(filetime(Some(SystemTime::now())))
            .volume_serial_number(id_of(&vault) as u32)
            .file_info_timeout(KERNEL_CACHE_MS)
            .dir_info_timeout(KERNEL_CACHE_MS)
            .volume_info_timeout(KERNEL_CACHE_MS)
            .security_timeout(KERNEL_CACHE_MS)
            .case_sensitive_search(false)
            .case_preserved_names(true)
            .unicode_on_disk(true)
            .persistent_acls(true)
            .read_only_volume(read_only)
            .post_cleanup_when_modified_only(false)
            .filesystem_name("VaultDrive");
        let context = Drive {
            security: sys::security_descriptor(read_only)?,
            label: vault
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            read_only,
            session,
            telling: Mutex::default(),
        };
        let mut host = FileSystemHost::<Drive>::new_with_timer::<(), TELL_MS>(
            FileSystemParams::default_params(params),
            context,
        )?;
        // Requests are answered from here on, before anybody can see the drive.
        host.start()?;
        host.mount(drive)?;
        Ok(Self { host })
    }

    /// Removes the drive letter and waits for the requests that are being answered.
    pub fn unmount(mut self) {
        self.host.unmount();
        self.host.stop();
    }
}

struct Drive {
    session: Arc<Session>,
    security: Vec<u8>,
    label: String,
    read_only: bool,
    /// Held while the system is being told about changes: in the order in which they happened.
    telling: Mutex<()>,
}

impl NotifyingFileSystemContext<()> for Drive {
    fn should_notify(&self) -> Option<()> {
        let has_changes = self.session.with(|view| Ok(view.has_changes()));
        has_changes.unwrap_or(false).then_some(())
    }

    /// Also makes the kernel forget what it remembers of these paths. Changes are taken only here, when
    /// the system is ready to be told, and locking the vault waits for this or cuts it short.
    fn notify(&self, (): (), notifier: &Notifier) {
        let Ok(_telling) = self.telling.try_lock() else {
            return; // they wait for the next time
        };
        let _ = self.session.with(|view| {
            let mut info = NotifyInfo::<MAX_TOLD_PATH>::new();
            for change in view.take_changes() {
                if self.session.is_locked() {
                    break;
                }
                describe_change(&change, &mut info);
                notifier.notify(&info);
            }
            Ok(())
        });
    }
}

/// A path that is too long for a message is told as a change of the lowest folder above it that is not.
fn describe_change(change: &DriveChange, info: &mut NotifyInfo<MAX_TOLD_PATH>) {
    let name = if change.is_directory {
        FILE_NOTIFY_CHANGE_DIR_NAME
    } else {
        FILE_NOTIFY_CHANGE_FILE_NAME
    };
    let contents = FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE;
    let mut path = change.path.as_slice();
    let mut kind = match change.kind {
        ChangeKind::Added => (FILE_ACTION_ADDED.0, name.0),
        ChangeKind::Removed => (FILE_ACTION_REMOVED.0, name.0),
        ChangeKind::Modified => (FILE_ACTION_MODIFIED.0, contents.0),
    };
    info.reset();
    while info.set_name_raw(path).is_err() {
        let end = path.iter().rposition(|unit| *unit == u16::from(b'\\'));
        path = &path[..end.unwrap_or(0).max(1)]; // at least the root
        kind = (FILE_ACTION_MODIFIED.0, contents.0);
    }
    (info.action, info.filter) = kind;
}

/// What the kernel holds on to. No key and no open file is in here, see [`Session::lock`].
struct Opened {
    open: OpenNode,
    /// The listing a reader of this directory is going through.
    listing: Mutex<Option<Arc<Listing>>>,
}

impl Drive {
    fn find(&self, path: &U16CStr) -> winfsp::Result<Node> {
        match self.with(|view| view.find(path.as_slice()))? {
            Found::Node(node) => Ok(node),
            Found::NoSuchName => Err(STATUS_OBJECT_NAME_NOT_FOUND.into()),
            Found::NoSuchPath => Err(STATUS_OBJECT_PATH_NOT_FOUND.into()),
        }
    }

    fn with<T>(
        &self,
        work: impl FnOnce(&crate::view::VaultView) -> io::Result<T>,
    ) -> winfsp::Result<T> {
        self.session.with(work).map_err(|e| status(&e))
    }

    fn assert_writable(&self) -> winfsp::Result<()> {
        if self.read_only {
            Err(STATUS_MEDIA_WRITE_PROTECTED.into())
        } else {
            Ok(())
        }
    }

    /// Without a buffer only the size is wanted. One that is too small is an error of its own: the
    /// binding cannot pass on the size with `STATUS_BUFFER_OVERFLOW`, and success would make the
    /// system trust an empty buffer. WinFsp offers 1 KiB, several times what is needed.
    fn copy_security(&self, buffer: Option<&mut [c_void]>) -> winfsp::Result<u64> {
        if let Some(buffer) = buffer {
            if buffer.len() < self.security.len() {
                return Err(STATUS_BUFFER_TOO_SMALL.into());
            }
            sys::fill(buffer, &self.security);
        }
        Ok(self.security.len() as u64)
    }

    fn describe(&self, open: &OpenNode, info: &mut FileInfo) -> winfsp::Result<()> {
        let attrs = self.with(|view| view.file_info(open))?;
        let node = open.node();
        fill_info_from(node.item.as_deref(), &attrs, info);
        Ok(())
    }
}

impl FileSystemContext for Drive {
    type FileContext = Box<Opened>;

    fn get_security_by_name(
        &self,
        path: &U16CStr,
        descriptor: Option<&mut [c_void]>,
        _: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> winfsp::Result<FileSecurity> {
        let node = self.find(path)?;
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: self.copy_security(descriptor)?,
            attributes: attributes_of(node.is_directory()),
        })
    }

    fn open(
        &self,
        path: &U16CStr,
        create_options: u32,
        granted_access: u32,
        info: &mut OpenFileInfo,
    ) -> winfsp::Result<Self::FileContext> {
        let node = self.find(path)?;
        if node.is_directory() && create_options & WANTS_FILE != 0 {
            return Err(STATUS_FILE_IS_A_DIRECTORY.into());
        }
        if !node.is_directory() && create_options & WANTS_DIRECTORY != 0 {
            return Err(STATUS_NOT_A_DIRECTORY.into());
        }
        if granted_access & MODIFIES != 0 {
            self.assert_writable()?;
            if node.item.as_ref().is_some_and(|i| i.aliased) {
                return Err(STATUS_ACCESS_DENIED.into());
            }
        }
        // Now, and not at the first read: whoever sees a size of 0 never reads.
        if let Some(item) = node.item.as_ref().filter(|i| !i.is_directory()) {
            if granted_access & (READS_DATA | WRITES_DATA) != 0 {
                item.file().map_err(|e| status(&e))?;
            }
        }
        let open = self.with(|view| {
            // Whoever reads or changes means the file that is there now.
            let uses = granted_access & (MODIFIES | READS_DATA) != 0;
            let open = view.open_node(node.clone(), uses)?;
            if granted_access & (READS_DATA | WRITES_DATA) != 0 {
                let item = open.node().item;
                // Through a link: what it leads to may be gone since it was listed.
                if let Some(item) = item.filter(|i| !i.is_directory()) {
                    item.file()?;
                }
            }
            if granted_access & WRITES_DATA != 0 {
                view.assert_modifiable(&open)?;
                view.hold(&open)?;
            }
            Ok(open)
        })?;
        if let Ok(attrs) = self.with(|view| view.file_info(&open)) {
            fill_info_from(node.item.as_deref(), &attrs, info.as_mut());
        } else {
            fill_info(node.item.as_deref(), info.as_mut());
        }
        // The kernel accepts the real spelling only if it differs in nothing but case. Without any
        // it would call the file by its name in capitals.
        let requested = path.as_slice();
        if same_but_for_case(requested, &node.path) {
            info.set_normalized_name(&node.path, None);
        } else {
            info.set_normalized_name(requested, None);
        }
        Ok(Box::new(Opened {
            open,
            listing: Mutex::new(None),
        }))
    }

    fn create(
        &self,
        path: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        _file_attributes: u32,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        info: &mut OpenFileInfo,
    ) -> winfsp::Result<Self::FileContext> {
        self.assert_writable()?;
        let is_dir = create_options & WANTS_DIRECTORY != 0;
        let open = self.with(|view| {
            if is_dir {
                view.create_dir(path.as_slice())
            } else {
                let open = view.create_file(path.as_slice(), true)?;
                view.hold_new(&open);
                Ok(open)
            }
        })?;
        let node = open.node();
        fill_info(node.item.as_deref(), info.as_mut());
        let requested = path.as_slice();
        if same_but_for_case(requested, &node.path) {
            info.set_normalized_name(&node.path, None);
        } else {
            info.set_normalized_name(requested, None);
        }
        Ok(Box::new(Opened {
            open,
            listing: Mutex::new(None),
        }))
    }

    fn overwrite(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        _replace_file_attributes: bool,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        self.assert_writable()?;
        self.with(|view| {
            view.assert_free(&context.open)?;
            view.set_file_size(&context.open, 0, false)
        })?;
        self.describe(&context.open, info)
    }

    fn write(
        &self,
        context: &Self::FileContext,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        info: &mut FileInfo,
    ) -> winfsp::Result<u32> {
        self.assert_writable()?;
        let written = self
            .with(|view| view.write(&context.open, buffer, offset, write_to_eof, constrained_io))?;
        self.describe(&context.open, info)?;
        Ok(written as u32)
    }

    fn flush(
        &self,
        context: Option<&Self::FileContext>,
        info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        match context {
            Some(ctx) => {
                self.with(|view| view.flush(&ctx.open))?;
                self.describe(&ctx.open, info)
            }
            None => self.with(|view| view.flush_all()),
        }
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
        info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        self.assert_writable()?;
        self.with(|view| view.set_file_size(&context.open, new_size, set_allocation_size))?;
        self.describe(&context.open, info)
    }

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        _creation_time: u64,
        last_access_time: u64,
        last_write_time: u64,
        _last_change_time: u64,
        info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        self.assert_writable()?;
        let modified = from_filetime(last_write_time);
        let accessed = from_filetime(last_access_time);
        // D11: hidden, system and read-only attributes are accepted and ignored.
        self.with(|view| view.set_times(&context.open, modified, accessed))?;
        self.describe(&context.open, info)
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        delete_file: bool,
    ) -> winfsp::Result<()> {
        self.assert_writable()?;
        if delete_file {
            self.with(|view| view.can_delete(&context.open))?;
        }
        Ok(())
    }

    fn cleanup(&self, context: &Self::FileContext, _file_name: Option<&U16CStr>, flags: u32) {
        if FspCleanupFlags::FspCleanupDelete.is_flagged(flags) {
            if let Err(e) = self.session.with(|view| view.delete(&context.open)) {
                if e.kind() != io::ErrorKind::NotConnected {
                    let _ = self.session.with(|view| {
                        view.report_delete_failed(&context.open, &e);
                        Ok(())
                    });
                }
            }
        } else {
            // Core `sync_and_publish` emits `SaveFailed` on any flush/sync/publish error.
            let _ = self.session.with(|view| view.cleanup(&context.open));
        }
    }

    fn close(&self, context: Self::FileContext) {
        let _ = self.session.with(|view| {
            view.close(&context.open);
            Ok(())
        });
    }

    fn rename(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> winfsp::Result<()> {
        self.assert_writable()?;
        self.with(|view| view.rename(&context.open, new_file_name.as_slice(), replace_if_exists))
    }

    fn get_file_info(
        &self,
        context: &Self::FileContext,
        info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        self.describe(&context.open, info)
    }

    fn get_security(
        &self,
        _: &Self::FileContext,
        descriptor: Option<&mut [c_void]>,
    ) -> winfsp::Result<u64> {
        self.copy_security(descriptor)
    }

    fn set_security(
        &self,
        context: &Self::FileContext,
        security_information: u32,
        modification_descriptor: ModificationDescriptor,
    ) -> winfsp::Result<()> {
        self.assert_writable()?;
        if self.with(|view| Ok(view.is_aliased(&context.open)))? {
            return Err(STATUS_ACCESS_DENIED.into());
        }
        if !sys::is_same_owner(security_information, modification_descriptor.as_mut_ptr()) {
            return Err(STATUS_ACCESS_DENIED.into());
        }
        Ok(())
    }

    fn read(
        &self,
        context: &Self::FileContext,
        buffer: &mut [u8],
        offset: u64,
    ) -> winfsp::Result<u32> {
        let read = self.with(|view| view.read(&context.open, buffer, offset))?;
        if read == 0 && !buffer.is_empty() {
            return Err(STATUS_END_OF_FILE.into());
        }
        Ok(read as u32)
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker<'_>,
        buffer: &mut [u8],
    ) -> winfsp::Result<u32> {
        let node = context.open.node();
        // Always through the session: a listing held here must not outlive the lock.
        let listing = self.with(|view| {
            let mut held = lock(&context.listing);
            Ok(match &*held {
                Some(listing) if !marker.is_none() => listing.clone(),
                // from the start: a fresh one
                _ => held.insert(view.list(&node)?).clone(),
            })
        })?;
        // The root has no `.` and `..`.
        let dots: &[&str] = if node.item.is_some() {
            &[".", ".."]
        } else {
            &[]
        };
        let dot = |name: &[u16]| {
            dots.iter()
                .position(|d| d.encode_utf16().eq(name.iter().copied()))
        };
        // Everything up to the marker was returned already.
        let start = match marker.inner() {
            None => 0,
            Some(name) => match dot(name) {
                Some(i) => i + 1,
                None => match listing.position(name) {
                    Some(i) => dots.len() + i + 1,
                    None => return Err(STATUS_OBJECT_NAME_NOT_FOUND.into()),
                },
            },
        };
        let mut cursor = 0;
        let mut entry = DirInfo::<{ crate::names::MAX_NAME_UNITS }>::new();
        for i in start..dots.len() + listing.items.len() {
            entry.reset();
            match i.checked_sub(dots.len()) {
                None => {
                    fill_info(node.item.as_deref(), entry.file_info_mut());
                    entry.set_name(dots[i])?;
                }
                Some(i) => {
                    let item = &listing.items[i];
                    fill_info(Some(item), entry.file_info_mut());
                    entry.set_name_raw(item.name.as_slice())?;
                }
            }
            if !entry.append_to_buffer(buffer, &mut cursor) {
                return Ok(cursor); // full; the rest follows
            }
        }
        DirInfo::<{ crate::names::MAX_NAME_UNITS }>::finalize_buffer(buffer, &mut cursor);
        Ok(cursor)
    }

    fn get_volume_info(&self, info: &mut VolumeInfo) -> winfsp::Result<()> {
        let (total, free) = self.with(|view| sys::disk_space(view.vault_path()))?;
        info.total_size = total;
        info.free_size = free;
        info.set_volume_label(&self.label);
        Ok(())
    }
}

fn attributes_of(is_directory: bool) -> u32 {
    if is_directory {
        FILE_ATTRIBUTE_DIRECTORY.0
    } else {
        // Not "read-only", though the drive may be: copies made from here would inherit it.
        FILE_ATTRIBUTE_ARCHIVE.0
    }
}

/// `None` is the root.
fn fill_info(item: Option<&Item>, info: &mut FileInfo) {
    let Some(item) = item else {
        *info = FileInfo::default();
        info.file_attributes = attributes_of(true);
        return;
    };
    fill_info_from(Some(item), &item.attributes, info);
}

fn fill_info_from(item: Option<&Item>, attributes: &FileAttributes, info: &mut FileInfo) {
    *info = FileInfo::default();
    let Some(item) = item else {
        info.file_attributes = attributes_of(true);
        return;
    };
    info.file_attributes = attributes_of(item.is_directory());
    if !item.is_directory() {
        set_size(info, attributes.size);
    }
    info.last_write_time = filetime(attributes.modified);
    info.change_time = info.last_write_time;
    info.creation_time = filetime(attributes.created.or(attributes.modified));
    info.last_access_time = filetime(attributes.accessed.or(attributes.modified));
    info.index_number = id_of(item.ciphertext_path());
}

fn set_size(info: &mut FileInfo, size: u64) {
    info.file_size = size;
    info.allocation_size = size.next_multiple_of(SECTOR.into());
}

/// A number for a path that is the same next time.
fn id_of(path: &Path) -> u64 {
    let hash = Sha256::digest(path.to_string_lossy().as_bytes());
    u64::from_le_bytes(std::array::from_fn(|i| hash[i]))
}

/// 100 ns steps since 1601.
fn filetime(time: Option<SystemTime>) -> u64 {
    let Some(time) = time else { return 0 };
    let since_1970 = match time.duration_since(UNIX_EPOCH) {
        Ok(after) => (after.as_nanos() / 100) as i128,
        Err(before) => -((before.duration().as_nanos() / 100) as i128),
    };
    u64::try_from(UNIX_EPOCH_FILETIME + since_1970).unwrap_or(0)
}

/// Converts a WinFsp FILETIME to `SystemTime`; 0 and `u64::MAX` mean "do not change".
fn from_filetime(ft: u64) -> Option<SystemTime> {
    if ft == 0 || ft == u64::MAX {
        return None;
    }
    let delta = ft as i128 - UNIX_EPOCH_FILETIME;
    if delta >= 0 {
        let nanos = (delta as u128).checked_mul(100)?;
        let secs = u64::try_from(nanos / 1_000_000_000).ok()?;
        let sub = (nanos % 1_000_000_000) as u32;
        UNIX_EPOCH.checked_add(Duration::new(secs, sub))
    } else {
        let nanos = ((-delta) as u128).checked_mul(100)?;
        let secs = u64::try_from(nanos / 1_000_000_000).ok()?;
        let sub = (nanos % 1_000_000_000) as u32;
        UNIX_EPOCH.checked_sub(Duration::new(secs, sub))
    }
}

fn status(e: &io::Error) -> FspError {
    let known: Option<NTSTATUS> = match e.kind() {
        io::ErrorKind::NotFound => Some(STATUS_OBJECT_NAME_NOT_FOUND),
        io::ErrorKind::AlreadyExists => Some(STATUS_OBJECT_NAME_COLLISION),
        io::ErrorKind::DirectoryNotEmpty => Some(STATUS_DIRECTORY_NOT_EMPTY),
        io::ErrorKind::PermissionDenied => Some(STATUS_ACCESS_DENIED),
        io::ErrorKind::ReadOnlyFilesystem => Some(STATUS_MEDIA_WRITE_PROTECTED),
        io::ErrorKind::StorageFull => Some(STATUS_DISK_FULL),
        io::ErrorKind::ResourceBusy => Some(STATUS_SHARING_VIOLATION),
        io::ErrorKind::InvalidInput => Some(STATUS_OBJECT_NAME_INVALID),
        // what is stored is not what was written
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            Some(STATUS_FILE_CORRUPT_ERROR)
        }
        io::ErrorKind::IsADirectory => Some(STATUS_FILE_IS_A_DIRECTORY),
        io::ErrorKind::NotADirectory => Some(STATUS_NOT_A_DIRECTORY),
        io::ErrorKind::Unsupported => Some(STATUS_NOT_SUPPORTED),
        io::ErrorKind::NotConnected => Some(STATUS_DEVICE_NOT_READY),
        _ => None,
    };
    match (known, e.raw_os_error()) {
        (Some(status), _) => status.into(),
        (None, Some(code)) => FspError::WIN32(code as u32),
        (None, None) => STATUS_IO_DEVICE_ERROR.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_count_from_1601() {
        assert_eq!(filetime(None), 0);
        assert_eq!(filetime(Some(UNIX_EPOCH)), 116_444_736_000_000_000);
        let t = UNIX_EPOCH + Duration::from_secs(1);
        assert_eq!(filetime(Some(t)), 116_444_736_010_000_000);
        assert_eq!(from_filetime(116_444_736_010_000_000), Some(t));
        assert_eq!(from_filetime(0), None);
        assert_eq!(from_filetime(u64::MAX), None);
        let before = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(filetime(Some(before)), 116_444_735_990_000_000);
        assert_eq!(from_filetime(116_444_735_990_000_000), Some(before));
    }

    #[test]
    fn error_codes_map_to_expected_ntstatus() {
        let code = |kind| match status(&io::Error::from(kind)) {
            FspError::NTSTATUS(code) => code,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            code(io::ErrorKind::InvalidData),
            STATUS_FILE_CORRUPT_ERROR.0
        );
        assert_eq!(code(io::ErrorKind::NotConnected), STATUS_DEVICE_NOT_READY.0);
        assert_eq!(
            code(io::ErrorKind::AlreadyExists),
            STATUS_OBJECT_NAME_COLLISION.0
        );
        assert_eq!(
            code(io::ErrorKind::DirectoryNotEmpty),
            STATUS_DIRECTORY_NOT_EMPTY.0
        );
        assert_eq!(code(io::ErrorKind::StorageFull), STATUS_DISK_FULL.0);
        assert_eq!(
            code(io::ErrorKind::ReadOnlyFilesystem),
            STATUS_MEDIA_WRITE_PROTECTED.0
        );
        assert_eq!(code(io::ErrorKind::Other), STATUS_IO_DEVICE_ERROR.0);
        let sharing_violation = io::Error::from_raw_os_error(32);
        assert!(matches!(status(&sharing_violation), FspError::WIN32(32)));
    }
}
