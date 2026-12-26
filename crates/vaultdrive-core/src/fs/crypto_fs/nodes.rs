//! Access and mutation by the stored node instead of a cleartext path (D7). A [`CleartextPath`]
//! is always NFC, but other clients also store names that are not; whoever goes from listing to
//! listing reaches and changes those as well, and never has a name encrypted unnecessarily.
use super::{remove_file_if_exists, remove_recursively, CryptoFs};
use crate::constants::{
    CONTENTS_FILE_NAME, CRYPTOMATOR_FILE_SUFFIX, DEFLATED_FILE_SUFFIX, DIR_FILE_NAME,
    DIR_ID_BACKUP_FILE_NAME, SYMLINK_FILE_NAME,
};
use crate::fs::attrs::{attributes_from, attributes_of, FileAttributes};
use crate::fs::events::FilesystemEvent;
use crate::fs::long_names::{
    inflate, remove_empty_c9s_dir, remove_empty_dir_node, DeflatedFileName,
};
use crate::fs::path::child_display;
use crate::fs::unpublished::{normalize, UnpublishedEntry};
use crate::fs::{
    self, CiphertextDirectory, CiphertextFilePath, CiphertextFileType, CleartextPath, DirEntry,
    FileHandle, OpenOptions,
};
use crate::storage::{staged_path, FileTimes};
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use unicode_normalization::UnicodeNormalization;

fn compose_name(name: &str) -> String {
    name.nfc().collect()
}

pub(super) fn entry_file_path(node: &Path) -> PathBuf {
    if node.to_string_lossy().ends_with(DEFLATED_FILE_SUFFIX) {
        node.join(CONTENTS_FILE_NAME)
    } else {
        node.to_path_buf()
    }
}

fn is_shortened_node(node: &Path) -> bool {
    node.to_string_lossy().ends_with(DEFLATED_FILE_SUFFIX)
}

impl CryptoFs {
    pub fn root_directory(&self) -> CiphertextDirectory {
        self.mapper.root().clone()
    }

    /// The entries of a content directory; `shown_as` only names it in events.
    pub fn read_directory(
        &self,
        dir: &CiphertextDirectory,
        shown_as: &CleartextPath,
    ) -> io::Result<Vec<DirEntry>> {
        self.stats.increment_accesses();
        self.lister().list_ciphertext_dir(shown_as, dir)
    }

    /// The content directory of a listed directory.
    pub fn directory_of(&self, entry: &DirEntry) -> io::Result<CiphertextDirectory> {
        if entry.attributes.file_type != CiphertextFileType::Directory {
            return Err(fs::not_a_directory(&entry.cleartext_name));
        }
        match &entry.directory {
            Some(dir) => Ok(dir.clone()),
            None => self
                .mapper
                .resolve_existing_directory(&entry.ciphertext_path.join(DIR_FILE_NAME)),
        }
    }

    /// Opens a listed file for reading. Links are not followed; use [`CryptoFs::open_file`] for them.
    pub fn open_entry(&self, entry: &DirEntry) -> io::Result<FileHandle> {
        self.open_entry_with(entry, OpenOptions::read_only())
    }

    /// Opens an existing listed file with `options` (read, write, truncate) (D7).
    pub fn open_entry_with(
        &self,
        entry: &DirEntry,
        options: OpenOptions,
    ) -> io::Result<FileHandle> {
        let options = options.normalized();
        if options.write {
            self.assert_writable()?;
        }
        match entry.attributes.file_type {
            CiphertextFileType::File => {}
            CiphertextFileType::Directory => return Err(fs::is_a_directory(&entry.cleartext_name)),
            CiphertextFileType::Symlink => {
                return Err(fs::invalid_input(format!(
                    "{} is a link",
                    entry.cleartext_name
                )))
            }
        }
        let file_path = entry_file_path(&entry.ciphertext_path);
        let handle = self.open_files.open(&file_path, options).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                fs::not_found(&entry.cleartext_name)
            } else {
                e
            }
        })?;
        if options.write {
            self.stats.increment_accesses_written();
            handle.set_cleartext_path(entry.cleartext_name.clone());
        }
        if options.read {
            self.stats.increment_accesses_read();
        }
        self.stats.increment_accesses();
        Ok(handle)
    }

    /// Live attributes of a listed entry, including unsaved size and mtime from open handles (D12).
    pub fn entry_metadata(&self, entry: &DirEntry) -> io::Result<FileAttributes> {
        match entry.attributes.file_type {
            CiphertextFileType::Directory => {
                let dir = self.directory_of(entry)?;
                attributes_of(
                    &self.storage,
                    &dir.path,
                    CiphertextFileType::Directory,
                    &self.cryptor,
                    None,
                    self.options.read_only,
                )
            }
            CiphertextFileType::Symlink => {
                let path = entry.ciphertext_path.join(SYMLINK_FILE_NAME);
                let open = self.open_files.get(&path)?;
                attributes_of(
                    &self.storage,
                    &path,
                    CiphertextFileType::Symlink,
                    &self.cryptor,
                    open,
                    self.options.read_only,
                )
            }
            CiphertextFileType::File => {
                let file_path = entry_file_path(&entry.ciphertext_path);
                let open = self.open_files.get(&file_path)?;
                let disk_path = self
                    .unpublished
                    .get(&file_path)
                    .map_or(file_path, |u| u.staged_path);
                attributes_of(
                    &self.storage,
                    &disk_path,
                    CiphertextFileType::File,
                    &self.cryptor,
                    open,
                    self.options.read_only,
                )
            }
        }
    }

    /// Emits a filesystem event through the vault's configured sink (Point 9).
    pub fn report_event(&self, event: FilesystemEvent) {
        (self.options.events)(event);
    }

    /// Pure in-memory lookup of an open file's live size and modified time (Point 12).
    pub fn open_file_attrs(&self, entry: &DirEntry) -> Option<(u64, Option<SystemTime>)> {
        if entry.attributes.file_type != CiphertextFileType::File {
            return None;
        }
        let file_path = entry_file_path(&entry.ciphertext_path);
        let open = self.open_files.get_cached(&file_path)?;
        let open = fs::lock(&open);
        let (size, modified) = open.live_attributes();
        Some((size, modified.or(entry.attributes.modified)))
    }

    /// Returns the raw ciphertext node path if an exact node for `name` (NFC-composed) exists in
    /// `dir` on disk or in the unpublished table (Point 4).
    pub fn node_exists_exact(
        &self,
        dir: &CiphertextDirectory,
        name: &str,
    ) -> io::Result<Option<PathBuf>> {
        let composed = compose_name(name);
        let ct = self
            .mapper
            .ciphertext_file_path_in(&dir.path, &dir.dir_id, &composed);
        if self.unpublished.contains(&ct.file_path())
            || self.storage.symlink_metadata(ct.raw_path()).is_ok()
        {
            Ok(Some(ct.raw_path().to_path_buf()))
        } else {
            Ok(None)
        }
    }

    /// Creates (or opens, unless `create_new`) a file inside `parent`, always storing new names in
    /// NFC (D1, D7, Point 8).
    pub fn create_file_in(
        &self,
        parent: &CiphertextDirectory,
        shown_parent: &CleartextPath,
        name: &str,
        options: OpenOptions,
    ) -> io::Result<(DirEntry, FileHandle)> {
        let options = options.normalized();
        if options.write {
            self.assert_writable()?;
        }
        let name = compose_name(name);
        let name = name.as_str();
        if options.create || options.create_new {
            self.check_cleartext_name(name)?;
        }
        let ciphertext = self
            .mapper
            .ciphertext_file_path_in(&parent.path, &parent.dir_id, name);
        let file_path = ciphertext.file_path();
        let display = child_display(shown_parent, name);
        let exists_unpublished = self.unpublished.contains(&file_path);
        let exists_on_disk =
            !exists_unpublished && self.storage.symlink_metadata(ciphertext.raw_path()).is_ok();

        if exists_unpublished || exists_on_disk {
            if options.create_new {
                return Err(fs::already_exists(&display));
            }
            let handle = self.open_files.open(&file_path, options).map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    fs::not_found(&display)
                } else {
                    e
                }
            })?;
            if options.write {
                self.stats.increment_accesses_written();
                handle.set_cleartext_path(display);
            }
            if options.read {
                self.stats.increment_accesses_read();
            }
            self.stats.increment_accesses();
            let entry = self
                .lister()
                .find(parent, name)?
                .ok_or_else(|| fs::not_found(name))?;
            return Ok((entry, handle));
        }

        if !options.create && !options.create_new {
            return Err(fs::not_found(&display));
        }
        let encrypted = self.mapper.ciphertext_file_name(&parent.dir_id, name);
        let extracted = encrypted
            .trim_end_matches(CRYPTOMATOR_FILE_SUFFIX)
            .to_string();
        let staged = staged_path(&parent.path.join("x"));
        let unpub = UnpublishedEntry {
            parent_dir: normalize(&parent.path),
            parent_dir_id: parent.dir_id.clone(),
            target: ciphertext.clone(),
            cleartext_name: name.to_string(),
            extracted_ciphertext: extracted.clone(),
            cleartext_dir: shown_parent.clone(),
            staged_path: staged.clone(),
        };
        let handle = self.open_files.open_staged(&file_path, unpub, options)?;
        if options.write {
            self.stats.increment_accesses_written();
            handle.set_cleartext_path(display);
        }
        if options.read {
            self.stats.increment_accesses_read();
        }
        self.stats.increment_accesses();
        let meta = self.storage.metadata(&staged).ok();
        let attributes = match &meta {
            Some(m) => attributes_from(
                m,
                CiphertextFileType::File,
                &self.cryptor,
                self.options.read_only,
            ),
            None => FileAttributes {
                file_type: CiphertextFileType::File,
                size: 0,
                modified: None,
                accessed: None,
                created: None,
                read_only: self.options.read_only,
            },
        };
        let entry = DirEntry {
            cleartext_name: name.to_string(),
            ciphertext_path: ciphertext.raw_path().to_path_buf(),
            extracted_ciphertext: extracted,
            attributes,
            directory: None,
        };
        Ok((entry, handle))
    }

    /// Creates a directory inside `parent`, always storing the name in NFC (D7, Point 8).
    pub fn create_dir_in(
        &self,
        parent: &CiphertextDirectory,
        shown_parent: &CleartextPath,
        name: &str,
    ) -> io::Result<DirEntry> {
        self.assert_writable()?;
        let name = compose_name(name);
        let name = name.as_str();
        self.check_cleartext_name(name)?;
        if !self.storage.is_dir(&parent.path) {
            return Err(fs::not_found(shown_parent));
        }
        let ciphertext = self
            .mapper
            .ciphertext_file_path_in(&parent.path, &parent.dir_id, name);
        let display = child_display(shown_parent, name);
        if self.unpublished.contains(&ciphertext.file_path())
            || self.storage.symlink_metadata(ciphertext.raw_path()).is_ok()
        {
            return Err(fs::already_exists(&display));
        }
        let dir_file = ciphertext.dir_file_path();
        let ciphertext_dir = self.mapper.resolve_directory(&dir_file)?;
        self.storage
            .create_dir(ciphertext.raw_path())
            .map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    fs::already_exists(&display)
                } else {
                    e
                }
            })?;
        let result = self
            .storage
            .write_new_synced(&dir_file, &ciphertext_dir.dir_id) // empty, it would lose the folder
            .and_then(|()| {
                self.storage.create_dir_all(&ciphertext_dir.path)?;
                self.write_dir_id_backup(&ciphertext_dir)?;
                ciphertext.persist_long_file_name(&self.storage)
            });
        if let Err(e) = result {
            remove_empty_dir_node(&self.storage, ciphertext.raw_path());
            if let Ok(p) = shown_parent.join(name) {
                self.mapper.invalidate_path_mapping(&p);
            }
            self.dir_ids.delete(&dir_file);
            return Err(e);
        }
        let meta = self.storage.metadata(&ciphertext_dir.path)?;
        let encrypted = self.mapper.ciphertext_file_name(&parent.dir_id, name);
        Ok(DirEntry {
            cleartext_name: name.to_string(),
            ciphertext_path: ciphertext.raw_path().to_path_buf(),
            extracted_ciphertext: encrypted
                .trim_end_matches(CRYPTOMATOR_FILE_SUFFIX)
                .to_string(),
            attributes: attributes_from(
                &meta,
                CiphertextFileType::Directory,
                &self.cryptor,
                self.options.read_only,
            ),
            directory: Some(ciphertext_dir),
        })
    }

    /// Sets times on a listed entry (D7).
    pub fn set_entry_times(
        &self,
        entry: &DirEntry,
        modified: Option<SystemTime>,
        accessed: Option<SystemTime>,
    ) -> io::Result<()> {
        self.assert_writable()?;
        let times = FileTimes { modified, accessed };
        match entry.attributes.file_type {
            CiphertextFileType::Directory => {
                let dir = self.directory_of(entry)?;
                self.storage.set_times(dir.path, times)
            }
            CiphertextFileType::Symlink => self
                .open_files
                .set_times(&entry.ciphertext_path.join(SYMLINK_FILE_NAME), times),
            CiphertextFileType::File => {
                let file_path = entry_file_path(&entry.ciphertext_path);
                self.open_files.set_times(&file_path, times)
            }
        }
    }

    /// Renames a listed entry into `dst_parent` under `dst_name` (NFC-composed) (D3, D7, Point 8).
    pub fn rename_entry(
        &self,
        src_parent: &CiphertextDirectory,
        entry: &DirEntry,
        dst_parent: &CiphertextDirectory,
        dst_shown_parent: &CleartextPath,
        dst_name: &str,
        replace_existing: bool,
    ) -> io::Result<()> {
        self.assert_writable()?;
        let dst_name = compose_name(dst_name);
        let dst_name = dst_name.as_str();
        self.check_cleartext_name(dst_name)?;
        let d = self
            .mapper
            .ciphertext_file_path_in(&dst_parent.path, &dst_parent.dir_id, dst_name);
        if entry.ciphertext_path == d.raw_path() {
            return Ok(());
        }
        let dst_display = child_display(dst_shown_parent, dst_name);
        let dst_type = self.node_type_at(&d, &dst_display)?;
        if dst_type.is_some() && !replace_existing {
            return Err(fs::already_exists(&dst_display));
        }
        match entry.attributes.file_type {
            CiphertextFileType::File => self.rename_file_node(
                src_parent,
                &entry.ciphertext_path,
                dst_parent,
                dst_shown_parent,
                dst_name,
                &d,
                dst_type,
                replace_existing,
            ),
            CiphertextFileType::Symlink => self.rename_symlink_node(
                &entry.ciphertext_path,
                &d,
                dst_type,
                &dst_display,
                replace_existing,
            ),
            CiphertextFileType::Directory => self.rename_dir_node(
                &entry.ciphertext_path,
                &d,
                dst_type,
                &dst_display,
                replace_existing,
            ),
        }
    }

    /// Atomically replaces `target_entry`'s exact stored node (preserving its case/composition)
    /// with `entry` (Point 4).
    pub fn replace_entry_node(
        &self,
        src_parent: &CiphertextDirectory,
        entry: &DirEntry,
        dst_parent: &CiphertextDirectory,
        dst_shown_parent: &CleartextPath,
        target_entry: &DirEntry,
    ) -> io::Result<()> {
        self.assert_writable()?;
        if entry.ciphertext_path == target_entry.ciphertext_path {
            return Ok(());
        }
        let deflated = if is_shortened_node(&target_entry.ciphertext_path) {
            let long_name = inflate(&self.storage, &target_entry.ciphertext_path)?;
            Some(DeflatedFileName {
                c9s_path: target_entry.ciphertext_path.clone(),
                long_name,
            })
        } else {
            None
        };
        let d = CiphertextFilePath::new(target_entry.ciphertext_path.clone(), deflated);
        let dst_display = child_display(dst_shown_parent, &target_entry.cleartext_name);
        let dst_type = self.node_type_at(&d, &dst_display)?;
        match entry.attributes.file_type {
            CiphertextFileType::File => self.rename_file_node(
                src_parent,
                &entry.ciphertext_path,
                dst_parent,
                dst_shown_parent,
                &target_entry.cleartext_name,
                &d,
                dst_type,
                true,
            ),
            CiphertextFileType::Symlink => {
                self.rename_symlink_node(&entry.ciphertext_path, &d, dst_type, &dst_display, true)
            }
            CiphertextFileType::Directory => {
                self.rename_dir_node(&entry.ciphertext_path, &d, dst_type, &dst_display, true)
            }
        }
    }

    pub(super) fn node_type_at(
        &self,
        node: &CiphertextFilePath,
        display: &str,
    ) -> io::Result<Option<CiphertextFileType>> {
        if self.unpublished.contains(&node.file_path()) {
            return Ok(Some(CiphertextFileType::File));
        }
        let meta = match self.storage.symlink_metadata(node.raw_path()) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if !meta.is_dir() {
            return Ok(Some(CiphertextFileType::File));
        }
        let exists = |p: PathBuf| self.storage.symlink_metadata(p).is_ok();
        if exists(node.dir_file_path()) {
            Ok(Some(CiphertextFileType::Directory))
        } else if exists(node.symlink_file_path()) {
            Ok(Some(CiphertextFileType::Symlink))
        } else if node.is_shortened() && exists(node.file_path()) {
            Ok(Some(CiphertextFileType::File))
        } else {
            Err(fs::invalid_data(format!(
                "{display}: broken ciphertext node"
            )))
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn rename_file_node(
        &self,
        src_parent: &CiphertextDirectory,
        src_raw: &Path,
        dst_parent: &CiphertextDirectory,
        dst_shown_parent: &CleartextPath,
        dst_name: &str,
        d: &CiphertextFilePath,
        dst_type: Option<CiphertextFileType>,
        replace_existing: bool,
    ) -> io::Result<()> {
        let src_file = entry_file_path(src_raw);
        let dst_display = child_display(dst_shown_parent, dst_name);
        if self.unpublished.contains(&src_file) {
            return self.rename_unpublished_file(
                src_parent,
                &src_file,
                dst_parent,
                dst_shown_parent,
                dst_name,
                d,
                dst_type,
                replace_existing,
            );
        }
        self.open_files.move_file(
            &src_file,
            &d.file_path(),
            &dst_display,
            replace_existing,
            || {
                self.put_file_node(
                    d,
                    dst_type,
                    &dst_display,
                    replace_existing,
                    |target, rep| {
                        if rep {
                            self.storage.rename(&src_file, target)
                        } else {
                            self.storage.rename_noreplace(&src_file, target)
                        }
                    },
                )
            },
        )?;
        if is_shortened_node(src_raw) {
            remove_empty_c9s_dir(&self.storage, src_raw);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn rename_unpublished_file(
        &self,
        src_parent: &CiphertextDirectory,
        src_file: &Path,
        dst_parent: &CiphertextDirectory,
        dst_shown_parent: &CleartextPath,
        dst_name: &str,
        d: &CiphertextFilePath,
        dst_type: Option<CiphertextFileType>,
        replace_existing: bool,
    ) -> io::Result<()> {
        let dst_display = child_display(dst_shown_parent, dst_name);
        let dst_file = d.file_path();
        if let Some(existing) = dst_type {
            if !replace_existing {
                return Err(fs::already_exists(&dst_display));
            }
            if existing == CiphertextFileType::Directory {
                return Err(fs::is_a_directory(&dst_display));
            }
            if self.unpublished.contains(&dst_file) {
                self.open_files.delete_unpublished(&dst_file)?;
            } else {
                // D3: replacing an existing file by an unpublished file publishes atomically.
                return self.open_files.publish_and_replace(
                    src_file,
                    &dst_file,
                    &dst_display,
                    |staged| {
                        self.put_file_node(
                            d,
                            Some(existing),
                            &dst_display,
                            true,
                            |target, rep| {
                                if rep {
                                    self.storage.rename(staged, target)
                                } else {
                                    self.storage.rename_noreplace(staged, target)
                                }
                            },
                        )?;
                        let _ = self.storage.sync_dir(&dst_parent.path);
                        Ok(())
                    },
                );
            }
        }
        let move_staged = normalize(&src_parent.path) != normalize(&dst_parent.path);
        let new_staged = if move_staged {
            staged_path(&dst_parent.path.join("x"))
        } else {
            PathBuf::new() // filled from existing entry in `move_unpublished`
        };
        let encrypted = self
            .mapper
            .ciphertext_file_name(&dst_parent.dir_id, dst_name);
        let new_entry = UnpublishedEntry {
            parent_dir: normalize(&dst_parent.path),
            parent_dir_id: dst_parent.dir_id.clone(),
            target: d.clone(),
            cleartext_name: dst_name.to_string(),
            extracted_ciphertext: encrypted
                .trim_end_matches(CRYPTOMATOR_FILE_SUFFIX)
                .to_string(),
            cleartext_dir: dst_shown_parent.clone(),
            staged_path: new_staged,
        };
        self.open_files
            .move_unpublished(src_file, &dst_file, &dst_display, new_entry, move_staged)
    }

    pub(super) fn put_file_node(
        &self,
        d: &CiphertextFilePath,
        existing: Option<CiphertextFileType>,
        dst_display: &str,
        replace_existing: bool,
        put: impl FnOnce(&Path, bool) -> io::Result<()>,
    ) -> io::Result<()> {
        match existing {
            Some(_) if !replace_existing => return Err(fs::already_exists(dst_display)),
            Some(CiphertextFileType::Directory) => return Err(fs::is_a_directory(dst_display)),
            Some(CiphertextFileType::Symlink) => remove_recursively(&self.storage, d.raw_path())?,
            Some(CiphertextFileType::File) | None => {}
        }
        let target = d.file_path();
        if existing == Some(CiphertextFileType::File) && !self.unpublished.contains(&target) {
            return put(&target, true);
        }
        let new_node = d.is_shortened() && !self.storage.exists(d.raw_path());
        if d.is_shortened() {
            self.storage.create_dir_all(d.raw_path())?;
        }
        let result = d
            .persist_long_file_name(&self.storage)
            .and_then(|()| put(&target, false));
        if result.is_err() && new_node {
            remove_empty_c9s_dir(&self.storage, d.raw_path());
        }
        result
    }

    fn rename_symlink_node(
        &self,
        src_raw: &Path,
        d: &CiphertextFilePath,
        dst_type: Option<CiphertextFileType>,
        dst_display: &str,
        replace_existing: bool,
    ) -> io::Result<()> {
        self.open_files.move_file(
            &src_raw.join(SYMLINK_FILE_NAME),
            &d.symlink_file_path(),
            dst_display,
            replace_existing,
            || {
                self.clear_existing_node_at(d, dst_type, dst_display, replace_existing)?;
                self.storage.rename(src_raw, d.raw_path())
            },
        )?;
        self.open_files.delete(&d.file_path(), || Ok(()))?;
        if d.is_shortened() {
            d.persist_long_file_name(&self.storage)
        } else {
            remove_file_if_exists(&self.storage, &d.inflated_name_path())
        }
    }

    fn rename_dir_node(
        &self,
        src_raw: &Path,
        d: &CiphertextFilePath,
        dst_type: Option<CiphertextFileType>,
        dst_display: &str,
        replace_existing: bool,
    ) -> io::Result<()> {
        if let Some(existing) = dst_type {
            if !replace_existing {
                return Err(fs::already_exists(dst_display));
            }
            if existing == CiphertextFileType::Directory {
                self.replace_dir_node_at(d, dst_display)?;
            } else {
                let open_path = match existing {
                    CiphertextFileType::Symlink => d.symlink_file_path(),
                    _ => d.file_path(),
                };
                if self.open_files.get(&open_path)?.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("{dst_display}: destination file is currently open"),
                    ));
                }
                remove_recursively(&self.storage, d.raw_path())?;
            }
        }
        self.storage.rename(src_raw, d.raw_path())?;
        if d.is_shortened() {
            d.persist_long_file_name(&self.storage)?;
        } else {
            remove_file_if_exists(&self.storage, &d.inflated_name_path())?;
        }
        self.dir_ids
            .move_id(&src_raw.join(DIR_FILE_NAME), &d.dir_file_path());
        self.mapper.invalidate_path_mapping(&CleartextPath::root());
        Ok(())
    }

    fn clear_existing_node_at(
        &self,
        d: &CiphertextFilePath,
        dst_type: Option<CiphertextFileType>,
        dst_display: &str,
        replace_existing: bool,
    ) -> io::Result<()> {
        let Some(existing) = dst_type else {
            return Ok(());
        };
        if !replace_existing {
            return Err(fs::already_exists(dst_display));
        }
        if existing == CiphertextFileType::Directory {
            self.replace_dir_node_at(d, dst_display)
        } else if self.unpublished.contains(&d.file_path()) {
            self.open_files.delete_unpublished(&d.file_path())
        } else {
            remove_recursively(&self.storage, d.raw_path())
        }
    }

    fn replace_dir_node_at(&self, d: &CiphertextFilePath, dst_display: &str) -> io::Result<()> {
        let target_dir = self.mapper.resolve_existing_directory(&d.dir_file_path())?;
        if self.unpublished.has_entries_in(&target_dir.path) {
            return Err(fs::directory_not_empty(dst_display));
        }
        let mut target_exists = true;
        match self.storage.read_dir(&target_dir.path) {
            Ok(entries) => {
                for entry in entries {
                    if entry.file_name() != DIR_ID_BACKUP_FILE_NAME {
                        return Err(fs::directory_not_empty(dst_display));
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => target_exists = false,
            Err(e) => return Err(e),
        }
        remove_recursively(&self.storage, d.raw_path())?;
        if target_exists {
            remove_recursively(&self.storage, &target_dir.path)?;
        }
        self.dir_ids.delete(&d.dir_file_path());
        self.mapper.invalidate_path_mapping(&CleartextPath::root());
        Ok(())
    }
}
