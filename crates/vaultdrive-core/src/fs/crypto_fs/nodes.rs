//! Access and mutation by the stored node instead of a cleartext path (D7). A [`CleartextPath`]
//! is always NFC, but other clients also store names that are not; whoever goes from listing to
//! listing reaches and changes those as well, and never has a name encrypted unnecessarily.
use super::replace::Destination;
use super::CryptoFs;
use crate::constants::{
    CONTENTS_FILE_NAME, CRYPTOMATOR_FILE_SUFFIX, DEFLATED_FILE_SUFFIX, DIR_FILE_NAME,
    SYMLINK_FILE_NAME,
};
use crate::fs::attrs::{attributes_from, attributes_of, FileAttributes};
use crate::fs::dir_id::Asked;
use crate::fs::events::FilesystemEvent;
use crate::fs::long_names::{
    inflate, remove_empty_c9s_dir, remove_empty_dir_node, DeflatedFileName,
};
use crate::fs::path::child_display;
use crate::fs::unpublished::{normalize, UnpublishedEntry};
use crate::fs::{
    self, CiphertextDirectory, CiphertextFilePath, CiphertextFileType, CleartextPath, DirContents,
    DirEntry, FileHandle, OpenOptions,
};
use crate::storage::{staged_path, Contents, FileId, FileTimes};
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
        Ok(self.directory_contents(dir, shown_as)?.entries)
    }

    /// [`read_directory`](Self::read_directory), and whether something was left out for now.
    pub fn directory_contents(
        &self,
        dir: &CiphertextDirectory,
        shown_as: &CleartextPath,
    ) -> io::Result<DirContents> {
        self.stats.increment_accesses();
        self.lister().list_ciphertext_dir(shown_as, dir)
    }

    /// Forgets what is known about a stored node, because somebody else may have changed it.
    pub fn forget_node(&self, node: &Path) {
        self.dir_ids.forget_read(&node.join(DIR_FILE_NAME));
        self.mapper.invalidate_path_mapping(&CleartextPath::root());
    }

    /// Which is the first of the directories on the way to something, each with the node it is stored at,
    /// that is not there any more. Asked before something is put into the last. That node is forgotten.
    pub fn first_gone(
        &self,
        way: &[(&PathBuf, &CiphertextDirectory)],
        asked: Asked,
    ) -> io::Result<Option<usize>> {
        let dir_files: Vec<_> = way.iter().map(|(n, _)| n.join(DIR_FILE_NAME)).collect();
        let ids = way.iter().map(|(_, dir)| dir.dir_id.as_str());
        let asking: Vec<_> = dir_files.iter().map(PathBuf::as_path).zip(ids).collect();
        let gone = self.dir_ids.first_gone(&asking, |_| asked)?;
        if let Some(i) = gone {
            self.forget_node(way[i].0);
        }
        Ok(gone)
    }

    /// Ties the open file of a node to the folders on its way, as `(node, directory)`. If it is new and
    /// one of them is replaced before it has its real name, it does not get that.
    pub fn set_way(&self, node: &Path, way: &[(&PathBuf, &CiphertextDirectory)]) {
        if let Some(open) = self.open_files.get_cached(&entry_file_path(node)) {
            let way = way.iter();
            let way = way.map(|(node, dir)| (node.join(DIR_FILE_NAME), dir.dir_id.clone()));
            fs::lock(&open).set_way(way.collect());
        }
    }

    /// The same for the whole vault, with what was read from open files.
    pub fn forget_all_nodes(&self) {
        self.dir_ids.forget_all_read();
        self.open_files.forget_read();
        self.mapper.invalidate_path_mapping(&CleartextPath::root());
    }

    /// Whether the file stored at this node is open here, and for writing.
    pub fn is_open_to_write(&self, node: &Path) -> bool {
        let open = self.open_files.get_cached(&entry_file_path(node));
        open.is_some_and(|open| fs::lock(&open).is_writable())
    }

    /// Somebody changed this node. If its file is open here, says whether it was somebody else, as far
    /// as that can be told, and has it read again.
    pub fn look_again(&self, node: &Path) -> io::Result<bool> {
        let file = entry_file_path(node);
        let changed = self.open_files.look_again(&file)?;
        if let Some(open) = self.open_files.get_cached(&file) {
            fs::lock(&open).forget_read();
        }
        Ok(changed)
    }

    /// What tells whether an entry is still stored in the same file: the path of that and its id. Its
    /// open file does not matter.
    pub fn stored_file(&self, entry: &DirEntry) -> io::Result<(PathBuf, Option<FileId>)> {
        let node = &entry.ciphertext_path;
        let file = match entry.attributes.file_type {
            CiphertextFileType::Directory => node.join(DIR_FILE_NAME),
            CiphertextFileType::Symlink => node.join(SYMLINK_FILE_NAME),
            CiphertextFileType::File => entry_file_path(node),
        };
        let id = match entry.identity {
            Some(id) => Some(id),
            None => self.storage.file_id(&file)?,
        };
        Ok((file, id))
    }

    /// Whether anything is stored under this name.
    pub fn is_stored(&self, node: &Path) -> io::Result<bool> {
        match self.storage.symlink_metadata(node) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            found => found.map(|_| true),
        }
    }

    /// The id of a stored file, or `None` if there is none.
    pub fn id_of_stored(&self, file: &Path) -> io::Result<Option<FileId>> {
        match self.storage.file_id(file) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            id => id,
        }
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

    /// What every open is followed by; `shown` is the name for conflict events.
    fn count_open(&self, handle: &FileHandle, options: OpenOptions, shown: String) {
        if options.write {
            self.stats.increment_accesses_written();
            handle.set_cleartext_path(shown);
        }
        if options.read {
            self.stats.increment_accesses_read();
        }
        self.stats.increment_accesses();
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
        if let (Some(meant), Some(found)) = (entry.identity, handle.file_id()) {
            if meant != found {
                return Err(fs::write_conflict(&entry.cleartext_name));
            }
        }
        self.count_open(&handle, options, entry.cleartext_name.clone());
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

    /// Pure in-memory lookup of the live size and modified time of a file that is open for writing
    /// (Point 12).
    pub fn open_file_attrs(&self, entry: &DirEntry) -> Option<(u64, Option<SystemTime>)> {
        if entry.attributes.file_type != CiphertextFileType::File {
            return None;
        }
        let file_path = entry_file_path(&entry.ciphertext_path);
        let open = self.open_files.get_cached(&file_path)?;
        let open = fs::lock(&open);
        let another = matches!((entry.identity, open.file_id()), (Some(a), Some(b)) if a != b);
        if another || !open.is_writable() {
            return None; // as listed
        }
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
            self.count_open(&handle, options, display);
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
        self.count_open(&handle, options, display);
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
            identity: handle.file_id(),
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
            identity: None,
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
                self.storage.set_times(dir.path, times)?;
                // They are kept with its contents, but are those of the node.
                self.recorder.note(&entry.ciphertext_path, Contents::Same);
                Ok(())
            }
            CiphertextFileType::Symlink => {
                let file_path = entry.ciphertext_path.join(SYMLINK_FILE_NAME);
                self.open_files.set_times(&file_path, entry.identity, times)
            }
            CiphertextFileType::File => {
                let file_path = entry_file_path(&entry.ciphertext_path);
                self.open_files.set_times(&file_path, entry.identity, times)
            }
        }
    }

    /// Renames a listed entry into `dst_parent` under `dst_name` (NFC-composed) (D3, D7, Point 8).
    /// The caller knows the way from the root to `dst_parent` and must not move a directory into
    /// itself.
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
        let to = Destination {
            node: &d,
            existing: self.node_type_at(&d, &child_display(dst_shown_parent, dst_name))?,
            shown_parent: dst_shown_parent,
            name: dst_name,
            replace: replace_existing,
        };
        self.move_entry(src_parent, entry, dst_parent, &to)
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
        let name = &target_entry.cleartext_name;
        let to = Destination {
            node: &d,
            existing: self.node_type_at(&d, &child_display(dst_shown_parent, name))?,
            shown_parent: dst_shown_parent,
            name,
            replace: true,
        };
        self.move_entry(src_parent, entry, dst_parent, &to)
    }

    fn move_entry(
        &self,
        src_parent: &CiphertextDirectory,
        entry: &DirEntry,
        dst_parent: &CiphertextDirectory,
        to: &Destination<'_>,
    ) -> io::Result<()> {
        if to.existing.is_some() && !to.replace {
            return Err(fs::already_exists(to.display()));
        }
        let from = &entry.ciphertext_path;
        match entry.attributes.file_type {
            CiphertextFileType::File => {
                self.rename_file_node(src_parent, from, entry.identity, dst_parent, to)
            }
            CiphertextFileType::Symlink => self.rename_symlink_node(from, entry.identity, to),
            CiphertextFileType::Directory => {
                if entry.directory.as_ref() == Some(dst_parent) {
                    return Err(fs::invalid_input("a directory cannot be moved into itself"));
                }
                self.assert_same_directory(entry)?;
                self.rename_dir_node(from, to)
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

    pub(super) fn rename_file_node(
        &self,
        src_parent: &CiphertextDirectory,
        src_raw: &Path,
        meant: Option<FileId>,
        dst_parent: &CiphertextDirectory,
        to: &Destination<'_>,
    ) -> io::Result<()> {
        let src_file = entry_file_path(src_raw);
        if self.unpublished.contains(&src_file) {
            return self.rename_unpublished_file(src_parent, &src_file, meant, dst_parent, to);
        }
        self.open_files.move_known(
            &src_file,
            meant,
            &to.node.file_path(),
            &to.display(),
            to.replace,
            || {
                self.put_file_node(to, |target, replace| {
                    if replace {
                        self.storage.rename(&src_file, target)
                    } else {
                        self.storage.rename_noreplace(&src_file, target)
                    }
                })
            },
        )?;
        if is_shortened_node(src_raw) {
            remove_empty_c9s_dir(&self.storage, src_raw);
        }
        Ok(())
    }

    fn rename_unpublished_file(
        &self,
        src_parent: &CiphertextDirectory,
        src_file: &Path,
        meant: Option<FileId>,
        dst_parent: &CiphertextDirectory,
        to: &Destination<'_>,
    ) -> io::Result<()> {
        let dst_file = to.node.file_path();
        if to.existing.is_some() && !to.replace {
            return Err(fs::already_exists(to.display()));
        }
        if to.existing.is_some() && !self.unpublished.contains(&dst_file) {
            // D3: replacing an existing file by an unpublished file publishes atomically.
            return self.open_files.publish_and_replace(
                src_file,
                meant,
                &dst_file,
                &to.display(),
                |staged| {
                    self.put_file_node(to, |target, replace| {
                        if replace {
                            self.storage.rename(staged, target)
                        } else {
                            self.storage.rename_noreplace(staged, target)
                        }
                    })?;
                    let _ = self.storage.sync_dir(&dst_parent.path);
                    Ok(())
                },
            );
        }
        let move_staged = normalize(&src_parent.path) != normalize(&dst_parent.path);
        let new_staged = if move_staged {
            staged_path(&dst_parent.path.join("x"))
        } else {
            PathBuf::new() // filled from existing entry in `move_unpublished`
        };
        let encrypted = self
            .mapper
            .ciphertext_file_name(&dst_parent.dir_id, to.name);
        let new_entry = UnpublishedEntry {
            parent_dir: normalize(&dst_parent.path),
            parent_dir_id: dst_parent.dir_id.clone(),
            target: to.node.clone(),
            cleartext_name: to.name.to_string(),
            extracted_ciphertext: encrypted
                .trim_end_matches(CRYPTOMATOR_FILE_SUFFIX)
                .to_string(),
            cleartext_dir: to.shown_parent.clone(),
            staged_path: new_staged,
        };
        self.open_files.move_unpublished(
            src_file,
            meant,
            &dst_file,
            &to.display(),
            new_entry,
            move_staged,
        )
    }

    /// Prepares the node of `to` and puts a ciphertext file there: `put` gets its path and whether it
    /// has to replace a file, which must happen in one step so that there is a complete file at every
    /// moment. An open file there without a real name is not in the way; whoever holds the claim on
    /// it drops it afterwards.
    pub(super) fn put_file_node(
        &self,
        to: &Destination<'_>,
        put: impl FnOnce(&Path, bool) -> io::Result<()>,
    ) -> io::Result<()> {
        let d = to.node;
        let target = d.file_path();
        let unpublished = self.unpublished.contains(&target);
        match to.existing {
            Some(_) if !to.replace => return Err(fs::already_exists(to.display())),
            Some(CiphertextFileType::Directory) => return Err(fs::is_a_directory(to.display())),
            Some(CiphertextFileType::File) if !unpublished => return put(&target, true),
            _ => {}
        }
        let place = || {
            if !d.is_shortened() {
                return put(&target, false);
            }
            let new_node = !self.storage.exists(d.raw_path());
            let result = d
                .persist_long_file_name(&self.storage)
                .and_then(|()| put(&target, false));
            if result.is_err() && new_node {
                remove_empty_c9s_dir(&self.storage, d.raw_path());
            }
            result
        };
        if to.existing == Some(CiphertextFileType::Symlink) {
            self.with_node_set_aside(d.raw_path(), place)
        } else {
            place()
        }
    }
}
