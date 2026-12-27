//! Moving links and directories, and putting a node where another one is. Whatever fails or is cut
//! off, the node that moves is reachable under its old or its new name, and the one that has to make
//! room is only removed when the new one is there.
use super::{remove_file_if_exists, CryptoFs};
use crate::constants::{DIR_FILE_NAME, INFLATED_FILE_NAME, SYMLINK_FILE_NAME};
use crate::fs::long_names::remove_empty_c9s_dir;
use crate::fs::unpublished::is_temp_name;
use crate::fs::{
    self, CiphertextFilePath, CiphertextFileType, CleartextPath, DirEntry, FileHandle,
};
use crate::storage::{staged_path, DirEntry as StoredEntry, FileId, NodeType, Storage};
use std::io;
use std::path::Path;

/// Where a node goes: its place, what is there now and the folder and name to show for it.
pub(super) struct Destination<'a> {
    pub node: &'a CiphertextFilePath,
    pub existing: Option<CiphertextFileType>,
    pub shown_parent: &'a CleartextPath,
    pub name: &'a str,
    pub replace: bool,
}

impl Destination<'_> {
    pub fn display(&self) -> String {
        fs::path::child_display(self.shown_parent, self.name)
    }
}

/// The files of a node that is a directory: at most a payload and the long name. A temporary file
/// among them is the rest of an interrupted write and belongs to the owner; it keeps the node.
fn node_members(storage: &Storage, node: &Path) -> io::Result<Vec<StoredEntry>> {
    let entries = storage.read_dir(node)?;
    let foreign = |e: &StoredEntry| {
        is_temp_name(&e.file_name().to_string_lossy()) || e.node_type() == NodeType::Dir
    };
    if entries.iter().any(foreign) {
        return Err(fs::directory_not_empty(node.display()));
    }
    Ok(entries)
}

/// Fails with `DirectoryNotEmpty` if [`remove_node`] would.
pub(super) fn assert_removable(storage: &Storage, node: &Path) -> io::Result<()> {
    match storage.symlink_metadata(node) {
        Ok(meta) if meta.is_dir() => node_members(storage, node).map(|_| ()),
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Removes a node file by file, the long name last. What arrives meanwhile stays, and so does the
/// directory around it.
pub(super) fn remove_node(storage: &Storage, node: &Path) -> io::Result<()> {
    match storage.symlink_metadata(node) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(meta) if !meta.is_dir() => return remove_file_if_exists(storage, node),
        Ok(_) => {}
    }
    let (names, payload): (Vec<_>, Vec<_>) = node_members(storage, node)?
        .into_iter()
        .partition(|e| e.file_name() == INFLATED_FILE_NAME);
    for entry in payload.iter().chain(&names) {
        remove_file_if_exists(storage, &entry.path())?;
    }
    match storage.remove_dir(node) {
        Err(e) if e.kind() == io::ErrorKind::NotFound || super::is_not_empty_error(&e) => Ok(()),
        other => other,
    }
}

impl CryptoFs {
    /// Gives the name of `node` free for `put`, and gives it back if that fails. After a crash in
    /// between the old node is found as a leftover.
    pub(super) fn with_node_set_aside(
        &self,
        node: &Path,
        put: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let aside = staged_path(node);
        self.unpublished.track_staged(&aside);
        let result = self.storage.rename_noreplace(node, &aside).and_then(|()| {
            put().inspect_err(|_| {
                let _ = self.storage.rename_noreplace(&aside, node);
            })
        });
        if result.is_ok() {
            let _ = remove_node(&self.storage, &aside);
        }
        self.unpublished.untrack_staged(&aside);
        result
    }

    /// Runs `put`, which moves a link or directory to the free place of `to`, after making room there.
    fn replace_node(
        &self,
        to: &Destination<'_>,
        put: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let Some(existing) = to.existing else {
            return put();
        };
        if !to.replace {
            return Err(fs::already_exists(to.display()));
        }
        let node = to.node.raw_path();
        if existing != CiphertextFileType::Directory {
            // do not pull an open file out from under its handle
            let file = to.node.file_path();
            if existing == CiphertextFileType::File
                && (self.unpublished.contains(&file) || self.open_files.get(&file)?.is_some())
            {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{}: destination file is currently open", to.display()),
                ));
            }
            return self.with_node_set_aside(node, put);
        }
        assert_removable(&self.storage, node)?;
        let dir_file = to.node.dir_file_path();
        let content = self.mapper.resolve_existing_directory(&dir_file)?;
        let shown = to
            .shown_parent
            .join(to.name)
            .unwrap_or_else(|_| to.shown_parent.clone());
        // First, because it finds out whether the directory is empty.
        self.delete_content_dir(&content, &shown)?;
        self.with_node_set_aside(node, put).inspect_err(|_| {
            let _ = self
                .storage
                .create_dir_all(&content.path)
                .and_then(|()| self.write_dir_id_backup(&content));
        })?;
        self.dir_ids.delete(&dir_file);
        self.mapper.invalidate_path_mapping(&CleartextPath::root());
        Ok(())
    }

    /// Moves a node that is a directory with a `payload` file to a free place.
    fn move_node(&self, from: &Path, to: &CiphertextFilePath, payload: &str) -> io::Result<()> {
        if !to.is_shortened() {
            self.storage.rename_noreplace(from, to.raw_path())?;
            // It moved; a long name that stays with a short one does no harm.
            let _ = remove_file_if_exists(&self.storage, &to.inflated_name_path());
            return Ok(());
        }
        // Without its name file the node would be in no listing, so that comes first and the payload,
        // in one step, last.
        let new_node = !self.storage.exists(to.raw_path());
        let moved = to.persist_long_file_name(&self.storage).and_then(|()| {
            self.storage
                .rename_noreplace(from.join(payload), to.raw_path().join(payload))
        });
        if moved.is_ok() {
            remove_empty_c9s_dir(&self.storage, from);
        } else if new_node {
            remove_empty_c9s_dir(&self.storage, to.raw_path());
        }
        moved
    }

    pub(super) fn rename_symlink_node(
        &self,
        from: &Path,
        meant: Option<FileId>,
        to: &Destination<'_>,
    ) -> io::Result<()> {
        self.open_files.move_known(
            &from.join(SYMLINK_FILE_NAME),
            meant,
            &to.node.symlink_file_path(),
            &to.display(),
            to.replace,
            || self.replace_node(to, || self.move_node(from, to.node, SYMLINK_FILE_NAME)),
        )
    }

    pub(super) fn copy_symlink_node(&self, link: &Path, to: &Destination<'_>) -> io::Result<()> {
        self.replace_node(to, || {
            let new_node = !self.storage.exists(to.node.raw_path());
            let copy = to.node.symlink_file_path();
            let copied = self
                .storage
                .create_dir_all(to.node.raw_path())
                .and_then(|()| to.node.persist_long_file_name(&self.storage))
                .and_then(|()| self.storage.copy(link, &copy));
            if copied.is_err() && new_node {
                let _ = remove_file_if_exists(&self.storage, &copy);
                remove_empty_c9s_dir(&self.storage, to.node.raw_path());
            }
            copied
        })
    }

    pub(super) fn rename_dir_node(&self, from: &Path, to: &Destination<'_>) -> io::Result<()> {
        self.replace_node(to, || self.move_node(from, to.node, DIR_FILE_NAME))?;
        self.dir_ids
            .move_id(&from.join(DIR_FILE_NAME), &to.node.dir_file_path());
        self.mapper.invalidate_path_mapping(&CleartextPath::root());
        Ok(())
    }

    /// Refuses if the node of a listed directory leads to another one by now.
    pub(super) fn assert_same_directory(&self, entry: &DirEntry) -> io::Result<()> {
        let Some(dir) = &entry.directory else {
            return Ok(());
        };
        let id = self
            .storage
            .read(entry.ciphertext_path.join(DIR_FILE_NAME))?;
        if id == dir.dir_id.as_bytes() {
            Ok(())
        } else {
            Err(fs::write_conflict(&entry.cleartext_name))
        }
    }

    /// The id of what a listed entry is stored in, so that a later change can be tied to it.
    pub fn identity_of(&self, entry: &DirEntry) -> io::Result<Option<FileId>> {
        let file = match entry.attributes.file_type {
            CiphertextFileType::Directory => return Ok(None), // known by its directory id
            CiphertextFileType::Symlink => entry.ciphertext_path.join(SYMLINK_FILE_NAME),
            CiphertextFileType::File => super::nodes::entry_file_path(&entry.ciphertext_path),
        };
        self.open_files.file_id(&file)
    }

    /// Ties an entry to the very file it is stored in now, with the size and time that file has.
    pub fn bind(&self, entry: &mut DirEntry) -> io::Result<()> {
        if entry.attributes.file_type == CiphertextFileType::File {
            let file = super::nodes::entry_file_path(&entry.ciphertext_path);
            self.open_files.look_again(&file)?;
        }
        entry.identity = self.identity_of(entry)?;
        if entry.attributes.file_type == CiphertextFileType::File {
            let now = self.entry_metadata(entry)?;
            entry.attributes.size = now.size;
            entry.attributes.modified = now.modified;
        }
        Ok(())
    }

    /// Opens a listed file for reading and [ties](Self::bind) the entry to it. That takes one look at
    /// the storage where doing both in turn takes four; on a streaming drive each costs milliseconds.
    pub fn open_bound(&self, entry: &mut DirEntry) -> io::Result<FileHandle> {
        entry.identity = None; // whatever file has the name now
        let handle = self.open_entry(entry)?;
        let (size, modified) = handle.attributes_now()?;
        entry.identity = handle.file_id();
        entry.attributes.size = size;
        entry.attributes.modified = modified;
        Ok(handle)
    }
}
