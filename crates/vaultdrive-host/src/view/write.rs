//! Write, create, rename, delete, times and cleanup operations on [`VaultView`] (D7, D9, D10, D12).
use super::{Directory, Found, Item, LinkTarget, Node, OpenNode, VaultView, SEPARATOR};
use crate::lock;
use crate::names::{fold, is_representable};
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;
use vaultdrive_core::fs::{DirEntry, FileHandle, OpenOptions};
use vaultdrive_core::FileAttributes;

impl VaultView {
    pub fn is_read_only(&self) -> bool {
        self.fs.is_read_only()
    }

    /// Scans the vault for leftover `.vdtmp` files not created by this process (D4).
    pub fn scan_leftovers(&self) -> io::Result<usize> {
        self.fs.scan_leftovers().map(|v| v.len())
    }

    /// Drops cached listing for `dir_path` so the next lookup or `read_directory` sees changes (D12).
    pub(super) fn invalidate_dir(&self, dir_path: &Path) {
        let slot = lock(&self.listings).get(dir_path).cloned();
        if let Some(slot) = slot {
            *lock(&slot) = None;
        }
    }

    /// Live attributes of an open node, reflecting unsaved sizes and times across all handles (D12).
    pub fn file_info(&self, open: &OpenNode) -> io::Result<FileAttributes> {
        let node = open.node();
        let Some(item) = &node.item else {
            return Ok(FileAttributes {
                file_type: vaultdrive_core::CiphertextFileType::Directory,
                size: 0,
                modified: None,
                accessed: None,
                created: None,
                read_only: self.fs.is_read_only(),
            });
        };
        let target = if item.link == Some(LinkTarget::File) {
            item.file()?
        } else {
            &item.entry
        };
        self.fs.entry_metadata(target)
    }

    /// Creates a new file (staged as `.vdtmp`) or opens an existing one (D1, D7, D9, D12).
    pub fn create_file(&self, path: &[u16], create_new: bool) -> io::Result<OpenNode> {
        self.assert_writable()?;
        let (parent, name, real_path) = self.split_new_path(path)?;
        self.check_new_name(&name)?;
        if let Some(existing) = self.find_in(&parent, &name.encode_utf16().collect::<Vec<_>>())? {
            if create_new {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "entry already exists",
                ));
            }
            if existing.aliased {
                return Err(denied("aliased entry cannot be modified"));
            }
            if existing.is_directory() {
                return Err(io::Error::from(io::ErrorKind::IsADirectory));
            }
            let node = Node {
                item: Some(existing),
                path: real_path,
                parent,
            };
            return Ok(OpenNode::from(node));
        }
        let options = OpenOptions {
            read: true,
            write: true,
            create: false,
            create_new: true,
            truncate: false,
        };
        let (entry, handle) = self
            .fs
            .create_file_in(parent.content(), &parent.path, &name, options)?;
        self.invalidate_dir(&parent.content().path);
        let item = Arc::new(Item {
            name: name.encode_utf16().collect(),
            aliased: false,
            attributes: entry.attributes.clone(),
            link: None,
            entry,
            target: None,
        });
        let node = Node {
            item: Some(item),
            path: real_path,
            parent,
        };
        let open = OpenNode::from(node);
        self.attach_handle(&open, handle)?;
        Ok(open)
    }

    /// Creates a new directory (D7, D9, D12).
    pub fn create_dir(&self, path: &[u16]) -> io::Result<OpenNode> {
        self.assert_writable()?;
        let (parent, name, real_path) = self.split_new_path(path)?;
        self.check_new_name(&name)?;
        if self
            .find_in(&parent, &name.encode_utf16().collect::<Vec<_>>())?
            .is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "directory already exists",
            ));
        }
        let entry = self
            .fs
            .create_dir_in(parent.content(), &parent.path, &name)?;
        self.invalidate_dir(&parent.content().path);
        let item = Arc::new(Item {
            name: name.encode_utf16().collect(),
            aliased: false,
            attributes: entry.attributes.clone(),
            link: None,
            entry,
            target: None,
        });
        Ok(OpenNode::from(Node {
            item: Some(item),
            path: real_path,
            parent,
        }))
    }

    /// Writes `data` to `open`, handling `write_to_eof` and `constrained_io` (D9, D10, D12).
    pub fn write(
        &self,
        open: &OpenNode,
        data: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
    ) -> io::Result<usize> {
        self.assert_writable()?;
        self.refuse_aliased(open)?;
        let handle = self.writable_file(open)?;
        let current_size = handle.size();
        let pos = if write_to_eof { current_size } else { offset };
        let slice = if constrained_io {
            if pos >= current_size {
                return Ok(0);
            }
            let max = (current_size - pos).min(data.len() as u64) as usize;
            &data[..max]
        } else {
            data
        };
        if slice.is_empty() {
            return Ok(0);
        }
        let written = handle.write_at(slice, pos)?;
        let node = open.node();
        self.invalidate_dir(&node.parent.content().path);
        Ok(written)
    }

    /// Truncates or extends `open` (D9, D10, D12).
    pub fn set_file_size(
        &self,
        open: &OpenNode,
        new_size: u64,
        allocation_only: bool,
    ) -> io::Result<()> {
        self.assert_writable()?;
        self.refuse_aliased(open)?;
        let handle = self.writable_file(open)?;
        let current = handle.size();
        if allocation_only {
            if new_size < current {
                handle.truncate(new_size)?;
            }
        } else if new_size < current {
            handle.truncate(new_size)?;
        } else if new_size > current {
            handle.write_at(&[], new_size)?;
        }
        let node = open.node();
        self.invalidate_dir(&node.parent.content().path);
        Ok(())
    }

    /// Flushes and syncs `open` (D10).
    pub fn flush(&self, open: &OpenNode) -> io::Result<()> {
        let id = *lock(&open.file);
        if let Some(handle) = id.and_then(|id| lock(&self.open).files.get(&id).cloned()) {
            handle.flush()?;
            if handle.is_writable() {
                handle.sync(true)?;
            }
        }
        Ok(())
    }

    /// Flushes every open file in the vault (WinFsp volume flush).
    pub fn flush_all(&self) -> io::Result<()> {
        self.fs.flush_all()
    }

    /// Sets modified / accessed times on `open` (D7, D9, D12).
    pub fn set_times(
        &self,
        open: &OpenNode,
        modified: Option<SystemTime>,
        accessed: Option<SystemTime>,
    ) -> io::Result<()> {
        self.assert_writable()?;
        self.refuse_aliased(open)?;
        if modified.is_none() && accessed.is_none() {
            return Ok(());
        }
        let node = open.node();
        let Some(item) = &node.item else {
            return Ok(());
        };
        let target = if item.link == Some(LinkTarget::File) {
            item.file()?
        } else {
            &item.entry
        };
        self.fs.set_entry_times(target, modified, accessed)?;
        self.invalidate_dir(&node.parent.content().path);
        Ok(())
    }

    /// Checks whether `open` can be marked for deletion (`set_delete`, D9, D10).
    pub fn can_delete(&self, open: &OpenNode) -> io::Result<()> {
        self.assert_writable()?;
        self.refuse_aliased(open)?;
        let node = open.node();
        let Some(item) = &node.item else {
            return Err(denied("cannot delete root"));
        };
        if item.is_directory() {
            let dir = self.fs.directory_of(&item.entry)?;
            let shown = node
                .parent
                .path
                .join(&item.entry.cleartext_name)
                .unwrap_or_else(|_| node.parent.path.clone());
            if !self.fs.read_directory(&dir, &shown)?.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::DirectoryNotEmpty,
                    "directory is not empty",
                ));
            }
        }
        Ok(())
    }

    /// Publishes and syncs `open` on WinFsp `cleanup` (D2, D5, D10).
    pub fn cleanup(&self, open: &OpenNode) -> io::Result<()> {
        let id = *lock(&open.file);
        if let Some(handle) = id.and_then(|id| lock(&self.open).files.get(&id).cloned()) {
            handle.cleanup()?;
            let node = open.node();
            self.invalidate_dir(&node.parent.content().path);
        }
        Ok(())
    }

    /// Deletes `open` during WinFsp `cleanup` when `FspCleanupDelete` is set (D3, D7, D9, D10).
    pub fn delete(&self, open: &OpenNode) -> io::Result<()> {
        self.assert_writable()?;
        self.refuse_aliased(open)?;
        let node = open.node();
        let Some(item) = &node.item else {
            return Err(denied("cannot delete root"));
        };
        // Release our own ciphertext handle first so streaming drives don't deny the delete.
        self.close(open);
        let shown = node
            .parent
            .path
            .join(&item.entry.cleartext_name)
            .unwrap_or_else(|_| node.parent.path.clone());
        let dir_content = if item.is_directory() {
            self.fs.directory_of(&item.entry).ok().map(|d| d.path)
        } else {
            None
        };
        self.fs.delete_entry(&item.entry, &shown)?;
        self.invalidate_dir(&node.parent.content().path);
        if let Some(path) = dir_content {
            self.invalidate_dir(&path);
        }
        Ok(())
    }

    /// Renames `open` to `new_path` (D3, D7, D9, D12).
    pub fn rename(
        &self,
        open: &OpenNode,
        new_path: &[u16],
        replace_if_exists: bool,
    ) -> io::Result<()> {
        self.assert_writable()?;
        self.refuse_aliased(open)?;
        let node = open.node();
        let Some(src_item) = &node.item else {
            return Err(denied("cannot rename root"));
        };
        let (dst_parent, dst_name, dst_real_path) = self.split_new_path(new_path)?;
        self.check_new_name(&dst_name)?;

        let same_parent = node.parent.content().path == dst_parent.content().path;
        let same_folded = same_parent && fold(&src_item.entry.cleartext_name) == fold(&dst_name);
        if !same_folded {
            if let Some(existing) =
                self.find_in(&dst_parent, &dst_name.encode_utf16().collect::<Vec<_>>())?
            {
                if !replace_if_exists {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "destination already exists",
                    ));
                }
                if existing.aliased {
                    return Err(denied("aliased destination cannot be replaced"));
                }
            }
        }
        self.fs.rename_entry(
            node.parent.content(),
            &src_item.entry,
            dst_parent.content(),
            &dst_parent.path,
            &dst_name,
            replace_if_exists,
        )?;
        self.invalidate_dir(&node.parent.content().path);
        if !same_parent {
            self.invalidate_dir(&dst_parent.content().path);
        }
        // Update the open node so subsequent operations on this handle see the new location.
        if let Ok(Found::Node(updated)) = self.find(&dst_real_path) {
            open.set_node(updated);
        }
        Ok(())
    }

    pub fn is_aliased(&self, open: &OpenNode) -> bool {
        open.node().item.as_ref().is_some_and(|i| i.aliased)
    }

    /// Opens or upgrades `open` to a writable `FileHandle`.
    pub(super) fn writable_file(&self, open: &OpenNode) -> io::Result<Arc<FileHandle>> {
        let mut id = lock(&open.file);
        if let Some(file) = id.and_then(|id| lock(&self.open).files.get(&id).cloned()) {
            if file.is_writable() {
                return Ok(file);
            }
        }
        let node = open.node();
        let target: &DirEntry = match &node.item {
            Some(item) => item.file()?,
            None => return Err(io::ErrorKind::IsADirectory.into()),
        };
        let file = Arc::new(self.fs.open_entry_with(target, OpenOptions::read_write())?);
        let mut table = lock(&self.open);
        if table.closed {
            return Err(io::Error::other("the vault is locked"));
        }
        if let Some(old_id) = id.take() {
            table.files.remove(&old_id);
        }
        table.last_id += 1;
        let new_id = table.last_id;
        *id = Some(new_id);
        table.files.insert(new_id, file.clone());
        Ok(file)
    }

    fn attach_handle(&self, open: &OpenNode, handle: FileHandle) -> io::Result<()> {
        let mut id = lock(&open.file);
        let mut table = lock(&self.open);
        if table.closed {
            return Err(io::Error::other("the vault is locked"));
        }
        table.last_id += 1;
        let new_id = table.last_id;
        *id = Some(new_id);
        table.files.insert(new_id, Arc::new(handle));
        Ok(())
    }

    fn assert_writable(&self) -> io::Result<()> {
        if self.fs.is_read_only() {
            Err(io::Error::new(
                io::ErrorKind::ReadOnlyFilesystem,
                "vault is opened read-only",
            ))
        } else {
            Ok(())
        }
    }

    fn refuse_aliased(&self, open: &OpenNode) -> io::Result<()> {
        if self.is_aliased(open) {
            return Err(denied("aliased entry cannot be modified"));
        }
        Ok(())
    }

    fn check_new_name(&self, name: &str) -> io::Result<()> {
        if !is_representable(name) {
            return Err(denied("name cannot be represented without an alias"));
        }
        self.fs.check_cleartext_name(name)
    }

    fn split_new_path(&self, path: &[u16]) -> io::Result<(Arc<Directory>, String, Vec<u16>)> {
        let parts: Vec<&[u16]> = path
            .split(|u| *u == SEPARATOR)
            .filter(|p| !p.is_empty())
            .collect();
        let Some((last, above)) = parts.split_last() else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
        };
        let name = String::from_utf16(last)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid UTF-16 name"))?;
        let mut parent = self.root.clone();
        let mut real_path = Vec::with_capacity(path.len());
        for part in above {
            let Some(item) = self.find_in(&parent, part)? else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "parent directory not found",
                ));
            };
            if !item.is_directory() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "parent is not a directory",
                ));
            }
            real_path.push(SEPARATOR);
            real_path.extend_from_slice(&item.name);
            parent = Arc::new(self.enter(&parent, &item)?);
        }
        real_path.push(SEPARATOR);
        real_path.extend(name.encode_utf16());
        Ok((parent, name, real_path))
    }
}

fn denied(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg)
}
