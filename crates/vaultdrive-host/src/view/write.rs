//! Write, create, rename, delete, times and cleanup operations on [`VaultView`]
//! (D7, D9, D10, D12, Points 1, 4, 5, 8, 9, 12).
use super::bound::renamed;
use super::{Directory, Found, Item, LinkTarget, Listing, Node, OpenNode, VaultView, SEPARATOR};
use crate::lock;
use crate::names::{fold, is_representable, NameIndex};
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;
use unicode_normalization::UnicodeNormalization;
use vaultdrive_core::fs::{DirEntry, FileHandle, FilesystemEvent, OpenOptions};
use vaultdrive_core::storage::FileTimes;
use vaultdrive_core::FileAttributes;

impl VaultView {
    pub fn is_read_only(&self) -> bool {
        self.fs.is_read_only()
    }

    /// Scans the vault for leftover `.vdtmp` files not created by this process (D4).
    pub fn scan_leftovers(&self) -> io::Result<usize> {
        self.fs.scan_leftovers().map(|v| v.len())
    }

    /// Reports a cleanup-time delete failure through the vault's event sink (Point 9).
    pub fn report_delete_failed(&self, open: &OpenNode, err: &io::Error) {
        let path = open
            .node()
            .item
            .as_ref()
            .map(|i| i.ciphertext_path().to_path_buf())
            .unwrap_or_default();
        self.fs.report_event(FilesystemEvent::DeleteFailed {
            ciphertext_path: path,
            reason: err.to_string(),
        });
    }

    /// Drops cached listing for `dir_path` when an in-place update is not certain.
    pub(super) fn invalidate_dir(&self, dir_path: &Path) {
        let slot = lock(&self.listings).get(dir_path).cloned();
        if let Some(slot) = slot {
            *lock(&slot) = None;
        }
    }

    /// Inserts a newly created, unaliased item into the cached listing without extending its TTL
    /// (Point 12). Falls back to invalidation if aliases or a collision exist.
    fn listing_insert(&self, dir_path: &Path, item: Arc<Item>) {
        let Some(slot) = lock(&self.listings).get(dir_path).cloned() else {
            return;
        };
        let mut slot = lock(&slot);
        let Some((made, listing)) = slot.as_ref() else {
            return;
        };
        if made.elapsed() >= self.listing_ttl || listing.items.iter().any(|i| i.aliased) {
            *slot = None;
            return;
        }
        let mut updated = (**listing).clone();
        if updated
            .index
            .insert_unaliased(&item.entry.cleartext_name)
            .is_none()
        {
            *slot = None;
            return;
        }
        updated.items.push(item);
        *slot = Some((*made, Arc::new(updated)));
    }

    /// Removes an item from the cached listing in place without extending its TTL (Point 12).
    /// Falls back to invalidation if any aliased item exists in the folder.
    fn listing_remove(&self, dir_path: &Path, name: &[u16]) {
        let Some(slot) = lock(&self.listings).get(dir_path).cloned() else {
            return;
        };
        let mut slot = lock(&slot);
        let Some((made, listing)) = slot.as_ref() else {
            return;
        };
        if made.elapsed() >= self.listing_ttl || listing.items.iter().any(|i| i.aliased) {
            *slot = None;
            return;
        }
        let Some(pos) = listing.position(name) else {
            return;
        };
        let mut items = listing.items.clone();
        items.remove(pos);
        let index = NameIndex::new(items.iter().map(|i| i.entry.cleartext_name.as_str()));
        *slot = Some((*made, Arc::new(Listing { items, index })));
    }

    /// Replaces one item's attributes in place without extending the listing's TTL (Point 12).
    fn listing_replace_attrs(&self, dir_path: &Path, name: &[u16], attrs: FileAttributes) {
        let Some(slot) = lock(&self.listings).get(dir_path).cloned() else {
            return;
        };
        let mut slot = lock(&slot);
        let Some((made, listing)) = slot.as_ref() else {
            return;
        };
        if made.elapsed() >= self.listing_ttl {
            *slot = None;
            return;
        }
        let Some(pos) = listing.position(name) else {
            return;
        };
        let old = &listing.items[pos];
        let mut updated = (**listing).clone();
        updated.items[pos] = Arc::new(Item {
            attributes: attrs,
            ..(**old).clone()
        });
        *slot = Some((*made, Arc::new(updated)));
    }

    /// The attributes of an open node: size and time of the open file, whoever changes it, and else
    /// what the listing said (D12). Never asks the storage: the system wants them several times per
    /// open and after every write, and each question costs a streaming drive milliseconds.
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
        let Some(handle) = self.open_handle(open) else {
            return Ok(self.with_live_attrs(item).attributes.clone());
        };
        let (size, modified) = handle.live_attributes();
        let mut attributes = item.attributes.clone();
        attributes.size = size;
        attributes.modified = modified.or(attributes.modified);
        Ok(attributes)
    }

    /// Creates a new file (staged as `.vdtmp`) or opens an existing one (D1, D7, D9, D12, Point 8).
    pub fn create_file(&self, path: &[u16], create_new: bool) -> io::Result<OpenNode> {
        self.assert_writable()?;
        let (parent, name, real_path) = self.split_new_path(path)?;
        self.check_new_name(&name)?;
        let wide_name: Vec<u16> = name.encode_utf16().collect();
        if let Some(existing) = self.find_in(&parent, &wide_name)? {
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
            return self.open_node(node, true);
        }
        let options = OpenOptions {
            read: true,
            write: true,
            create: false,
            create_new: true,
            truncate: false,
        };
        let (entry, handle) =
            self.fs
                .create_file_in(parent.content(), &parent.path, &name, options)?;
        let item = Arc::new(Item {
            name: wide_name,
            aliased: false,
            attributes: entry.attributes.clone(),
            link: None,
            entry,
            target: None,
        });
        let mut listed = (*item).clone();
        listed.entry.identity = None;
        self.listing_insert(&parent.content().path, Arc::new(listed));
        let open = self.opened(Node {
            item: Some(item),
            path: real_path,
            parent,
        });
        self.attach_handle(&open, handle)?;
        Ok(open)
    }

    /// Creates a new directory (D7, D9, D12, Point 8).
    pub fn create_dir(&self, path: &[u16]) -> io::Result<OpenNode> {
        self.assert_writable()?;
        let (parent, name, real_path) = self.split_new_path(path)?;
        self.check_new_name(&name)?;
        let wide_name: Vec<u16> = name.encode_utf16().collect();
        if self.find_in(&parent, &wide_name)?.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "directory already exists",
            ));
        }
        let entry = self
            .fs
            .create_dir_in(parent.content(), &parent.path, &name)?;
        let item = Arc::new(Item {
            name: wide_name,
            aliased: false,
            attributes: entry.attributes.clone(),
            link: None,
            entry,
            target: None,
        });
        self.listing_insert(&parent.content().path, item.clone());
        Ok(self.opened(Node {
            item: Some(item),
            path: real_path,
            parent,
        }))
    }

    /// Writes all of `data` to `open`, handling `write_to_eof` and `constrained_io` (Point 5).
    /// Does not invalidate the cached listing: open-file sizes/times are overlaid in memory (Point 12).
    pub fn write(
        &self,
        open: &OpenNode,
        data: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
    ) -> io::Result<usize> {
        self.assert_writable()?;
        self.assert_modifiable(open)?;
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
        handle.write_all_at(slice, pos)?;
        Ok(slice.len())
    }

    /// Truncates or extends `open` (D9, D10, D12).
    pub fn set_file_size(
        &self,
        open: &OpenNode,
        new_size: u64,
        allocation_only: bool,
    ) -> io::Result<()> {
        self.assert_writable()?;
        self.assert_modifiable(open)?;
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
        } else {
            handle.give_up_failed_beyond(new_size);
        }
        if let Ok(attrs) = self.file_info(open) {
            let node = open.node();
            if let Some(item) = &node.item {
                self.listing_replace_attrs(&node.parent.content().path, &item.name, attrs);
            }
        }
        Ok(())
    }

    /// Flushes and syncs `open` (D10).
    pub fn flush(&self, open: &OpenNode) -> io::Result<()> {
        if let Some(handle) = self.open_handle(open) {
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
        self.assert_modifiable(open)?;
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
        match self.open_handle(open) {
            Some(file) => file.set_times(FileTimes { modified, accessed })?,
            None => self.fs.set_entry_times(target, modified, accessed)?,
        }
        let mut attributes = self.file_info(open)?;
        attributes.modified = modified.or(attributes.modified);
        attributes.accessed = accessed.or(attributes.accessed);
        let changed = Item {
            attributes: attributes.clone(),
            ..(**item).clone()
        };
        self.listing_replace_attrs(&node.parent.content().path, &item.name, attributes);
        open.set_node(Node {
            item: Some(Arc::new(changed)),
            ..node
        });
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
        let shown = node
            .parent
            .path
            .join(&item.entry.cleartext_name)
            .unwrap_or_else(|_| node.parent.path.clone());
        self.fs.assert_deletable(&item.entry, &shown)
    }

    /// Publishes and syncs `open` on WinFsp `cleanup` (D2, D5, D10).
    pub fn cleanup(&self, open: &OpenNode) -> io::Result<()> {
        if let Some(handle) = self.open_handle(open) {
            let before = handle.current_path();
            handle.cleanup().inspect_err(|_| {
                self.invalidate_dir(&open.node().parent.content().path);
            })?;
            let after = handle.current_path();
            let node = open.node();
            if before != after {
                // Published under a conflict name: drop listing so the new name appears.
                self.invalidate_dir(&node.parent.content().path);
            } else if let (Some(item), Ok(attrs)) = (&node.item, self.file_info(open)) {
                self.listing_replace_attrs(&node.parent.content().path, &item.name, attrs);
            }
        }
        Ok(())
    }

    /// Deletes `open` during WinFsp `cleanup` without publishing an unpublished file first
    /// (D3, D7, D9, D10, Point 1).
    pub fn delete(&self, open: &OpenNode) -> io::Result<()> {
        self.assert_writable()?;
        self.refuse_aliased(open)?;
        let node = open.node();
        let Some(item) = &node.item else {
            return Err(denied("cannot delete root"));
        };
        // Through a link the open file is the target, and it is the link that goes.
        let handle = match item.link {
            None => self.open_handle(open),
            Some(_) => None,
        };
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
        let deleted = self
            .fs
            .delete_open_or_entry(handle.as_deref(), &item.entry, &shown);
        drop(handle);
        self.close(open);
        deleted?;
        let parent = node.parent.content();
        match self
            .fs
            .node_exists_exact(parent, &item.entry.cleartext_name)
        {
            Ok(None) => self.listing_remove(&parent.path, &item.name),
            // Another device's file of that name is there now, or nobody can tell.
            _ => self.invalidate_dir(&parent.path),
        }
        if let Some(path) = dir_content {
            self.invalidate_dir(&path);
        }
        if item.is_directory() || item.link.is_some() {
            self.forget_links();
        }
        Ok(())
    }

    /// Renames `open` to `new_path`, handling case/composition-differing replacements in two steps
    /// and refusing to overwrite aliased twins (D3, D7, D9, D12, Point 4, Point 8).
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

        if src_item.is_directory() {
            let dir = self.fs.directory_of(&src_item.entry)?;
            if dst_parent.trail.contains(&dir) {
                return Err(denied("a directory cannot be moved into itself"));
            }
        }

        let same_parent = node.parent.content().path == dst_parent.content().path;
        let same_folded = same_parent && fold(&src_item.entry.cleartext_name) == fold(&dst_name);
        let wide_dst: Vec<u16> = dst_name.encode_utf16().collect();

        let mut simple_move = false;
        if same_folded {
            if let Some(existing_node) =
                self.fs.node_exists_exact(dst_parent.content(), &dst_name)?
            {
                if existing_node != src_item.entry.ciphertext_path {
                    return Err(denied("aliased twin exists at destination"));
                }
            }
            self.fs.rename_entry(
                node.parent.content(),
                &src_item.entry,
                dst_parent.content(),
                &dst_parent.path,
                &dst_name,
                false,
            )?;
        } else if let Some(existing) = self.find_in(&dst_parent, &wide_dst)? {
            if !replace_if_exists {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "destination already exists",
                ));
            }
            if existing.aliased {
                return Err(denied("aliased destination cannot be replaced"));
            }
            if existing.is_directory() || src_item.is_directory() {
                return Err(denied("directories neither replace nor are replaced"));
                // as on NTFS
            }
            self.replace_file(&node, src_item, &dst_parent, &existing, &dst_name)?;
        } else {
            self.fs.rename_entry(
                node.parent.content(),
                &src_item.entry,
                dst_parent.content(),
                &dst_parent.path,
                &dst_name,
                false,
            )?;
            // Where a link leads depends on where it is.
            simple_move = src_item.link.is_none();
        }

        if simple_move {
            self.listing_remove(&node.parent.content().path, &src_item.name);
            let new_ct = self.fs.mapper().ciphertext_file_path_in(
                &dst_parent.content().path,
                &dst_parent.content().dir_id,
                &dst_name,
            );
            let mut moved_item = (**src_item).clone();
            moved_item.name = wide_dst;
            moved_item.aliased = false;
            moved_item.entry.cleartext_name = dst_name;
            moved_item.entry.ciphertext_path = new_ct.raw_path().to_path_buf();
            let mut listed = moved_item.clone();
            listed.entry.identity = None;
            self.listing_insert(&dst_parent.content().path, Arc::new(listed));
            open.set_node(Node {
                item: Some(Arc::new(moved_item)),
                path: dst_real_path,
                parent: dst_parent,
            });
        } else {
            self.invalidate_dir(&node.parent.content().path);
            if !same_parent {
                self.invalidate_dir(&dst_parent.content().path);
            }
            if let Ok(Found::Node(mut updated)) = self.find(&dst_real_path) {
                updated.item = updated.item.map(|new| Arc::new(renamed(&new, src_item)));
                open.set_node(updated);
            }
        }
        if src_item.is_directory() || src_item.link.is_some() {
            self.forget_links();
        }
        self.follow_rename(&src_item.entry.ciphertext_path, open);
        Ok(())
    }

    /// Puts the file or link `src` in the place of `existing`, which is spelled `new_name` or differs
    /// from it in case or composition.
    fn replace_file(
        &self,
        node: &Node,
        src: &Item,
        dst_parent: &Directory,
        existing: &Item,
        new_name: &str,
    ) -> io::Result<()> {
        let dst = dst_parent.content();
        if existing.entry.cleartext_name == new_name {
            return self.fs.rename_entry(
                node.parent.content(),
                &src.entry,
                dst,
                &dst_parent.path,
                new_name,
                true,
            );
        }
        // Step 1: atomically replace the existing entry's exact stored node.
        self.fs.replace_entry_node(
            node.parent.content(),
            &src.entry,
            dst,
            &dst_parent.path,
            &existing.entry,
        )?;
        // Step 2: rename that node, which is what `src` was, to the wanted spelling.
        if self.fs.node_exists_exact(dst, new_name)?.is_none() {
            let mut moved = src.entry.clone();
            moved.ciphertext_path = existing.entry.ciphertext_path.clone();
            moved.cleartext_name = existing.entry.cleartext_name.clone();
            let _ = self
                .fs
                .rename_entry(dst, &moved, dst, &dst_parent.path, new_name, false);
        }
        Ok(())
    }

    pub fn is_aliased(&self, open: &OpenNode) -> bool {
        open.node().item.as_ref().is_some_and(|i| i.aliased)
    }

    /// Opens or upgrades `open` to a writable `FileHandle`.
    pub(super) fn writable_file(&self, open: &OpenNode) -> io::Result<Arc<FileHandle>> {
        let mut id = lock(&open.file);
        let opened = id.and_then(|id| lock(&self.open).files.get(&id).cloned());
        if let Some(file) = opened.as_ref().filter(|f| f.is_writable()) {
            return Ok(file.clone());
        }
        let node = open.node();
        let target: &DirEntry = match &node.item {
            Some(item) => item.file()?,
            None => return Err(io::ErrorKind::IsADirectory.into()),
        };
        let file = Arc::new(self.fs.open_entry_with(target, OpenOptions::read_write())?);
        if opened.is_some_and(|opened| !file.shares_file_with(&opened)) {
            // What was read through this handle is not what would be written to.
            return Err(io::Error::other("another file has this name now"));
        }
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

    fn open_handle(&self, open: &OpenNode) -> Option<Arc<FileHandle>> {
        (*lock(&open.file)).and_then(|id| lock(&self.open).files.get(&id).cloned())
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

    pub(super) fn refuse_aliased(&self, open: &OpenNode) -> io::Result<()> {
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

    /// Splits a Windows path into `(parent_dir, nfc_name, normalized_wide_path)` (Point 8).
    fn split_new_path(&self, path: &[u16]) -> io::Result<(Arc<Directory>, String, Vec<u16>)> {
        let parts: Vec<&[u16]> = path
            .split(|u| *u == SEPARATOR)
            .filter(|p| !p.is_empty())
            .collect();
        let Some((last, above)) = parts.split_last() else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
        };
        let raw_name = String::from_utf16(last)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid UTF-16 name"))?;
        let name: String = raw_name.nfc().collect();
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

pub(super) fn denied(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg)
}
