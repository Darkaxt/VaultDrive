//! Tying what somebody opened to the very file he opened. Names are not enough: a sync client can put
//! another file under one at any moment, and another handle can rename it.
use super::write::denied;
use super::{Item, LinkTarget, Node, OpenNode, VaultView};
use crate::lock;
use crate::names::NameIndex;
use std::io;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use vaultdrive_core::CleartextPath;

impl VaultView {
    /// Opens a node. If it is `to_use`, everything read or changed is of the file that has the name now,
    /// and refused if that is no longer the one.
    pub fn open_node(&self, node: Node, to_use: bool) -> io::Result<OpenNode> {
        let node = match &node.item {
            Some(item) if to_use => Node {
                item: Some(Arc::new(self.identified(item)?)),
                ..node
            },
            _ => node,
        };
        Ok(self.opened(node))
    }

    /// Opens a node to use it, and the contents of a file with it. Whoever does that means both to be of
    /// the file that has the name now.
    pub fn open_node_and_contents(&self, node: Node) -> io::Result<OpenNode> {
        let is_plain = |item: &&Arc<Item>| item.link.is_none() && !item.is_directory();
        let Some(item) = node.item.as_ref().filter(is_plain) else {
            let open = self.open_node(node, true)?;
            self.open_contents(&open)?;
            return Ok(open);
        };
        let mut item = Item::clone(item);
        let handle = self.fs.open_bound(&mut item.entry)?;
        item.attributes = item.entry.attributes.clone();
        let open = self.opened(Node {
            item: Some(Arc::new(item)),
            ..node
        });
        self.attach_handle(&open, handle)?;
        Ok(open)
    }

    /// An open node that follows its file when another handle renames it.
    pub(super) fn opened(&self, node: Node) -> OpenNode {
        let open = OpenNode::from(node);
        let mut nodes = lock(&self.nodes);
        if nodes.len() == nodes.capacity() {
            nodes.retain(|n| n.strong_count() > 0);
        }
        nodes.push(Arc::downgrade(&open.node));
        open
    }

    fn identified(&self, item: &Item) -> io::Result<Item> {
        let mut item = item.clone();
        self.fs.bind(&mut item.entry)?;
        if item.link.is_none() {
            item.attributes = item.entry.attributes.clone();
        } else if let Some((target, _)) = &mut item.target {
            // A link to what cannot be reached can still be renamed and deleted, but nothing is read or
            // written through it, also not what may be there later.
            if self.fs.bind(target).is_ok() {
                item.attributes = target.attributes.clone();
            } else {
                item.target = None;
            }
        }
        Ok(item)
    }

    /// After the entry stored at `old` was renamed through `open`: whoever else has it open means it
    /// under its new name.
    pub(super) fn follow_rename(&self, old: &Path, open: &OpenNode) {
        let new = open.node();
        let Some(new_item) = &new.item else { return };
        let others: Vec<_> = lock(&self.nodes)
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|n| !Arc::ptr_eq(n, &open.node))
            .collect();
        for other in others {
            let mut other = lock(&other);
            let Some(item) = other.item.clone() else {
                continue;
            };
            let same_file = match (item.entry.identity, new_item.entry.identity) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            };
            if item.entry.ciphertext_path == old && same_file {
                *other = Node {
                    item: Some(Arc::new(renamed(new_item, &item))),
                    ..new.clone()
                };
            }
        }
    }

    /// Refuses to change the contents or times of `open`: an entry that is shown by another name than
    /// it has, or a link to such an entry. A link itself may still be renamed or deleted.
    pub fn assert_modifiable(&self, open: &OpenNode) -> io::Result<()> {
        self.refuse_aliased(open)?;
        let node = open.node();
        let Some(item) = &node.item else {
            return Ok(());
        };
        if item.link != Some(LinkTarget::File) || open.target_checked.load(Ordering::Relaxed) {
            return Ok(());
        }
        if let Some((target, dir)) = &item.target {
            let entries = self.fs.read_directory(dir, &CleartextPath::root())?;
            let shown = NameIndex::new(entries.iter().map(|e| e.cleartext_name.as_str()));
            let aliased = entries
                .iter()
                .zip(shown.shown())
                .find(|(entry, _)| entry.ciphertext_path == target.ciphertext_path)
                .map(|(_, shown)| shown.aliased);
            match aliased {
                Some(false) => {}
                Some(true) => return Err(denied("the link leads to an aliased entry")),
                None => return Err(io::ErrorKind::NotFound.into()),
            }
        }
        open.target_checked.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Has every listing with a link in it read again: a link or directory went somewhere else, and
    /// any link may have led through it. One that is being made right now is not waited for, but doubted
    /// afterwards.
    pub(super) fn forget_links(&self) {
        for (path, slot) in self.slots() {
            let Ok(mut slot) = slot.try_lock() else {
                lock(&self.doubted).insert(path); // perhaps with the first link
                continue;
            };
            if !self.has_links.load(Ordering::Relaxed) {
                continue;
            }
            if let Some(cached) = slot.as_mut() {
                cached.stale |= cached.listing.items.iter().any(|i| i.link.is_some());
            }
        }
    }
}

/// `new`, the item after a rename, for somebody who opened it as `old`: he keeps the very file, and
/// through a link the one it led to.
pub(super) fn renamed(new: &Item, old: &Item) -> Item {
    let mut item = new.clone();
    item.entry.identity = old.entry.identity;
    if old.link.is_some() {
        item.link = old.link;
        item.target = old.target.clone();
        item.attributes = old.attributes.clone();
    }
    item
}
