//! The memory of listings, and what is different when one is read again.
//!
//! Own changes are patched in. When another device changes something, or a listing expires, the
//! directory is read again and compared with what was shown: the differences are for the system to
//! be told ([`VaultView::take_changes`]). So it does not matter that a watch also reports what this
//! process did itself: there is no difference then.
use super::{Directory, Item, Listing, VaultView, SEPARATOR};
use crate::lock;
use crate::names::NameIndex;
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vaultdrive_core::constants::{CRYPTOMATOR_FILE_SUFFIX, DATA_DIR_NAME, DEFLATED_FILE_SUFFIX};
use vaultdrive_core::fs::dir_stream::matches_encrypted_content_pattern;
use vaultdrive_core::FileAttributes;

/// Listings that are kept at most.
const MAX_LISTINGS: usize = 2048;
/// Changes that wait for the system to be told at most. Beyond that it finds out by itself, once
/// what it remembers expires.
const MAX_CHANGES: usize = 20_000;

/// A listing that is remembered.
#[derive(Debug)]
pub(super) struct Cached {
    made: Instant,
    /// Not to be shown any more, only to be compared with.
    pub(super) stale: bool,
    pub(super) listing: Arc<Listing>,
    /// As it was last reached.
    dir: Directory,
}

pub(super) type Slot = Arc<Mutex<Option<Cached>>>;

/// A change of the ciphertext, by a path relative to the folder `d` of the vault.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StoredChange {
    pub path: PathBuf,
    pub kind: StoredKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StoredKind {
    Appeared,
    Gone,
    Modified,
}

/// Something that is different on the drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveChange {
    pub path: Vec<u16>,
    pub kind: ChangeKind,
    pub is_directory: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Removed,
    Modified,
}

impl VaultView {
    pub(super) fn listing(&self, dir: &Directory) -> io::Result<Arc<Listing>> {
        let slot = {
            let mut listings = lock(&self.listings);
            if listings.len() >= MAX_LISTINGS && !listings.contains_key(&dir.content().path) {
                forget_older_half(&mut listings);
            }
            listings
                .entry(dir.content().path.clone())
                .or_default()
                .clone()
        };
        let mut slot = lock(&slot);
        if let Some(cached) = slot.as_mut() {
            if !cached.stale && cached.made.elapsed() < self.listing_ttl {
                if cached.dir.drive_path != dir.drive_path {
                    cached.dir = dir.clone(); // renamed, or a folder above it
                }
                return Ok(cached.listing.clone());
            }
        }
        self.renew(&mut slot, dir)
    }

    /// Reads a directory again and notes what is different.
    fn renew(&self, slot: &mut Option<Cached>, dir: &Directory) -> io::Result<Arc<Listing>> {
        let made = Instant::now();
        let listing = match self.read_listing(dir) {
            Ok(listing) => Arc::new(listing),
            Err(e) => {
                if e.kind() == io::ErrorKind::NotFound {
                    *slot = None;
                } else if let Some(cached) = slot {
                    cached.stale = true;
                }
                return Err(e);
            }
        };
        let old = slot.replace(Cached {
            made,
            stale: false,
            listing: listing.clone(),
            dir: dir.clone(),
        });
        if let Some(old) = old {
            self.compare(dir, &old.listing, &listing);
        }
        Ok(listing)
    }

    fn read_listing(&self, dir: &Directory) -> io::Result<Listing> {
        // sorted by the stored name, which decides who of two twins keeps it
        let contents = self.fs.directory_contents(dir.content(), &dir.path)?;
        let entries = contents.entries;
        let index = NameIndex::new(entries.iter().map(|e| e.cleartext_name.as_str()));
        let items = entries
            .into_iter()
            .zip(index.shown())
            .map(|(entry, shown)| {
                let (attributes, link, target) = self.resolve(dir, &entry);
                Arc::new(Item {
                    name: shown.name.encode_utf16().collect(),
                    aliased: shown.aliased,
                    attributes,
                    link,
                    entry,
                    target,
                })
            })
            .collect::<Vec<_>>();
        if items.iter().any(|i: &Arc<Item>| i.link.is_some()) {
            self.has_links.store(true, Ordering::Relaxed);
        }
        Ok(Listing {
            items,
            index,
            incomplete: contents.incomplete,
        })
    }

    fn compare(&self, dir: &Directory, old: &Listing, new: &Listing) {
        let mut changes = Vec::new();
        let mut note = |item: &Item, kind| {
            let mut path = dir.drive_path.clone();
            path.push(SEPARATOR);
            path.extend_from_slice(&item.name);
            changes.push(DriveChange {
                path,
                kind,
                is_directory: item.is_directory(),
            });
        };
        let mut before: HashMap<&[u16], &Arc<Item>> =
            old.items.iter().map(|i| (i.name.as_slice(), i)).collect();
        for item in &new.items {
            match before.remove(item.name.as_slice()) {
                None => note(item, ChangeKind::Added),
                Some(was) if was.is_directory() != item.is_directory() => {
                    note(was, ChangeKind::Removed);
                    note(item, ChangeKind::Added);
                }
                Some(was) if self.looks_changed(was, item) => {
                    note(item, ChangeKind::Modified);
                    self.renew_open_nodes(item);
                }
                Some(_) => {}
            }
        }
        for item in before.into_values() {
            note(item, ChangeKind::Removed);
        }
        self.put_back_changes(changes);
    }

    /// The time of a folder does not count: it changes with everything in it, which is noted there.
    /// Nor does a file that is open here, whose size and time are the live ones.
    fn looks_changed(&self, old: &Item, new: &Item) -> bool {
        // a streaming drive keeps whole milliseconds, and says so only later
        let millis = |time: Option<SystemTime>| {
            time.and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis())
        };
        !new.is_directory()
            && (old.attributes.size != new.attributes.size
                || millis(old.attributes.modified) != millis(new.attributes.modified)
                || old.entry.ciphertext_path != new.entry.ciphertext_path)
            && self.fs.open_file_attrs(&new.entry).is_none()
    }

    /// Whoever opened a file without having read or changed anything gets its new size and time.
    /// Others hold on to the file they mean.
    fn renew_open_nodes(&self, item: &Item) {
        let nodes: Vec<_> = lock(&self.nodes).iter().filter_map(Weak::upgrade).collect();
        for node in nodes {
            let mut node = lock(&node);
            let Some(opened) = &node.item else { continue };
            if opened.entry.identity.is_none()
                && opened.link.is_none()
                && opened.entry.ciphertext_path == item.entry.ciphertext_path
            {
                node.item = Some(Arc::new(Item {
                    attributes: item.attributes.clone(),
                    ..(**opened).clone()
                }));
            }
        }
    }

    /// What the system was not told yet.
    pub fn take_changes(&self) -> Vec<DriveChange> {
        std::mem::take(&mut *lock(&self.changes))
    }

    /// For changes the system could not be told now.
    pub fn put_back_changes(&self, mut changes: Vec<DriveChange>) {
        let mut waiting = lock(&self.changes);
        changes.truncate(MAX_CHANGES.saturating_sub(waiting.len()));
        waiting.append(&mut changes);
    }

    /// The content directories to [`refresh`](Self::refresh) after changes of the ciphertext.
    pub fn affected(&self, changes: &[StoredChange]) -> HashSet<PathBuf> {
        let data = self.fs.vault_path().join(DATA_DIR_NAME);
        let mut affected = HashSet::new();
        let (mut content_appeared, mut content_gone) = (false, HashSet::new());
        for change in changes {
            let parts: Vec<_> = change
                .path
                .components()
                .filter_map(|c| match c {
                    Component::Normal(name) => Some(name),
                    _ => None,
                })
                .collect();
            let [first, second, node, ..] = parts[..] else {
                // `d/XX` or `d/XX/YYYY`: a directory whose node may be there already, or still
                match change.kind {
                    StoredKind::Appeared => content_appeared = true,
                    StoredKind::Gone => {
                        content_gone.insert(data.join(&change.path));
                    }
                    StoredKind::Modified => {}
                }
                continue;
            };
            let Some(name) = node.to_str() else { continue };
            let is_node = matches_encrypted_content_pattern(name)
                && (name.ends_with(CRYPTOMATOR_FILE_SUFFIX)
                    || name.ends_with(DEFLATED_FILE_SUFFIX));
            if !is_node {
                continue; // a temporary file, or the backup of a directory id
            }
            let content = data.join(first).join(second);
            let node = content.join(node);
            if change.kind == StoredKind::Modified && self.fs.is_open(&node) {
                continue; // most likely written right here; and if not, whoever has it open notices
            }
            self.fs.forget_node(&node);
            affected.insert(content);
        }
        if content_appeared || !content_gone.is_empty() {
            let is_gone = |path: &Path| path.ancestors().any(|p| content_gone.contains(p));
            for (path, slot) in self.slots() {
                let concerned = lock(&slot).as_ref().is_some_and(|cached| {
                    let mut items = cached.listing.items.iter();
                    content_appeared && cached.listing.incomplete
                        || items.any(|i| {
                            let dir = i.entry.directory.as_ref();
                            dir.is_some_and(|d| is_gone(&d.path))
                        })
                });
                if concerned || is_gone(&path) {
                    affected.insert(path);
                }
            }
        }
        affected
    }

    /// Reads a content directory again if its listing is remembered. Nobody waits for a listing that
    /// nobody asked for before.
    pub fn refresh(&self, content: &Path) -> io::Result<()> {
        let Some(slot) = lock(&self.listings).get(content).cloned() else {
            return Ok(());
        };
        {
            let mut slot = lock(&slot);
            let Some(dir) = slot.as_ref().map(|cached| cached.dir.clone()) else {
                return Ok(());
            };
            match self.renew(&mut slot, &dir) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        if !lock(&self.changes).is_empty() {
            self.forget_links();
        }
        Ok(())
    }

    /// Trusts nothing that is remembered any more, because changes were missed. Returns the content
    /// directories to [`refresh`](Self::refresh).
    pub fn forget_all(&self) -> HashSet<PathBuf> {
        self.fs.forget_all_nodes();
        self.slots()
            .into_iter()
            .map(|(path, slot)| {
                if let Some(cached) = &mut *lock(&slot) {
                    cached.stale = true;
                }
                path
            })
            .collect()
    }

    fn slots(&self) -> Vec<(PathBuf, Slot)> {
        lock(&self.listings)
            .iter()
            .map(|(path, slot)| (path.clone(), slot.clone()))
            .collect()
    }

    /// Has the directory read again when it is needed next.
    pub(super) fn invalidate_dir(&self, dir_path: &Path) {
        self.patch(dir_path, |_| false);
    }

    /// Lets `change` bring the listing of a directory up to date, without extending its life. If it
    /// says it cannot, the directory is read again when it is needed next.
    fn patch(&self, dir_path: &Path, change: impl FnOnce(&mut Listing) -> bool) {
        let Some(slot) = lock(&self.listings).get(dir_path).cloned() else {
            return;
        };
        let mut slot = lock(&slot);
        let Some(cached) = slot.as_mut().filter(|cached| !cached.stale) else {
            return;
        };
        if cached.made.elapsed() < self.listing_ttl {
            let mut listing = (*cached.listing).clone();
            if change(&mut listing) {
                cached.listing = Arc::new(listing);
                return;
            }
        }
        cached.stale = true;
    }

    /// Adds a new, unaliased item. Its name may give others an alias, or it needs one itself; then
    /// the directory is read again.
    pub(super) fn listing_insert(&self, dir_path: &Path, item: Arc<Item>) {
        self.patch(dir_path, |listing| {
            let name = &item.entry.cleartext_name;
            if listing.items.iter().any(|i| i.aliased)
                || listing.index.insert_unaliased(name).is_none()
            {
                return false;
            }
            listing.items.push(item);
            true
        });
    }

    pub(super) fn listing_remove(&self, dir_path: &Path, name: &[u16]) {
        self.patch(dir_path, |listing| {
            if listing.items.iter().any(|i| i.aliased) {
                return false;
            }
            if let Some(position) = listing.position(name) {
                listing.items.remove(position);
                let names = listing.items.iter();
                listing.index = NameIndex::new(names.map(|i| i.entry.cleartext_name.as_str()));
            }
            true
        });
    }

    pub(super) fn listing_replace_attrs(
        &self,
        dir_path: &Path,
        name: &[u16],
        attributes: FileAttributes,
    ) {
        self.patch(dir_path, |listing| {
            if let Some(position) = listing.position(name) {
                listing.items[position] = Arc::new(Item {
                    attributes,
                    ..(*listing.items[position]).clone()
                });
            }
            true
        });
    }
}

/// Makes room. One that is being made right now stays.
fn forget_older_half(listings: &mut HashMap<PathBuf, Slot>) {
    let age = |slot: &Slot| match slot.try_lock() {
        Ok(slot) => slot.as_ref().map_or(Duration::MAX, |c| c.made.elapsed()),
        Err(_) => Duration::ZERO,
    };
    let mut ages: Vec<_> = listings.values().map(age).collect();
    ages.sort_unstable();
    let limit = ages[ages.len() / 2];
    listings.retain(|_, slot| Arc::strong_count(slot) > 1 || age(slot) < limit);
}
