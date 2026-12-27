//! The memory of listings, and what is different when one is read again.
//!
//! Own changes are patched in. When another device changes something, or a listing expires, the
//! directory is read again and compared with what was shown: the differences are for the system to
//! be told ([`VaultView::take_changes`]). What makes that happen is in [`elsewhere`](super::elsewhere).
use super::elsewhere::Different;
use super::{Directory, Item, Listing, VaultView, SEPARATOR};
use crate::lock;
use crate::names::NameIndex;
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vaultdrive_core::FileAttributes;

/// Listings that are kept at most.
const MAX_LISTINGS: usize = 2048;

/// A listing that is remembered.
#[derive(Debug)]
pub(super) struct Cached {
    pub(super) made: Instant,
    /// Not to be shown any more, only to be compared with.
    pub(super) stale: bool,
    /// Folders moved while it was made. Before it is compared with, its way has to be looked at.
    pub(super) doubtful: bool,
    pub(super) listing: Arc<Listing>,
    /// As it was last reached.
    pub(super) dir: Directory,
    /// Nodes that somebody else is known to have changed since, however they look.
    pub(super) reported: HashSet<PathBuf>,
    /// Those of them another device said it changed. That may be the time of a folder.
    pub(super) announced: HashSet<PathBuf>,
}

pub(super) type Slot = Arc<Mutex<Option<Cached>>>;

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
        let (listing, different) = {
            let mut slot = lock(&slot);
            self.settle(&dir.content().path, &mut slot);
            if let Some(cached) = slot.as_ref() {
                // Links in it lead somewhere else after it or a folder above it was moved.
                let is_there =
                    cached.dir.drive_path == dir.drive_path && cached.dir.trail == dir.trail;
                if !cached.stale && is_there && cached.made.elapsed() < self.listing_ttl {
                    return Ok(cached.listing.clone());
                }
            }
            self.renew(&mut slot, dir)?
        };
        self.follow(different);
        Ok(listing)
    }

    /// Reads a directory again and notes what is different. The caller has to
    /// [`follow`](Self::follow) that, once `slot` is not locked any more.
    pub(super) fn renew(
        &self,
        slot: &mut Option<Cached>,
        dir: &Directory,
    ) -> io::Result<(Arc<Listing>, Different)> {
        let made = Instant::now();
        let (listing, changed_open) = match self.read_listing(dir) {
            Ok((listing, changed)) => (Arc::new(listing), changed),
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
            doubtful: false,
            listing: listing.clone(),
            dir: dir.clone(),
            reported: HashSet::new(),
            announced: HashSet::new(),
        });
        let different = match old {
            Some(old) => self.compare(dir, &old, &listing, &changed_open),
            None => Different::default(),
        };
        Ok((listing, different))
    }

    /// Also returns the nodes of open files that somebody else changed.
    fn read_listing(&self, dir: &Directory) -> io::Result<(Listing, Vec<PathBuf>)> {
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
        let listing = Listing {
            items,
            index,
            incomplete: contents.incomplete,
        };
        Ok((listing, contents.changed_elsewhere))
    }

    fn compare(
        &self,
        dir: &Directory,
        old: &Cached,
        new: &Listing,
        changed_open: &[PathBuf],
    ) -> Different {
        let mut different = Different::default();
        let mut changes = Vec::new();
        let mut note = |item: &Arc<Item>, kind| {
            let mut path = dir.drive_path.clone();
            path.push(SEPARATOR);
            path.extend_from_slice(&item.name);
            different.note(&path, item, kind);
            changes.push(DriveChange {
                path,
                kind,
                is_directory: item.is_directory(),
            });
        };
        let mut before: HashMap<&[u16], &Arc<Item>> = old
            .listing
            .items
            .iter()
            .map(|i| (i.name.as_slice(), i))
            .collect();
        for item in &new.items {
            match before.remove(item.name.as_slice()) {
                None => note(item, ChangeKind::Added),
                Some(was) if is_another(was, item) => {
                    note(was, ChangeKind::Removed);
                    note(item, ChangeKind::Added);
                }
                Some(was)
                    if changed_open.contains(&item.entry.ciphertext_path)
                        || self.is_changed(was, item, old) =>
                {
                    note(item, ChangeKind::Modified);
                    self.renew_open_nodes(item);
                }
                Some(_) => {}
            }
        }
        for item in before.into_values() {
            note(item, ChangeKind::Removed);
        }
        lock(&self.changes).append(&mut changes);
        different
    }

    /// The time of a folder does not count unless another device set it: it changes with everything in
    /// it, which is noted there.
    /// Nor do size and time of a file that is being written here, which are the live ones; but what
    /// somebody else is known to have done to it does.
    fn is_changed(&self, old: &Item, new: &Item, known: &Cached) -> bool {
        // a streaming drive keeps whole milliseconds, and says so only later
        let millis = |time: Option<SystemTime>| {
            time.and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis())
        };
        if new.is_directory() {
            return known.announced.contains(&new.entry.ciphertext_path);
        }
        known.reported.contains(&new.entry.ciphertext_path)
            || (old.attributes.size != new.attributes.size
                || millis(old.attributes.modified) != millis(new.attributes.modified)
                || old.entry.ciphertext_path != new.entry.ciphertext_path)
                && self.fs.open_file_attrs(&new.entry).is_none()
    }

    /// Whoever has this very file open gets its new size and time. Others hold on to the file they
    /// mean.
    fn renew_open_nodes(&self, item: &Item) {
        let nodes: Vec<_> = lock(&self.nodes).iter().filter_map(Weak::upgrade).collect();
        let mut stored = None; // asked for once, and only if somebody has it open
        for node in nodes {
            let mut node = lock(&node);
            let Some(opened) = &node.item else { continue };
            if opened.link.is_some() || opened.entry.ciphertext_path != item.entry.ciphertext_path {
                continue;
            }
            let is_same = opened.entry.identity.is_none() || {
                let stored = stored.get_or_insert_with(|| self.fs.stored_file(&item.entry));
                matches!(stored, Ok((_, id)) if *id == opened.entry.identity)
            };
            if is_same {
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

    pub fn has_changes(&self) -> bool {
        !lock(&self.changes).is_empty()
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
        let Some(cached) = slot.as_mut() else {
            return;
        };
        let mut listing = (*cached.listing).clone();
        if change(&mut listing) {
            cached.listing = Arc::new(listing);
        } else {
            cached.stale = true;
        }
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

/// Whether something else is under the same name: another kind, or a folder with another id.
fn is_another(old: &Item, new: &Item) -> bool {
    let another_folder = match (&old.entry.directory, &new.entry.directory) {
        (Some(old), Some(new)) => old.path != new.path,
        _ => false,
    };
    old.is_directory() != new.is_directory() || another_folder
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
