//! What somebody else does to the vault, and telling it from what is done here: which listings are to
//! be read again, now or when their time has come, and what follows from the differences.
use super::listings::{Cached, Slot};
use super::{ChangeKind, Directory, Item, VaultView, SEPARATOR};
use crate::lock;
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use vaultdrive_core::constants::{CRYPTOMATOR_FILE_SUFFIX, DATA_DIR_NAME, DEFLATED_FILE_SUFFIX};
use vaultdrive_core::fs::dir_stream::matches_encrypted_content_pattern;
use vaultdrive_core::fs::DirEntry;
use vaultdrive_core::storage::FileId;

/// A listing nobody asks for is read again by itself after this many times its usual life.
const UNUSED_LIFE: u32 = 6;
/// For how long a report is compared with what was done here. Reports come within seconds.
const OWN_LIFE: Duration = Duration::from_secs(60);
/// Own changes that are remembered before old ones are thrown out.
const FEW_OWN: usize = 1024;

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

/// What concerns more than the listing it was found in. Folders are given by their path on the drive.
#[derive(Debug, Default)]
pub(super) struct Different {
    any: bool,
    gone: Vec<Vec<u16>>,
    /// With their content directories.
    arrived: Vec<(Vec<u16>, Arc<Item>)>,
}

impl Different {
    pub(super) fn note(&mut self, path: &[u16], item: &Arc<Item>, kind: ChangeKind) {
        self.any = true;
        match kind {
            ChangeKind::Removed if item.is_directory() => self.gone.push(path.to_vec()),
            ChangeKind::Added if item.is_directory() => {
                self.arrived.push((path.to_vec(), item.clone()));
            }
            _ => {}
        }
    }

    /// Whether `dir` is not where it was any more.
    fn moves(&self, dir: &Directory) -> bool {
        self.gone.iter().any(|path| is_in(&dir.drive_path, path))
            || self.arrived.iter().any(|(path, item)| {
                let content = item.entry.directory.as_ref();
                content.is_some_and(|c| dir.trail.contains(c)) && !is_in(&dir.drive_path, path)
            })
    }
}

/// Whether `path` is `folder` or below it.
fn is_in(path: &[u16], folder: &[u16]) -> bool {
    path.strip_prefix(folder)
        .is_some_and(|rest| rest.first().is_none_or(|unit| *unit == SEPARATOR))
}

/// Whether an entry of a content directory is one of the vault, and not a temporary file or a backup.
pub(super) fn is_node_name(name: &str) -> bool {
    matches_encrypted_content_pattern(name)
        && (name.ends_with(CRYPTOMATOR_FILE_SUFFIX) || name.ends_with(DEFLATED_FILE_SUFFIX))
}

/// What was changed here lately, by node: the file that is stored there now and its id, or nothing.
#[derive(Debug, Default)]
pub(super) struct OwnChanges {
    nodes: HashMap<PathBuf, (Instant, Option<StoredFile>)>,
    /// How many there may be before old ones are looked for.
    most: usize,
}

type StoredFile = (PathBuf, Option<FileId>);

impl VaultView {
    /// `entry` is about to be changed here, or just was.
    pub(super) fn note_own(&self, entry: &DirEntry) {
        if let Ok(stored) = self.fs.stored_file(entry) {
            self.remember_own(&entry.ciphertext_path, Some(stored));
        }
    }

    /// There will be nothing under this name.
    pub(super) fn note_own_gone(&self, node: &Path) {
        self.remember_own(node, None);
    }

    fn remember_own(&self, node: &Path, stored: Option<StoredFile>) {
        let mut own = lock(&self.own_changes);
        if own.nodes.len() >= own.most.max(FEW_OWN) {
            own.nodes.retain(|_, (when, _)| when.elapsed() < OWN_LIFE);
            own.most = own.nodes.len() * 2;
        }
        own.nodes
            .insert(node.to_path_buf(), (Instant::now(), stored));
    }

    /// Whether what is stored at `node` is what was put there from here.
    fn is_own(&self, node: &Path) -> bool {
        if self.beacons.is_expected(node) {
            return false; // it may be what another device said it did
        }
        let own = lock(&self.own_changes).nodes.get(node).cloned();
        match own {
            Some((when, _)) if when.elapsed() >= OWN_LIFE => false,
            Some((_, Some((file, Some(id))))) => {
                matches!(self.fs.id_of_stored(&file), Ok(Some(now)) if now == id)
            }
            Some((_, None)) => matches!(self.fs.is_stored(node), Ok(false)),
            _ => false,
        }
    }

    /// The content directories to [`refresh`](Self::refresh) after changes of the ciphertext. From here
    /// on nobody is shown the listings somebody else changed.
    pub fn affected(&self, changes: &[StoredChange]) -> HashSet<PathBuf> {
        let data = self.fs.vault_path().join(DATA_DIR_NAME);
        let (mut content_appeared, mut content_gone) = (false, HashSet::new());
        // whether there was nothing but writing
        let mut nodes: HashMap<PathBuf, bool> = HashMap::new();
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
            if !is_node_name(name) {
                continue; // a temporary file, or the backup of a directory id
            }
            let node = data.join(first).join(second).join(node);
            *nodes.entry(node).or_insert(true) &= change.kind == StoredKind::Modified;
        }
        let mut affected = HashSet::new();
        for (node, only_written) in nodes {
            self.affected_by(&node, only_written, false, &mut affected);
        }
        if content_appeared || !content_gone.is_empty() {
            let is_gone = |path: &Path| path.ancestors().any(|p| content_gone.contains(p));
            for (path, slot) in self.slots() {
                let mut slot = lock(&slot);
                let Some(cached) = slot.as_mut() else {
                    continue;
                };
                let mut items = cached.listing.items.iter();
                let concerned = content_appeared && cached.listing.incomplete
                    || items.any(|i| i.entry.directory.as_ref().is_some_and(|d| is_gone(&d.path)));
                if concerned || is_gone(&path) {
                    cached.stale = true;
                    affected.insert(path);
                }
            }
        }
        affected
    }

    /// `is_certain` if another device said that it did it; else that is found out.
    pub(super) fn affected_by(
        &self,
        node: &Path,
        only_written: bool,
        is_certain: bool,
        affected: &mut HashSet<PathBuf>,
    ) {
        let Some(content) = node.parent() else { return };
        let is_written_here = self.fs.is_open_to_write(node);
        let changed_while_open = self.fs.look_again(node).unwrap_or(true);
        let is_changed = is_certain || changed_while_open;
        if is_written_here && !is_changed {
            if only_written {
                return;
            }
        } else if is_changed || !self.is_own(node) {
            self.fs.forget_node(node);
            let slot = lock(&self.listings).get(content).cloned();
            if let Some(slot) = slot {
                if let Some(cached) = &mut *lock(&slot) {
                    cached.stale = true;
                    cached.reported.insert(node.to_path_buf());
                }
            }
        }
        affected.insert(content.to_path_buf());
    }

    /// Reads a content directory again if its listing is remembered. Nobody waits for a listing that
    /// nobody asked for before.
    pub fn refresh(&self, content: &Path) -> io::Result<()> {
        let Some(slot) = lock(&self.listings).get(content).cloned() else {
            return Ok(());
        };
        let (dir, is_doubtful) = {
            let mut slot = lock(&slot);
            self.settle(content, &mut slot);
            match slot.as_ref() {
                Some(cached) => (cached.dir.clone(), cached.doubtful),
                None => return Ok(()),
            }
        };
        if is_doubtful && !self.is_reachable(&dir)? {
            lock(&self.listings).remove(content); // it would be told under a path it does not have
            return Ok(());
        }
        let different = {
            let mut slot = lock(&slot);
            match self.renew(&mut slot, &dir) {
                Ok((_, different)) => different,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e),
            }
        };
        self.follow(different);
        Ok(())
    }

    /// The content directory whose turn it is to be read again though nothing was reported: one from
    /// which something is missing soon, any other once it is old. `skip` says which are not wanted.
    pub fn expired(&self, skip: impl Fn(&Path) -> bool) -> Option<PathBuf> {
        let mut oldest: Option<(Duration, PathBuf)> = None;
        for (path, slot) in self.slots() {
            let Ok(mut slot) = slot.try_lock() else {
                continue; // being read
            };
            self.settle(&path, &mut slot);
            let Some(cached) = slot.as_ref() else {
                continue;
            };
            let age = cached.made.elapsed();
            let is_wanted = cached.stale || cached.listing.incomplete;
            let life = self.listing_ttl * if is_wanted { 1 } else { UNUSED_LIFE };
            if age >= life && oldest.as_ref().is_none_or(|(most, _)| age > *most) && !skip(&path) {
                oldest = Some((age, path));
            }
        }
        oldest.map(|(_, path)| path)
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

    pub(super) fn slots(&self) -> Vec<(PathBuf, Slot)> {
        lock(&self.listings)
            .iter()
            .map(|(path, slot)| (path.clone(), slot.clone()))
            .collect()
    }

    /// Lets go of what is remembered of folders that went away or somewhere else, and has links looked
    /// at again. A listing that is being made right now is not waited for, but doubted afterwards.
    pub(super) fn follow(&self, different: Different) {
        if !different.any {
            return;
        }
        if !different.gone.is_empty() || !different.arrived.is_empty() {
            lock(&self.listings).retain(|path, slot| match slot.try_lock() {
                Ok(slot) => !slot.as_ref().is_some_and(|c| different.moves(&c.dir)),
                Err(_) => {
                    lock(&self.doubted).insert(path.clone());
                    true
                }
            });
            let nodes: Vec<_> = lock(&self.nodes).iter().filter_map(Weak::upgrade).collect();
            for node in nodes {
                let mut node = lock(&node);
                // Also if another one took its place: who opened the old one does not mean that.
                let is_in_one = || different.gone.iter().any(|g| is_in(&node.path, g));
                if node.is_directory() && is_in_one() {
                    node.is_gone = true;
                }
            }
        }
        self.forget_links();
    }

    /// Applies to a listing what [`follow`](Self::follow) and [`forget_links`](Self::forget_links) could
    /// not while it was being made.
    pub(super) fn settle(&self, path: &Path, slot: &mut Option<Cached>) {
        if let Some(cached) = slot {
            if lock(&self.doubted).remove(path) {
                cached.stale = true;
                cached.doubtful = true;
            }
        }
    }

    /// Makes sure that `dir` still is where its path leads, before something is put into it. If not,
    /// the way there has to be looked for again.
    pub(super) fn is_reachable(&self, dir: &Directory) -> io::Result<bool> {
        for (i, node) in dir.nodes.iter().enumerate() {
            if !self.fs.is_directory_at(node, &dir.trail[i + 1])? {
                self.invalidate_dir(&dir.trail[i].path);
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
