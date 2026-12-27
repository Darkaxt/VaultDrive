//! The vault as the drive shows it: directories by the names of [`names`](crate::names), a short
//! memory of listings, and the files that are open.
//!
//! Entries are reached from listing to listing and opened by their node, never by an encrypted
//! path, so every name another client stored works, whatever its case or composition.
use crate::lock;
use crate::names::{fold_wide, NameIndex};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use vaultdrive_core::fs::{CryptoFs, DirEntry, FileHandle, LinkEnd};
use vaultdrive_core::{CiphertextDirectory, CiphertextFileType, CleartextPath, FileAttributes};

mod beacons;
mod bound;
mod elsewhere;
mod listings;
mod write;

use beacons::Beacons;
pub use beacons::Look;
use elsewhere::OwnChanges;
pub use elsewhere::{StoredChange, StoredKind};
use listings::Slot;
pub use listings::{ChangeKind, DriveChange};

/// How long a listing is good for. What another device changed shows up after this at the latest.
pub const LISTING_TTL: Duration = Duration::from_secs(10);
const SEPARATOR: u16 = b'\\' as u16;

/// A directory that can be listed.
#[derive(Debug, Clone)]
pub struct Directory {
    /// The content directories from the root to this one.
    trail: Vec<CiphertextDirectory>,
    /// The nodes of all of them but the root, which has none.
    nodes: Vec<PathBuf>,
    /// Only names the directory in events: it is composed, so another one may have this path.
    path: CleartextPath,
    /// Where it is on the drive, in its real spelling; empty for the root.
    drive_path: Vec<u16>,
}

impl Directory {
    fn content(&self) -> &CiphertextDirectory {
        self.trail.last().expect("begins with the root")
    }
}

/// Where a link in the vault leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkTarget {
    File,
    /// Not followed: a link to a directory above it would make the drive endless.
    Directory,
    /// Nothing is there, or it cannot be read.
    Broken,
}

/// One entry of a listing.
#[derive(Debug, Clone)]
pub struct Item {
    /// The name on the drive.
    pub name: Vec<u16>,
    /// The vault has another name for it.
    pub aliased: bool,
    /// Those of the target if this is a link to a file.
    pub attributes: FileAttributes,
    pub link: Option<LinkTarget>,
    entry: DirEntry,
    /// What a link to a file leads to, and the content directory that is in.
    target: Option<(DirEntry, CiphertextDirectory)>,
}

impl Item {
    pub fn is_directory(&self) -> bool {
        self.attributes.is_dir()
    }

    /// The same as long as the entry keeps its name and place.
    pub fn ciphertext_path(&self) -> &std::path::Path {
        &self.entry.ciphertext_path
    }

    /// The file to read from, or why there is none.
    pub fn file(&self) -> io::Result<&DirEntry> {
        let (kind, why) = match self.link {
            None => return Ok(&self.entry),
            Some(LinkTarget::Directory) => (
                io::ErrorKind::Unsupported,
                "links to directories are not followed",
            ),
            Some(_) => (io::ErrorKind::NotFound, "the link leads nowhere"),
        };
        self.target
            .as_ref()
            .map(|(entry, _)| entry)
            .ok_or_else(|| io::Error::new(kind, why))
    }
}

/// A directory as it was at one moment, sorted by name.
#[derive(Debug, Clone)]
pub struct Listing {
    pub items: Vec<Arc<Item>>,
    index: NameIndex,
    /// Something is not shown, because a part of it has not arrived yet.
    incomplete: bool,
}

impl Listing {
    /// The position of a name in any case.
    pub fn position(&self, name: &[u16]) -> Option<usize> {
        self.index.find(&fold_wide(name)?)
    }
}

/// Something on the drive.
#[derive(Debug, Clone)]
pub struct Node {
    /// `None` for the root.
    pub item: Option<Arc<Item>>,
    /// The path on the drive in its real spelling.
    pub path: Vec<u16>,
    parent: Arc<Directory>,
    /// A folder that is not there any more, because it or one above it went away.
    is_gone: bool,
}

impl Node {
    fn assert_there(&self) -> io::Result<()> {
        if self.is_gone {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(())
    }

    pub fn is_directory(&self) -> bool {
        self.item.as_ref().is_none_or(|i| i.is_directory())
    }
}

#[derive(Debug)]
pub enum Found {
    Node(Node),
    NoSuchName,
    /// Something before the last name is missing or no directory.
    NoSuchPath,
}

/// A node somebody opened. The file behind it is opened when somebody wants its contents
/// ([`VaultView::open_contents`]), so looking at a file never downloads it.
#[derive(Debug)]
pub struct OpenNode {
    /// Shared with the view, which follows renames through other handles.
    node: Arc<Mutex<Node>>,
    file: Mutex<Option<u64>>,
    /// The file a link leads to was found to be one that may be changed.
    target_checked: AtomicBool,
    /// It was opened to be written to.
    is_held: AtomicBool,
    /// Its contents may be changed: no other device had it open for writing when that began.
    is_admitted: AtomicBool,
}

impl OpenNode {
    pub fn node(&self) -> Node {
        lock(&self.node).clone()
    }

    pub(crate) fn set_node(&self, node: Node) {
        *lock(&self.node) = node;
    }
}

impl From<Node> for OpenNode {
    fn from(node: Node) -> Self {
        Self {
            node: Arc::new(Mutex::new(node)),
            file: Mutex::new(None),
            target_checked: AtomicBool::new(false),
            is_held: AtomicBool::new(false),
            is_admitted: AtomicBool::new(false),
        }
    }
}

/// The files that are open. They are kept here and not in [`OpenNode`], which the system may hold on
/// to for longer than the vault stays unlocked.
#[derive(Debug, Default)]
struct OpenFiles {
    last_id: u64,
    files: HashMap<u64, Arc<FileHandle>>,
    closed: bool,
}

#[derive(Debug)]
pub struct VaultView {
    fs: CryptoFs,
    root: Arc<Directory>,
    listing_ttl: Duration,
    /// By content directory. Whoever needs a listing first makes it while the others wait for it.
    listings: Mutex<HashMap<PathBuf, Slot>>,
    open: Mutex<OpenFiles>,
    /// Everything that is open on the drive, whether or not its file is.
    nodes: Mutex<Vec<Weak<Mutex<Node>>>>,
    /// What changed on the drive without a program having done it there, for the system to be told.
    changes: Mutex<Vec<DriveChange>>,
    own_changes: Mutex<OwnChanges>,
    beacons: Beacons,
    /// Content directories whose listing was being made while a folder moved or a link changed.
    doubted: Mutex<HashSet<PathBuf>>,
    /// There is a link in some listing.
    has_links: AtomicBool,
}

impl VaultView {
    pub fn new(fs: CryptoFs, listing_ttl: Duration) -> Self {
        let root = Arc::new(Directory {
            trail: vec![fs.root_directory()],
            nodes: Vec::new(),
            path: CleartextPath::root(),
            drive_path: Vec::new(),
        });
        Self {
            fs,
            root,
            listing_ttl,
            listings: Mutex::default(),
            open: Mutex::default(),
            nodes: Mutex::default(),
            changes: Mutex::default(),
            own_changes: Mutex::default(),
            beacons: Beacons::new(),
            doubted: Mutex::default(),
            has_links: AtomicBool::new(false),
        }
    }

    pub fn vault_path(&self) -> &std::path::Path {
        self.fs.vault_path()
    }

    /// Finds a path like `\Documents\letter.pdf`.
    pub fn find(&self, path: &[u16]) -> io::Result<Found> {
        let names: Vec<&[u16]> = path
            .split(|unit| *unit == SEPARATOR)
            .filter(|name| !name.is_empty())
            .collect();
        let mut parent = self.root.clone();
        let mut real_path = Vec::with_capacity(path.len());
        let Some((last, above)) = names.split_last() else {
            return Ok(Found::Node(Node {
                item: None,
                path: vec![SEPARATOR],
                parent,
                is_gone: false,
            }));
        };
        for name in above {
            let Some(item) = self.find_in(&parent, name)? else {
                return Ok(Found::NoSuchPath);
            };
            if !item.is_directory() {
                return Ok(Found::NoSuchPath);
            }
            real_path.push(SEPARATOR);
            real_path.extend_from_slice(&item.name);
            parent = Arc::new(self.enter(&parent, &item)?);
        }
        let Some(item) = self.find_in(&parent, last)? else {
            return Ok(Found::NoSuchName);
        };
        real_path.push(SEPARATOR);
        real_path.extend_from_slice(&item.name);
        Ok(Found::Node(Node {
            item: Some(item),
            path: real_path,
            parent,
            is_gone: false,
        }))
    }

    fn find_in(&self, dir: &Directory, name: &[u16]) -> io::Result<Option<Arc<Item>>> {
        let listing = self.listing(dir)?;
        Ok(listing
            .position(name)
            .map(|i| self.with_live_attrs(&listing.items[i])))
    }

    fn enter(&self, parent: &Directory, item: &Item) -> io::Result<Directory> {
        let mut trail = parent.trail.clone();
        trail.push(self.fs.directory_of(&item.entry)?);
        let mut nodes = parent.nodes.clone();
        nodes.push(item.entry.ciphertext_path.clone());
        let mut drive_path = parent.drive_path.clone();
        drive_path.push(SEPARATOR);
        drive_path.extend_from_slice(&item.name);
        Ok(Directory {
            trail,
            nodes,
            drive_path,
            path: parent
                .path
                .join(&item.entry.cleartext_name)
                .unwrap_or_else(|_| parent.path.clone()),
        })
    }

    /// The entries of a directory, overlaid with live size and mtime of open files (D12, Point 12).
    pub fn list(&self, node: &Node) -> io::Result<Arc<Listing>> {
        node.assert_there()?;
        let listing = match &node.item {
            None => self.listing(&self.root)?,
            Some(item) => self.listing(&self.enter(&node.parent, item)?)?,
        };
        if self.open_files() == 0 {
            return Ok(listing);
        }
        let mut changed = false;
        let items: Vec<Arc<Item>> = listing
            .items
            .iter()
            .map(|item| {
                let live = self.with_live_attrs(item);
                if !Arc::ptr_eq(&live, item) {
                    changed = true;
                }
                live
            })
            .collect();
        if !changed {
            return Ok(listing);
        }
        Ok(Arc::new(Listing {
            items,
            index: listing.index.clone(),
            incomplete: listing.incomplete,
        }))
    }

    /// Overlays live size and mtime from the core's open-file table without touching storage.
    fn with_live_attrs(&self, item: &Arc<Item>) -> Arc<Item> {
        let target = match item.link {
            None => &item.entry,
            Some(LinkTarget::File) => match &item.target {
                Some((entry, _)) => entry,
                None => return item.clone(),
            },
            Some(_) => return item.clone(),
        };
        let Some((size, modified)) = self.fs.open_file_attrs(target) else {
            return item.clone();
        };
        if size == item.attributes.size && modified == item.attributes.modified {
            return item.clone();
        }
        let mut attrs = item.attributes.clone();
        attrs.size = size;
        attrs.modified = modified;
        Arc::new(Item {
            attributes: attrs,
            ..(**item).clone()
        })
    }

    /// What an entry looks like: a link like the file it leads to, or else like an empty file.
    fn resolve(
        &self,
        dir: &Directory,
        entry: &DirEntry,
    ) -> (
        FileAttributes,
        Option<LinkTarget>,
        Option<(DirEntry, CiphertextDirectory)>,
    ) {
        if entry.attributes.file_type != CiphertextFileType::Symlink {
            return (entry.attributes.clone(), None, None);
        }
        let empty = FileAttributes {
            size: 0,
            ..entry.attributes.clone()
        };
        match self.fs.follow_link(&dir.trail, entry) {
            Ok(LinkEnd::File(target, dir)) => (
                target.attributes.clone(),
                Some(LinkTarget::File),
                Some((*target, dir)),
            ),
            Ok(LinkEnd::Directory) => (empty, Some(LinkTarget::Directory), None),
            Err(_) => (empty, Some(LinkTarget::Broken), None),
        }
    }

    /// Reads from a file; 0 bytes at its end.
    pub fn read(&self, open: &OpenNode, buf: &mut [u8], position: u64) -> io::Result<usize> {
        self.file(open)?.read_at(buf, position)
    }

    /// The file behind a node, which is opened now if it is not yet.
    fn file(&self, open: &OpenNode) -> io::Result<Arc<FileHandle>> {
        let mut id = lock(&open.file);
        if let Some(file) = id.and_then(|id| lock(&self.open).files.get(&id).cloned()) {
            return Ok(file);
        }
        let node = open.node();
        let file = Arc::new(self.open_file(&node)?);
        let mut table = lock(&self.open);
        if table.closed {
            return Err(io::Error::other("the vault is locked"));
        }
        table.last_id += 1;
        *id = Some(table.last_id);
        let new_id = table.last_id;
        table.files.insert(new_id, file.clone());
        Ok(file)
    }

    /// Opens the file behind a node for somebody who is going to read or write it. From here on he has
    /// the very contents it has now: another file, or other contents in the same one, are told apart.
    pub fn open_contents(&self, open: &OpenNode) -> io::Result<()> {
        if open.node().is_directory() {
            return Ok(());
        }
        self.file(open).map(|_| ())
    }

    fn open_file(&self, node: &Node) -> io::Result<FileHandle> {
        match &node.item {
            Some(item) => self.fs.open_entry(item.file()?),
            None => Err(io::ErrorKind::IsADirectory.into()),
        }
    }

    pub fn close(&self, open: &OpenNode) {
        self.release(open);
        let file = lock(&open.file)
            .take()
            .and_then(|id| lock(&self.open).files.remove(&id));
        // A new file that cannot even be saved now loses its name.
        let unsaved = file.as_ref().is_some_and(|f| f.is_unpublished());
        drop(file); // closes the ciphertext, with no lock held
        if unsaved {
            self.invalidate_dir(&open.node().parent.content().path);
        }
    }

    /// Closes every file and refuses to open more; an error means that changes were lost. Returns
    /// when no read holds a ciphertext file any more, however long that takes.
    pub fn revoke(&self) -> io::Result<()> {
        let files = {
            let mut table = lock(&self.open);
            table.closed = true;
            std::mem::take(&mut table.files)
        };
        let saved = self.fs.revoke_all();
        drop(files);
        self.fs.end_reads_ahead();
        saved
    }

    pub fn open_files(&self) -> usize {
        lock(&self.open).files.len()
    }
}
