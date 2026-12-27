//! What the devices that have the vault open tell each other through their beacons
//! ([`vaultdrive_core::fs::Beacon`]): what they changed, and which files they have open for writing.
//!
//! What another device says it changed counts as changed, however it looks. What it has open for
//! writing is not opened for writing, replaced or deleted here, as if another program had it open.
//! Beacons arrive late or not at all, and other apps have none: everything that keeps two writers
//! apart without them stays in force.
use super::{Node, OpenNode, VaultView};
use crate::lock;
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vaultdrive_core::constants::DATA_DIR_NAME;
use vaultdrive_core::fs::{new_beacon_id, Beacon, FileHandle, FilesystemEvent};

/// How long a device is believed to have files open after its last word (as in cryptofs).
const STALE: Duration = Duration::from_secs(600);
/// How often it says so again (as in cryptofs).
const REFRESH: Duration = Duration::from_secs(300);
/// What is open for a shorter time is not mentioned (as in cryptofs).
const BRIEF: Duration = Duration::from_secs(5);
/// The least time between two beacons, as each is uploaded.
const GAP: Duration = Duration::from_secs(5);
/// How long a change stays in the beacon. Who was away for longer takes everything for changed.
const MENTIONED: Duration = Duration::from_secs(900);
/// More nodes than this are summed up by their content directories, and more of those as anything.
const MAX_NODES: usize = 200;
const MAX_PLACES: usize = 2000;
/// For how long a node another device changed is not taken for what was put there from here: the
/// change itself may arrive after the beacon.
const EXPECTED: Duration = Duration::from_secs(3600);
/// A beacon nobody wrote to for this long is not read when the vault was just opened.
const OLD: Duration = Duration::from_secs(24 * 3600);
/// And one like this is removed. Its device writes a new one when it has something to say.
const FORGOTTEN: Duration = Duration::from_secs(30 * 24 * 3600);

#[derive(Debug)]
pub(super) struct Beacons {
    id: String,
    own: Mutex<Own>,
    /// Held while the own beacon is written.
    sending: Mutex<()>,
    others: Mutex<HashMap<String, Other>>,
    looked: AtomicBool,
    /// Nodes other devices changed, and when that was heard.
    expected: Mutex<HashMap<PathBuf, Instant>>,
    /// What is open for writing here, and since when.
    held: Mutex<Vec<(Weak<Mutex<Node>>, Instant)>>,
}

/// What the own beacon says, or will.
#[derive(Debug, Default)]
struct Own {
    beat: u64,
    /// The number of the last change.
    last: u64,
    since: u64,
    /// By place. A later change of the same place replaces an earlier one.
    changes: HashMap<String, (u64, Instant)>,
    /// How many of them are nodes, at most.
    nodes: usize,
    /// What the beacon in the vault says; `None` if there is none.
    sent: Option<(u64, Vec<String>)>,
    tried: Option<Instant>,
    ended: bool,
}

/// What another device said last.
#[derive(Debug, Default)]
struct Other {
    seen: Option<(u64, Option<SystemTime>)>,
    beat: u64,
    /// The number of the last change that is known.
    last: u64,
    open: HashSet<String>,
    /// `open` counts until then.
    until: Option<Instant>,
}

/// Where something changed.
#[derive(Debug, PartialEq, Eq)]
enum Place {
    Node(PathBuf),
    Content(PathBuf),
    Anywhere,
}

impl Beacons {
    pub(super) fn new() -> Self {
        Self {
            id: new_beacon_id(),
            own: Mutex::default(),
            sending: Mutex::default(),
            others: Mutex::default(),
            looked: AtomicBool::new(false),
            expected: Mutex::default(),
            held: Mutex::default(),
        }
    }

    fn note(&self, place: String) {
        let mut own = lock(&self.own);
        own.last += 1;
        let change = (own.last, Instant::now());
        let is_node = is_node(&place);
        if own.changes.insert(place, change).is_none() && is_node {
            own.nodes += 1;
        }
        if own.nodes > MAX_NODES {
            own.sum_up();
        }
    }

    /// The next beacon, if there is something to say.
    fn next(&self, now: Instant, open: Vec<String>, ending: bool) -> Option<Beacon> {
        let mut own = lock(&self.own);
        if own.ended {
            return None;
        }
        own.ended = ending;
        let is_news = match &own.sent {
            Some((last, said)) => *last != own.last || *said != open,
            None => own.last > 0 || !open.is_empty(),
        };
        let quiet = own
            .tried
            .map_or(Duration::MAX, |t| now.saturating_duration_since(t));
        let is_due = if ending {
            is_news || own.sent.is_some()
        } else {
            is_news && quiet >= GAP || !open.is_empty() && quiet >= REFRESH
        };
        if !is_due {
            return None;
        }
        own.tried = Some(now);
        own.beat += 1;
        own.forget_old(now);
        let mut changes: Vec<_> = own
            .changes
            .iter()
            .map(|(place, (number, _))| (*number, place.clone()))
            .collect();
        changes.sort_unstable();
        Some(Beacon {
            id: self.id.clone(),
            beat: own.beat,
            written: milliseconds(SystemTime::now()),
            ended: ending,
            since: own.since,
            changes,
            open,
            ..Beacon::default()
        })
    }

    /// Takes in what another device says and returns what it changed since it was last heard.
    fn hear(&self, beacon: Beacon, seen: (u64, Option<SystemTime>)) -> Vec<String> {
        let mut others = lock(&self.others);
        let other = others.entry(beacon.id).or_default();
        other.seen = Some(seen);
        if beacon.beat <= other.beat {
            return Vec::new(); // an older one came back
        }
        // Only the first time is its clock asked: that may be wrong, and ours tells how long it has
        // been silent since.
        let age = if other.beat == 0 {
            milliseconds(SystemTime::now()).saturating_sub(beacon.written)
        } else {
            0
        };
        let rest = STALE.saturating_sub(Duration::from_millis(age));
        other.until = Instant::now()
            .checked_add(rest)
            .filter(|_| !beacon.ended && !rest.is_zero());
        other.open = beacon.open.into_iter().collect();
        other.beat = beacon.beat;
        let known = std::mem::replace(&mut other.last, 0);
        let newest = beacon.changes.iter().map(|(number, _)| *number).max();
        other.last = known
            .max(newest.unwrap_or(0))
            .max(beacon.since.saturating_sub(1));
        if beacon.since > known + 1 {
            return vec![String::new()]; // some are not mentioned any more
        }
        let is_new = |(number, place)| (number > known).then_some(place);
        beacon.changes.into_iter().filter_map(is_new).collect()
    }

    /// The device that has `place` open for writing; of several the first by id.
    fn user_of(&self, place: &str) -> Option<String> {
        let now = Instant::now();
        lock(&self.others)
            .iter()
            .filter(|(_, o)| o.until.is_some_and(|until| now < until) && o.open.contains(place))
            .map(|(id, _)| id.clone())
            .min()
    }

    fn expect(&self, node: &Path) {
        let mut expected = lock(&self.expected);
        if expected.len() == expected.capacity() {
            expected.retain(|_, heard| heard.elapsed() < EXPECTED);
        }
        expected.insert(node.to_path_buf(), Instant::now());
    }

    pub(super) fn is_expected(&self, node: &Path) -> bool {
        lock(&self.expected)
            .get(node)
            .is_some_and(|heard| heard.elapsed() < EXPECTED)
    }

    fn held(&self) -> Vec<(Arc<Mutex<Node>>, Instant)> {
        let mut held = lock(&self.held);
        held.retain(|(node, _)| node.strong_count() > 0);
        held.iter()
            .filter_map(|(node, since)| Some((node.upgrade()?, *since)))
            .collect()
    }
}

impl Own {
    fn sum_up(&mut self) {
        let mut changes: HashMap<String, (u64, Instant)> = HashMap::new();
        let mut add = |place: String, change: (u64, Instant)| {
            let known = changes.entry(place).or_insert(change);
            *known = (*known).max(change);
        };
        for (place, change) in self.changes.drain() {
            match place.rsplit_once('/') {
                Some((content, _)) if is_node(&place) => add(content.to_string(), change),
                _ => add(place, change),
            }
        }
        if changes.len() > MAX_PLACES {
            let newest = changes.values().max().copied();
            changes = newest.map(|c| (String::new(), c)).into_iter().collect();
        }
        self.changes = changes;
        self.nodes = 0;
    }

    fn forget_old(&mut self, now: Instant) {
        let mut since = self.since;
        self.changes.retain(|_, (number, when)| {
            let is_recent = now.saturating_duration_since(*when) < MENTIONED;
            if !is_recent {
                since = since.max(*number + 1);
            }
            is_recent
        });
        self.since = since;
    }
}

fn is_node(place: &str) -> bool {
    place.matches('/').count() == 2
}

fn milliseconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn is_older_than(modified: Option<SystemTime>, age: Duration) -> bool {
    modified
        .and_then(|m| m.elapsed().ok())
        .is_some_and(|elapsed| elapsed > age)
}

impl VaultView {
    /// `path` of the ciphertext, or the node it is a part of, as beacons call it.
    fn place_of(&self, path: &Path) -> Option<String> {
        let data = self.fs.vault_path().join(DATA_DIR_NAME);
        let parts: Option<Vec<&str>> = path
            .strip_prefix(data)
            .ok()?
            .components()
            .take(3)
            .map(|part| part.as_os_str().to_str())
            .collect();
        parts.filter(|p| p.len() == 3).map(|p| p.join("/"))
    }

    /// The other way round. `None` if it is no place in the vault.
    fn find_place(&self, place: &str) -> Option<Place> {
        if place.is_empty() {
            return Some(Place::Anywhere);
        }
        let mut path = self.fs.vault_path().join(DATA_DIR_NAME);
        let parts: Vec<_> = place.split('/').collect();
        for part in &parts {
            let mut components = Path::new(part).components();
            let is_name =
                matches!(components.next(), Some(Component::Normal(name)) if name == *part);
            if !is_name || components.next().is_some() || part.contains([':', '\\']) {
                return None;
            }
            path.push(part);
        }
        match parts[..] {
            [_, _] => Some(Place::Content(path)),
            [_, _, node] if super::elsewhere::is_node_name(node) => Some(Place::Node(path)),
            _ => None,
        }
    }

    /// The other devices are to know that something was done here to what is stored at `path`.
    pub(super) fn announce(&self, path: &Path) {
        if self.fs.is_read_only() {
            return;
        }
        if let Some(place) = self.place_of(path) {
            self.beacons.note(place);
        }
    }

    /// The same if anything of `file` was written since it was last asked.
    pub(super) fn announce_written(&self, file: &FileHandle) {
        if file.take_written() {
            if let Some(path) = file.current_path() {
                self.announce(&path);
            }
        }
    }

    /// Writes the own beacon if there is something to say. To be called every second or so.
    pub fn send_beacon(&self, now: Instant) -> io::Result<()> {
        self.send(now, false)
    }

    /// Nothing is open here any more, and nothing will be changed.
    pub fn end_beacon(&self) -> io::Result<()> {
        self.send(Instant::now(), true)
    }

    fn send(&self, now: Instant, ending: bool) -> io::Result<()> {
        if self.fs.is_read_only() {
            return Ok(());
        }
        let _sending = lock(&self.beacons.sending);
        let mut open = Vec::new();
        if !ending {
            // What was written to a file that stays open for long.
            let files: Vec<_> = lock(&self.open).files.values().cloned().collect();
            for file in files {
                if file.has_written() {
                    self.announce_written(&file);
                }
            }
            for (node, since) in self.beacons.held() {
                if now.saturating_duration_since(since) >= BRIEF {
                    open.extend(used_file(&lock(&node)).and_then(|p| self.place_of(&p)));
                }
            }
            open.sort_unstable();
            open.dedup();
        }
        let Some(beacon) = self.beacons.next(now, open, ending) else {
            return Ok(());
        };
        self.fs.write_beacon(&beacon)?;
        let newest = beacon.changes.last().map_or(0, |(number, _)| *number);
        let said = newest.max(beacon.since.saturating_sub(1));
        lock(&self.beacons.own).sent = Some((said, beacon.open));
        Ok(())
    }

    pub fn beacon_id(&self) -> &str {
        &self.beacons.id
    }

    /// Says for a beacon that was left behind here, by a program that ended without locking, that
    /// nothing is open there any more.
    pub fn end_beacon_of(&self, id: &str) -> io::Result<()> {
        let beacon = self.fs.read_beacon(id)?;
        if beacon.ended {
            return Ok(());
        }
        self.fs.write_beacon(&Beacon {
            beat: beacon.beat + 1,
            written: milliseconds(SystemTime::now()),
            ended: true,
            open: Vec::new(),
            ..beacon
        })
    }

    /// Reads the beacons of the other devices. Returns the content directories to
    /// [`refresh`](Self::refresh).
    pub fn look_at_beacons(&self) -> io::Result<HashSet<PathBuf>> {
        let files = self.fs.beacons()?;
        let was_just_opened = !self.beacons.looked.swap(true, Ordering::Relaxed);
        let mut affected = HashSet::new();
        for file in &files {
            if file.id == self.beacons.id {
                continue;
            }
            let seen = (file.len, file.modified);
            if is_older_than(file.modified, FORGOTTEN) && !self.fs.is_read_only() {
                let _ = self.fs.remove_beacon(&file.id); // or somebody else does it
            }
            if was_just_opened && is_older_than(file.modified, OLD) {
                let mut others = lock(&self.beacons.others);
                others.entry(file.id.clone()).or_default().seen = Some(seen);
                continue;
            }
            let known = lock(&self.beacons.others)
                .get(&file.id)
                .and_then(|o| o.seen);
            if known == Some(seen) {
                continue;
            }
            // One that cannot be read is tried again the next time.
            if let Ok(beacon) = self.fs.read_beacon(&file.id) {
                for place in self.beacons.hear(beacon, seen) {
                    self.changed_by_other(&place, &mut affected);
                }
            }
        }
        let there: HashSet<_> = files.iter().map(|f| f.id.as_str()).collect();
        for (id, other) in lock(&self.beacons.others).iter_mut() {
            if !there.contains(id.as_str()) {
                other.open.clear();
                other.seen = None;
            }
        }
        Ok(affected)
    }

    fn changed_by_other(&self, place: &str, affected: &mut HashSet<PathBuf>) {
        let contents = match self.find_place(place) {
            Some(Place::Node(node)) => {
                self.beacons.expect(&node);
                self.affected_by(&node, false, true, affected);
                return;
            }
            Some(Place::Content(content)) => vec![content],
            Some(Place::Anywhere) => self.forget_all().into_iter().collect(),
            None => return,
        };
        for content in contents {
            let Some(slot) = lock(&self.listings).get(&content).cloned() else {
                continue;
            };
            let nodes: Vec<PathBuf> = match lock(&slot).as_ref() {
                Some(cached) => cached
                    .listing
                    .items
                    .iter()
                    .map(|i| i.entry.ciphertext_path.clone())
                    .collect(),
                None => Vec::new(),
            };
            for node in nodes {
                self.beacons.expect(&node);
                self.affected_by(&node, false, true, affected);
            }
            affected.insert(content);
        }
    }

    /// `open` is going to be written to, until it is [released](Self::release). Refused if another
    /// device has that file open for writing.
    pub fn hold(&self, open: &OpenNode) -> io::Result<()> {
        let Some(file) = used_file(&open.node()) else {
            return Ok(());
        };
        self.refuse_if_in_use(&file)?;
        self.hold_new(open);
        Ok(())
    }

    /// The same for a file that was just created.
    pub fn hold_new(&self, open: &OpenNode) {
        let held = (Arc::downgrade(&open.node), Instant::now());
        lock(&self.beacons.held).push(held);
    }

    /// Refuses to empty a file another device has open for writing.
    pub fn assert_free(&self, open: &OpenNode) -> io::Result<()> {
        used_file(&open.node()).map_or(Ok(()), |file| self.refuse_if_in_use(&file))
    }

    pub fn release(&self, open: &OpenNode) {
        let node = Arc::as_ptr(&open.node);
        lock(&self.beacons.held).retain(|(held, _)| held.as_ptr() != node);
    }

    /// Whether another device said that it has this node open for writing, and is still there.
    pub fn is_in_use_elsewhere(&self, node: &Path) -> bool {
        let place = self.place_of(node);
        place.is_some_and(|place| self.beacons.user_of(&place).is_some())
    }

    /// If both opened it before they heard of each other, one of them, always the same, may go on:
    /// else neither could save.
    pub(super) fn refuse_if_in_use(&self, node: &Path) -> io::Result<()> {
        let user = self
            .place_of(node)
            .and_then(|place| self.beacons.user_of(&place));
        let Some(user) = user else { return Ok(()) };
        if self.beacons.id < user {
            let held = self.beacons.held();
            let is_held = |n: &Mutex<Node>| used_file(&lock(n)).is_some_and(|p| p == node);
            if held.iter().any(|(held, _)| is_held(held)) {
                return Ok(());
            }
        }
        self.fs.report_event(FilesystemEvent::InUseElsewhere {
            ciphertext_path: node.to_path_buf(),
        });
        Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "the file is open for writing on another device",
        ))
    }
}

/// The node of the file that is read and written through `node`.
fn used_file(node: &Node) -> Option<PathBuf> {
    let item = node.item.as_ref().filter(|i| !i.is_directory())?;
    Some(item.file().ok()?.ciphertext_path.clone())
}

#[cfg(test)]
mod tests;
