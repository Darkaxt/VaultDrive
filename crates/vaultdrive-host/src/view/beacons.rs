//! What the devices that have the vault open tell each other through their beacons
//! ([`vaultdrive_core::fs::Beacon`]): what they changed, and which files they have open for writing.
//!
//! What another device says it changed counts as changed, however it looks. What it has open for
//! writing is not opened for writing, replaced or deleted here, as if another program had it open.
//! Beacons arrive late or not at all, and other apps have none: everything that keeps two writers
//! apart without them stays in force.
use super::{Node, OpenNode, VaultView};
use crate::lock;
use pending::{Pending, LOOKS};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vaultdrive_core::constants::DATA_DIR_NAME;
use vaultdrive_core::fs::{
    is_node_name, new_beacon_id, Beacon, Change, FileHandle, FilesystemEvent,
};
use vaultdrive_core::storage::{Contents, Mark};

mod pending;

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
/// More open files than this are summed up by their content directories.
const MAX_OPEN: usize = 5000;
/// How often one that cannot be read is tried again soon.
const TRIES: u32 = 3;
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
    pending: Pending,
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
    changes: HashMap<String, Noted>,
    /// How many of them are nodes, at most.
    nodes: usize,
    /// What the beacon in the vault says; `None` if there is none.
    sent: Option<(u64, Vec<String>)>,
    tried: Option<Instant>,
    ended: bool,
}

#[derive(Debug, Clone, Copy)]
struct Noted {
    number: u64,
    when: Instant,
    mark: Option<Mark>,
}

/// What another device said last.
#[derive(Debug, Default)]
struct Other {
    /// `None` if the beacon has to be read whatever it looks like.
    seen: Option<(u64, Option<SystemTime>)>,
    /// It can be read. One that is damaged or gone locks nothing, until it is there again.
    is_there: bool,
    failed: u32,
    beat: u64,
    ended: bool,
    /// The number of the last change that is known.
    last: u64,
    open: HashSet<String>,
    /// `open` counts until then.
    until: Option<Instant>,
    /// By how much its clock is ahead of ours, at least, in milliseconds.
    ahead: i64,
}

/// What follows from the beacons of the others.
#[derive(Debug, Default)]
pub struct Look {
    /// The content directories to [`refresh`](VaultView::refresh).
    pub affected: HashSet<PathBuf>,
    /// One could not be read and may be half written: look again soon.
    pub is_unsettled: bool,
}

/// Where something changed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
            pending: Pending::default(),
            held: Mutex::default(),
        }
    }

    fn note(&self, place: String, contents: Contents) {
        let mut own = lock(&self.own);
        own.last += 1;
        let known = own.changes.get(&place);
        let change = Noted {
            number: own.last,
            when: Instant::now(),
            mark: match contents {
                Contents::Same => known.and_then(|k| k.mark),
                Contents::Unmarked => None,
                Contents::Marked(mark) => Some(mark),
            },
        };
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
            .map(|(place, noted)| Change {
                number: noted.number,
                place: place.clone(),
                mark: noted.mark,
            })
            .collect();
        changes.sort_unstable_by_key(|c| c.number);
        Some(Beacon {
            id: self.id.clone(),
            beat: own.beat,
            written: milliseconds(SystemTime::now()),
            ended: ending,
            since: own.since,
            last: own.last,
            changes,
            open,
            ..Beacon::default()
        })
    }

    /// Takes in what another device says and returns what it changed since it was last heard.
    fn hear(&self, beacon: Beacon, seen: (u64, Option<SystemTime>)) -> Vec<Change> {
        let mut others = lock(&self.others);
        let other = others.entry(beacon.id).or_default();
        other.seen = Some(seen);
        other.failed = 0;
        if beacon.beat < other.beat {
            return Vec::new(); // an older one came back
        }
        other.is_there = true;
        if beacon.beat == other.beat {
            return Vec::new(); // what it said still counts, for as long as it did
        }
        // How long ago it was written, by our clock. That of the other one may be ahead, but nothing is
        // heard before it is said.
        let now = i64::try_from(milliseconds(SystemTime::now())).unwrap_or(i64::MAX);
        let written = i64::try_from(beacon.written).unwrap_or(i64::MAX);
        let lag = now.saturating_sub(written);
        other.ahead = other.ahead.max(lag.saturating_neg());
        let age = u64::try_from(lag.saturating_add(other.ahead)).unwrap_or(0);
        let rest = STALE.saturating_sub(Duration::from_millis(age));
        other.until = Instant::now()
            .checked_add(rest)
            .filter(|_| !beacon.ended && !rest.is_zero());
        other.ended = beacon.ended;
        other.open = beacon.open.into_iter().collect();
        other.beat = beacon.beat;
        let known = other.last;
        other.last = known.max(beacon.last);
        let mut changes = beacon.changes;
        changes.retain(|c| c.number > known);
        if beacon.since > known.saturating_add(1) {
            // Some are not mentioned any more, so it may be anything. But where it can be seen when it
            // arrives, that is still looked for.
            changes.retain(|c| c.mark.is_some());
            let anything = Change {
                number: beacon.last,
                place: String::new(),
                mark: None,
            };
            changes.insert(0, anything);
        }
        changes
    }

    /// The device that has `place` open for writing; of several the first by id.
    fn user_of(&self, place: &str) -> Option<String> {
        let now = Instant::now();
        lock(&self.others)
            .iter()
            .filter(|(_, o)| {
                o.is_there
                    && o.until.is_some_and(|until| now < until)
                    && [place, content_of(place), ""]
                        .iter()
                        .any(|p| o.open.contains(*p))
            })
            .map(|(id, _)| id.clone())
            .min()
    }

    /// Notes that the beacon `id` is not there or cannot be read. Returns how often that was so.
    fn lost(&self, id: &str) -> u32 {
        let mut others = lock(&self.others);
        let other = others.entry(id.to_string()).or_default();
        other.is_there = false;
        other.seen = None;
        other.failed = other.failed.saturating_add(1);
        other.failed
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
        let mut changes: HashMap<String, Noted> = HashMap::new();
        let mut add = |place: String, change: Noted| {
            let change = Noted {
                mark: None,
                ..change
            };
            let known = changes.entry(place).or_insert(change);
            if known.number < change.number {
                *known = change;
            }
        };
        for (place, change) in self.changes.drain() {
            match place.rsplit_once('/') {
                Some((content, _)) if is_node(&place) => add(content.to_string(), change),
                _ => add(place, change),
            }
        }
        if changes.len() > MAX_PLACES {
            let newest = changes.values().max_by_key(|c| c.number).copied();
            changes = newest.map(|c| (String::new(), c)).into_iter().collect();
        }
        self.changes = changes;
        self.nodes = 0;
    }

    fn forget_old(&mut self, now: Instant) {
        let mut since = self.since;
        self.changes.retain(|_, noted| {
            let is_recent = now.saturating_duration_since(noted.when) < MENTIONED;
            if !is_recent {
                since = since.max(noted.number + 1);
            }
            is_recent
        });
        self.since = since;
    }
}

fn is_node(place: &str) -> bool {
    place.matches('/').count() == 2
}

/// The content directory of a node, as beacons call it.
fn content_of(node: &str) -> &str {
    node.rsplit_once('/').map_or("", |(content, _)| content)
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
        // One of them may be relative.
        let (whole_path, whole_data);
        let relative = match path.strip_prefix(&data) {
            Ok(relative) => relative,
            Err(_) => {
                whole_path = std::path::absolute(path).ok()?;
                whole_data = std::path::absolute(&data).ok()?;
                whole_path.strip_prefix(&whole_data).ok()?
            }
        };
        let parts: Option<Vec<&str>> = relative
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
            [_, _, node] if is_node_name(node) => Some(Place::Node(path)),
            _ => None,
        }
    }

    /// Takes over what was changed on the storage from here, for the other devices to be told.
    fn note_changes(&self) {
        let changes = self.fs.take_own_changes();
        if changes.everything {
            self.beacons.note(String::new(), Contents::Unmarked);
        }
        let now = Instant::now();
        for (node, contents) in changes.nodes {
            self.beacons.pending.changed_here(&node, now);
            if let Some(place) = self.place_of(&node) {
                self.beacons.note(place, contents);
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
        self.note_changes();
        let mut open = Vec::new();
        if !ending {
            for (node, since) in self.beacons.held() {
                if now.saturating_duration_since(since) >= BRIEF {
                    open.extend(used_file(&lock(&node)).and_then(|p| self.place_of(&p)));
                }
            }
            if open.len() > MAX_OPEN {
                open = open.iter().map(|p| content_of(p).to_string()).collect();
            }
            open.sort_unstable();
            open.dedup();
            if open.len() > MAX_OPEN {
                open = vec![String::new()];
            }
        }
        let Some(beacon) = self.beacons.next(now, open, ending) else {
            return Ok(());
        };
        self.fs.write_beacon(&beacon)?;
        lock(&self.beacons.own).sent = Some((beacon.last, beacon.open));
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
            beat: beacon.beat.saturating_add(1),
            written: milliseconds(SystemTime::now()),
            ended: true,
            open: Vec::new(),
            ..beacon
        })
    }

    /// Reads the beacons of the other devices that look new or were `reported` to be, or `all` that may
    /// say something: two of them can look the same from outside.
    pub fn look_at_beacons(&self, reported: &HashSet<String>, all: bool) -> io::Result<Look> {
        let files = self.fs.beacons()?;
        let was_just_opened = !self.beacons.looked.swap(true, Ordering::Relaxed);
        let mut look = Look::default();
        let mut looks = if was_just_opened { 0 } else { LOOKS };
        for file in &files {
            if file.id == self.beacons.id {
                continue;
            }
            let seen = (file.len, file.modified);
            if is_older_than(file.modified, FORGOTTEN) && !self.fs.is_read_only() {
                let _ = self.fs.remove_beacon(&file.id); // or somebody else does it
            }
            let is_old = is_older_than(file.modified, OLD);
            if was_just_opened && is_old {
                let mut others = lock(&self.beacons.others);
                others.entry(file.id.clone()).or_default().seen = Some(seen);
                continue;
            }
            let is_known = lock(&self.beacons.others)
                .get(&file.id)
                .is_some_and(|o| o.seen == Some(seen) && (o.ended || is_old || !all));
            if is_known && !reported.contains(&file.id) {
                continue;
            }
            match self.fs.read_beacon(&file.id) {
                Ok(beacon) => {
                    for change in self.beacons.hear(beacon, seen) {
                        self.changed_by_other(&change, &mut looks, &mut look.affected);
                    }
                }
                // It may be being written right now.
                Err(_) => look.is_unsettled |= self.beacons.lost(&file.id) <= TRIES,
            }
        }
        let there: HashSet<_> = files.iter().map(|f| f.id.as_str()).collect();
        for (id, other) in lock(&self.beacons.others).iter_mut() {
            if !there.contains(id.as_str()) {
                other.is_there = false;
                other.seen = None;
            }
        }
        Ok(look)
    }

    /// Whether something arrived that was announced before. Returns the content directories to
    /// [`refresh`](Self::refresh).
    pub fn look_at_pending(&self, now: Instant) -> HashSet<PathBuf> {
        let has_arrived = |node: &Path, mark: &Mark| self.fs.has_mark(node, mark).unwrap_or(false);
        let mut affected = HashSet::new();
        for place in self.beacons.pending.take_due(now, has_arrived) {
            self.tell(&place, &mut affected);
        }
        affected
    }

    /// Whether something that another device announced is still to be looked for.
    pub(super) fn is_expected(&self, node: &Path) -> bool {
        self.beacons.pending.is_expected(node)
    }

    fn changed_by_other(
        &self,
        change: &Change,
        looks: &mut usize,
        affected: &mut HashSet<PathBuf>,
    ) {
        let Some(place) = self.find_place(&change.place) else {
            return;
        };
        let has_arrived = match (&place, &change.mark) {
            (Place::Node(node), Some(mark)) if *looks > 0 => {
                *looks -= 1;
                self.fs.has_mark(node, mark).unwrap_or(false)
            }
            _ => false,
        };
        let (now, pending) = (Instant::now(), &self.beacons.pending);
        if has_arrived {
            pending.arrived(place.clone(), now);
        } else {
            pending.expect(place.clone(), change.mark, now);
        }
        self.tell(&place, affected);
    }

    /// What is at `place` counts as changed, whatever it looks like.
    fn tell(&self, place: &Place, affected: &mut HashSet<PathBuf>) {
        let contents = match place {
            Place::Node(node) => {
                self.affected_by(node, false, true, affected);
                return;
            }
            Place::Content(content) => vec![content.clone()],
            Place::Anywhere => self.forget_all().into_iter().collect(),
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
        open.is_held.store(true, Ordering::Relaxed);
        let held = (Arc::downgrade(&open.node), Instant::now());
        lock(&self.beacons.held).push(held);
    }

    /// Asks before each save of the contents whether another device opened the file for writing as well,
    /// before both knew. Not in the middle of one: stopped halfway it would leave neither the old nor
    /// the new contents. A save ends when all of it is written out.
    pub(super) fn admit(&self, open: &OpenNode, file: &FileHandle) -> io::Result<()> {
        if file.is_saving() {
            return Ok(());
        }
        used_file(&open.node()).map_or(Ok(()), |node| {
            self.refuse_other(&node, open.is_held.load(Ordering::Relaxed))
        })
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

    pub(super) fn refuse_if_in_use(&self, node: &Path) -> io::Result<()> {
        self.refuse_other(node, false)
    }

    /// If both opened it before they heard of each other, one of them, always the same, may go on:
    /// else neither could save. `is_held` if it is known to be open for writing here.
    fn refuse_other(&self, node: &Path, is_held: bool) -> io::Result<()> {
        let user = self
            .place_of(node)
            .and_then(|place| self.beacons.user_of(&place));
        let Some(user) = user else { return Ok(()) };
        if self.beacons.id < user {
            let is_it = |n: &Mutex<Node>| used_file(&lock(n)).is_some_and(|p| p == node);
            if is_held || self.beacons.held().iter().any(|(held, _)| is_it(held)) {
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
