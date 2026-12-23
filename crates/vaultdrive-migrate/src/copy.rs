//! Carries out an approved plan. Every file is written under a temporary name and renamed when it is
//! complete, and the journal knows how far it got, so a run that was cut off goes on where it
//! stopped. Nothing on the target that did not come from here is ever replaced, and no link on
//! either side is followed.
use crate::error::{Context, Error, Result};
use crate::hash::{hash_reader, HashingWriter};
use crate::journal::{Event, Journal, Record};
use crate::pace::{Paced, Pacer};
use crate::plan::{Plan, Unit};
use crate::projects::Bucket;
use crate::state::{check_apart, State};
use crate::totals::show;
use crate::tree::Tree;
use crate::walk::{is_inside, join, name_of, parent_of, walk, Entry, Kind};
use crate::win::{
    rename_noreplace, set_modified, set_modified_or_1980, verbatim, TICKS_PER_SECOND,
};
use crate::zipping::{read_source, write_zip, CopyError};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{File, Metadata, OpenOptions};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, Write};
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// Begins the name of everything on the target that is not a copy: a file that marks the target, and
/// the one unfinished file, which ends in `.part`. A random number follows.
pub const OWN_PREFIX: &str = ".vaultdrive-migrate-";
const RECEIPT_FILE: &str = "result.json";
const MARKER_TEXT: &str = "vaultdrive-migrate knows its target by this file. It can be deleted \
                           when the migration is finished.\n";
/// What a file or folder takes besides its contents, roughly: names, headers, folder entries.
const UNIT_OVERHEAD: u64 = 64 << 10;
const MEMBER_OVERHEAD: u64 = 1 << 10;
/// Some file systems store times less exactly than others.
const TIME_TOLERANCE: u64 = 2 * TICKS_PER_SECOND;
const BUFFER: usize = 1 << 20;

pub fn buffer() -> Vec<u8> {
    vec![0; BUFFER]
}

pub fn same_time(a: u64, b: u64) -> bool {
    a.abs_diff(b) <= TIME_TOLERANCE
}

/// Not to be guessed, and not there by chance.
fn random_name() -> String {
    let number = || RandomState::new().build_hasher().finish();
    format!("{OWN_PREFIX}{:016x}{:016x}", number(), number())
}

/// How the entries of the source ended up. All of them together are the inventory of the plan.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub copied: u64,
    pub zipped: u64,
    pub excluded: u64,
    pub failed: u64,
    pub total: u64,
    /// Path and reason; a failed zip is one line for all its entries.
    pub failures: Vec<(String, String)>,
    /// What is different in the source since the scan.
    pub drift: Vec<String>,
    /// Copied by an earlier plan from something the source does not have any more.
    pub leftovers: Vec<String>,
    /// Files of the target that made room, with their new names.
    pub set_aside: Vec<String>,
    /// Files from before 1980 on a target that cannot store that; they are dated 1980 there.
    pub dated_1980: Vec<String>,
    /// Whether everything was compared with the contents of the source, not only what was new.
    pub source_rechecked: bool,
}

impl Outcome {
    pub fn is_complete(&self) -> bool {
        self.failed == 0
            && self.drift.is_empty()
            && self.copied + self.zipped + self.excluded == self.total
    }
}

/// How the last copy ended. Without an outcome it did not.
#[derive(Debug, Serialize, Deserialize)]
struct Receipt {
    plan: String,
    outcome: Option<Outcome>,
}

impl Receipt {
    fn write(state: &State, plan: &Plan, outcome: Option<&Outcome>) -> Result<()> {
        let receipt = Self {
            plan: plan.id.clone(),
            outcome: outcome.cloned(),
        };
        let text = serde_json::to_string_pretty(&receipt).context("cannot write the result")?;
        state.write(RECEIPT_FILE, &text)
    }
}

/// Whether the last copy carried out exactly this plan, completely.
pub fn was_completed(state: &State, plan: &Plan) -> Result<bool> {
    let Some(text) = state.read(RECEIPT_FILE)? else {
        return Ok(false);
    };
    let receipt: Receipt =
        serde_json::from_str(&text).context(format!("{RECEIPT_FILE} is damaged"))?;
    let total = plan.entries.len() as u64;
    Ok(receipt.plan == plan.id
        && receipt
            .outcome
            .is_some_and(|o| o.is_complete() && o.total == total))
}

/// A problem with one unit, or with everything.
enum Problem {
    Unit(String),
    Stop(Error),
}

type Step<T> = std::result::Result<T, Problem>;

impl From<Error> for Problem {
    fn from(e: Error) -> Self {
        Self::Stop(e)
    }
}

struct Progress {
    done: u64,
    total: u64,
    told: Instant,
}

impl Progress {
    fn add(&mut self, bytes: u64) {
        self.done += bytes;
        if self.told.elapsed() >= Duration::from_secs(10) {
            self.told = Instant::now();
            eprintln!("{} of {}", show(self.done), show(self.total));
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct Options {
    /// Targets whose file makes room if it is not what it should be.
    pub rewrite: Vec<String>,
    /// Read the source again for what was copied earlier. Size and time do not show if somebody
    /// replaced a file by another one with the same size and time.
    pub recheck_source: bool,
}

/// What tells a file apart from what somebody else may put in its place.
#[derive(PartialEq, Eq)]
struct Seen {
    size: u64,
    modified: u64,
    created: u64,
}

impl Seen {
    fn of(meta: &Metadata) -> Self {
        Self {
            size: meta.len(),
            modified: meta.last_write_time(),
            created: meta.creation_time(),
        }
    }
}

struct Copier<'a> {
    source: Tree,
    target: Tree,
    journal: Journal,
    pacer: &'a mut Pacer,
    progress: Progress,
    buf: Vec<u8>,
    options: &'a Options,
    set_aside: Vec<String>,
}

pub fn copy(
    state: &State,
    target: &Path,
    approved: &str,
    options: &Options,
    pacer: &mut Pacer,
) -> Result<Outcome> {
    let plan = Plan::load(state)?;
    if plan.id != approved {
        return Err(Error::new(format!(
            "`{approved}` was approved, but the plan is {}; read report.txt",
            plan.id
        )));
    }
    if !plan.header.blockers.is_empty() {
        return Err(Error::new(format!(
            "the plan has open points:\n  {}",
            plan.header.blockers.join("\n  ")
        )));
    }
    if !target.is_dir() {
        return Err(Error::new(format!(
            "the target {} is not a folder",
            target.display()
        )));
    }
    check_apart(&[
        ("source", plan.source()),
        ("target", target),
        ("state", &state.path("")),
    ])?;
    let units = plan.units();
    let is_file = |path: &str| {
        let mut files = units.iter().filter(|u| !matches!(u, Unit::Folder(_)));
        files.any(|u| u.target() == path)
    };
    if let Some(unknown) = options.rewrite.iter().find(|p| !is_file(p)) {
        return Err(Error::new(format!(
            "`{unknown}` is not a file of this plan on the target"
        )));
    }
    // from here on an earlier success says nothing any more
    Receipt::write(state, &plan, None)?;
    let mut copier = Copier {
        source: Tree::new(verbatim(plan.source()).context("cannot resolve the source")?),
        target: Tree::new(verbatim(target).context("cannot resolve the target")?),
        journal: Journal::open(state)?,
        pacer,
        progress: Progress {
            done: 0,
            total: units.iter().map(Unit::bytes).sum(),
            told: Instant::now(),
        },
        buf: buffer(),
        options,
        set_aside: Vec::new(),
    };
    copier.recognise_target(state)?;
    copier.settle()?;
    let mut outcome = Outcome {
        total: plan.entries.len() as u64,
        ..Default::default()
    };
    let mut broken_projects: HashMap<&str, usize> = HashMap::new();
    for planned in &plan.entries {
        match &planned.bucket {
            Bucket::Exclude { .. } => outcome.excluded += 1,
            Bucket::Fail { reason } => {
                outcome.failed += 1;
                outcome
                    .failures
                    .push((planned.entry.path.clone(), reason.clone()));
                for project in &plan.header.projects {
                    if is_inside(&planned.entry.path, &project.path) {
                        *broken_projects.entry(&project.path).or_default() += 1;
                    }
                }
            }
            _ => {}
        }
    }
    for unit in &units {
        let result = match unit {
            Unit::Zip { project, .. } if broken_projects.contains_key(project.path.as_str()) => {
                Err(Problem::Unit(format!(
                    "not zipped: {} of its entries cannot be read",
                    broken_projects[project.path.as_str()]
                )))
            }
            Unit::Folder(entry) => copier.folder(entry),
            _ => copier.file(unit),
        };
        match result {
            Ok(()) => match unit {
                Unit::Zip { .. } => outcome.zipped += unit.entries(),
                _ => outcome.copied += unit.entries(),
            },
            Err(Problem::Unit(reason)) => {
                outcome.failed += unit.entries();
                let path = match unit {
                    Unit::Folder(entry) | Unit::File(entry) => &entry.path,
                    Unit::Zip { project, .. } => &project.path,
                };
                outcome.failures.push((path.clone(), reason));
            }
            Err(Problem::Stop(e)) => {
                return Err(Error::new(format!(
                    "stopped: {e}. Run the same command again to go on."
                )))
            }
        }
    }
    outcome.drift = drift(&plan)?;
    let planned: HashSet<&str> = units.iter().map(Unit::target).collect();
    outcome.leftovers = copier
        .journal
        .targets()
        .filter(|t| !planned.contains(t))
        .map(str::to_owned)
        .collect();
    outcome.leftovers.sort();
    outcome.set_aside = copier.set_aside;
    let files = units.iter().filter(|u| !matches!(u, Unit::Folder(_)));
    outcome.dated_1980 = files
        .filter(|u| {
            let record = copier.journal.current(u);
            record.is_some_and(|r| r.modified != newest(u))
        })
        .map(|u| u.target().to_owned())
        .collect();
    outcome.source_rechecked = options.recheck_source;
    Receipt::write(state, &plan, Some(&outcome))?;
    Ok(outcome)
}

impl Copier<'_> {
    /// The journal is only true for the target it was written for, whatever drive letter that has.
    fn recognise_target(&mut self, state: &State) -> Result<()> {
        let missing = || Error::new("the state folder is damaged; use another one");
        let mut binding = state.binding()?.ok_or_else(missing)?;
        let name = match &binding.marker {
            Some(name) => name.clone(),
            None => {
                let name = random_name();
                binding.marker = Some(name.clone());
                state.bind(&binding)?;
                name
            }
        };
        let marker = self.target.root().join(name);
        match std::fs::symlink_metadata(&marker) {
            Ok(meta) if meta.is_file() => return Ok(()),
            Ok(_) => return Err(Error::new("the file that marks the target was replaced")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).context("cannot read the target"),
        }
        if !self.journal.is_empty() {
            return Err(Error::new(
                "this is not the target of the earlier copies (or the file that marks it was \
                 deleted); use another state folder and scan again",
            ));
        }
        self.pacer.before(UNIT_OVERHEAD)?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)
            .and_then(|mut f| f.write_all(MARKER_TEXT.as_bytes()))
            .context("cannot write to the target")
    }

    /// Finds out how the last file ended that a run was cut off at, and removes what is left of it.
    fn settle(&mut self) -> Result<()> {
        let Some((part, record)) = self.journal.unfinished() else {
            return Ok(());
        };
        let left = match self.target.look(&part) {
            Ok((path, Some(meta))) if meta.is_file() => Some(path),
            Err(e) if std::fs::read_dir(self.target.root()).is_err() => {
                return Err(e).context("the target cannot be reached")
            }
            // gone, or no longer where it was made
            _ => None,
        };
        if let Some(part) = left {
            std::fs::remove_file(&part)
                .context(format!("cannot remove the unfinished {}", part.display()))?;
        } else if let Some(record) = record {
            // the temporary file is gone: it probably got its name
            if let Ok((path, Some(meta))) = self.target.look(&record.target) {
                let is_it = meta.is_file()
                    && meta.len() == record.size
                    && self.hash(&path).is_ok_and(|hash| hash == record.sha256);
                if is_it {
                    return self.journal.append(Event::Published);
                }
            }
        }
        self.journal.append(Event::Dropped)
    }

    fn folder(&mut self, entry: &Entry) -> Step<()> {
        let looked = self.target.look(&entry.path);
        match looked.map_err(|e| self.target_problem(&e))? {
            (_, Some(meta)) if meta.is_dir() => Ok(()),
            (_, Some(_)) => Err(Problem::Unit(
                "a file or link with its name is on the target".into(),
            )),
            (path, None) => {
                self.pacer.before(UNIT_OVERHEAD)?;
                std::fs::create_dir(path).map_err(|e| self.target_problem(&e))
            }
        }
    }

    fn file(&mut self, unit: &Unit) -> Step<()> {
        let name = unit.target();
        let (path, there) = self
            .target
            .look(name)
            .map_err(|e| self.target_problem(&e))?;
        let mut replace = None;
        if let Some(meta) = there {
            if !meta.is_file() {
                return Err(Problem::Unit(
                    "a folder or link with its name is on the target".into(),
                ));
            }
            let rewrite = self.options.rewrite.iter().any(|p| p == name);
            let current = self.journal.current(unit).cloned();
            let mut replaced_in_source = false;
            if let Some(record) = &current {
                if self.options.recheck_source {
                    replaced_in_source = !self.source_has(unit, record)?;
                }
                if meta.len() == record.size
                    && same_time(meta.last_write_time(), record.modified)
                    && !rewrite
                    && !replaced_in_source
                {
                    self.progress.add(unit.bytes());
                    return Ok(());
                }
            }
            let on_target = self.hash(&path);
            // The time of a file that is there is never set: through a hard link that could be a
            // file of the source. Ours is written again instead.
            let good = |r: &Record| {
                on_target.as_ref().is_ok_and(|hash| *hash == r.sha256)
                    && same_time(meta.last_write_time(), r.modified)
            };
            if !replaced_in_source && current.as_ref().is_some_and(good) {
                self.progress.add(unit.bytes());
                return Ok(());
            }
            match (&on_target, self.journal.last(name)) {
                (Ok(hash), Some(last)) if *hash == last.sha256 && !last.adopted => {
                    replace = Some(Seen::of(&meta));
                }
                _ if rewrite => self.set_aside(name, &path)?,
                (Ok(hash), _) => {
                    return self.adopt(unit, meta.last_write_time(), hash.clone());
                }
                (Err(e), _) => {
                    return Err(match self.target_problem(e) {
                        Problem::Unit(_) => Problem::Unit(format!(
                            "what is on the target cannot be read ({e}); to write it again: \
                             --rewrite \"{name}\""
                        )),
                        stop => stop,
                    })
                }
            }
        }
        self.settle()?;
        let overhead = UNIT_OVERHEAD + unit.entries() * MEMBER_OVERHEAD + unit.bytes() / 100;
        self.pacer.before(unit.bytes() + overhead)?;
        let part = join(parent_of(name), &format!("{}.part", random_name()));
        self.journal.append(Event::Staged { part: part.clone() })?;
        let part = self.target.root().join(part);
        let file = match OpenOptions::new().write(true).create_new(true).open(&part) {
            Ok(file) => file,
            Err(e) => {
                self.journal.append(Event::Dropped)?;
                return Err(self.target_problem(&e));
            }
        };
        let result = self
            .write_part(unit, file)
            .and_then(|record| self.publish(&part, &path, record, replace));
        if result.is_err() {
            // if this fails as well, the next file or the next run does it
            let _ = self.settle();
        }
        result
    }

    /// Whether the source still has the contents that were copied.
    fn source_has(&mut self, unit: &Unit, record: &Record) -> Step<bool> {
        let files: Vec<(&Entry, &str)> = match unit {
            Unit::Folder(entry) | Unit::File(entry) => vec![(entry, &record.sha256)],
            Unit::Zip { members, .. } => {
                let hashes = record.members.iter().map(|m| m.sha256.as_str());
                let pairs = members.iter().copied().zip(hashes);
                pairs.filter(|(entry, _)| !entry.is_dir()).collect()
            }
        };
        for (entry, sha256) in files {
            let (sink, buf) = (&mut io::sink(), &mut self.buf);
            let read = read_source(&mut self.source, entry, sink, buf, &mut |_| {});
            if read.map_err(|e| self.problem(e))? != sha256 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Something is in the way and the owner wants it out of the way. It is kept under another name.
    fn set_aside(&mut self, name: &str, path: &Path) -> Step<()> {
        for n in 1.. {
            let aside = format!("{}.set-aside-{n}", name_of(name));
            match rename_noreplace(path, &path.with_file_name(&aside)) {
                Ok(()) => {
                    self.set_aside.push(join(parent_of(name), &aside));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(self.target_problem(&e)),
            }
        }
        Ok(())
    }

    /// Somebody else's file is where this one belongs. It is only accepted if it is the same, with
    /// the same time, and is not touched.
    fn adopt(&mut self, unit: &Unit, modified: u64, on_target: String) -> Step<()> {
        let other = || {
            Problem::Unit(format!(
                "something else is already there on the target; to set it aside and write the \
                 file: --rewrite \"{}\"",
                unit.target()
            ))
        };
        let entry = match unit {
            Unit::File(entry) if same_time(modified, entry.modified) => entry,
            _ => return Err(other()),
        };
        let read = read_source(
            &mut self.source,
            entry,
            &mut io::sink(),
            &mut self.buf,
            &mut |_| {},
        );
        if read.map_err(|e| self.problem(e))? != on_target {
            return Err(other());
        }
        self.progress.add(entry.size);
        self.journal.append(Event::Adopted(Record {
            target: unit.target().to_owned(),
            stamp: unit.stamp(),
            size: entry.size,
            modified: entry.modified,
            sha256: on_target,
            members: Vec::new(),
            adopted: true,
        }))?;
        Ok(())
    }

    fn write_part(&mut self, unit: &Unit, file: File) -> Step<Record> {
        let (source, buf) = (&mut self.source, &mut self.buf);
        let progress = &mut self.progress;
        let mut on_bytes = |bytes| progress.add(bytes);
        let mut out = HashingWriter::new(Paced {
            inner: file,
            pacer: &mut *self.pacer,
        });
        let result = match unit {
            Unit::Zip { project, members } => {
                let out = io::BufWriter::with_capacity(BUFFER, out);
                write_zip(source, &project.path, members, out, buf, &mut on_bytes).and_then(
                    |(out, written)| {
                        let out = out
                            .into_inner()
                            .map_err(|e| CopyError::Target(e.into_error()))?;
                        Ok((out.finish(), written))
                    },
                )
            }
            Unit::File(entry) | Unit::Folder(entry) => {
                read_source(source, entry, &mut out, buf, &mut on_bytes)
                    .map(|_| (out.finish(), Vec::new()))
            }
        };
        let synced = result.and_then(|((out, sha256, size), members)| {
            out.inner.sync_all().map_err(CopyError::Target)?;
            Ok((sha256, size, members))
        });
        let (sha256, size, members) = synced.map_err(|e| self.problem(e))?;
        Ok(Record {
            target: unit.target().to_owned(),
            stamp: unit.stamp(),
            size,
            modified: newest(unit),
            sha256,
            members,
            adopted: false,
        })
    }

    /// Gives the temporary file its name; over a file only if that is still the one that was `seen`.
    fn publish(
        &mut self,
        part: &Path,
        path: &Path,
        mut record: Record,
        seen: Option<Seen>,
    ) -> Step<()> {
        let modified = set_modified_or_1980(part, record.modified);
        let modified = modified.map_err(|e| self.target_problem(&e))?;
        record.modified = modified;
        self.journal.append(Event::Prepared(record))?;
        let renamed = match seen {
            None => rename_noreplace(part, path),
            Some(seen) => {
                if !std::fs::symlink_metadata(path).is_ok_and(|now| Seen::of(&now) == seen) {
                    return Err(Problem::Unit(
                        "somebody changed the file on the target meanwhile".into(),
                    ));
                }
                std::fs::rename(part, path)
            }
        };
        renamed.map_err(|e| self.target_problem(&e))?;
        self.journal.append(Event::Published)?;
        // some file systems set the time again when they close or rename a file
        let kept = std::fs::metadata(path).is_ok_and(|m| same_time(m.last_write_time(), modified));
        if !kept {
            set_modified(path, modified).map_err(|e| self.target_problem(&e))?;
        }
        Ok(())
    }

    fn hash(&mut self, path: &Path) -> io::Result<String> {
        let mut file = File::open(path)?;
        hash_reader(&mut file, &mut self.buf, |_| {}).map(|(hash, _)| hash)
    }

    fn problem(&self, e: CopyError) -> Problem {
        match e {
            CopyError::Target(e) => self.target_problem(&e),
            CopyError::Source { .. } if std::fs::read_dir(self.source.root()).is_err() => {
                Problem::Stop(Error::new("the source cannot be reached any more"))
            }
            CopyError::Source { path, reason } => Problem::Unit(format!("{path}: {reason}")),
        }
    }

    /// A full disk or a drive that is gone would fail every other file as well.
    fn target_problem(&self, e: &io::Error) -> Problem {
        if let Some(pacing) = e.get_ref().and_then(|inner| inner.downcast_ref::<Error>()) {
            return Problem::Stop(Error::new(pacing.to_string()));
        }
        if matches!(
            e.kind(),
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
        ) {
            return Problem::Stop(Error::new(format!("the target is full ({e})")));
        }
        if std::fs::read_dir(self.target.root()).is_err() {
            return Problem::Stop(Error::new(format!(
                "the target cannot be reached any more ({e})"
            )));
        }
        Problem::Unit(format!("cannot be written: {e}"))
    }
}

/// A zip gets the time of the newest file in it.
fn newest(unit: &Unit) -> u64 {
    match unit {
        Unit::File(entry) | Unit::Folder(entry) => entry.modified,
        Unit::Zip { members, .. } => members
            .iter()
            .filter(|m| !m.is_dir())
            .map(|m| m.modified)
            .max()
            .unwrap_or(members[0].modified),
    }
}

/// Lists the source once more: what is new, gone or changed since the scan was not copied as it is
/// now. Changes inside folders that are left out do not matter, but everything must still be on this
/// computer.
fn drift(plan: &Plan) -> Result<Vec<String>> {
    let now = walk(plan.source()).context("cannot read the source again")?;
    let mut planned: HashMap<&str, (&Entry, bool)> = plan
        .entries
        .iter()
        .map(|p| {
            let excluded = matches!(p.bucket, Bucket::Exclude { .. });
            (p.entry.path.as_str(), (&p.entry, excluded))
        })
        .collect();
    let mut out = Vec::new();
    let mut ignored: HashSet<&str> = HashSet::new();
    for entry in &now {
        if entry.online_only {
            out.push(format!("only online: {}", entry.path));
        }
        let state = |e: &Entry| {
            (
                e.kind,
                e.size,
                if e.kind == Kind::File { e.modified } else { 0 },
            )
        };
        match planned.remove(entry.path.as_str()) {
            Some((_, true)) => {
                ignored.insert(&entry.path);
            }
            Some((before, false)) if state(before) == state(entry) => {}
            Some(_) => out.push(format!("changed: {}", entry.path)),
            None if ignored.contains(parent_of(&entry.path)) => {
                ignored.insert(&entry.path);
            }
            None => out.push(format!("new: {}", entry.path)),
        }
    }
    let mut gone: Vec<String> = planned
        .into_iter()
        .filter(|(_, (_, excluded))| !excluded)
        .map(|(path, _)| format!("gone: {path}"))
        .collect();
    gone.sort();
    out.extend(gone);
    Ok(out)
}
