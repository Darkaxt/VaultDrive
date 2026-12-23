//! Carries out an approved plan. Every file is written under a temporary name and renamed when it is
//! complete, and every finished one is in the journal, so a run that was cut off goes on where it
//! stopped. Nothing that is already on the target and did not come from here is ever replaced.
use crate::error::{Context, Error, Result};
use crate::hash::{hash_reader, HashingWriter};
use crate::pace::Pacer;
use crate::plan::{Plan, Unit};
use crate::projects::Bucket;
use crate::state::{check_apart, State};
use crate::totals::show;
use crate::walk::{parent_of, walk, Entry, Kind};
use crate::win::{rename_noreplace, set_modified, verbatim, TICKS_PER_SECOND};
use crate::zipping::{read_source, write_zip, CopyError, Member};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const JOURNAL_FILE: &str = "journal.jsonl";
/// The one unfinished file of a folder.
pub const PART_FILE: &str = ".vaultdrive-migrate.part";
/// Some file systems store times less exactly than others.
const TIME_TOLERANCE: u64 = 2 * TICKS_PER_SECOND;
const BUFFER: usize = 1 << 20;

pub fn buffer() -> Vec<u8> {
    vec![0; BUFFER]
}

pub fn same_time(a: u64, b: u64) -> bool {
    a.abs_diff(b) <= TIME_TOLERANCE
}

/// A file that was put on the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Relative to the target folder.
    pub target: String,
    /// The state of the source it was made from.
    pub stamp: String,
    pub size: u64,
    pub modified: u64,
    pub sha256: String,
    /// What is in it, if it is the zip of a project.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<Member>,
    /// Takes back the record before it: the file did not get its name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub void: bool,
}

/// Written before a file gets its final name, so a finished file is never without its record.
pub struct Journal {
    file: File,
    records: HashMap<String, Vec<Record>>,
}

impl Journal {
    pub fn open(state: &State) -> Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(state.path(JOURNAL_FILE))
            .context("cannot open the journal")?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .context("cannot read the journal")?;
        // a line that was cut off never counted
        let complete = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        let mut records: HashMap<String, Vec<Record>> = HashMap::new();
        for (number, line) in bytes[..complete].split(|b| *b == b'\n').enumerate() {
            if line.is_empty() {
                continue;
            }
            let record: Record = serde_json::from_slice(line)
                .context(format!("line {} of the journal is damaged", number + 1))?;
            Self::add(&mut records, record);
        }
        file.set_len(complete as u64)
            .and_then(|()| file.seek(SeekFrom::End(0)))
            .context("cannot prepare the journal")?;
        Ok(Self { file, records })
    }

    fn add(records: &mut HashMap<String, Vec<Record>>, record: Record) {
        let known = records.entry(record.target.clone()).or_default();
        if record.void {
            known.pop();
        } else {
            known.push(record);
        }
    }

    fn append(&mut self, record: Record) -> Result<()> {
        let mut line = serde_json::to_vec(&record).context("cannot write the journal")?;
        line.push(b'\n');
        self.file
            .write_all(&line)
            .and_then(|()| self.file.sync_data())
            .context("cannot write the journal")?;
        Self::add(&mut self.records, record);
        Ok(())
    }

    /// The latest record of a target, if it was made from the source as the plan has it.
    pub fn current(&self, unit: &Unit) -> Option<&Record> {
        self.records
            .get(unit.target())?
            .last()
            .filter(|r| r.stamp == unit.stamp())
    }

    fn wrote(&self, target: &str, sha256: &str) -> bool {
        self.records
            .get(target)
            .is_some_and(|all| all.iter().any(|r| r.sha256 == sha256))
    }

    fn targets(&self) -> impl Iterator<Item = &str> {
        self.records
            .iter()
            .filter(|(_, records)| !records.is_empty())
            .map(|(target, _)| target.as_str())
    }
}

/// How the entries of the source ended up. All of them together are the inventory of the plan.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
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
}

impl Outcome {
    pub fn is_complete(&self) -> bool {
        self.failed == 0
            && self.drift.is_empty()
            && self.copied + self.zipped + self.excluded == self.total
    }
}

/// A problem with one unit, or with everything.
enum Problem {
    Unit(String),
    Stop(Error),
}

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

struct Copier<'a> {
    source: PathBuf,
    target: PathBuf,
    journal: Journal,
    pacer: &'a mut Pacer,
    progress: Progress,
    buf: Vec<u8>,
}

pub fn copy(state: &State, target: &Path, approved: &str, pacer: &mut Pacer) -> Result<Outcome> {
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
    let mut copier = Copier {
        source: verbatim(plan.source()).context("cannot resolve the source")?,
        target: verbatim(target).context("cannot resolve the target")?,
        journal: Journal::open(state)?,
        pacer,
        progress: Progress {
            done: 0,
            total: units.iter().map(Unit::bytes).sum(),
            told: Instant::now(),
        },
        buf: buffer(),
    };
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
            _ => copier.unit(unit),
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
    let text = serde_json::to_string_pretty(&outcome).context("cannot write the result")?;
    state.write("result.json", &text)?;
    Ok(outcome)
}

fn is_inside(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

impl Copier<'_> {
    fn unit(&mut self, unit: &Unit) -> std::result::Result<(), Problem> {
        let path = self.target.join(unit.target());
        if let Unit::Folder(_) = unit {
            return match std::fs::create_dir(&path) {
                Ok(()) => Ok(()),
                Err(_) if path.is_dir() => Ok(()),
                Err(e) => Err(self.target_problem(&e)),
            };
        }
        if let Some(record) = self.journal.current(unit) {
            let there = std::fs::metadata(&path).is_ok_and(|m| {
                m.is_file()
                    && m.len() == record.size
                    && same_time(m.last_write_time(), record.modified)
            });
            if there {
                self.progress.add(unit.bytes());
                return Ok(());
            }
        }
        let mut replace = false;
        if std::fs::symlink_metadata(&path).is_ok() {
            let on_target = self.hash_target(&path)?;
            replace = self.journal.wrote(unit.target(), &on_target);
            if !replace {
                return self.adopt(unit, &path, on_target);
            }
        }
        self.pacer.before(unit.bytes())?;
        let part = path.with_file_name(PART_FILE);
        let result = self
            .write_part(unit, &part)
            .and_then(|record| self.put_in_place(&part, &path, record, replace));
        if result.is_err() {
            let _ = std::fs::remove_file(&part);
        }
        result
    }

    /// Somebody else's file is where this one belongs. It is only accepted if it is the same.
    fn adopt(
        &mut self,
        unit: &Unit,
        path: &Path,
        on_target: String,
    ) -> std::result::Result<(), Problem> {
        let other = || Problem::Unit("something else is already there on the target".into());
        let Unit::File(entry) = unit else {
            return Err(other());
        };
        let in_source = read_source(
            &self.source,
            entry,
            &mut io::sink(),
            &mut self.buf,
            &mut |_| Ok(()),
        )
        .map_err(|e| self.problem(e))?;
        if in_source != on_target {
            return Err(other());
        }
        set_modified(path, entry.modified).map_err(|e| self.target_problem(&e))?;
        self.progress.add(entry.size);
        self.journal.append(Record {
            target: unit.target().to_owned(),
            stamp: unit.stamp(),
            size: entry.size,
            modified: entry.modified,
            sha256: on_target,
            members: Vec::new(),
            void: false,
        })?;
        Ok(())
    }

    fn write_part(&mut self, unit: &Unit, part: &Path) -> std::result::Result<Record, Problem> {
        let file = File::create(part).map_err(|e| self.target_problem(&e))?;
        let (source, buf) = (&self.source, &mut self.buf);
        let (pacer, progress) = (&mut *self.pacer, &mut self.progress);
        let mut on_bytes = |bytes| {
            progress.add(bytes);
            pacer.written(bytes)
        };
        let result = match unit {
            Unit::Zip { project, members } => {
                let out = io::BufWriter::with_capacity(BUFFER, HashingWriter::new(file));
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
                let mut out = HashingWriter::new(file);
                read_source(source, entry, &mut out, buf, &mut on_bytes)
                    .map(|_| (out.finish(), Vec::new()))
            }
        };
        let ((file, sha256, size), members) = result.map_err(|e| self.problem(e))?;
        file.sync_all().map_err(|e| self.target_problem(&e))?;
        drop(file);
        Ok(Record {
            target: unit.target().to_owned(),
            stamp: unit.stamp(),
            size,
            modified: newest(unit),
            sha256,
            members,
            void: false,
        })
    }

    fn put_in_place(
        &mut self,
        part: &Path,
        path: &Path,
        record: Record,
        replace: bool,
    ) -> std::result::Result<(), Problem> {
        let modified = record.modified;
        set_modified(part, modified).map_err(|e| self.target_problem(&e))?;
        self.journal.append(record.clone())?;
        let renamed = if replace {
            std::fs::rename(part, path)
        } else {
            rename_noreplace(part, path)
        };
        if let Err(e) = renamed {
            self.journal.append(Record {
                members: Vec::new(),
                void: true,
                ..record
            })?;
            return Err(self.target_problem(&e));
        }
        // some file systems set the time again when they close or rename a file
        let kept = std::fs::metadata(path).is_ok_and(|m| same_time(m.last_write_time(), modified));
        if !kept {
            set_modified(path, modified).map_err(|e| self.target_problem(&e))?;
        }
        Ok(())
    }

    fn hash_target(&mut self, path: &Path) -> std::result::Result<String, Problem> {
        if !path.is_file() {
            return Err(Problem::Unit(
                "a folder is already there on the target".into(),
            ));
        }
        File::open(path)
            .and_then(|mut f| hash_reader(&mut f, &mut self.buf, |_| {}))
            .map(|(hash, _)| hash)
            .map_err(|e| self.target_problem(&e))
    }

    fn problem(&self, e: CopyError) -> Problem {
        match e {
            CopyError::Stop(e) => Problem::Stop(e),
            CopyError::Target(e) => self.target_problem(&e),
            CopyError::Source { .. } if std::fs::read_dir(&self.source).is_err() => {
                Problem::Stop(Error::new("the source cannot be reached any more"))
            }
            CopyError::Source { path, reason } => Problem::Unit(format!("{path}: {reason}")),
        }
    }

    /// A full disk or a drive that is gone would fail every other file as well.
    fn target_problem(&self, e: &io::Error) -> Problem {
        if matches!(
            e.kind(),
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
        ) {
            return Problem::Stop(Error::new(format!("the target is full ({e})")));
        }
        if std::fs::read_dir(&self.target).is_err() {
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
/// now. Changes inside folders that are left out do not matter.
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
