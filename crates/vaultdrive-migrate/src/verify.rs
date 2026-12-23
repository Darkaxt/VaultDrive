//! Reads everything back from the target and compares it with what the source had when it was copied.
use crate::copy::{buffer, same_time, was_completed};
use crate::error::{Context, Error, Result};
use crate::hash::hash_reader;
use crate::journal::Journal;
use crate::plan::{Plan, Unit};
use crate::projects::Bucket;
use crate::state::State;
use crate::totals::show;
use crate::tree::Tree;
use crate::win::verbatim;
use crate::zipping::check_zip;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Serialize)]
pub struct Verification {
    pub plan: String,
    /// Who mounted the vault, for example `cryptomator`.
    pub label: String,
    pub target: PathBuf,
    /// How many files were asked for, if not all.
    pub sample: Option<usize>,
    pub files: u64,
    pub bytes: u64,
    pub folders: u64,
    /// The files of a sample with the hashes of what was read, to compare them by other means.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sampled: Vec<(String, String)>,
    pub problems: Vec<(String, String)>,
}

impl Verification {
    pub fn passed(&self) -> bool {
        self.problems.is_empty()
    }
}

/// A plain file, or a file in the zip at the same position in the list of units.
type Item = (usize, Option<usize>);

pub fn verify(
    state: &State,
    target: &Path,
    label: &str,
    sample: Option<usize>,
) -> Result<Verification> {
    if label.is_empty() || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(Error::new("a label has only letters, digits and `-`"));
    }
    if sample == Some(0) {
        return Err(Error::new("a sample of no files proves nothing"));
    }
    let plan = Plan::load(state)?;
    let journal = Journal::open(state)?;
    let root = verbatim(target).context("cannot resolve the target")?;
    std::fs::read_dir(&root).context("cannot read the target")?;
    let mut root = Tree::new(root);
    let units = plan.units();
    let mut out = Verification {
        plan: plan.id.clone(),
        label: label.to_owned(),
        target: target.to_owned(),
        sample,
        files: 0,
        bytes: 0,
        folders: 0,
        sampled: Vec::new(),
        problems: Vec::new(),
    };
    // the source itself, for example, would pass every other check
    let marker = state.binding()?.and_then(|b| b.marker);
    let marked = marker.is_some_and(|name| {
        let there = root.look(&name);
        there.is_ok_and(|(_, meta)| meta.is_some_and(|m| m.is_file()))
    });
    if !marked {
        let what = "this is not the folder that was copied to: the file that marks it is missing";
        out.problems
            .push((target.display().to_string(), what.into()));
    }
    // what is there may be fine and still not be everything
    if !was_completed(state, &plan)? {
        let what = "the plan was not carried out completely; run `copy` until it says so";
        out.problems
            .push((format!("plan {}", plan.id), what.into()));
    }
    for planned in &plan.entries {
        if let Bucket::Fail { reason } = &planned.bucket {
            out.problems
                .push((planned.entry.path.clone(), format!("not copied: {reason}")));
        }
    }
    let mut items = inventory(&units, &journal, &mut root, &mut out);
    if let Some(count) = sample {
        items = spread(&items, count);
    }
    let mut chosen: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (unit, member) in items {
        chosen.entry(unit).or_default().extend(member);
    }
    let total: u64 = chosen.keys().map(|i| units[*i].bytes()).sum();
    let mut buf = buffer();
    let mut told = Instant::now();
    let mut bytes = 0;
    let mut progress = |n| {
        bytes += n;
        if told.elapsed() >= Duration::from_secs(10) {
            told = Instant::now();
            eprintln!("{} of {}", show(bytes), show(total));
        }
    };
    for (index, members) in chosen {
        let unit = &units[index];
        let Some(record) = journal.current(unit) else {
            continue;
        };
        let mut problem = |what: String| out.problems.push((unit.target().to_owned(), what));
        let path = match root.look(unit.target()) {
            Err(e) => {
                problem(format!("cannot be reached: {e}"));
                continue;
            }
            Ok((_, None)) => {
                problem("is missing".into());
                continue;
            }
            Ok((_, Some(m))) if !m.is_file() => {
                problem("is not a file".into());
                continue;
            }
            Ok((_, Some(m))) if m.len() != record.size => {
                problem(format!("has {} bytes instead of {}", m.len(), record.size));
                continue;
            }
            Ok((path, Some(m))) => {
                if !same_time(m.last_write_time(), record.modified) {
                    problem("has another modification time".into());
                }
                path
            }
        };
        if let Unit::Zip { .. } = unit {
            let wanted = sample.map(|_| members.as_slice());
            let read = match check_zip(&path, &record.members, wanted, &mut buf, &mut progress) {
                Ok(check) => {
                    check.problems.into_iter().for_each(problem);
                    check.read
                }
                Err(e) => {
                    problem(format!("cannot be read as a zip: {e}"));
                    continue;
                }
            };
            out.files += read.len() as u64;
            if sample.is_some() {
                out.sampled.extend(read.into_iter().map(|(i, hash)| {
                    let member = &record.members[i].name;
                    (format!("{} > {member}", unit.target()), hash)
                }));
            }
        } else {
            let read =
                File::open(&path).and_then(|mut f| hash_reader(&mut f, &mut buf, &mut progress));
            let hash = match read {
                Ok((hash, _)) => hash,
                Err(e) => {
                    problem(format!("cannot be read: {e}"));
                    continue;
                }
            };
            if hash != record.sha256 {
                problem("has other contents".into());
            }
            out.files += 1;
            if sample.is_some() {
                out.sampled.push((unit.target().to_owned(), hash));
            }
        }
    }
    out.bytes = bytes;
    let text = serde_json::to_string_pretty(&out).context("cannot write the result")?;
    state.write(&format!("verify-{label}.json"), &text)?;
    Ok(out)
}

/// Looks at the folders and lists the files there are to check.
fn inventory(
    units: &[Unit],
    journal: &Journal,
    root: &mut Tree,
    out: &mut Verification,
) -> Vec<Item> {
    let mut items: Vec<Item> = Vec::new();
    for (index, unit) in units.iter().enumerate() {
        match (unit, journal.current(unit)) {
            (Unit::Folder(entry), _) => {
                out.folders += 1;
                let there = root.look(&entry.path);
                if !there.is_ok_and(|(_, meta)| meta.is_some_and(|m| m.is_dir())) {
                    out.problems
                        .push((entry.path.clone(), "the folder is missing".into()));
                }
            }
            (_, None) => out
                .problems
                .push((unit.target().to_owned(), "not copied yet".into())),
            (Unit::File(_), Some(_)) => items.push((index, None)),
            (Unit::Zip { .. }, Some(record)) => {
                let files = record.members.iter().enumerate();
                let files = files.filter(|(_, m)| !m.is_dir());
                let before = items.len();
                items.extend(files.map(|(i, _)| (index, Some(i))));
                if items.len() == before && out.sample.is_none() {
                    items.push((index, None)); // a zip of folders only
                }
            }
        }
    }
    items
}

/// `count` items at even distances.
fn spread(items: &[Item], count: usize) -> Vec<Item> {
    let count = count.min(items.len());
    (0..count)
        .map(|i| items[(i * items.len() + items.len() / 2) / count])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sample_is_spread_over_everything() {
        let items: Vec<Item> = (0..10).map(|i| (i, None)).collect();
        let at = |n| spread(&items, n).iter().map(|i| i.0).collect::<Vec<_>>();
        assert_eq!(at(1), [5]);
        assert_eq!(at(2), [2, 7]);
        assert_eq!(at(10), (0..10).collect::<Vec<_>>());
        assert_eq!(at(99).len(), 10);
        assert!(spread(&[], 5).is_empty());
    }
}
