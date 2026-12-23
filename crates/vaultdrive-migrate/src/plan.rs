//! The dry run: lists the source and writes down what will happen to every entry.
use crate::decisions::{existing, quoted, Decision, Decisions, Resolved, HEADER};
use crate::error::{Context, Error, Result};
use crate::git::Git;
use crate::hash::hash_text;
use crate::projects::{classify, Bucket, Classified, Project, Question};
use crate::report::{self, REPORT_FILE};
use crate::state::{check_apart, State};
use crate::totals::{show, ShownSize};
use crate::walk::{fold, walk, Entry, Kind};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// What the old provider says it stores.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Expected {
    Totals {
        files: u64,
        bytes: ShownSize,
    },
    /// Not compared, and why.
    Waived(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedEntry {
    #[serde(flatten)]
    pub entry: Entry,
    #[serde(flatten)]
    pub bucket: Bucket,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Header {
    pub source: PathBuf,
    pub expected: Expected,
    /// Folders the old client leaves out of the source, as the owner listed them.
    pub not_synced: Vec<String>,
    /// Hash of the list of entries, so the two files cannot be from different scans.
    pub entries_sha256: String,
    pub files: u64,
    pub bytes: u64,
    pub projects: Vec<Project>,
    pub questions: Vec<Question>,
    /// What has to be settled before anything is copied.
    pub blockers: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug)]
pub struct Plan {
    /// Names exactly this plan; the owner approves a plan by it.
    pub id: String,
    pub header: Header,
    pub entries: Vec<PlannedEntry>,
}

const HEADER_FILE: &str = "plan.json";
const ENTRIES_FILE: &str = "entries.jsonl";
pub const DECISIONS_FILE: &str = "decisions.txt";

pub struct ScanOptions {
    pub source: PathBuf,
    pub expected: Expected,
    /// Folders the old client does not sync; empty confirms that there are none.
    pub not_synced: Vec<String>,
    pub git: PathBuf,
    pub trust_owner: bool,
}

pub fn scan(state: &State, options: &ScanOptions) -> Result<Plan> {
    let source = std::path::absolute(&options.source).context("cannot resolve the source")?;
    check_apart(&[("source", &source), ("state", &state.path(""))])?;
    let text = state.read(DECISIONS_FILE)?;
    let decisions = Decisions::parse(text.as_deref().unwrap_or_default())?;
    let entries = walk(&source).context("cannot read the source")?;
    let mut git = Git::new(&options.git, options.trust_owner);
    let decisions = decisions.resolve(entries.iter().map(|e| e.path.as_str()))?;
    let mut classified = classify(&source, &entries, &decisions, &mut git);
    let not_synced: Vec<String> = options
        .not_synced
        .iter()
        .map(|p| p.replace('/', r"\").trim_matches('\\').to_owned())
        .collect();
    existing(
        not_synced.iter().map(String::as_str),
        entries.iter().map(|e| e.path.as_str()),
    )?;
    unsettled(&not_synced, &decisions, &mut classified);
    let entries: Vec<PlannedEntry> = entries
        .into_iter()
        .zip(classified.buckets)
        .map(|(entry, bucket)| PlannedEntry { entry, bucket })
        .collect();
    let mut entries_text = String::new();
    for entry in &entries {
        entries_text += &serde_json::to_string(entry).context("cannot write the plan")?;
        entries_text.push('\n');
    }
    let files = || entries.iter().filter(|e| e.entry.kind == Kind::File);
    let header = Header {
        files: files().count() as u64,
        bytes: files().map(|e| e.entry.size).sum(),
        source,
        expected: options.expected.clone(),
        not_synced,
        entries_sha256: hash_text(&entries_text),
        projects: classified.projects,
        questions: classified.questions,
        blockers: Vec::new(),
        notes: classified.notes,
    };
    let mut plan = Plan {
        id: String::new(),
        header,
        entries,
    };
    plan.header.blockers = blockers(&plan);
    let header_text =
        serde_json::to_string_pretty(&plan.header).context("cannot write the plan")?;
    plan.id = plan_id(&header_text);

    let mut open = text.unwrap_or_else(|| HEADER.to_owned());
    let decided = Decisions::parse(&open)?;
    for question in &plan.header.questions {
        if !decided.mentions(&question.path) {
            if !open.ends_with('\n') {
                open.push('\n');
            }
            open += &format!("# {}\n? {}\n", question.reason, quoted(&question.path));
        }
    }
    state.write(DECISIONS_FILE, &open)?;
    // the report comes last: nobody can approve a plan whose lists are not all there
    state.remove(REPORT_FILE)?;
    state.write(ENTRIES_FILE, &entries_text)?;
    report::write_table(state, &plan)?;
    state.write(HEADER_FILE, &header_text)?;
    state.write(REPORT_FILE, &report::text(&plan))?;
    Ok(plan)
}

fn plan_id(header: &str) -> String {
    hash_text(header)[..12].to_owned()
}

/// Folders the old client does not sync must be settled one by one, whatever the totals say and even
/// if there is a folder with that name: it can be an empty stand-in. And no `?` is ever passed over.
fn unsettled(not_synced: &[String], decisions: &Resolved, classified: &mut Classified) {
    let questions = classified.questions.iter();
    let mut asked: HashSet<String> = questions.map(|q| q.path.clone()).collect();
    let mut ask = |path: &str, reason: &str| {
        if asked.insert(path.to_owned()) {
            classified.questions.push(Question {
                path: path.to_owned(),
                reason: reason.to_owned(),
            });
        }
    };
    for path in not_synced {
        let mut decided = decisions.all().filter(|(p, _)| p == path);
        if decided.any(|(_, d)| d.leaves_out()) {
            classified.notes.push(format!(
                "`{path}` is not synced by the old client and stays behind: decided by the owner."
            ));
        } else {
            ask(
                path,
                "the old client does not sync it: sync it and scan again without naming it, or \
                 decide `exclude`",
            );
        }
    }
    let mut open: Vec<&str> = decisions
        .all()
        .filter(|(_, d)| *d == Decision::Open)
        .map(|(p, _)| p)
        .collect();
    open.sort_unstable();
    for path in open {
        ask(
            path,
            "is still undecided: decide, or delete the line if the question is settled",
        );
    }
    for (path, decision) in &decisions.missing {
        let named = not_synced.contains(path);
        if *decision != Decision::Open && !named {
            classified.notes.push(format!(
                "There is a decision about `{path}`, which does not exist in the source."
            ));
        }
    }
}

fn blockers(plan: &Plan) -> Vec<String> {
    let header = &plan.header;
    let mut out = Vec::new();
    if let Expected::Totals { files, bytes } = &header.expected {
        if *files != header.files {
            out.push(format!(
                "The provider counts {files} files, the source has {}. Folders the old client does \
                 not sync are missing here.",
                header.files
            ));
        }
        if !bytes.matches(header.bytes) {
            out.push(format!(
                "The provider shows {}, the source has {} ({} bytes).",
                show(bytes.bytes),
                show(header.bytes),
                header.bytes
            ));
        }
    }
    // also what is left out: nothing was decided about contents nobody could look at
    let mut online = plan.entries.iter().filter(|e| e.entry.online_only);
    if let Some(first) = online.next() {
        out.push(format!(
            "{} entries are not on this computer, only online; the first is `{}`.",
            online.count() + 1,
            first.entry.path
        ));
    }
    let mut names: HashMap<String, String> = HashMap::new();
    for unit in plan.units() {
        if let Some(other) = names.insert(fold(unit.target()), unit.target().to_owned()) {
            out.push(format!(
                "`{other}` and `{}` would be one and the same on the target; rename one of them.",
                unit.target()
            ));
        }
    }
    if !header.questions.is_empty() {
        out.push(format!(
            "{} files or folders need a decision in {DECISIONS_FILE}.",
            header.questions.len()
        ));
    }
    out
}

impl Plan {
    pub fn load(state: &State) -> Result<Self> {
        let missing = || Error::new("there is no plan yet; run `scan` first");
        let header_text = state.read(HEADER_FILE)?.ok_or_else(missing)?;
        let entries_text = state.read(ENTRIES_FILE)?.ok_or_else(missing)?;
        let entries = entries_text
            .lines()
            .map(serde_json::from_str)
            .collect::<serde_json::Result<_>>()
            .context("the plan is damaged; run `scan` again")?;
        let header: Header =
            serde_json::from_str(&header_text).context("the plan is damaged; run `scan` again")?;
        if header.entries_sha256 != hash_text(&entries_text) {
            return Err(Error::new("the last scan was cut off; run `scan` again"));
        }
        Ok(Self {
            id: plan_id(&header_text),
            header,
            entries,
        })
    }

    pub fn source(&self) -> &Path {
        &self.header.source
    }

    /// What there is to do, in the order of the source.
    pub fn units(&self) -> Vec<Unit<'_>> {
        let mut out = Vec::new();
        let mut zip_at = vec![None; self.header.projects.len()];
        for planned in &self.entries {
            let entry = &planned.entry;
            match &planned.bucket {
                Bucket::Copy if entry.is_dir() => out.push(Unit::Folder(entry)),
                Bucket::Copy => out.push(Unit::File(entry)),
                Bucket::Zip { project } => {
                    let at = *zip_at[*project].get_or_insert_with(|| {
                        out.push(Unit::Zip {
                            project: &self.header.projects[*project],
                            members: Vec::new(),
                        });
                        out.len() - 1
                    });
                    if let Unit::Zip { members, .. } = &mut out[at] {
                        members.push(entry);
                    }
                }
                Bucket::Exclude { .. } | Bucket::Fail { .. } => {}
            }
        }
        out
    }
}

pub enum Unit<'a> {
    Folder(&'a Entry),
    File(&'a Entry),
    Zip {
        project: &'a Project,
        members: Vec<&'a Entry>,
    },
}

impl Unit<'_> {
    /// Relative to the target folder.
    pub fn target(&self) -> &str {
        match self {
            Unit::Folder(entry) | Unit::File(entry) => &entry.path,
            Unit::Zip { project, .. } => &project.zip,
        }
    }

    /// How many entries of the source it stands for.
    pub fn entries(&self) -> u64 {
        match self {
            Unit::Folder(_) | Unit::File(_) => 1,
            Unit::Zip { members, .. } => members.len() as u64,
        }
    }

    pub fn bytes(&self) -> u64 {
        match self {
            Unit::Folder(_) => 0,
            Unit::File(entry) => entry.size,
            Unit::Zip { members, .. } => members.iter().map(|m| m.size).sum(),
        }
    }

    /// Changes whenever the source does.
    pub fn stamp(&self) -> String {
        match self {
            Unit::Folder(_) => String::new(),
            Unit::File(entry) => format!("{}:{}", entry.size, entry.modified),
            Unit::Zip { members, .. } => {
                let mut text = String::new();
                for m in members {
                    // the times of folders change without anything of value changing
                    let modified = if m.is_dir() { 0 } else { m.modified };
                    text += &format!("{}|{:?}|{}|{modified}\n", m.path, m.kind, m.size);
                }
                hash_text(&text)
            }
        }
    }
}
