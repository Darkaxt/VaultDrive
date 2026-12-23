//! The dry run: lists the source and writes down what will happen to every entry.
use crate::decisions::{Decisions, HEADER};
use crate::error::{Context, Error, Result};
use crate::git::Git;
use crate::hash::hash_text;
use crate::projects::{classify, Bucket, Project, Question};
use crate::state::{check_apart, State};
use crate::totals::{show, ShownSize};
use crate::walk::{walk, Entry, Kind};
use serde::{Deserialize, Serialize};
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
    let classified = classify(&source, &entries, &decisions, &mut git);
    let files = || entries.iter().filter(|e| e.kind == Kind::File);
    let header = Header {
        files: files().count() as u64,
        bytes: files().map(|e| e.size).sum(),
        source,
        expected: options.expected.clone(),
        projects: classified.projects,
        questions: classified.questions,
        blockers: Vec::new(),
        notes: classified.notes,
    };
    let entries: Vec<PlannedEntry> = entries
        .into_iter()
        .zip(classified.buckets)
        .map(|(entry, bucket)| PlannedEntry { entry, bucket })
        .collect();
    let blockers = blockers(&header, &entries);
    let header = Header { blockers, ..header };

    let mut open = text.unwrap_or_else(|| HEADER.to_owned());
    for question in &header.questions {
        if decisions.get(&question.path).is_none() {
            if !open.ends_with('\n') {
                open.push('\n');
            }
            open += &format!("# {}\n? {}\n", question.reason, question.path);
        }
    }
    state.write(DECISIONS_FILE, &open)?;

    let header_text = serde_json::to_string_pretty(&header).context("cannot write the plan")?;
    let mut entries_text = String::new();
    for entry in &entries {
        entries_text += &serde_json::to_string(entry).context("cannot write the plan")?;
        entries_text.push('\n');
    }
    let plan = Plan {
        id: plan_id(&header_text, &entries_text),
        header,
        entries,
    };
    state.write(ENTRIES_FILE, &entries_text)?;
    state.write(HEADER_FILE, &header_text)?;
    crate::report::write(state, &plan)?;
    Ok(plan)
}

fn plan_id(header: &str, entries: &str) -> String {
    let both = format!("{} {}", hash_text(header), hash_text(entries));
    hash_text(&both)[..12].to_owned()
}

fn blockers(header: &Header, entries: &[PlannedEntry]) -> Vec<String> {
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
    let online: Vec<&str> = entries
        .iter()
        .filter(|e| e.entry.online_only && !matches!(e.bucket, Bucket::Exclude { .. }))
        .map(|e| e.entry.path.as_str())
        .collect();
    if let Some(first) = online.first() {
        out.push(format!(
            "{} entries are not on this computer, only online; the first is `{first}`.",
            online.len()
        ));
    }
    if !header.questions.is_empty() {
        out.push(format!(
            "{} folders need a decision in {DECISIONS_FILE}.",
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
        Ok(Self {
            id: plan_id(&header_text, &entries_text),
            header: serde_json::from_str(&header_text)
                .context("the plan is damaged; run `scan` again")?,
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
