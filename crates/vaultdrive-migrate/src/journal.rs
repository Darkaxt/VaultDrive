//! What was put on the target. Each file passes through three records: *staged* before its temporary
//! file is made, *prepared* before that gets the final name, *published* after it. A run that was cut
//! off between the last two leaves a doubt, which the next one settles by reading the file.
use crate::error::{Context, Result};
use crate::plan::Unit;
use crate::state::State;
use crate::zipping::Member;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

pub const JOURNAL_FILE: &str = "journal.jsonl";

/// A file on the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Relative to the target folder.
    pub target: String,
    /// The state of the source it was made from.
    pub stamp: String,
    pub size: u64,
    /// The time the file on the target was given.
    pub modified: u64,
    pub sha256: String,
    /// What is in it, if it is the zip of a project.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<Member>,
    /// Somebody else had put the same file there. It counts as copied, but is not ours to replace.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub adopted: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "lowercase")]
pub enum Event {
    /// This temporary file is about to be made.
    Staged {
        part: String,
    },
    Prepared(Record),
    /// The prepared file has its name.
    Published,
    /// The staged file came to nothing and is gone.
    Dropped,
    Adopted(Record),
}

/// Files are written one after the other, so at most one of them is unfinished.
pub struct Journal {
    file: File,
    published: HashMap<String, Record>,
    pending: Option<Record>,
    part: Option<String>,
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
        file.set_len(complete as u64)
            .and_then(|()| file.seek(SeekFrom::End(0)))
            .context("cannot prepare the journal")?;
        let mut journal = Self {
            file,
            published: HashMap::new(),
            pending: None,
            part: None,
        };
        for (number, line) in bytes[..complete].split(|b| *b == b'\n').enumerate() {
            if !line.is_empty() {
                let event = serde_json::from_slice(line)
                    .context(format!("line {} of the journal is damaged", number + 1))?;
                journal.apply(event);
            }
        }
        Ok(journal)
    }

    fn apply(&mut self, event: Event) {
        match event {
            Event::Staged { part } => self.part = Some(part),
            Event::Prepared(record) => self.pending = Some(record),
            Event::Published => {
                self.part = None;
                if let Some(record) = self.pending.take() {
                    self.published.insert(record.target.clone(), record);
                }
            }
            Event::Dropped => {
                self.part = None;
                self.pending = None;
            }
            Event::Adopted(record) => {
                self.published.insert(record.target.clone(), record);
            }
        }
    }

    pub fn append(&mut self, event: Event) -> Result<()> {
        let mut line = serde_json::to_vec(&event).context("cannot write the journal")?;
        line.push(b'\n');
        self.file
            .write_all(&line)
            .context("cannot write the journal")?;
        // if this one is lost in a power cut, the doubt is settled by reading the file
        if !matches!(event, Event::Published) {
            self.file.sync_data().context("cannot write the journal")?;
        }
        self.apply(event);
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.published.is_empty() && self.pending.is_none() && self.part.is_none()
    }

    pub fn last(&self, target: &str) -> Option<&Record> {
        self.published.get(target)
    }

    /// The record of a target, if it was made from the source as the plan has it.
    pub fn current(&self, unit: &Unit) -> Option<&Record> {
        self.last(unit.target()).filter(|r| r.stamp == unit.stamp())
    }

    /// The temporary file that may be left, and the record of the file it was to become.
    pub fn unfinished(&self) -> Option<(String, Option<Record>)> {
        Some((self.part.clone()?, self.pending.clone()))
    }

    pub fn targets(&self) -> impl Iterator<Item = &str> {
        self.published.keys().map(String::as_str)
    }
}
