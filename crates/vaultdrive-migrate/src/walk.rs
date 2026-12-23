//! Lists the source: every entry once, each folder before its contents, nothing followed.
use crate::win::verbatim;
use serde::{Deserialize, Serialize};
use std::fs::Metadata;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    File,
    Dir,
    /// Symbolic links and junctions.
    Link,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Relative to the source, with `\` as separator.
    pub path: String,
    pub kind: Kind,
    pub size: u64,
    /// Windows file time (100 ns since 1601).
    pub modified: u64,
    /// Where a link points to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    /// Not on this computer: reading it would download it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub online_only: bool,
    /// Why the entry, or the inside of a folder, could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Entry {
    pub fn name(&self) -> &str {
        name_of(&self.path)
    }

    pub fn is_dir(&self) -> bool {
        self.kind == Kind::Dir
    }
}

pub fn name_of(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

pub fn parent_of(path: &str) -> &str {
    path.rsplit_once('\\').map_or("", |(parent, _)| parent)
}

pub fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!(r"{parent}\{name}")
    }
}

pub fn is_inside(path: &str, folder: &str) -> bool {
    folder.is_empty()
        || path
            .strip_prefix(folder)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

/// Two names with the same result can be one and the same on a drive that ignores case and stores
/// composed characters, as vault drives do.
pub fn fold(path: &str) -> String {
    let one = |mut mapped: Box<dyn Iterator<Item = char>>, c: char| {
        let first = mapped.next();
        first.filter(|_| mapped.next().is_none()).unwrap_or(c)
    };
    path.nfc()
        .map(|c| one(Box::new(c.to_uppercase()), c))
        .map(|c| one(Box::new(c.to_lowercase()), c))
        .collect()
}

const OFFLINE: u32 = 0x1000;
const RECALL_ON_OPEN: u32 = 0x4_0000;
const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;

pub fn is_online_only(meta: &Metadata) -> bool {
    meta.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}

/// All entries below `source`, in a stable order. Unreadable places are entries with an error; only a
/// source that cannot be read at all is an error of the call.
pub fn walk(source: &Path) -> io::Result<Vec<Entry>> {
    let mut out = Vec::new();
    let source = verbatim(source)?;
    list(&source, "", &mut out)?;
    Ok(out)
}

fn list(dir: &Path, relative: &str, out: &mut Vec<Entry>) -> io::Result<()> {
    let mut children = std::fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
    children.sort_by_key(|c| c.file_name());
    for child in children {
        let name = child.file_name();
        let mut entry = Entry {
            path: join(relative, &name.to_string_lossy()),
            kind: Kind::File,
            size: 0,
            modified: 0,
            link_target: None,
            online_only: false,
            error: None,
        };
        let meta = match child.metadata() {
            Ok(meta) => meta,
            Err(e) => {
                entry.error = Some(e.to_string());
                out.push(entry);
                continue;
            }
        };
        entry.modified = meta.last_write_time();
        entry.online_only = is_online_only(&meta);
        if meta.is_symlink() {
            entry.kind = Kind::Link;
            entry.link_target = Some(std::fs::read_link(child.path()).map_or_else(
                |e| format!("unknown target ({e})"),
                |t| t.to_string_lossy().into_owned(),
            ));
        } else if meta.is_dir() {
            entry.kind = Kind::Dir;
        } else {
            entry.size = meta.len();
        }
        if name.to_str().is_none() {
            entry.error = Some("the name is not valid Unicode".into());
        }
        let descend = entry.kind == Kind::Dir && entry.error.is_none();
        let index = out.len();
        let path = entry.path.clone();
        out.push(entry);
        if descend {
            let before = out.len();
            if let Err(e) = list(&child.path(), &path, out) {
                // half a listing must not look like a complete one
                out.truncate(before);
                out[index].error = Some(format!("cannot list the folder: {e}"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_can_be_one() {
        assert_eq!(fold("Fotos\\\u{c9}t\u{e9}"), fold("fotos\\e\u{301}T\u{c9}"));
        assert_ne!(fold("Stra\u{df}e"), fold("Strasse"));
        assert!(is_inside("a\\b", "a") && is_inside("a", "") && !is_inside("ab", "a"));
    }
}
