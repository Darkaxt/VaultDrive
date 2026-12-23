//! A folder and what lies below it, reached without following a link: a link on the way could lead
//! from the target back into the source.
use crate::walk::parent_of;
use std::fs::Metadata;
use std::io;
use std::path::{Path, PathBuf};

pub struct Tree {
    root: PathBuf,
    /// The folder looked at last. Entries come folder by folder, so this saves most of the work.
    good: String,
}

impl Tree {
    /// `root` should be in the verbatim form.
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            good: String::new(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The full path of `relative`, if every folder above it is there and none is a link.
    pub fn path(&mut self, relative: &str) -> io::Result<PathBuf> {
        let parent = parent_of(relative);
        let known = if crate::walk::is_inside(parent, &self.good) {
            self.good.len()
        } else {
            0
        };
        let mut at = known;
        while at < parent.len() {
            let from = if at == 0 { 0 } else { at + 1 };
            at = parent[from..].find('\\').map_or(parent.len(), |i| from + i);
            let folder = &parent[..at];
            if !std::fs::symlink_metadata(self.root.join(folder))?.is_dir() {
                return Err(io::Error::other(format!("`{folder}` is not a real folder")));
            }
        }
        self.good = parent.to_owned();
        Ok(self.root.join(relative))
    }

    /// Like [`Self::path`], with what is there now; `None` if nothing is.
    pub fn look(&mut self, relative: &str) -> io::Result<(PathBuf, Option<Metadata>)> {
        let path = self.path(relative)?;
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => Ok((path, Some(meta))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((path, None)),
            Err(e) => Err(e),
        }
    }
}
