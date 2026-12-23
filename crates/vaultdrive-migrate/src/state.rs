//! The folder that holds everything the helper has to remember. It belongs to one source and one
//! target: what is known about one of them says nothing about another.
use crate::error::{Context, Error, Result};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};

const BINDING_FILE: &str = "migration.json";

#[derive(Debug, Serialize, Deserialize)]
pub struct Binding {
    /// The absolute path in lower case.
    source: String,
    /// The name of the file that marks the target.
    pub marker: Option<String>,
}

pub struct State {
    dir: PathBuf,
    /// Held as long as this helper runs, so a second one cannot work on the same migration.
    _lock: File,
}

impl State {
    /// For a scan of `source`: makes the folder if it is not there, but never inside the source.
    pub fn create(dir: &Path, source: &Path) -> Result<Self> {
        check_apart(&[("source", source), ("state", dir)])?;
        std::fs::create_dir_all(dir).context(format!("cannot create {}", dir.display()))?;
        let state = Self::lock(dir)?;
        let source = std::path::absolute(source).context("cannot resolve the source")?;
        let source = source.to_string_lossy().to_lowercase();
        let source = source.trim_end_matches('\\').to_owned();
        match state.binding()? {
            None => state.bind(&Binding {
                source,
                marker: None,
            })?,
            Some(known) if known.source == source => {}
            Some(known) => {
                return Err(Error::new(format!(
                    "{} belongs to the migration of {}; use another state folder",
                    dir.display(),
                    known.source
                )))
            }
        }
        Ok(state)
    }

    /// For everything after the scan. Touches nothing if `dir` is not a state folder.
    pub fn open(dir: &Path) -> Result<Self> {
        if !dir.join(BINDING_FILE).is_file() {
            return Err(Error::new("there is no plan yet; run `scan` first"));
        }
        Self::lock(dir)
    }

    fn lock(dir: &Path) -> Result<Self> {
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("lock"))
            .context("cannot open the lock file")?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(Error::new(format!(
                    "another vaultdrive-migrate is using {}",
                    dir.display()
                )))
            }
            Err(TryLockError::Error(e)) => return Err(e).context("cannot lock the state folder"),
        }
        Ok(Self {
            dir: dir.to_owned(),
            _lock: lock,
        })
    }

    pub fn binding(&self) -> Result<Option<Binding>> {
        let Some(text) = self.read(BINDING_FILE)? else {
            return Ok(None);
        };
        serde_json::from_str(&text).context(format!("{BINDING_FILE} is damaged"))
    }

    pub fn bind(&self, binding: &Binding) -> Result<()> {
        let text = serde_json::to_string_pretty(binding).context("cannot write the binding")?;
        self.write(BINDING_FILE, &text)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn read(&self, name: &str) -> Result<Option<String>> {
        match std::fs::read_to_string(self.path(name)) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).context(format!("cannot read {name}")),
        }
    }

    /// Replaces a file in one step.
    pub fn write(&self, name: &str, text: &str) -> Result<()> {
        let staged = self.path(&format!("{name}.tmp"));
        File::create(&staged)
            .and_then(|mut f| {
                f.write_all(text.as_bytes())?;
                f.sync_all()
            })
            .and_then(|()| std::fs::rename(&staged, self.path(name)))
            .context(format!("cannot write {name}"))
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        match std::fs::remove_file(self.path(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(e).context(format!("cannot remove {name}"))
            }
            _ => Ok(()),
        }
    }
}

/// The real place of a path whose last parts need not exist yet.
fn resolve(path: &Path) -> std::io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    for ancestor in path.ancestors() {
        if let Ok(real) = std::fs::canonicalize(ancestor) {
            let rest = path.strip_prefix(ancestor).unwrap_or(Path::new(""));
            return Ok(if rest.as_os_str().is_empty() {
                real
            } else {
                real.join(rest)
            });
        }
    }
    // some mounted drives cannot tell the final path; the absolute one has to do then
    crate::win::verbatim(&path)
}

/// Fails if one of the folders is inside another: a copy must not find itself in its source.
pub fn check_apart(folders: &[(&str, &Path)]) -> Result<()> {
    let real: Vec<(&str, PathBuf)> = folders
        .iter()
        .map(|(what, path)| {
            let path = resolve(path).context(format!("cannot resolve the {what} folder"))?;
            let folded = path.to_string_lossy().to_lowercase();
            Ok((*what, PathBuf::from(folded)))
        })
        .collect::<Result<_>>()?;
    for (what, path) in &real {
        for (other, other_path) in &real {
            if what != other && path.starts_with(other_path) {
                return Err(Error::new(format!(
                    "the {what} folder is inside the {other} folder"
                )));
            }
        }
    }
    Ok(())
}
