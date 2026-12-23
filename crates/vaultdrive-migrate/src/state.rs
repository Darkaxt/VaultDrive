//! The folder that holds everything the helper has to remember.
use crate::error::{Context, Error, Result};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct State {
    dir: PathBuf,
    /// Held as long as this helper runs, so a second one cannot work on the same migration.
    _lock: File,
}

impl State {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).context(format!("cannot create {}", dir.display()))?;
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
}

/// Fails if one of the folders is inside another: a copy must not find itself in its source.
pub fn check_apart(folders: &[(&str, &Path)]) -> Result<()> {
    let real: Vec<(&str, PathBuf)> = folders
        .iter()
        .map(|(what, path)| {
            // some mounted drives cannot tell the final path; the absolute one has to do then
            let path = std::fs::canonicalize(path)
                .or_else(|_| crate::win::verbatim(path))
                .context(format!("cannot resolve the {what} folder"))?;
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
