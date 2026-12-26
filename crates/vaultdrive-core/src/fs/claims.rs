//! Exclusive use of single paths, so that work on one path (opening, renaming, reading a directory
//! id) can touch the storage without making the rest of the vault wait.
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, PoisonError};

#[derive(Debug, Default)]
pub(crate) struct Claims {
    taken: Mutex<HashSet<PathBuf>>,
    freed: Condvar,
}

/// Gives the paths back when dropped.
#[derive(Debug)]
pub(crate) struct Claim<'a> {
    owner: &'a Claims,
    paths: Vec<PathBuf>,
}

impl Claims {
    /// Waits until nobody uses any of `paths`, then takes all of them at once, so two callers that
    /// need the same pair cannot block each other. Whoever holds a claim must not ask for another.
    pub fn claim(&self, paths: &[&Path]) -> Claim<'_> {
        let mut taken = self
            .freed
            .wait_while(super::lock(&self.taken), |taken| {
                paths.iter().any(|p| taken.contains(*p))
            })
            .unwrap_or_else(PoisonError::into_inner);
        let paths: Vec<PathBuf> = paths.iter().map(|p| p.to_path_buf()).collect();
        taken.extend(paths.iter().cloned());
        Claim { owner: self, paths }
    }

    /// Takes `path` if nobody uses it. Never waits, so also whoever holds a claim may ask.
    pub fn try_claim(&self, path: &Path) -> Option<Claim<'_>> {
        let new = super::lock(&self.taken).insert(path.to_path_buf());
        new.then(|| Claim {
            owner: self,
            paths: vec![path.to_path_buf()],
        })
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let mut taken = super::lock(&self.owner.taken);
        for path in &self.paths {
            taken.remove(path);
        }
        drop(taken);
        self.owner.freed.notify_all();
    }
}
