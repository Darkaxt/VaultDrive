//! Persistent per-vault list of ciphertext files open for writing (D8, D14).
//!
//! Stored in local application data (never inside the vault) so it survives the backing storage
//! vanishing (S3) and never triggers cloud uploads. Entries are vault-relative ciphertext paths
//! only; no cleartext names ever touch disk.
use crate::lock;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use vaultdrive_core::fs::WriteList;

#[derive(Debug)]
struct State {
    open_path: PathBuf,
    check_path: PathBuf,
    file: File,
    /// Active vault-relative ciphertext paths and their reference counts.
    active: HashMap<String, usize>,
}

/// Append-only per-vault write list, flushed per entry and rewritten when empty.
#[derive(Debug)]
pub struct HostWriteList {
    vault_path: PathBuf,
    state: Mutex<State>,
}

impl HostWriteList {
    /// Opens the write list for `vault_path` under local application data.
    /// Any entries left from an unclean stop are moved to the `.check` list.
    /// Returns `(list, check_count)` where `check_count` is the total number of entries in `.check`.
    pub fn open(vault_path: &Path) -> io::Result<(Self, usize)> {
        Self::in_dir(&default_storage_dir(), vault_path)
    }

    /// Like [`Self::open`], storing the list files inside `dir` (for tests).
    pub fn in_dir(dir: &Path, vault_path: &Path) -> io::Result<(Self, usize)> {
        std::fs::create_dir_all(dir)?;
        let vault_path = std::path::absolute(vault_path).unwrap_or_else(|_| vault_path.to_path_buf());
        let id = vault_id(&vault_path);
        let open_path = dir.join(format!("{id}.open"));
        let check_path = dir.join(format!("{id}.check"));

        let leftover = replay_open_file(&open_path)?;
        let mut check_entries = read_check_file(&check_path)?;
        if !leftover.is_empty() {
            check_entries.extend(leftover);
            write_check_file(&check_path, &check_entries)?;
        }
        let check_count = check_entries.len();

        let file = open_fresh_append(&open_path)?;
        let list = Self {
            vault_path,
            state: Mutex::new(State {
                open_path,
                check_path,
                file,
                active: HashMap::new(),
            }),
        };
        Ok((list, check_count))
    }

    /// Number of ciphertext files still on the active write list (e.g. after a forced lock, D14).
    pub fn remaining(&self) -> usize {
        lock(&self.state).active.len()
    }

    /// Snapshot of entries currently on the `.check` list (relative ciphertext paths).
    pub fn check_entries(&self) -> io::Result<Vec<String>> {
        let path = lock(&self.state).check_path.clone();
        Ok(read_check_file(&path)?.into_iter().collect())
    }

    fn relative(&self, ciphertext_path: &Path) -> io::Result<String> {
        let abs = std::path::absolute(ciphertext_path)
            .unwrap_or_else(|_| ciphertext_path.to_path_buf());
        let rel = abs
            .strip_prefix(&self.vault_path)
            .unwrap_or(ciphertext_path);
        let text = rel.to_string_lossy().replace('\\', "/");
        if text.contains('\n') || text.contains('\r') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ciphertext path contains line break",
            ));
        }
        Ok(text)
    }
}

impl WriteList for HostWriteList {
    fn add(&self, ciphertext_path: &Path) -> io::Result<()> {
        let rel = self.relative(ciphertext_path)?;
        let mut state = lock(&self.state);
        writeln!(state.file, "+{rel}")?;
        state.file.sync_data()?;
        *state.active.entry(rel).or_insert(0) += 1;
        Ok(())
    }

    fn remove(&self, ciphertext_path: &Path) -> io::Result<()> {
        let rel = self.relative(ciphertext_path)?;
        let mut state = lock(&self.state);
        if let Some(count) = state.active.get_mut(&rel) {
            if *count <= 1 {
                state.active.remove(&rel);
            } else {
                *count -= 1;
                return Ok(());
            }
        }
        if state.active.is_empty() {
            state.file.set_len(0)?;
            state.file.sync_data()?;
        } else {
            writeln!(state.file, "-{rel}")?;
            state.file.sync_data()?;
        }
        Ok(())
    }
}

fn default_storage_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("VaultDrive")
        .join("write-lists")
}

fn vault_id(vault_path: &Path) -> String {
    let normalized = vault_path.to_string_lossy().to_ascii_lowercase();
    let digest = Sha256::digest(normalized.as_bytes());
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

fn replay_open_file(path: &Path) -> io::Result<BTreeSet<String>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(e),
    };
    let mut active = BTreeSet::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix('+') {
            if !rest.is_empty() {
                active.insert(rest.to_string());
            }
        } else if let Some(rest) = line.strip_prefix('-') {
            active.remove(rest);
        }
    }
    Ok(active)
}

fn read_check_file(path: &Path) -> io::Result<BTreeSet<String>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(e),
    };
    Ok(text
        .lines()
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

fn write_check_file(path: &Path, entries: &BTreeSet<String>) -> io::Result<()> {
    let mut content = String::new();
    for entry in entries {
        content.push_str(entry);
        content.push('\n');
    }
    let tmp = path.with_extension("check.tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(tmp, path)
}

fn open_fresh_append(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    f.sync_all()?;
    OpenOptions::new().append(true).open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_remove_and_rewrite_when_empty() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir(&vault).unwrap();
        let store = dir.path().join("lists");

        let (list, check) = HostWriteList::in_dir(&store, &vault).unwrap();
        assert_eq!(check, 0);
        let a = vault.join("d/AA/BBBB/fileA.c9r");
        let b = vault.join("d/AA/BBBB/fileB.c9r");
        list.add(&a).unwrap();
        list.add(&b).unwrap();
        assert_eq!(list.remaining(), 2);
        list.remove(&a).unwrap();
        assert_eq!(list.remaining(), 1);
        list.remove(&b).unwrap();
        assert_eq!(list.remaining(), 0);
        let open_path = lock(&list.state).open_path.clone();
        assert_eq!(std::fs::metadata(&open_path).unwrap().len(), 0, "rewritten when empty");
    }

    #[test]
    fn leftovers_move_to_check_list_on_next_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir(&vault).unwrap();
        let store = dir.path().join("lists");

        let (list, check) = HostWriteList::in_dir(&store, &vault).unwrap();
        assert_eq!(check, 0);
        let a = vault.join("d/AA/BBBB/fileA.c9r");
        let b = vault.join("d/AA/BBBB/fileB.c9r");
        list.add(&a).unwrap();
        list.add(&b).unwrap();
        list.remove(&a).unwrap();
        // Simulate crash: `b` stays on the active list.
        drop(list);

        let (list2, check2) = HostWriteList::in_dir(&store, &vault).unwrap();
        assert_eq!(check2, 1);
        assert_eq!(list2.check_entries().unwrap(), vec!["d/AA/BBBB/fileB.c9r"]);
        assert_eq!(list2.remaining(), 0);
        // Kept across another unlock until the owner decides.
        drop(list2);
        let (_list3, check3) = HostWriteList::in_dir(&store, &vault).unwrap();
        assert_eq!(check3, 1);
    }
}
