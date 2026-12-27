//! Persistent per-vault list of ciphertext files open for writing (D8, D14, Point 10).
//!
//! Stored in local application data (never inside the vault) so it survives the backing storage
//! vanishing (S3) and never triggers cloud uploads. Entries are vault-relative ciphertext paths
//! only; no cleartext names ever touch disk. The `.open` file is held with read-only sharing so a
//! second read/write mount of the same vault is refused instead of corrupting the first's list.
use crate::lock;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use vaultdrive_core::fs::WriteList;

#[derive(Debug)]
struct State {
    #[allow(dead_code)]
    open_path: PathBuf,
    check_path: PathBuf,
    beacon_path: PathBuf,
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
        Self::in_dir(&storage_dir()?, vault_path)
    }

    /// Like [`Self::open`], storing the list files inside `dir` (for tests).
    pub fn in_dir(dir: &Path, vault_path: &Path) -> io::Result<(Self, usize)> {
        std::fs::create_dir_all(dir)?;
        // Junctions, substituted drives and short names lead to the same vault and must find the same
        // list, so that has its name from where the folder really is.
        let id = vault_id(&std::fs::canonicalize(vault_path)?);
        let vault_path = std::path::absolute(vault_path)?;
        let open_path = dir.join(format!("{id}.open"));
        let check_path = dir.join(format!("{id}.check"));
        let beacon_path = dir.join(format!("{id}.beacon"));

        let mut file = open_exclusive_writer(&open_path)?;
        let leftover = replay_open_handle(&mut file)?;
        let mut check_entries = read_check_file(&check_path)?;
        if !leftover.is_empty() {
            check_entries.extend(leftover);
            write_check_file(&check_path, &check_entries)?;
        }
        let check_count = check_entries.len();

        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.sync_all()?;

        let list = Self {
            vault_path,
            state: Mutex::new(State {
                open_path,
                check_path,
                beacon_path,
                file,
                active: HashMap::new(),
            }),
        };
        Ok((list, check_count))
    }

    /// Remembers the id of the beacon this program writes, and returns the one before it: if that ended
    /// without locking the vault, its beacon still says what it had open.
    pub fn replace_beacon(&self, id: &str) -> io::Result<Option<String>> {
        let path = lock(&self.state).beacon_path.clone();
        let before = match std::fs::read_to_string(&path) {
            Ok(before) => Some(before),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        std::fs::write(&path, id)?;
        Ok(before)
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
        let abs = std::path::absolute(ciphertext_path)?;
        let rel = abs
            .strip_prefix(&self.vault_path)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a file outside the vault"))?;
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
        state.file.seek(SeekFrom::End(0))?;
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
            state.file.seek(SeekFrom::Start(0))?;
            state.file.sync_data()?;
        } else {
            state.file.seek(SeekFrom::End(0))?;
            writeln!(state.file, "-{rel}")?;
            state.file.sync_data()?;
        }
        Ok(())
    }
}

/// Opens `.open` allowing other processes read-only access so only one read/write mount can own
/// the vault at a time (Point 10).
fn open_exclusive_writer(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        opts.share_mode(FILE_SHARE_READ);
    }
    opts.open(path).map_err(|e| {
        const ERROR_SHARING_VIOLATION: i32 = 32;
        if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
            io::Error::new(
                io::ErrorKind::ResourceBusy,
                "the vault is already open for writing",
            )
        } else {
            e
        }
    })
}

/// There is no other place to fall back to: the next start would not look there.
fn storage_dir() -> io::Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LOCALAPPDATA is not set"))?;
    Ok(PathBuf::from(base).join("VaultDrive").join("write-lists"))
}

fn vault_id(vault_path: &Path) -> String {
    let normalized = vault_path.to_string_lossy().to_lowercase();
    let digest = Sha256::digest(normalized.as_bytes());
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

fn replay_open_handle(file: &mut File) -> io::Result<BTreeSet<String>> {
    file.seek(SeekFrom::Start(0))?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    let mut active = BTreeSet::new();
    // A last line without its end was cut off, and what it announces never happened.
    let whole = text.rsplit_once('\n').map_or("", |(whole, _)| whole);
    for line in whole.lines() {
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
        assert_eq!(
            std::fs::metadata(&open_path).unwrap().len(),
            0,
            "rewritten when empty"
        );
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
        drop(list);

        let (list2, check2) = HostWriteList::in_dir(&store, &vault).unwrap();
        assert_eq!(check2, 1);
        assert_eq!(list2.check_entries().unwrap(), vec!["d/AA/BBBB/fileB.c9r"]);
        assert_eq!(list2.remaining(), 0);
        drop(list2);
        let (_list3, check3) = HostWriteList::in_dir(&store, &vault).unwrap();
        assert_eq!(check3, 1);
    }

    #[cfg(windows)]
    #[test]
    fn second_writer_is_refused_while_first_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir(&vault).unwrap();
        let store = dir.path().join("lists");

        let (first, _) = HostWriteList::in_dir(&store, &vault).unwrap();
        first.add(&vault.join("d/AA/BBBB/live.c9r")).unwrap();
        let err = HostWriteList::in_dir(&store, &vault).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ResourceBusy);
        assert!(err.to_string().contains("already open for writing"));
        assert!(first.check_entries().unwrap().is_empty());
        drop(first);

        // Once the first releases its handle, the next open succeeds and moves the leftover.
        let (second, check) = HostWriteList::in_dir(&store, &vault).unwrap();
        assert_eq!(check, 1);
        assert_eq!(second.check_entries().unwrap(), vec!["d/AA/BBBB/live.c9r"]);
    }

    #[test]
    fn a_line_that_was_cut_off_is_no_entry() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir(&vault).unwrap();
        let store = dir.path().join("lists");
        let (list, _) = HostWriteList::in_dir(&store, &vault).unwrap();
        list.add(&vault.join("d/AA/BBBB/f.c9r")).unwrap();
        let open_path = lock(&list.state).open_path.clone();
        drop(list);
        let mut text = std::fs::read_to_string(&open_path).unwrap();
        text.push_str("+d/AA/BB");
        std::fs::write(&open_path, text).unwrap();
        let (list, check) = HostWriteList::in_dir(&store, &vault).unwrap();
        assert_eq!(check, 1);
        assert_eq!(list.check_entries().unwrap(), ["d/AA/BBBB/f.c9r"]);
    }

    #[cfg(windows)]
    #[test]
    fn a_vault_is_the_same_through_a_junction() {
        let dir = tempfile::tempdir().unwrap();
        let (vault, junction) = (dir.path().join("vault"), dir.path().join("junction"));
        std::fs::create_dir(&vault).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .args([&junction, &vault])
            .output()
            .unwrap();
        assert!(made.status.success());
        let store = dir.path().join("lists");

        let (first, _) = HostWriteList::in_dir(&store, &junction).unwrap();
        first.add(&junction.join("d/AA/BBBB/f.c9r")).unwrap();
        let err = HostWriteList::in_dir(&store, &vault).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ResourceBusy);
        drop(first);
        let (second, check) = HostWriteList::in_dir(&store, &vault).unwrap();
        assert_eq!(check, 1);
        assert_eq!(second.check_entries().unwrap(), ["d/AA/BBBB/f.c9r"]);
        second.add(&dir.path().join("elsewhere.c9r")).unwrap_err();
    }
}
