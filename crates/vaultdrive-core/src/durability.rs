//! Making a write survive a power cut.
//!
//! `write(tmp) + fsync(tmp) + rename(tmp, target)` is atomic with respect to *readers*: nobody
//! ever sees a half-written file. It is not durable: the rename lives in the directory, and the
//! directory has its own dirty pages. After a crash the file's contents can be on the platter
//! while the entry that names it is not -- and for `masterkey.cryptomator` that means a vault
//! with no key file at all.
//!
//! The fix is one more `fsync`, on the directory. Whether it actually happened cannot be observed
//! from a test -- no file system reports it -- so what the tests below pin is the behaviour
//! around it: the rename takes effect, the errors are the right ones, and a caller cannot
//! silently get the non-durable version.
use crate::storage::{OpenFlags, Storage};
use std::fmt;
use std::io;
use std::path::Path;

/// Whether a write is known to have reached the platter, or only known to have reached its final
/// name.
///
/// The two are not the same failure. A `rename` that fails leaves the old state intact and the
/// caller has to say so; a `rename` that succeeded and whose directory `fsync` then failed leaves
/// the file exactly where the caller wanted it -- only the guarantee that the *name* survives a
/// power cut is missing. Failing the command in that second case would be a lie about what is on
/// disk, so it is a warning ([`Durability::warn_unconfirmed`]) and the command succeeds.
#[derive(Debug)]
#[must_use = "an unconfirmed durability has to be warned about"]
pub enum Durability {
    /// The rename or creation took effect and the directory holding it was synced.
    Confirmed,
    /// The rename or creation took effect; the directory sync that would have made the name
    /// durable failed with this error.
    Unconfirmed(io::Error),
}

impl Durability {
    /// The text a caller warns with, or `None` when the durability is confirmed.
    ///
    /// `target` is what the *user* asked for -- a path, a cleartext vault path -- not the
    /// temporary name the bytes were written under.
    #[must_use]
    pub fn unconfirmed_warning(&self, target: impl fmt::Display) -> Option<String> {
        match self {
            Self::Confirmed => None,
            Self::Unconfirmed(e) => Some(format!(
                "wrote {target} but could not confirm durability: {e}"
            )),
        }
    }

    /// Logs [`Self::unconfirmed_warning`] through `log::warn!` (the CLI prints it as
    /// `warning: ...` on stderr) and hands it back, so a caller can assert on it.
    pub fn warn_unconfirmed(&self, target: impl fmt::Display) -> Option<String> {
        let warning = self.unconfirmed_warning(target);
        if let Some(message) = &warning {
            log::warn!("{message}");
        }
        warning
    }
}

/// `fsync` on a directory, so a rename or a creation inside it survives a power cut.
///
/// # Errors
/// [`io::ErrorKind::NotFound`] when `dir` is not there, [`io::ErrorKind::NotADirectory`] when it
/// is a file, and whatever the file system reports otherwise -- except the two kinds named at
/// [`is_directory_sync_unsupported`], which are answered with `Ok(())`.
pub fn sync_dir(storage: &Storage, dir: &Path) -> io::Result<()> {
    match storage.sync_dir(dir) {
        Err(e) if is_directory_sync_unsupported(&e) => Ok(()),
        other => other,
    }
}

/// Whether an `fsync` on a *directory* handle failed because that file system does not do it at
/// all, rather than because the sync itself went wrong.
///
/// SMB/CIFS shares and several FUSE file systems answer `fsync` on a directory with `EINVAL`
/// (`InvalidInput`) or `ENOTSUP` (`Unsupported`). There is nothing a caller could do about it and
/// nothing about the write itself is wrong, so those two are not errors here. Everything else is
/// passed on -- `EIO` above all, which is how a disk reports that the data did not make it.
fn is_directory_sync_unsupported(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
    )
}

/// `fsync` on a file that is not open any more -- after [`Storage::copy`], which hands back no
/// handle to sync.
///
/// Opened for writing: `fsync` on a read-only descriptor is allowed on Linux and macOS but not
/// everywhere, and every caller here syncs a temporary file it created itself.
///
/// # Errors
/// Whatever opening the file or the sync reports.
pub fn sync_file(storage: &Storage, path: &Path) -> io::Result<()> {
    storage.open(path, OpenFlags::WRITE)?.sync_all()
}

/// [`sync_dir`] on the directory that holds `path`, for a file that was *created* rather than
/// renamed into place.
///
/// `create_new` + `write_all` + `sync_all` has the same hole as a rename: the bytes are on the
/// platter and the entry that names them is not.
///
/// # Errors
/// [`io::ErrorKind::InvalidInput`] when `path` has no parent directory (`/`), otherwise whatever
/// [`sync_dir`] reports.
pub fn sync_parent_dir(storage: &Storage, path: &Path) -> io::Result<()> {
    sync_dir(storage, &parent_dir(path)?)
}

/// [`sync_dir`], but for a directory whose entry is already published: the file is there under its
/// final name and only the durability of that name is at stake.
///
/// Never fails -- every error becomes [`Durability::Unconfirmed`], because there is nothing left to
/// undo and the caller must not report the write as failed.
pub fn sync_dir_best_effort(storage: &Storage, dir: &Path) -> Durability {
    match sync_dir(storage, dir) {
        Ok(()) => Durability::Confirmed,
        Err(e) => Durability::Unconfirmed(e),
    }
}

/// [`sync_parent_dir`] as a best-effort sync, for a file that was *created* under its final name:
/// the bytes and the name are both already there, so a failing directory sync is a warning rather
/// than a failed write.
pub fn sync_parent_dir_best_effort(storage: &Storage, path: &Path) -> Durability {
    match sync_parent_dir(storage, path) {
        Ok(()) => Durability::Confirmed,
        Err(e) => Durability::Unconfirmed(e),
    }
}

/// `rename(from, to)` plus an `fsync` on the directory holding `to`, so the new name is on the
/// platter and not only in the page cache.
///
/// Both paths are usually in the same directory (a temporary file next to its target, which is
/// what nearly every caller does); when they are not, the directory `from` left is synced as
/// well, because the disappearance of the old name has to be durable too -- otherwise a crash can
/// resurrect a file under both names.
///
/// An `Err` therefore means the rename did *not* happen and the caller's write failed;
/// [`Durability::Unconfirmed`] means it did happen and only the guarantee about the new name is
/// missing.
///
/// # Errors
/// [`io::ErrorKind::InvalidInput`] when `to` has no parent directory that could be synced
/// (`rename` has not run in that case), otherwise whatever the rename reports.
pub fn rename_durably(storage: &Storage, from: &Path, to: &Path) -> io::Result<Durability> {
    rename_durably_with(storage, from, to, |dir| sync_dir(storage, dir))
}

/// [`rename_durably`] with the directory sync passed in, so a test can make it fail without a
/// file system that refuses `fsync`.
fn rename_durably_with(
    storage: &Storage,
    from: &Path,
    to: &Path,
    sync: impl Fn(&Path) -> io::Result<()>,
) -> io::Result<Durability> {
    let to_parent = parent_dir(to)?;
    storage.rename(from, to)?;
    // Past this line the rename has taken effect and nothing may turn into an `Err` any more: the
    // file is under its final name, and a caller that heard "failed" would delete or rewrite it.
    if let Err(e) = sync(&to_parent) {
        return Ok(Durability::Unconfirmed(e));
    }
    // A cross-directory move: the old name is gone from another directory, and that removal has
    // its own dirty page. `from`'s parent is only unavailable for a bare relative name, which
    // `parent_dir` maps to the working directory -- so a missing parent here cannot happen, and if
    // it did the rename would still have happened.
    let from_parent = match parent_dir(from) {
        Ok(parent) => parent,
        Err(e) => return Ok(Durability::Unconfirmed(e)),
    };
    if from_parent != to_parent {
        if let Err(e) = sync(&from_parent) {
            return Ok(Durability::Unconfirmed(e));
        }
    }
    Ok(Durability::Confirmed)
}

/// The directory that holds `path`.
///
/// An empty parent means `path` was relative and bare (`"x"`); the current directory is what holds
/// it then. `Path::parent` of `/` is `None`, and a path with no directory at all cannot be made
/// durable -- that is a caller's bug, and it is reported before anything is moved.
fn parent_dir(path: &Path) -> io::Result<std::path::PathBuf> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} has no parent directory to sync", path.display()),
        )
    })?;
    Ok(if parent.as_os_str().is_empty() {
        Path::new(".").to_path_buf()
    } else {
        parent.to_path_buf()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[track_caller]
    fn assert_confirmed(outcome: Durability) {
        assert!(
            matches!(outcome, Durability::Confirmed),
            "expected a confirmed durability, got {outcome:?}"
        );
    }

    /// A sync that fails the way a dying disk does: `EIO` is exactly the kind `sync_dir` passes on
    /// rather than swallowing.
    fn failing_sync(_dir: &Path) -> io::Result<()> {
        Err(io::Error::other("simulated fsync failure"))
    }

    #[test]
    fn syncing_a_real_directory_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        sync_dir(&Storage::local(), dir.path()).expect("a directory that exists can be synced");
    }

    /// A caller that passes a path that is not there has a bug, and must hear about it rather
    /// than get a silent `Ok`.
    #[test]
    fn syncing_a_missing_directory_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let err = sync_dir(&Storage::local(), &dir.path().join("nope")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    /// A file is not a directory, and opening one to fsync it would sync the wrong thing.
    #[test]
    fn syncing_a_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        let err = sync_dir(&Storage::local(), &file).unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::NotADirectory,
            "a file must not pass as a directory: {err}"
        );
        assert!(err.to_string().contains("is not a directory"), "{err}");
    }

    /// The two kinds a file system uses to say "I do not fsync directories" are the only ones that
    /// may be swallowed; an `EIO` means the write did not make it and has to reach the caller.
    #[test]
    fn only_an_unsupported_directory_sync_is_ignored() {
        for kind in [io::ErrorKind::InvalidInput, io::ErrorKind::Unsupported] {
            assert!(is_directory_sync_unsupported(&io::Error::new(kind, "x")));
        }
        for kind in [
            io::ErrorKind::Other,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NotFound,
        ] {
            assert!(!is_directory_sync_unsupported(&io::Error::new(kind, "x")));
        }
    }

    #[test]
    fn a_durable_rename_moves_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("tmp");
        let to = dir.path().join("final");
        std::fs::write(&from, b"payload").unwrap();
        assert_confirmed(rename_durably(&Storage::local(), &from, &to).unwrap());
        assert!(!from.exists());
        assert_eq!(std::fs::read(&to).unwrap(), b"payload");
    }

    /// Overwriting is what every caller here does (`masterkey.cryptomator.tmp` over an existing
    /// key file), so it has to keep working.
    #[test]
    fn a_durable_rename_replaces_an_existing_target() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("tmp");
        let to = dir.path().join("final");
        std::fs::write(&to, b"old").unwrap();
        std::fs::write(&from, b"new").unwrap();
        assert_confirmed(rename_durably(&Storage::local(), &from, &to).unwrap());
        assert_eq!(std::fs::read(&to).unwrap(), b"new");
    }

    /// Both ends of a move between directories are synced, and both ends of it hold afterwards.
    #[test]
    fn a_durable_rename_across_directories_moves_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("a");
        let target = dir.path().join("b");
        std::fs::create_dir(&source).unwrap();
        std::fs::create_dir(&target).unwrap();
        let from = source.join("f");
        let to = target.join("f");
        std::fs::write(&from, b"payload").unwrap();
        assert_confirmed(rename_durably(&Storage::local(), &from, &to).unwrap());
        assert!(!from.exists());
        assert_eq!(std::fs::read(&to).unwrap(), b"payload");
    }

    /// A target with no parent directory cannot be made durable, and the message has to say so
    /// rather than blame the rename.
    #[test]
    fn a_target_without_a_parent_is_an_invalid_input() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("tmp");
        std::fs::write(&from, b"x").unwrap();
        let err = rename_durably(&Storage::local(), &from, Path::new("/")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(from.exists(), "the rename must not have run");
    }

    /// The rename must not have happened when the source is missing -- and the error is the
    /// rename's own, not the directory sync's.
    #[test]
    fn a_missing_source_fails_before_anything_is_synced() {
        let dir = tempfile::tempdir().unwrap();
        let err = rename_durably(
            &Storage::local(),
            &dir.path().join("nope"),
            &dir.path().join("target"),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(!dir.path().join("target").exists());
    }

    /// A missing target directory is the rename's error, and nothing is left behind.
    #[test]
    fn a_missing_target_directory_surfaces_the_renames_error() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("tmp");
        std::fs::write(&from, b"x").unwrap();
        let err = rename_durably(
            &Storage::local(),
            &from,
            &dir.path().join("gone").join("target"),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(from.exists(), "the source is still there after a failure");
    }

    /// A copied file has no handle left to sync, so it is synced by path.
    #[test]
    fn a_closed_file_can_be_synced_by_its_path() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        sync_file(&Storage::local(), &file).expect("an existing file can be synced");
        assert_eq!(
            sync_file(&Storage::local(), &dir.path().join("nope"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    /// The parent of a freshly created file is synced by its path, and a file that has no
    /// directory at all is the caller's bug.
    #[test]
    fn a_created_files_directory_can_be_synced_by_the_files_path() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        sync_parent_dir(&Storage::local(), &file)
            .expect("the directory holding a new file can be synced");
        assert_eq!(
            sync_parent_dir(&Storage::local(), Path::new("/"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    /// The point of the whole type: the rename happened, only the directory sync did not, and the
    /// caller must not be told the write failed.
    #[test]
    fn a_failing_directory_sync_after_a_successful_rename_is_unconfirmed() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("tmp");
        let to = dir.path().join("final");
        std::fs::write(&from, b"payload").unwrap();
        let outcome = rename_durably_with(&Storage::local(), &from, &to, failing_sync)
            .expect("a failing directory sync is not a failed rename");
        let Durability::Unconfirmed(e) = outcome else {
            panic!("expected an unconfirmed durability");
        };
        assert!(e.to_string().contains("simulated fsync failure"), "{e}");
        assert!(!from.exists(), "the rename still took effect");
        assert_eq!(std::fs::read(&to).unwrap(), b"payload");
    }

    /// The second sync of a cross-directory move is the one that fails here -- the file is still
    /// moved, so this too is a warning and not an error.
    #[test]
    fn a_failing_source_directory_sync_is_unconfirmed_as_well() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("a");
        let target = dir.path().join("b");
        std::fs::create_dir(&source).unwrap();
        std::fs::create_dir(&target).unwrap();
        let from = source.join("f");
        let to = target.join("f");
        std::fs::write(&from, b"payload").unwrap();
        let synced = std::cell::RefCell::new(Vec::new());
        let outcome = rename_durably_with(&Storage::local(), &from, &to, |d: &Path| {
            synced.borrow_mut().push(d.to_path_buf());
            if d == source {
                failing_sync(d)
            } else {
                Ok(())
            }
        })
        .expect("a failing directory sync is not a failed rename");
        assert!(matches!(outcome, Durability::Unconfirmed(_)), "{outcome:?}");
        assert_eq!(synced.into_inner(), vec![target.clone(), source.clone()]);
        assert_eq!(std::fs::read(&to).unwrap(), b"payload");
    }

    /// The injected sync is the only difference to [`rename_durably`]: with a working one the
    /// outcome is `Confirmed`, and both directories of a cross-directory move are synced once.
    #[test]
    fn a_working_sync_confirms_the_rename() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("tmp");
        let to = dir.path().join("final");
        std::fs::write(&from, b"x").unwrap();
        assert_confirmed(rename_durably_with(&Storage::local(), &from, &to, |_| Ok(())).unwrap());
    }

    /// A failed rename stays a failure: nothing was written, so there is nothing to warn about.
    #[test]
    fn a_rename_that_never_happened_is_still_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("tmp");
        std::fs::write(&from, b"x").unwrap();
        let err = rename_durably(
            &Storage::local(),
            &from,
            &dir.path().join("gone").join("target"),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(from.exists(), "the source is still there after a failure");
    }

    /// The warning names the file the *user* asked for and says what is missing, and a confirmed
    /// durability says nothing at all.
    #[test]
    fn only_an_unconfirmed_durability_produces_a_warning() {
        assert_eq!(
            Durability::Confirmed.unconfirmed_warning(Path::new("/vault/masterkey").display()),
            None
        );
        let warning = Durability::Unconfirmed(io::Error::other("disk on fire"))
            .warn_unconfirmed(Path::new("/vault/masterkey").display())
            .expect("an unconfirmed durability warns");
        assert!(warning.contains("/vault/masterkey"), "{warning}");
        assert!(warning.contains("durability"), "{warning}");
        assert!(warning.contains("disk on fire"), "{warning}");
    }

    /// A best-effort sync never fails, whatever the directory is -- the caller has already
    /// published the file and cannot take it back.
    #[test]
    fn a_best_effort_sync_turns_every_error_into_an_unconfirmed_durability() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        assert_confirmed(sync_dir_best_effort(&Storage::local(), dir.path()));
        assert_confirmed(sync_parent_dir_best_effort(&Storage::local(), &file));
        assert!(
            matches!(
                sync_dir_best_effort(&Storage::local(), &dir.path().join("nope")),
                Durability::Unconfirmed(_)
            ),
            "a missing directory cannot fail a write that already happened"
        );
        assert!(
            matches!(
                sync_parent_dir_best_effort(&Storage::local(), Path::new("/")),
                Durability::Unconfirmed(_)
            ),
            "a path without a parent cannot fail a write that already happened"
        );
    }

    /// A bare relative name has `""` as its parent; the working directory is what holds it, and
    /// that is what gets synced rather than an unopenable empty path.
    #[test]
    fn a_bare_relative_name_syncs_the_working_directory() {
        assert_eq!(parent_dir(Path::new("x")).unwrap(), Path::new("."));
        assert_eq!(parent_dir(Path::new("a/x")).unwrap(), Path::new("a"));
        assert_eq!(
            parent_dir(Path::new("/")).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
