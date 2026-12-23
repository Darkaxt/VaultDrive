//! Asks git which files it tracks. Only `ls-files` and `rev-parse` are ever run:
//! they change nothing in the repository.
use std::collections::{BTreeSet, HashMap};
use std::ops::Bound;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Before git is asked a second time.
const RETRY_AFTER: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tracked {
    Yes,
    No,
    /// Git gave no answer: the reason.
    Unknown(String),
}

/// Remembers the answer per repository.
pub struct Git {
    program: PathBuf,
    /// Accept repositories whose files belong to another Windows user, as on drives without owners.
    trust_owner: bool,
    repositories: HashMap<PathBuf, Result<BTreeSet<String>, String>>,
}

impl Git {
    pub fn new(program: impl Into<PathBuf>, trust_owner: bool) -> Self {
        Self {
            program: program.into(),
            trust_owner,
            repositories: HashMap::new(),
        }
    }

    /// Whether the repository at `repository` tracks `path` (relative) or, if that is a folder, a
    /// file in it.
    pub fn tracks(&mut self, repository: &Path, path: &str) -> Tracked {
        if !self.repositories.contains_key(repository) {
            // A virtual drive under load can refuse one call and answer the next. The answer counts
            // for the whole repository, so a refusal is checked once more.
            let files = self.list(repository).or_else(|_| {
                std::thread::sleep(RETRY_AFTER);
                self.list(repository)
            });
            self.repositories.insert(repository.to_owned(), files);
        }
        match &self.repositories[repository] {
            Err(why) => Tracked::Unknown(why.clone()),
            Ok(files) => {
                let path = fold(path);
                if files.contains(&path) {
                    return Tracked::Yes;
                }
                let prefix = path + "/";
                let first = files
                    .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
                    .next();
                if first.is_some_and(|f| f.starts_with(&prefix)) {
                    Tracked::Yes
                } else {
                    Tracked::No
                }
            }
        }
    }

    fn list(&self, repository: &Path) -> Result<BTreeSet<String>, String> {
        let files = self.run(repository, &["ls-files", "-z", "--cached"])?;
        // without its index git lists nothing and calls that a success
        let index = self.run(repository, &["rev-parse", "--git-path", "index"])?;
        let index = repository.join(String::from_utf8_lossy(&index).trim_end());
        match index.try_exists() {
            Ok(true) => {}
            Ok(false) => return Err("the repository has no index (list of tracked files)".into()),
            Err(e) => return Err(format!("the index of the repository cannot be read: {e}")),
        }
        Ok(files
            .split(|b| *b == 0)
            .filter(|name| !name.is_empty())
            .map(|name| fold(&String::from_utf8_lossy(name)))
            .collect())
    }

    fn run(&self, repository: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
        let mut command = Command::new(&self.program);
        for (name, _) in std::env::vars_os() {
            if name
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("GIT_")
            {
                command.env_remove(name);
            }
        }
        // A damaged `.git` must be an error. Without the ceiling git would go on to look for a
        // repository further up and answer for that one.
        if let Some(parent) = repository.parent() {
            command.env("GIT_CEILING_DIRECTORIES", parent);
        }
        command.env("GIT_OPTIONAL_LOCKS", "0");
        // the repository's own settings must not start a program
        command.args(["-c", "core.fsmonitor=false"]);
        if self.trust_owner {
            let path = repository.to_string_lossy().replace('\\', "/");
            command.args(["-c", &format!("safe.directory={path}")]);
        }
        let output = command
            .arg("-C")
            .arg(repository)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("git could not be started: {e}"))?;
        if !output.status.success() {
            let message = String::from_utf8_lossy(&output.stderr);
            let first = message.lines().next().unwrap_or("no message");
            return Err(format!("git failed: {first}"));
        }
        Ok(output.stdout)
    }
}

/// Git compares names exactly, Windows does not: `Bin` on disk may be tracked as `bin`.
fn fold(path: &str) -> String {
    path.replace('\\', "/").to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in for git that fails `failures` times and then tracks `bin/kept.txt`.
    fn failing_git(folder: &Path, failures: usize) -> PathBuf {
        for n in 0..failures {
            std::fs::write(folder.join(format!("fail{n}")), "").unwrap();
        }
        let script = folder.join("git.cmd");
        let text = "@echo off\r\n\
            for %%f in (\"%~dp0fail*\") do (del \"%%f\" & echo refused 1>&2 & exit /b 128)\r\n\
            echo %* | %SystemRoot%\\System32\\find.exe \"rev-parse\" >nul && (echo index& exit /b 0)\r\n\
            echo bin/kept.txt\r\n";
        std::fs::write(folder.join("index"), "").unwrap();
        std::fs::write(&script, text).unwrap();
        script
    }

    #[test]
    fn a_passing_failure_of_git_is_asked_again_a_lasting_one_is_reported() {
        let folder = tempfile::tempdir().unwrap();
        let mut git = Git::new(failing_git(folder.path(), 1), false);
        assert_eq!(git.tracks(folder.path(), "bin"), Tracked::Yes);
        assert_eq!(git.tracks(folder.path(), "obj"), Tracked::No);

        let mut git = Git::new(failing_git(folder.path(), 2), false);
        assert!(matches!(
            git.tracks(folder.path(), "bin"),
            Tracked::Unknown(why) if why.contains("refused")
        ));
    }
}
