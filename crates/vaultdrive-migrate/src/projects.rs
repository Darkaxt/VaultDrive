//! Decides what happens to each entry: which folders are projects and become one zip each, and which
//! build folders are left out.
use crate::decisions::{Decision, Resolved};
use crate::git::{Git, Tracked};
use crate::walk::{join, name_of, parent_of, Entry, Kind};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Every entry is in exactly one of these.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "bucket", rename_all = "lowercase")]
pub enum Bucket {
    Copy,
    /// Part of the zip of a project (index into [`Classified::projects`]).
    Zip {
        project: usize,
    },
    Exclude {
        reason: String,
    },
    Fail {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    pub path: String,
    /// Where the zip goes, relative to the target.
    pub zip: String,
    /// What made it a project.
    pub markers: Vec<String>,
    pub files: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Question {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct Classified {
    pub buckets: Vec<Bucket>,
    pub projects: Vec<Project>,
    pub questions: Vec<Question>,
    pub notes: Vec<String>,
}

fn is_gradle(name: &str) -> bool {
    [
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    ]
    .contains(&name)
}

fn is_dotnet(name: &str) -> bool {
    [".sln", ".slnx", ".csproj", ".fsproj", ".vbproj"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

/// `name` in lower case.
fn is_project_marker(name: &str) -> bool {
    [
        ".git",
        "cargo.toml",
        "package.json",
        "pom.xml",
        "pyproject.toml",
        "setup.py",
        "go.mod",
        "cmakelists.txt",
    ]
    .contains(&name)
        || is_gradle(name)
        || is_dotnet(name)
}

/// The test for the marker that makes a folder called `name` (lower case) a build folder when it lies
/// next to it.
fn build_folder_marker(name: &str) -> Option<fn(&str) -> bool> {
    match name {
        "node_modules" => Some(|n| n == "package.json"),
        "target" => Some(|n| n == "cargo.toml"),
        "bin" | "obj" => Some(is_dotnet),
        "build" | ".gradle" => Some(is_gradle),
        _ => None,
    }
}

struct Classifier<'a> {
    source: &'a Path,
    entries: &'a [Entry],
    /// The entries directly inside each folder; the source itself is the empty path.
    children: HashMap<&'a str, Vec<usize>>,
    /// Folders that hold a `.git`.
    repositories: HashSet<&'a str>,
    decisions: &'a Resolved,
    git: &'a mut Git,
    zip_names: HashSet<String>,
    out: Classified,
}

#[derive(Clone)]
enum Inherited {
    Nothing,
    Project(usize),
    Excluded(String),
}

pub fn classify(
    source: &Path,
    entries: &[Entry],
    decisions: &Resolved,
    git: &mut Git,
) -> Classified {
    let mut children: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut repositories = HashSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let parent = parent_of(&entry.path);
        children.entry(parent).or_default().push(index);
        if entry.name().eq_ignore_ascii_case(".git") {
            repositories.insert(parent);
        }
    }
    let mut classifier = Classifier {
        source,
        entries,
        children,
        repositories,
        decisions,
        git,
        zip_names: HashSet::new(),
        out: Classified {
            buckets: vec![Bucket::Copy; entries.len()],
            ..Default::default()
        },
    };
    classifier.run();
    classifier.out
}

impl<'a> Classifier<'a> {
    fn run(&mut self) {
        let markers = self.markers_in("");
        if !markers.is_empty() {
            self.out.notes.push(format!(
                "The source itself looks like a project ({}). It is not made one zip.",
                markers.join(", ")
            ));
        }
        self.folder("", &Inherited::Nothing);
    }

    fn names_in(&self, folder: &str) -> impl Iterator<Item = String> + '_ {
        let children = self.children.get(folder).map_or(&[][..], Vec::as_slice);
        children
            .iter()
            .map(|i| self.entries[*i].name().to_lowercase())
    }

    fn markers_in(&self, folder: &str) -> Vec<String> {
        self.names_in(folder)
            .filter(|name| is_project_marker(name))
            .collect()
    }

    fn folder(&mut self, path: &str, inherited: &Inherited) {
        for index in self.children.get(path).cloned().unwrap_or_default() {
            self.entry(index, inherited);
        }
    }

    fn entry(&mut self, index: usize, inherited: &Inherited) {
        let entries: &'a [Entry] = self.entries;
        let entry = &entries[index];
        let decision = self.decisions.get(&entry.path);
        let mut state = inherited.clone();
        if !matches!(state, Inherited::Excluded(_)) {
            if let Some(decision) = decision.filter(|d| d.leaves_out()) {
                if self.may_leave_out(entry, decision) {
                    state = Inherited::Excluded("decided by the owner".into());
                }
            } else if entry.is_dir() {
                if let Some(reason) = self.build_folder(entry, decision) {
                    state = Inherited::Excluded(reason);
                }
            }
        }
        if let Inherited::Excluded(reason) = &state {
            self.out.buckets[index] = Bucket::Exclude {
                reason: reason.clone(),
            };
            self.folder(&entry.path, &state);
            return;
        }
        if entry.kind == Kind::Link {
            let target = entry.link_target.as_deref().unwrap_or("unknown target");
            self.out.buckets[index] = Bucket::Exclude {
                reason: format!("link to {target}, not followed"),
            };
            return;
        }
        if entry.is_dir() {
            if let Inherited::Nothing = state {
                if let Some(project) = self.project(entry, decision) {
                    state = Inherited::Project(project);
                }
            } else if decision == Some(Decision::Zip) {
                self.out.notes.push(format!(
                    "`{}` is already part of the zip of a project.",
                    entry.path
                ));
            }
        }
        self.out.buckets[index] = match (&entry.error, &state) {
            (Some(reason), _) => Bucket::Fail {
                reason: reason.clone(),
            },
            (None, Inherited::Project(project)) => {
                let project_entry = &mut self.out.projects[*project];
                if entry.kind == Kind::File {
                    project_entry.files += 1;
                    project_entry.bytes += entry.size;
                }
                Bucket::Zip { project: *project }
            }
            (None, _) => Bucket::Copy,
        };
        self.folder(&entry.path, &state);
    }

    /// A decision to leave something out was made with what was known then. Now git may see more.
    fn may_leave_out(&mut self, entry: &Entry, decision: Decision) -> bool {
        if decision == Decision::ExcludeAll || entry.kind == Kind::Link {
            return true;
        }
        let reason = if self.holds_repository(&entry.path) {
            "it contains a git repository of its own"
        } else if self.tracked(&entry.path) == Tracked::Yes {
            "git tracks files in it"
        } else {
            return true;
        };
        self.out.questions.push(Question {
            path: entry.path.clone(),
            reason: format!(
                "is to be left out, but {reason}; delete the decision or make it `exclude-all`"
            ),
        });
        false
    }

    /// Why this folder is left out as a build folder, if it is.
    fn build_folder(&mut self, entry: &Entry, decision: Option<Decision>) -> Option<String> {
        let is_marker = build_folder_marker(&entry.name().to_lowercase())?;
        let parent = parent_of(&entry.path);
        let marker = self.names_in(parent).find(|name| is_marker(name))?;
        if decision == Some(Decision::Keep) {
            return None;
        }
        let doubt = if let Some(why) = &entry.error {
            Some(why.clone())
        } else if self.holds_repository(&entry.path) {
            Some("it contains a git repository of its own (`keep` or `exclude-all`)".to_owned())
        } else {
            match self.tracked(&entry.path) {
                Tracked::No => None,
                Tracked::Yes => {
                    self.out
                        .notes
                        .push(format!("`{}` is kept: git tracks files in it.", entry.path));
                    return None;
                }
                Tracked::Unknown(why) => Some(why),
            }
        };
        match doubt {
            None => Some(format!("build folder of {marker}")),
            Some(why) => {
                self.out.questions.push(Question {
                    path: entry.path.clone(),
                    reason: format!("looks like the build folder of {marker}, but: {why}"),
                });
                None
            }
        }
    }

    fn holds_repository(&self, folder: &str) -> bool {
        let prefix = format!(r"{folder}\");
        self.repositories
            .iter()
            .any(|r| *r == folder || r.starts_with(&prefix))
    }

    /// Asks every repository around `path`, also those around the whole source: one inside another
    /// does not stop the outer one from tracking files there.
    fn tracked(&mut self, path: &str) -> Tracked {
        let mut around = Vec::new();
        let mut doubt = None;
        let mut above = path;
        while !above.is_empty() {
            above = parent_of(above);
            if self.repositories.contains(above) {
                let inside = path[above.len()..].trim_start_matches('\\');
                around.push((self.source.join(above), inside.to_owned()));
            }
        }
        for folder in self.source.ancestors().skip(1) {
            match folder.join(".git").try_exists() {
                Ok(false) => {}
                Ok(true) => {
                    let inside = self.source.join(path);
                    let inside = inside.strip_prefix(folder).unwrap_or(&inside);
                    around.push((folder.to_owned(), inside.to_string_lossy().into_owned()));
                }
                Err(e) => {
                    let place = folder.display();
                    doubt = Some(format!("cannot see whether {place} is a repository: {e}"));
                }
            }
        }
        for (repository, inside) in around {
            match self.git.tracks(&repository, &inside) {
                Tracked::Yes => return Tracked::Yes,
                Tracked::No => {}
                Tracked::Unknown(why) => doubt = Some(why),
            }
        }
        doubt.map_or(Tracked::No, Tracked::Unknown)
    }

    fn project(&mut self, entry: &Entry, decision: Option<Decision>) -> Option<usize> {
        let mut markers = self.markers_in(&entry.path);
        match decision {
            Some(Decision::Plain) => return None,
            Some(Decision::Zip) => markers.push("decided by the owner".into()),
            _ if markers.is_empty() => return None,
            _ => {}
        }
        let parent = parent_of(&entry.path);
        let taken: HashSet<String> = self.names_in(parent).collect();
        let name = name_of(&entry.path);
        let zip = (1..)
            .map(|n| match n {
                1 => format!("{name}.zip"),
                n => format!("{name} ({n}).zip"),
            })
            .find(|zip| {
                !taken.contains(&zip.to_lowercase())
                    && !self.zip_names.contains(&join(parent, zip).to_lowercase())
            })
            .expect("one of endless names is free");
        let zip = join(parent, &zip);
        self.zip_names.insert(zip.to_lowercase());
        self.out.projects.push(Project {
            path: entry.path.clone(),
            zip,
            markers,
            files: 0,
            bytes: 0,
        });
        Some(self.out.projects.len() - 1)
    }
}
