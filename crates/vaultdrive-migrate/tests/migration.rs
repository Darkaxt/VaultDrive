#![cfg(windows)]
use std::collections::BTreeMap;
use std::fs;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use vaultdrive_migrate::copy::{copy, Options, Outcome, OWN_PREFIX};
use vaultdrive_migrate::journal::JOURNAL_FILE;
use vaultdrive_migrate::pace::{sqlite, Gauge, Limits, Pacer};
use vaultdrive_migrate::plan::{scan, Expected, Plan, ScanOptions, DECISIONS_FILE};
use vaultdrive_migrate::projects::Bucket;
use vaultdrive_migrate::state::State;
use vaultdrive_migrate::totals::ShownSize;
use vaultdrive_migrate::tree::Tree;
use vaultdrive_migrate::verify::{verify, Verification};
use vaultdrive_migrate::walk::{walk, Entry, Kind};
use vaultdrive_migrate::win::{set_modified, verbatim};
use vaultdrive_migrate::zipping::{check_zip, read_source, write_zip};

struct Setup {
    _dir: tempfile::TempDir,
    source: PathBuf,
    target: PathBuf,
    state: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        fs::create_dir(at("source")).unwrap();
        fs::create_dir(at("target")).unwrap();
        Self {
            source: at("source"),
            target: at("target"),
            state: at("state"),
            _dir: dir,
        }
    }

    /// Puts a file on the target that has the time of the source.
    fn plant(&self, path: &str, contents: &str) {
        let file = self.target.join(path);
        fs::write(&file, contents).unwrap();
        let like = fs::metadata(self.source.join(path)).unwrap();
        set_modified(&file, like.last_write_time()).unwrap();
    }

    /// Writes a file with a time that differs from file to file.
    fn write(&self, path: &str, contents: impl AsRef<[u8]>) {
        let file = verbatim(&self.source).unwrap().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, contents).unwrap();
        let time = 130_000_000_000_000_000 + path.len() as u64 * 1_234_567_891;
        set_modified(&file, time).unwrap();
    }

    fn git(&self, folder: &str, args: &[&str]) {
        let output = Command::new("git")
            .args(["-c", "core.autocrlf=false", "-C"])
            .arg(self.source.join(folder))
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    fn scan(&self) -> Plan {
        self.scan_expecting(Expected::Waived("test".into()))
    }

    fn scan_expecting(&self, expected: Expected) -> Plan {
        self.scan_with(expected, &[]).unwrap()
    }

    fn scan_with(&self, expected: Expected, not_synced: &[&str]) -> Result<Plan, String> {
        let options = ScanOptions {
            source: self.source.clone(),
            expected,
            not_synced: not_synced.iter().map(|p| p.to_string()).collect(),
            git: "git".into(),
            trust_owner: false,
        };
        State::create(&self.state, &self.source)
            .and_then(|state| scan(&state, &options))
            .map_err(|e| e.to_string())
    }

    fn copy(&self, plan: &Plan) -> Result<Outcome, String> {
        self.copy_with(plan, &[], &mut Pacer::Off)
    }

    fn copy_with(
        &self,
        plan: &Plan,
        rewrite: &[&str],
        pacer: &mut Pacer,
    ) -> Result<Outcome, String> {
        let options = Options {
            rewrite: rewrite.iter().map(|p| p.to_string()).collect(),
            recheck_source: false,
        };
        let state = State::open(&self.state).unwrap();
        copy(&state, &self.target, &plan.id, &options, pacer).map_err(|e| e.to_string())
    }

    /// Names on the target, without the file that marks it.
    fn on_target(&self) -> Vec<String> {
        let all = walk(&self.target).unwrap().into_iter().map(|e| e.path);
        all.filter(|p| !p.starts_with(OWN_PREFIX)).collect()
    }

    fn verify(&self, sample: Option<usize>) -> Verification {
        let state = State::open(&self.state).unwrap();
        verify(&state, &self.target, "test", sample).unwrap()
    }

    fn decide(&self, text: &str) {
        fs::create_dir_all(&self.state).unwrap();
        fs::write(self.state.join(DECISIONS_FILE), text).unwrap();
    }
}

/// Everything about a tree that a copy could have changed.
fn snapshot(root: &Path) -> BTreeMap<String, (Kind, u64, u64, u32, Vec<u8>)> {
    let root = verbatim(root).unwrap();
    walk(&root)
        .unwrap()
        .into_iter()
        .map(|e| {
            let path = root.join(&e.path);
            let contents = if e.kind == Kind::File {
                fs::read(&path).unwrap()
            } else {
                Vec::new()
            };
            // not from the listing, where Windows updates the times of folders late
            let meta = fs::symlink_metadata(&path).unwrap();
            let (modified, attributes) = (meta.last_write_time(), meta.file_attributes());
            (e.path, (e.kind, e.size, modified, attributes, contents))
        })
        .collect()
}

fn bucket<'a>(plan: &'a Plan, path: &str) -> &'a Bucket {
    let found = plan.entries.iter().find(|e| e.entry.path == path);
    &found
        .unwrap_or_else(|| panic!("{path} is not listed"))
        .bucket
}

fn zip_of(plan: &Plan, path: &str) -> Option<String> {
    match bucket(plan, path) {
        Bucket::Zip { project } => Some(plan.header.projects[*project].zip.clone()),
        _ => None,
    }
}

fn is_excluded(plan: &Plan, path: &str) -> bool {
    matches!(bucket(plan, path), Bucket::Exclude { .. })
}

/// Documents, media and four kinds of projects.
fn fill(s: &Setup) {
    s.write("doc.txt", "hello");
    s.write("empty.bin", "");
    s.write("\u{fc}ml\u{e4}ut \u{65e5}\u{672c}.txt", "names");
    s.write("dot.\\name ends.", "odd");
    fs::create_dir(s.source.join("nothing in here")).unwrap();
    let media: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();
    s.write("media\\film.bin", &media);
    let deep = ["a folder with a long name"; 12].join("\\");
    s.write(&format!("{deep}\\file.txt"), "deep");
    // no marker next to them: ordinary folders
    s.write("bin\\notes.txt", "mine");
    s.write("build\\plan.txt", "mine");

    s.write("code\\app\\Cargo.toml", "[package]");
    s.write("code\\app\\src\\main.rs", "fn main() {}");
    s.write("code\\app\\target\\debug\\app.exe", "binary");
    s.write("code\\app\\web\\package.json", "{}");
    s.write("code\\app\\web\\node_modules\\x\\index.js", "x");
    fs::create_dir(s.source.join("code\\app\\empty")).unwrap();
    s.git("code\\app", &["init", "-q"]);
    s.git(
        "code\\app",
        &["add", "Cargo.toml", "src", "web/package.json"],
    );

    // hand-written files in folders with the names of build folders
    s.write("code\\net\\App.csproj", "<Project/>");
    s.write("code\\net\\Bin\\tool.ps1", "tracked");
    s.write("code\\net\\obj\\x.cache", "junk");
    s.git("code\\net", &["init", "-q"]);
    s.git("code\\net", &["add", "App.csproj", "Bin"]);
    s.git("code\\net", &["mv", "Bin", "tmp"]);
    s.git("code\\net", &["mv", "tmp", "bin"]);
}

#[test]
fn every_entry_gets_one_place() {
    let s = Setup::new();
    fill(&s);
    s.write("code\\app.zip", "an older archive");
    let plan = s.scan();
    assert_eq!(plan.header.blockers, Vec::<String>::new());
    for plain in [
        "doc.txt",
        "bin\\notes.txt",
        "build",
        "code",
        "nothing in here",
    ] {
        assert_eq!(bucket(&plan, plain), &Bucket::Copy, "{plain}");
    }
    // the outermost marker decides, and the zip does not take a name that is in use
    let app = Some("code\\app (2).zip".to_owned());
    for inside in [
        "code\\app",
        "code\\app\\.git",
        "code\\app\\web\\package.json",
    ] {
        assert_eq!(zip_of(&plan, inside), app, "{inside}");
    }
    assert_eq!(plan.header.projects.len(), 2);
    for left_out in [
        "code\\app\\target",
        "code\\app\\target\\debug\\app.exe",
        "code\\app\\web\\node_modules\\x",
        "code\\net\\obj",
    ] {
        assert!(is_excluded(&plan, left_out), "{left_out}");
    }
    let kept = walk(&s.source.join("code\\net")).unwrap();
    let kept = kept.iter().find(|e| e.path.eq_ignore_ascii_case("bin"));
    let kept = format!("code\\net\\{}", kept.unwrap().path);
    assert_eq!(zip_of(&plan, &kept).as_deref(), Some("code\\net.zip"));
}

#[test]
fn git_compares_names_like_windows() {
    let s = Setup::new();
    s.write("p\\App.sln", "");
    s.write("p\\bin\\tool.ps1", "tracked");
    s.git("p", &["init", "-q"]);
    s.git("p", &["add", "bin"]);
    // the folder has another case than the index
    fs::rename(s.source.join("p\\bin"), s.source.join("p\\x")).unwrap();
    fs::rename(s.source.join("p\\x"), s.source.join("p\\BIN")).unwrap();
    assert!(!is_excluded(&s.scan(), "p\\BIN\\tool.ps1"));
}

#[test]
fn doubts_are_questions_and_the_answers_count() {
    let s = Setup::new();
    // git cannot read this one, and must not answer for the repository around it
    s.git("", &["init", "-q"]);
    s.write("broken\\package.json", "{}");
    s.write("broken\\.git\\HEAD", "garbage");
    s.write("broken\\node_modules\\a.js", "a");
    // a repository inside a build folder
    s.write("rust\\Cargo.toml", "");
    s.write("rust\\target\\checkout\\.git\\HEAD", "x");
    let plan = s.scan();
    let asked: Vec<&str> = plan
        .header
        .questions
        .iter()
        .map(|q| q.path.as_str())
        .collect();
    assert_eq!(asked, ["broken\\node_modules", "rust\\target"]);
    assert!(!is_excluded(&plan, "broken\\node_modules\\a.js"));
    let refused = s.copy(&plan).unwrap_err();
    assert!(refused.contains("need a decision"), "{refused}");
    assert_eq!(fs::read_dir(&s.target).unwrap().count(), 0);

    let open = fs::read_to_string(s.state.join(DECISIONS_FILE)).unwrap();
    let decided = open
        .replace("? broken\\node_modules", "exclude broken\\node_modules")
        .replace("? rust\\target", "keep rust\\target");
    assert_ne!(open, decided);
    s.decide(&decided);
    let plan = s.scan();
    assert_eq!(plan.header.blockers, Vec::<String>::new());
    assert!(is_excluded(&plan, "broken\\node_modules\\a.js"));
    assert_eq!(zip_of(&plan, "rust\\target\\checkout").unwrap(), "rust.zip");
    assert_eq!(
        fs::read_to_string(s.state.join(DECISIONS_FILE)).unwrap(),
        decided
    );
}

#[test]
fn the_owner_decides_about_projects() {
    let s = Setup::new();
    s.write("papers\\package.json", "stray");
    s.write("papers\\thesis\\Cargo.toml", "");
    s.write("scripts\\a.ps1", "");
    s.write("junk\\x", "");
    s.decide("plain papers\nzip scripts\nexclude junk\nkeep typo\n");
    let plan = s.scan();
    assert_eq!(bucket(&plan, "papers\\package.json"), &Bucket::Copy);
    assert_eq!(
        zip_of(&plan, "papers\\thesis").unwrap(),
        "papers\\thesis.zip"
    );
    assert_eq!(zip_of(&plan, "scripts\\a.ps1").unwrap(), "scripts.zip");
    assert!(is_excluded(&plan, "junk\\x"));
    assert!(plan.header.notes.iter().any(|n| n.contains("`typo`")));
}

#[test]
fn different_totals_stop_the_migration() {
    let s = Setup::new();
    s.write("a", "12345");
    s.write("b", "12345");
    let totals = |files, size| Expected::Totals {
        files,
        bytes: ShownSize::parse(size).unwrap(),
    };
    for (files, size) in [(3, "10"), (2, "11")] {
        let plan = s.scan_expecting(totals(files, size));
        assert_eq!(plan.header.blockers.len(), 1);
        s.copy(&plan).unwrap_err();
    }
    let plan = s.scan_expecting(totals(2, "10"));
    assert!(s.copy(&plan).unwrap().is_complete());
}

#[test]
fn copies_everything_and_proves_it() {
    let s = Setup::new();
    fill(&s);
    junction(&s.source.join("junction"), &s.source.join("media"));
    let before = snapshot(&s.source);
    let plan = s.scan();
    assert!(is_excluded(&plan, "junction"));
    assert_eq!(s.verify(None).problems.len() as u64, {
        // nothing is there yet: every file and every folder that is not in a zip, both zips,
        // the plan as a whole and the mark of the target
        let copied = plan.entries.iter().filter(|e| e.bucket == Bucket::Copy);
        copied.count() as u64 + 4
    });
    let outcome = s.copy(&plan).unwrap();
    assert!(outcome.is_complete(), "{outcome:?}");
    assert_eq!(outcome.total, before.len() as u64);
    assert!(snapshot(&s.source) == before, "the source is untouched");

    let after = snapshot(&s.target);
    for plain in [
        "doc.txt",
        "empty.bin",
        "media\\film.bin",
        "dot.\\name ends.",
    ] {
        let (a, b) = (&after[plain], &before[plain]);
        assert_eq!((a.0, a.1, a.2, &a.4), (b.0, b.1, b.2, &b.4), "{plain}");
    }
    assert!(after.contains_key("nothing in here"));
    assert!(after.contains_key("code\\net.zip") && !after.contains_key("code\\net"));
    assert!(!after
        .keys()
        .any(|k| k.ends_with(".part") || k.starts_with("junction")));

    let result = s.verify(None);
    assert!(result.passed(), "{result:?}");
    let files_in = |b: fn(&Bucket) -> bool| {
        let all = plan.entries.iter();
        all.filter(|e| e.entry.kind == Kind::File && b(&e.bucket))
            .count() as u64
    };
    assert_eq!(
        result.files,
        files_in(|b| !matches!(b, Bucket::Exclude { .. }))
    );
    let sample = s.verify(Some(4));
    assert!(sample.passed() && sample.files == 4 && sample.sampled.len() == 4);

    // a second run finds nothing to do and writes nothing
    assert!(s.copy(&plan).unwrap().is_complete());
    assert!(snapshot(&s.target) == after);
}

#[test]
fn damage_on_the_target_is_found() {
    let s = Setup::new();
    fill(&s);
    let plan = s.scan();
    assert!(s.copy(&plan).unwrap().is_complete());
    let problem = |damage: &dyn Fn(&Path), path: &str| {
        let file = s.target.join(path);
        let (contents, time) = (fs::read(&file).unwrap(), walk(&s.target).unwrap());
        let time = time.iter().find(|e| e.path == path).unwrap().modified;
        damage(&file);
        let found = s.verify(None).problems;
        assert!(found.iter().any(|(p, _)| p == path), "{path}: {found:?}");
        fs::write(&file, contents).unwrap();
        set_modified(&file, time).unwrap();
        assert!(s.verify(None).passed());
    };
    let flip = |file: &Path| {
        let time = fs::metadata(file).unwrap().last_write_time();
        let mut bytes = fs::read(file).unwrap();
        // in the contents of the first file of the zip, after the folder
        let at = bytes.len() / 2;
        bytes[at] ^= 1;
        fs::write(file, bytes).unwrap();
        set_modified(file, time).unwrap();
    };
    problem(&flip, "media\\film.bin");
    problem(&flip, "code\\app.zip");
    problem(&|f| fs::remove_file(f).unwrap(), "empty.bin");
    problem(&|f| set_modified(f, 1 << 56).unwrap(), "doc.txt");
    fs::remove_dir(s.target.join("nothing in here")).unwrap();
    assert!(!s.verify(None).passed());
}

#[test]
fn nothing_foreign_on_the_target_is_replaced() {
    let s = Setup::new();
    s.write("same.txt", "same");
    s.write("other.txt", "mine");
    s.write("p\\Cargo.toml", "");
    s.plant("same.txt", "same");
    fs::write(s.target.join("other.txt"), "theirs").unwrap();
    fs::write(s.target.join("p.zip"), "theirs").unwrap();
    let plan = s.scan();
    let outcome = s.copy(&plan).unwrap();
    assert!(!outcome.is_complete());
    let failed: Vec<&str> = outcome.failures.iter().map(|f| f.0.as_str()).collect();
    assert_eq!(failed, ["other.txt", "p"]);
    assert_eq!(outcome.copied + outcome.failed, outcome.total);
    assert_eq!(fs::read(s.target.join("other.txt")).unwrap(), b"theirs");
    assert_eq!(fs::read(s.target.join("p.zip")).unwrap(), b"theirs");
}

#[test]
fn changes_in_the_source_are_noticed_and_a_new_plan_carries_them_over() {
    let s = Setup::new();
    s.write("a.txt", "first");
    s.write("b.txt", "first");
    s.write("p\\Cargo.toml", "first");
    let plan = s.scan();
    s.write("a.txt", "second, longer");
    s.write("new.txt", "new");
    let outcome = s.copy(&plan).unwrap();
    assert_eq!(outcome.failures.len(), 1);
    assert!(outcome.failures[0].1.contains("changed since the scan"));
    assert_eq!(outcome.drift, ["changed: a.txt", "new: new.txt"]);
    assert_eq!(s.on_target(), ["b.txt", "p.zip"]);

    // the next plan also replaces what an earlier one had copied, but only that
    s.write("b.txt", "second one");
    s.write("p\\Cargo.toml", "second one");
    fs::remove_file(s.source.join("new.txt")).unwrap();
    let old = plan.id;
    let plan = s.scan();
    assert_ne!(plan.id, old, "a changed plan needs a new approval");
    let state = State::open(&s.state).unwrap();
    copy(
        &state,
        &s.target,
        &old,
        &Options::default(),
        &mut Pacer::Off,
    )
    .unwrap_err();
    drop(state);
    assert!(s.copy(&plan).unwrap().is_complete());
    assert_eq!(fs::read(s.target.join("b.txt")).unwrap(), b"second one");
    assert!(s.verify(None).passed());

    fs::remove_file(s.source.join("a.txt")).unwrap();
    s.write("b.txt", "a third version");
    fs::write(s.target.join("b.txt"), "edited in the vault").unwrap();
    let outcome = s.copy(&s.scan()).unwrap();
    assert_eq!(outcome.leftovers, ["a.txt"]);
    assert_eq!(outcome.failures.len(), 1);
    assert_eq!(
        fs::read(s.target.join("b.txt")).unwrap(),
        b"edited in the vault"
    );
}

#[test]
fn unreadable_files_fail_and_a_project_is_never_zipped_in_part() {
    let s = Setup::new();
    s.write("locked.txt", "x");
    s.write("fine.txt", "x");
    s.write("p\\Cargo.toml", "x");
    s.write("p\\locked.db", "x");
    let plan = s.scan();
    let lock = |path: &str| {
        let mut options = fs::OpenOptions::new();
        options.read(true).share_mode(0);
        options.open(s.source.join(path)).unwrap()
    };
    let locks = (lock("locked.txt"), lock("p\\locked.db"));
    let outcome = s.copy(&plan).unwrap();
    assert_eq!((outcome.copied, outcome.failed), (1, 4));
    assert_eq!(s.on_target(), ["fine.txt"]);
    assert!(!s.verify(None).passed());
    drop(locks);
    assert!(s.copy(&plan).unwrap().is_complete());
    assert!(s.verify(None).passed());
}

#[test]
fn the_folders_must_lie_apart_and_one_helper_works_at_a_time() {
    let s = Setup::new();
    s.write("a", "a");
    let plan = s.scan();
    let state = State::open(&s.state).unwrap();
    assert!(State::open(&s.state).is_err());
    let inside = s.source.join("inside");
    fs::create_dir(&inside).unwrap();
    for target in [&inside, &s.source, &s.state] {
        assert!(copy(
            &state,
            target,
            &plan.id,
            &Options::default(),
            &mut Pacer::Off
        )
        .is_err());
    }
    assert!(copy(
        &state,
        &s.target.join("missing"),
        &plan.id,
        &Options::default(),
        &mut Pacer::Off
    )
    .is_err());
}

fn junction(link: &Path, to: &Path) {
    let made = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([link, to])
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(made.success());
}

#[test]
fn no_link_on_either_side_is_followed() {
    let s = Setup::new();
    s.write("docs\\item", "item");
    fs::create_dir(s.source.join("empty")).unwrap();
    // the target leads back into the source
    junction(&s.target.join("docs"), &s.source.join("empty"));
    let before = snapshot(&s.source);
    let plan = s.scan();
    let outcome = s.copy(&plan).unwrap();
    assert_eq!((outcome.copied, outcome.failed), (1, 2), "{outcome:?}");
    assert!(snapshot(&s.source) == before, "the source is untouched");
    assert!(!s.verify(None).passed());

    // a folder that becomes a link after the scan
    fs::remove_dir(s.target.join("docs")).unwrap();
    fs::rename(s.source.join("docs"), s._dir.path().join("elsewhere")).unwrap();
    junction(&s.source.join("docs"), &s._dir.path().join("elsewhere"));
    let outcome = s.copy(&plan).unwrap();
    assert!(!outcome.is_complete() && !s.target.join("docs\\item").exists());

    // and a copy that is replaced by a link to the original
    fs::remove_dir(s.source.join("docs")).unwrap();
    fs::rename(s._dir.path().join("elsewhere"), s.source.join("docs")).unwrap();
    assert!(s.copy(&plan).unwrap().is_complete());
    assert!(s.verify(None).passed());
    fs::remove_dir_all(s.target.join("docs")).unwrap();
    junction(&s.target.join("docs"), &s.source.join("docs"));
    assert!(!s.verify(None).passed());
}

#[test]
fn a_refused_command_leaves_no_trace_in_the_source() {
    let mut s = Setup::new();
    s.write("folder\\a", "a");
    let before = snapshot(&s.source);
    s.state = s.source.join("folder\\new\\state");
    let refused = s.scan_with(Expected::Waived("test".into()), &[]);
    assert!(refused.unwrap_err().contains("inside"));
    assert!(State::open(&s.source.join("folder")).is_err());
    assert!(snapshot(&s.source) == before);
}

#[test]
fn a_state_folder_has_one_source_and_one_target() {
    let mut s = Setup::new();
    s.write("item", "old");
    let plan = s.scan();
    assert!(s.copy(&plan).unwrap().is_complete());
    let (first, target) = (s.source.clone(), s.target.clone());

    // same name, size and time, but other contents
    s.source = s._dir.path().join("second source");
    s.write("item", "new");
    let refused = s.scan_with(Expected::Waived("test".into()), &[]);
    assert!(refused.unwrap_err().contains("another state folder"));

    s.source = first;
    s.target = s._dir.path().join("second target");
    fs::create_dir(&s.target).unwrap();
    assert!(s.copy(&plan).unwrap_err().contains("not the target"));
    assert_eq!(fs::read_dir(&s.target).unwrap().count(), 0);
    // the same target in another place is recognised
    fs::remove_dir(&s.target).unwrap();
    fs::rename(&target, &s.target).unwrap();
    assert!(s.copy(&plan).unwrap().is_complete());
}

#[test]
fn an_equal_file_of_somebody_else_stays_theirs() {
    let s = Setup::new();
    s.write("same.txt", "same");
    s.plant("same.txt", "same");
    fs::write(s.target.join(".vaultdrive-migrate.part"), "theirs").unwrap();
    assert!(s.copy(&s.scan()).unwrap().is_complete());
    s.write("same.txt", "changed in the source");
    let plan = s.scan();
    let outcome = s.copy(&plan).unwrap();
    assert!(outcome.failures[0].1.contains("--rewrite"), "{outcome:?}");
    assert_eq!(fs::read(s.target.join("same.txt")).unwrap(), b"same");

    assert!(s.copy_with(&plan, &["typo"], &mut Pacer::Off).is_err());
    let outcome = s.copy_with(&plan, &["same.txt"], &mut Pacer::Off).unwrap();
    assert!(outcome.is_complete());
    assert_eq!(outcome.set_aside, ["same.txt.set-aside-1"]);
    // asking again does not set the good file aside
    let outcome = s.copy_with(&plan, &["same.txt"], &mut Pacer::Off).unwrap();
    assert!(outcome.is_complete() && outcome.set_aside.is_empty());
    assert!(s.verify(None).passed());
    let on_target = [
        ".vaultdrive-migrate.part",
        "same.txt",
        "same.txt.set-aside-1",
    ];
    assert_eq!(s.on_target(), on_target);
}

#[test]
fn a_hard_link_on_the_target_does_not_lead_into_the_source() {
    let s = Setup::new();
    s.write("a", "equal");
    s.write("longer name", "equal");
    // on the target `a` is another name of a file of the source, with that one's time
    fs::hard_link(s.source.join("longer name"), s.target.join("a")).unwrap();
    let before = snapshot(&s.source);
    let plan = s.scan();
    let outcome = s.copy(&plan).unwrap();
    assert_eq!(outcome.failures.len(), 1, "{outcome:?}");
    assert!(outcome.drift.is_empty() && snapshot(&s.source) == before);
    let outcome = s.copy_with(&plan, &["a"], &mut Pacer::Off).unwrap();
    assert!(outcome.is_complete() && s.verify(None).passed());

    // a file of ours that got another time is written again, not changed in place
    let ours = s.target.join("a");
    fs::hard_link(&ours, s.source.join("a.link")).unwrap();
    set_modified(&ours, 1 << 56).unwrap();
    s.copy(&plan).unwrap();
    let time = |path: &Path| fs::metadata(path).unwrap().last_write_time();
    assert_eq!(time(&s.source.join("a.link")), 1 << 56);
    assert_eq!(time(&ours), time(&s.source.join("a")));
}

#[test]
fn a_recheck_finds_contents_replaced_under_the_same_size_and_time() {
    let s = Setup::new();
    let all = ["a", "b", "p\\Cargo.toml", "p\\src"];
    for path in all {
        s.write(path, "old");
    }
    s.plant("b", "old"); // somebody else's: compared, but not replaced
    let plan = s.scan();
    let run = |recheck_source| {
        let state = State::open(&s.state).unwrap();
        let options = Options {
            recheck_source,
            ..Default::default()
        };
        copy(&state, &s.target, &plan.id, &options, &mut Pacer::Off).unwrap()
    };
    assert!(run(false).is_complete());
    let before = snapshot(&s.target);
    let outcome = run(true);
    assert!(outcome.is_complete() && outcome.source_rechecked);
    assert!(snapshot(&s.target) == before, "nothing had to be written");

    for path in all {
        s.write(path, "new"); // same length, same time
    }
    let outcome = run(true);
    assert_eq!(outcome.failures.len(), 1, "{outcome:?}");
    assert_eq!(outcome.failures[0].0, "b");
    assert_eq!(fs::read(s.target.join("a")).unwrap(), b"new");
    s.write("b", "old");
    s.write("p\\src", "NEW");
    let zip = fs::read(s.target.join("p.zip")).unwrap();
    assert!(run(true).is_complete());
    assert!(fs::read(s.target.join("p.zip")).unwrap() != zip);
    assert!(s.verify(None).passed());
}

#[test]
fn the_time_of_an_empty_file_does_not_matter() {
    let s = Setup::new();
    for (contents, accepted) in [("", true), ("x", false)] {
        s.write("file", contents);
        let mut entry = walk(&s.source).unwrap().remove(0);
        entry.modified -= 1;
        let mut tree = Tree::new(s.source.clone());
        let mut buf = [0; 16];
        let read = read_source(&mut tree, &entry, &mut Vec::new(), &mut buf, &mut |_| {});
        assert_eq!(read.is_ok(), accepted, "{contents}");
    }
}

#[test]
fn only_the_target_itself_can_be_verified() {
    let mut s = Setup::new();
    s.write("doc", "contents");
    assert!(s.copy(&s.scan()).unwrap().is_complete());
    assert!(s.verify(None).passed());
    let target = s.target.clone();
    fs::write(target.join("doc"), "short").unwrap();
    assert!(!s.verify(None).passed());
    s.target = s.source.clone();
    assert!(!s.verify(None).passed());
    s.target = s._dir.path().join("link to the source");
    junction(&s.target, &s.source);
    assert!(!s.verify(None).passed());
}

/// What a kill between two steps leaves, made by hand.
#[test]
fn doubts_after_a_kill_are_settled_by_the_contents() {
    let s = Setup::new();
    let file = s.source.join("a.txt");
    let time = 130_000_000_000_000_000;
    s.write("a.txt", "old");
    set_modified(&file, time).unwrap();
    assert!(s.copy(&s.scan()).unwrap().is_complete());
    fs::write(&file, "new").unwrap();
    set_modified(&file, time + 10_000_000).unwrap(); // one second later: equal within tolerance
    let plan = s.scan();
    assert!(s.copy(&plan).unwrap().is_complete());
    let copied = s.target.join("a.txt");
    assert_eq!(fs::read(&copied).unwrap(), b"new");

    let journal = s.state.join(JOURNAL_FILE);
    let text = fs::read_to_string(&journal).unwrap();
    let cut = text.trim_end().rfind('\n').unwrap() + 1;
    assert!(text[cut..].contains("published"));
    // killed after the rename
    fs::write(&journal, &text[..cut]).unwrap();
    assert!(s.copy(&plan).unwrap().is_complete());
    let settled = fs::read_to_string(&journal).unwrap();
    assert_eq!(settled, text, "found to be published, not written again");
    // killed before the rename: the old file and the temporary one are there
    fs::write(&journal, &text[..cut]).unwrap();
    let staged = text.lines().rev().find(|l| l.contains("staged")).unwrap();
    let part = staged.split('"').find(|p| p.ends_with(".part")).unwrap();
    fs::write(&copied, "old").unwrap();
    set_modified(&copied, time).unwrap();
    fs::write(s.target.join(part), "new").unwrap();
    assert!(!s.verify(None).passed());
    assert!(s.copy(&plan).unwrap().is_complete());
    assert!(s.verify(None).passed());
    assert_eq!(s.on_target(), ["a.txt"]);
}

#[test]
fn a_damaged_zip_can_be_written_again() {
    let s = Setup::new();
    s.write("p\\Cargo.toml", "[package]");
    let plan = s.scan();
    assert!(s.copy(&plan).unwrap().is_complete());
    let zip = s.target.join("p.zip");
    fs::OpenOptions::new()
        .write(true)
        .open(&zip)
        .unwrap()
        .set_len(34)
        .unwrap();
    assert!(!s.verify(None).passed());
    let outcome = s.copy(&plan).unwrap();
    assert!(outcome.failures[0].1.contains("--rewrite \"p.zip\""));
    let outcome = s.copy_with(&plan, &["p.zip"], &mut Pacer::Off).unwrap();
    assert!(outcome.is_complete());
    assert!(s.verify(None).passed());
}

#[test]
fn only_a_complete_copy_of_the_same_plan_can_be_verified() {
    let s = Setup::new();
    s.write("a", "a");
    let plan = s.scan();
    assert!(s.copy(&plan).unwrap().is_complete());
    assert!(s.verify(None).passed());
    // something new in the source: all that was planned is there, but it is not everything
    s.write("b", "b");
    assert!(!s.copy(&plan).unwrap().is_complete());
    assert!(!s.verify(None).passed());
    let plan = s.scan();
    assert!(!s.verify(None).passed());
    assert!(s.copy(&plan).unwrap().is_complete());
    assert!(s.verify(None).passed());
    // a scan that was cut off between its files
    let entries = s.state.join("entries.jsonl");
    let text = fs::read_to_string(&entries).unwrap();
    fs::write(&entries, text.lines().next().unwrap().to_owned() + "\n").unwrap();
    let state = State::open(&s.state).unwrap();
    assert!(verify(&state, &s.target, "test", None).is_err());
}

#[test]
fn git_that_knows_too_little_is_a_question() {
    let s = Setup::new();
    s.write("p\\App.sln", "");
    s.write("p\\bin\\tool.ps1", "tracked");
    s.git("p", &["init", "-q"]);
    s.git("p", &["add", "."]);
    fs::rename(s.source.join("p\\.git\\index"), s.state.with_extension("i")).unwrap();
    let plan = s.scan();
    assert_eq!(plan.header.questions.len(), 1, "{:?}", plan.header);
    assert!(plan.header.questions[0].reason.contains("no index"));
    // the answer given now does not hold once git can tell again
    s.decide("exclude p\\bin");
    let plan = s.scan();
    assert!(plan.header.blockers.is_empty() && is_excluded(&plan, "p\\bin\\tool.ps1"));
    fs::rename(s.state.with_extension("i"), s.source.join("p\\.git\\index")).unwrap();
    let plan = s.scan();
    assert!(!is_excluded(&plan, "p\\bin\\tool.ps1"));
    assert_eq!(plan.header.blockers.len(), 1);
    // nor for a whole project with its repository
    for (decision, blockers) in [("exclude p", 1), ("exclude-all p", 0)] {
        s.decide(decision);
        assert_eq!(s.scan().header.blockers.len(), blockers, "{decision}");
    }
}

#[test]
fn a_repository_inside_another_does_not_hide_what_the_outer_one_tracks() {
    let s = Setup::new();
    s.write("web\\package.json", "{}");
    s.write("web\\node_modules\\patched.js", "tracked by the outer one");
    s.git("", &["init", "-q"]);
    s.git("", &["add", "."]);
    s.git("web", &["init", "-q"]);
    s.git("web", &["add", "package.json"]);
    assert!(!is_excluded(&s.scan(), "web\\node_modules\\patched.js"));
}

#[test]
fn what_is_not_there_must_be_settled() {
    let s = Setup::new();
    s.write("a", "a");
    s.write("online", "only");
    s.decide("exclude online");
    let attrib = |change: &str| {
        let file = s.source.join("online");
        let done = Command::new("attrib").arg(change).arg(file).status();
        assert!(done.unwrap().success());
    };
    attrib("+O");
    let plan = s.scan();
    assert!(plan.header.blockers[0].contains("only online"));
    attrib("-O");
    assert!(s.scan().header.blockers.is_empty());

    let waived = || Expected::Waived("test".into());
    let plan = s.scan_with(waived(), &["Old/Photos"]).unwrap();
    assert_eq!(plan.header.blockers.len(), 1);
    // it stays a question if the next scan does not mention it
    assert_eq!(s.scan().header.blockers.len(), 1);
    let decisions = fs::read_to_string(s.state.join(DECISIONS_FILE)).unwrap();
    assert!(decisions.contains("? Old\\Photos"));
    s.decide(&decisions.replace("? Old", "exclude Old"));
    let plan = s.scan_with(waived(), &["Old/Photos"]).unwrap();
    assert!(plan.header.blockers.is_empty(), "{:?}", plan.header);
    // an empty stand-in for a folder that is not synced settles nothing
    fs::create_dir(s.source.join("stub")).unwrap();
    s.decide("? stub");
    assert_eq!(s.scan().header.blockers.len(), 1);
    s.decide("");
    let plan = s.scan_with(waived(), &["stub"]).unwrap();
    assert_eq!(plan.header.blockers.len(), 1);
    s.decide("exclude stub");
    let plan = s.scan_with(waived(), &["stub"]).unwrap();
    assert!(plan.header.blockers.is_empty() && is_excluded(&plan, "stub"));
    // a file that is offloaded after the scan is not downloaded
    s.decide("");
    let plan = s.scan();
    attrib("+O");
    assert!(s.copy(&plan).unwrap().failures[0].1.contains("only online"));
    attrib("-O");
    assert!(s.copy(&plan).unwrap().is_complete());
    // nor does an earlier copy hide it
    attrib("+O");
    assert_eq!(s.copy(&plan).unwrap().drift, ["only online: online"]);
    assert!(!s.verify(None).passed());
    attrib("-O");
}

#[test]
fn two_names_that_are_one_on_the_target_stop_the_migration() {
    let s = Setup::new();
    fs::create_dir(s.source.join("caf\u{e9}")).unwrap();
    fs::create_dir(s.source.join("cafe\u{301}")).unwrap();
    let plan = s.scan();
    assert_eq!(plan.header.blockers.len(), 1);
    assert!(plan.header.blockers[0].contains("one and the same"));
}

/// Free space on a cache disk with a reserve of 1000, one reading after the other.
struct Free(
    std::collections::VecDeque<u64>,
    std::rc::Rc<std::cell::Cell<u32>>,
);

impl Gauge for Free {
    fn space(&mut self) -> Result<(u64, u64), String> {
        Ok((self.0[0], 1 << 40))
    }
    fn pending(&mut self) -> Result<u64, String> {
        Ok(0)
    }
    fn wait(&mut self) {
        self.1.set(self.1.get() + 1);
        self.0.pop_front();
    }
}

#[test]
fn folders_and_empty_files_wait_for_space_as_well() {
    for zip in [false, true] {
        let s = Setup::new();
        for i in 0..50 {
            if zip {
                s.write(&format!("p\\{i}"), "");
            } else {
                fs::create_dir(s.source.join(i.to_string())).unwrap();
            }
        }
        s.decide(if zip { "zip p" } else { "" });
        let plan = s.scan();
        // the marker of the target is written by a run that then stops
        let hopeless = Limits {
            reserve: 1 << 41,
            max_pending: 1,
        };
        let waits = std::rc::Rc::new(std::cell::Cell::new(0));
        let gauge = || Box::new(Free([1000, 999, 1 << 39].into(), waits.clone()));
        let refused = s.copy_with(&plan, &[], &mut Pacer::on(hopeless, gauge()));
        assert!(refused.unwrap_err().contains("never fit"));
        assert!(s.on_target().is_empty());
        assert!(s
            .copy_with(&plan, &[], &mut Pacer::Off)
            .unwrap()
            .is_complete());
        for name in s.on_target() {
            let path = s.target.join(name);
            let _ = fs::remove_dir(&path).or_else(|_| fs::remove_file(&path));
        }
        let limits = Limits {
            reserve: 1000,
            max_pending: 1,
        };
        let done = s.copy_with(&plan, &[], &mut Pacer::on(limits, gauge()));
        assert!(done.unwrap().is_complete());
        assert_eq!(waits.get(), 2);
        assert!(s.verify(None).passed());
    }
}

#[test]
fn a_sample_shows_what_was_read() {
    let s = Setup::new();
    s.write("a", "one");
    s.write("p\\Cargo.toml", "x");
    assert!(s.copy(&s.scan()).unwrap().is_complete());
    let good = s.verify(Some(9)).sampled;
    let copied = s.target.join("a");
    let time = fs::metadata(&copied).unwrap().last_write_time();
    fs::write(&copied, "two").unwrap();
    set_modified(&copied, time).unwrap();
    fs::write(s.target.join("p.zip"), "no zip").unwrap();
    let bad = s.verify(Some(9));
    assert!(!bad.passed());
    assert_eq!((good.len(), bad.sampled.len(), bad.files), (2, 1, 1));
    assert_ne!(good[0].1, bad.sampled[0].1);
    let state = State::open(&s.state).unwrap();
    assert!(verify(&state, &s.target, "test", Some(0)).is_err());
}

/// The helper is killed again and again; what it had finished stays finished.
#[test]
fn goes_on_after_being_killed() {
    let s = Setup::new();
    for i in 0..400 {
        s.write(&format!("files\\{i:03}.bin"), vec![i as u8; 40_000]);
    }
    for i in 0..20 {
        let bytes: Vec<u8> = (0..500_000u32)
            .map(|n| (n.wrapping_mul(n) + i) as u8)
            .collect();
        s.write(&format!("project\\{i:02}.bin"), bytes);
    }
    s.write("project\\Cargo.toml", "");
    let plan = s.scan();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_vaultdrive-migrate"))
            .arg("--state")
            .arg(&s.state)
            .args(["copy", "--no-pacing", "--approve", &plan.id, "--target"])
            .arg(&s.target)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let journal = s.state.join(JOURNAL_FILE);
    let lines = || {
        fs::read(&journal).map_or(0, |b| {
            let text = String::from_utf8_lossy(&b).into_owned();
            text.matches("\"published\"").count()
        })
    };
    let mut kills = 0;
    for goal in [30, 90, 200, 330, 400] {
        let mut child = run();
        let started = Instant::now();
        while lines() < goal && child.try_wait().unwrap().is_none() {
            assert!(started.elapsed() < Duration::from_secs(60));
            std::thread::sleep(Duration::from_millis(1));
        }
        if goal == 400 {
            std::thread::sleep(Duration::from_millis(30)); // into the zip
        }
        kills += u32::from(child.try_wait().unwrap().is_none());
        let _ = child.kill();
        child.wait().unwrap();
    }
    assert!(kills >= 3, "only {kills} runs were cut off");
    // a torn last line is what a power cut leaves
    let mut torn = fs::read(&journal).unwrap();
    torn.extend(b"{\"target\":\"files");
    fs::write(&journal, torn).unwrap();

    assert!(run().wait().unwrap().success());
    let text = fs::read_to_string(&journal).unwrap();
    assert!(
        text.matches("\"prepared\"").count() < 421 + 10,
        "finished files were copied again"
    );
    assert!(s.verify(None).passed());
    let parts = walk(&s.target).unwrap();
    assert!(!parts.iter().any(|e| e.path.ends_with(".part")));
}

fn member(path: String, like: &fs::Metadata) -> Entry {
    Entry {
        path,
        kind: Kind::File,
        size: like.len(),
        modified: like.last_write_time(),
        link_target: None,
        online_only: false,
        error: None,
    }
}

/// Writes a zip of `entries` below `p` and checks it.
fn zip_round_trip(root: &Path, entries: &[Entry]) {
    let zip = root.join("out.zip");
    let mut buf = vec![0; 1 << 20];
    let all: Vec<&Entry> = entries.iter().collect();
    let out = std::io::BufWriter::new(fs::File::create(&zip).unwrap());
    let (out, written) = write_zip(
        &mut Tree::new(root.to_owned()),
        "p",
        &all,
        out,
        &mut buf,
        &mut |_| {},
    )
    .unwrap();
    out.into_inner().unwrap();
    let check = check_zip(&zip, &written, None, &mut buf, &mut |_| {}).unwrap();
    assert_eq!(check.problems, Vec::<String>::new());
}

#[test]
fn a_zip_can_have_more_than_65535_entries() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("p"), "").unwrap();
    let like = fs::metadata(dir.path().join("p")).unwrap();
    let mut entries = Vec::new();
    fs::remove_file(dir.path().join("p")).unwrap();
    for folder in 0..8 {
        let path = format!("p\\{folder}");
        fs::create_dir_all(dir.path().join(&path)).unwrap();
        let first = dir.path().join(&path).join("0");
        fs::write(&first, "").unwrap();
        set_modified(&first, like.last_write_time()).unwrap();
        for i in 0..8_300 {
            let name = format!("{path}\\{i}");
            if i > 0 {
                // links are much faster to make than files; one file has up to 1023 of them
                let to = dir.path().join(format!("{path}\\{}", i - i % 1000));
                if i % 1000 == 0 {
                    fs::write(&to, "").unwrap();
                    set_modified(&to, like.last_write_time()).unwrap();
                } else {
                    fs::hard_link(&to, dir.path().join(&name)).unwrap();
                }
            }
            entries.push(member(name, &like));
        }
    }
    assert!(entries.len() > 65_535);
    zip_round_trip(dir.path(), &entries);
}

/// Slow without optimisation, so it runs on request.
#[test]
#[ignore = "reads and writes more than 4 GiB of zeroes"]
fn a_zip_can_hold_a_file_over_4_gib() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("p")).unwrap();
    let path = dir.path().join("p\\large");
    let sparse = Command::new("fsutil")
        .args(["file", "createnew"])
        .arg(&path)
        .arg(((4u64 << 30) + 5).to_string())
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(sparse.success());
    let entry = member("p\\large".into(), &fs::metadata(&path).unwrap());
    zip_round_trip(dir.path(), &[entry]);
}

/// Drive for Desktop's database, as far as the pacing needs it, made by the SQLite of Python.
#[test]
#[ignore = "needs Python"]
fn counts_rows_of_a_database_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("metadata_sqlite_db");
    let script = "import sqlite3,sys\n\
        c=sqlite3.connect(sys.argv[1]); c.execute('PRAGMA journal_mode=WAL')\n\
        c.execute('CREATE TABLE operations(id INTEGER PRIMARY KEY, proto BLOB)')\n\
        c.executemany('INSERT INTO operations VALUES(?,NULL)',[(i,) for i in range(7)])\n\
        c.commit(); print('ready',flush=True); sys.stdin.read()";
    let mut python = Command::new("python")
        .args(["-I", "-c", script])
        .arg(&database)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = [0; 5];
    std::io::Read::read_exact(python.stdout.as_mut().unwrap(), &mut ready).unwrap();
    assert_eq!(sqlite::count(&database, "operations").unwrap(), 7);
    assert!(sqlite::count(&database, "nothing").is_err());
    assert!(sqlite::count(&dir.path().join("missing"), "operations").is_err());
    drop(python.stdin.take());
    python.wait().unwrap();
}

#[test]
fn a_path_never_stands_for_a_similar_one() {
    let (composed, decomposed) = ("caf\u{e9}", "cafe\u{301}");
    let waived = || Expected::Waived("test".into());
    let s = Setup::new();
    s.write(&format!("{composed}/a.txt"), "a");
    s.write(&format!("{decomposed}/b.txt"), "b");
    // deciding about one of two folders settles nothing about the other
    s.decide(&format!("exclude {composed}"));
    let plan = s.scan_with(waived(), &[decomposed]).unwrap();
    assert_eq!(plan.header.questions.len(), 1, "{:?}", plan.header);
    assert_eq!(plan.header.questions[0].path, decomposed);
    assert!(!plan.header.blockers.is_empty());
    // the question was written down although there is a line about the similar name
    let decisions = fs::read_to_string(s.state.join(DECISIONS_FILE)).unwrap();
    assert!(
        decisions.contains(&format!("? {decomposed}")),
        "{decisions}"
    );
    s.decide(&decisions.replace('?', "exclude"));
    let plan = s.scan_with(waived(), &[decomposed]).unwrap();
    assert!(plan.header.blockers.is_empty(), "{:?}", plan.header);
    assert!(plan.units().is_empty());
    // a folder that is not here is not taken for the similar one that is
    fs::remove_dir_all(s.source.join(decomposed)).unwrap();
    s.decide("");
    let refused = s.scan_with(waived(), &[decomposed]).unwrap_err();
    assert!(refused.contains("write it exactly"), "{refused}");
    s.decide(&format!("exclude {decomposed}"));
    let refused = s.scan_with(waived(), &[]).unwrap_err();
    assert!(refused.contains("write it exactly"), "{refused}");
}
