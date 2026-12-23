#![cfg(windows)]
use std::collections::BTreeMap;
use std::fs;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use vaultdrive_migrate::copy::{copy, Outcome, JOURNAL_FILE, PART_FILE};
use vaultdrive_migrate::pace::{sqlite, Pacer};
use vaultdrive_migrate::plan::{scan, Expected, Plan, ScanOptions, DECISIONS_FILE};
use vaultdrive_migrate::projects::Bucket;
use vaultdrive_migrate::state::State;
use vaultdrive_migrate::totals::ShownSize;
use vaultdrive_migrate::verify::{verify, Verification};
use vaultdrive_migrate::walk::{walk, Entry, Kind};
use vaultdrive_migrate::win::{set_modified, verbatim};
use vaultdrive_migrate::zipping::{check_zip, write_zip};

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
        let options = ScanOptions {
            source: self.source.clone(),
            expected,
            git: "git".into(),
            trust_owner: false,
        };
        scan(&State::open(&self.state).unwrap(), &options).unwrap()
    }

    fn copy(&self, plan: &Plan) -> Result<Outcome, String> {
        let state = State::open(&self.state).unwrap();
        copy(&state, &self.target, &plan.id, &mut Pacer::Off).map_err(|e| e.to_string())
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
    let status = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(s.source.join("junction"))
        .arg(s.source.join("media"))
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    let before = snapshot(&s.source);
    let plan = s.scan();
    assert!(is_excluded(&plan, "junction"));
    assert_eq!(s.verify(None).problems.len() as u64, {
        // nothing is there yet: every file and every folder that is not in a zip, and both zips
        let copied = plan.entries.iter().filter(|e| e.bucket == Bucket::Copy);
        copied.count() as u64 + 2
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
        .any(|k| k.contains(PART_FILE) || k.starts_with("junction")));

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
    fs::write(s.target.join("same.txt"), "same").unwrap();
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
    assert!(!s.target.join("a.txt").exists() && !s.target.join(PART_FILE).exists());

    // the next plan also replaces what an earlier one had copied, but only that
    s.write("b.txt", "second one");
    s.write("p\\Cargo.toml", "second one");
    fs::remove_file(s.source.join("new.txt")).unwrap();
    let old = plan.id;
    let plan = s.scan();
    assert_ne!(plan.id, old, "a changed plan needs a new approval");
    let state = State::open(&s.state).unwrap();
    copy(&state, &s.target, &old, &mut Pacer::Off).unwrap_err();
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
    assert_eq!(fs::read_dir(&s.target).unwrap().count(), 1);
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
        assert!(copy(&state, target, &plan.id, &mut Pacer::Off).is_err());
    }
    assert!(copy(&state, &s.target.join("missing"), &plan.id, &mut Pacer::Off).is_err());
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
    let lines = || fs::read(&journal).map_or(0, |b| b.iter().filter(|c| **c == b'\n').count());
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
        text.lines().count() < 421 + 10,
        "finished files were copied again"
    );
    assert!(s.verify(None).passed());
    let parts = walk(&s.target).unwrap();
    assert!(!parts.iter().any(|e| e.path.ends_with(PART_FILE)));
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
    let (out, written) = write_zip(root, "p", &all, out, &mut buf, &mut |_| Ok(())).unwrap();
    out.into_inner().unwrap();
    let problems = check_zip(&zip, &written, None, &mut buf, &mut |_| {}).unwrap();
    assert_eq!(problems, Vec::<String>::new());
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
