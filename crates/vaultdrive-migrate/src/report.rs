//! What the owner reads before anything is written.
use crate::error::Result;
use crate::plan::{Expected, Plan, DECISIONS_FILE};
use crate::projects::Bucket;
use crate::state::State;
use crate::totals::show;
use crate::walk::Kind;
use std::collections::BTreeMap;
use std::fmt::Write;

/// Google takes about this much per user and day.
const UPLOAD_PER_DAY: u64 = 750_000_000_000;

#[derive(Default)]
struct Count {
    entries: u64,
    files: u64,
    bytes: u64,
}

impl std::fmt::Display for Count {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} entries, {} files, {}",
            self.entries,
            self.files,
            show(self.bytes)
        )
    }
}

/// The plan can be approved with the number in here, so it is written last.
pub const REPORT_FILE: &str = "report.txt";

pub fn write_table(state: &State, plan: &Plan) -> Result<()> {
    let mut table = String::from("bucket\tkind\tbytes\tpath\twhy or where\n");
    for planned in &plan.entries {
        let entry = &planned.entry;
        let (bucket, detail) = match &planned.bucket {
            Bucket::Copy => ("copy", ""),
            Bucket::Zip { project } => ("zip", plan.header.projects[*project].zip.as_str()),
            Bucket::Exclude { reason } => ("exclude", reason.as_str()),
            Bucket::Fail { reason } => ("fail", reason.as_str()),
        };
        let kind = match entry.kind {
            Kind::File => "file",
            Kind::Dir => "folder",
            Kind::Link => "link",
        };
        let detail = detail.replace(['\t', '\r', '\n'], " ");
        let _ = writeln!(
            table,
            "{bucket}\t{kind}\t{}\t{}\t{detail}",
            entry.size, entry.path
        );
    }
    state.write("entries.tsv", &table)
}

fn section(out: &mut String, title: &str, lines: impl IntoIterator<Item = String>) {
    let mut lines = lines.into_iter().peekable();
    if lines.peek().is_some() {
        let _ = writeln!(out, "\n{title}");
        for line in lines {
            let _ = writeln!(out, "  {line}");
        }
    }
}

pub fn text(plan: &Plan) -> String {
    let header = &plan.header;
    let (mut copy, mut zip, mut exclude, mut fail) = <(Count, Count, Count, Count)>::default();
    // the topmost excluded folders with everything inside them
    let mut excluded: BTreeMap<&str, (Count, &str)> = BTreeMap::new();
    let mut top: Option<&str> = None;
    for planned in &plan.entries {
        let entry = &planned.entry;
        let count = |c: &mut Count| {
            c.entries += 1;
            c.files += u64::from(entry.kind == Kind::File);
            c.bytes += entry.size;
        };
        match &planned.bucket {
            Bucket::Copy => count(&mut copy),
            Bucket::Zip { .. } => count(&mut zip),
            Bucket::Fail { .. } => count(&mut fail),
            Bucket::Exclude { reason } => {
                count(&mut exclude);
                let inside = |t: &str| {
                    entry
                        .path
                        .strip_prefix(t)
                        .is_some_and(|rest| rest.starts_with('\\'))
                };
                let key = match top {
                    Some(t) if inside(t) => t,
                    _ => entry.path.as_str(),
                };
                top = Some(key);
                count(&mut excluded.entry(key).or_insert((Count::default(), reason)).0);
            }
        }
    }
    let mut out = String::new();
    let _ = writeln!(out, "Migration plan {}", plan.id);
    let _ = writeln!(out, "Source: {}", header.source.display());
    let _ = writeln!(out, "\n  copied file by file  {copy}");
    let _ = writeln!(out, "  zipped               {zip}");
    let _ = writeln!(out, "  left out             {exclude}");
    let _ = writeln!(out, "  cannot be read       {fail}");
    let _ = writeln!(
        out,
        "  together             {} entries, {} files, {} ({} bytes)",
        plan.entries.len(),
        header.files,
        show(header.bytes),
        header.bytes
    );
    let upload = copy.bytes + zip.bytes;
    let _ = writeln!(
        out,
        "  upload               at most {}, at least {} day(s) at Google's limit per day",
        show(upload),
        upload.div_ceil(UPLOAD_PER_DAY)
    );
    let _ = match &header.expected {
        Expected::Totals { files, bytes } => writeln!(
            out,
            "  provider's totals    {files} files, {}",
            show(bytes.bytes)
        ),
        Expected::Waived(why) => writeln!(out, "  provider's totals    NOT COMPARED: {why}"),
    };
    let _ = match header.not_synced.as_slice() {
        [] => writeln!(
            out,
            "  not synced folders   none, as confirmed for this scan"
        ),
        some => writeln!(out, "  not synced folders   {}", some.join(", ")),
    };
    section(
        &mut out,
        "To settle first:",
        header.blockers.iter().cloned(),
    );
    section(
        &mut out,
        &format!("Decisions needed (in {DECISIONS_FILE}):"),
        header
            .questions
            .iter()
            .map(|q| format!("{}: {}", q.path, q.reason)),
    );
    section(
        &mut out,
        "Cannot be read:",
        plan.entries.iter().filter_map(|e| match &e.bucket {
            Bucket::Fail { reason } => Some(format!("{}: {reason}", e.entry.path)),
            _ => None,
        }),
    );
    section(&mut out, "Notes:", header.notes.iter().cloned());
    let mut projects: Vec<_> = header.projects.iter().collect();
    projects.sort_by_key(|p| std::cmp::Reverse(p.bytes));
    section(
        &mut out,
        "Projects, each one zip (largest first):",
        projects.iter().map(|p| {
            format!(
                "{} -> {}: {} files, {} ({})",
                p.path,
                p.zip,
                p.files,
                show(p.bytes),
                p.markers.join(", ")
            )
        }),
    );
    let mut excluded: Vec<_> = excluded.into_iter().collect();
    excluded.sort_by_key(|(_, (count, _))| std::cmp::Reverse(count.bytes));
    section(
        &mut out,
        "Left out (largest first):",
        excluded
            .iter()
            .map(|(path, (count, reason))| format!("{path}: {count} ({reason})")),
    );
    out += "
Every entry is listed in entries.tsv.
Not carried over: file attributes (hidden, read-only), permissions, alternate data streams and the
times of folders.

Before copying: the ciphertext folder of the vault is excluded from the virus scanner.
";
    let _ = if header.blockers.is_empty() {
        writeln!(out, "To approve this plan: copy --approve {}", plan.id)
    } else {
        writeln!(out, "This plan cannot be approved yet.")
    };
    out
}
