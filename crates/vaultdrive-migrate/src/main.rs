use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use vaultdrive_migrate::copy::{copy, Options};
use vaultdrive_migrate::error::{Error, Result};
use vaultdrive_migrate::pace::{default_accounts, DriveForDesktop, Limits, Pacer};
use vaultdrive_migrate::plan::{scan, Expected, ScanOptions};
use vaultdrive_migrate::report;
use vaultdrive_migrate::state::State;
use vaultdrive_migrate::totals::{show, ShownSize};
use vaultdrive_migrate::verify::verify;

/// Copies a folder into a mounted vault drive and proves that everything arrived.
///
/// The source is only read. The exit code is 0 when all is well, 1 when something is left to do and
/// 2 when the command could not be carried out.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Folder on a local disk for the plan, the journal and the results. It holds file names in
    /// clear, so it does not belong in a synchronised folder.
    #[arg(long)]
    state: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List the source and write the plan (report.txt, entries.tsv, decisions.txt); copies nothing
    Scan {
        #[arg(long)]
        source: PathBuf,
        /// Number of files the old provider shows
        #[arg(long, requires = "expect_size", required_unless_present = "no_totals")]
        expect_files: Option<u64>,
        /// Total size the old provider shows, for example 512.3GB
        #[arg(long, requires = "expect_files")]
        expect_size: Option<String>,
        /// A folder of the source that the old client does not sync, one option for each
        #[arg(long, value_name = "PATH", required_unless_present = "all_synced")]
        not_synced: Vec<String>,
        /// Confirms that the old client leaves no folder out of the source
        #[arg(long, conflicts_with = "not_synced")]
        all_synced: bool,
        /// Do not compare with the provider's totals, and why
        #[arg(long, value_name = "REASON", conflicts_with = "expect_files")]
        no_totals: Option<String>,
        #[arg(long, default_value = "git")]
        git: PathBuf,
        /// Let git read repositories in the source that belong to another Windows user
        #[arg(long)]
        trust_repositories: bool,
    },
    /// Carry out the plan; run it again to go on after an interruption
    Copy {
        #[arg(long)]
        target: PathBuf,
        /// The number of the plan, from report.txt
        #[arg(long, value_name = "PLAN")]
        approve: String,
        /// A folder on the disk with the content cache of Drive for Desktop
        #[arg(long, required_unless_present = "no_pacing")]
        cache_dir: Option<PathBuf>,
        /// Drive for Desktop's own folder [default: %LOCALAPPDATA%\Google\DriveFS]
        #[arg(long)]
        drive_dir: Option<PathBuf>,
        /// Free space to leave on the cache disk
        #[arg(long, default_value = "50GB")]
        reserve: String,
        /// Pause while more changes than this wait for their upload
        #[arg(long, default_value_t = 2000)]
        max_pending: u64,
        /// Set aside what is on the target under this path (as in the message) and write it again;
        /// one option for each file
        #[arg(long, value_name = "PATH")]
        rewrite: Vec<String>,
        /// Read the whole source again and compare it with what was copied earlier, not only sizes
        /// and times. Meant for the last run, before the source is given up
        #[arg(long)]
        recheck_source: bool,
        /// The target is not uploaded anywhere
        #[arg(long, conflicts_with = "cache_dir")]
        no_pacing: bool,
    },
    /// Read everything back and compare it
    Verify {
        #[arg(long)]
        target: PathBuf,
        /// Who mounted the vault this time, for example vaultdrive, cryptomator or second-pc
        #[arg(long)]
        label: String,
        /// Confirms that the vault was locked and unlocked after copying: only then the answers come
        /// from the encrypted files and not from memory
        #[arg(long, required = true)]
        remounted: bool,
        /// Check only this many files, spread over everything
        #[arg(long)]
        sample: Option<usize>,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<bool> {
    match cli.command {
        Command::Scan {
            source,
            expect_files,
            expect_size,
            not_synced,
            all_synced: _,
            no_totals,
            git,
            trust_repositories,
        } => {
            let expected = match (expect_files, expect_size, no_totals) {
                (Some(files), Some(size), _) => Expected::Totals {
                    files,
                    bytes: ShownSize::parse(&size)?,
                },
                (_, _, Some(why)) => Expected::Waived(why),
                _ => return Err(Error::new("the provider's totals are needed")),
            };
            let state = State::create(&cli.state, &source)?;
            let plan = scan(
                &state,
                &ScanOptions {
                    source,
                    expected,
                    not_synced,
                    git,
                    trust_owner: trust_repositories,
                },
            )?;
            print!("{}", report::text(&plan));
            Ok(plan.header.blockers.is_empty())
        }
        Command::Copy {
            target,
            approve,
            cache_dir,
            drive_dir,
            reserve,
            max_pending,
            rewrite,
            recheck_source,
            no_pacing: _,
        } => {
            let state = State::open(&cli.state)?;
            let mut pacer = match cache_dir {
                None => Pacer::Off,
                Some(cache) => {
                    let accounts = drive_dir
                        .or_else(default_accounts)
                        .ok_or_else(|| Error::new("--drive-dir is needed"))?;
                    let limits = Limits {
                        reserve: ShownSize::parse(&reserve)?.bytes,
                        max_pending,
                    };
                    Pacer::on(limits, Box::new(DriveForDesktop::new(cache, accounts)))
                }
            };
            let options = Options {
                rewrite,
                recheck_source,
            };
            let outcome = copy(&state, &target, &approve, &options, &mut pacer)?;
            println!(
                "{} entries: {} copied, {} zipped, {} left out, {} failed",
                outcome.total, outcome.copied, outcome.zipped, outcome.excluded, outcome.failed
            );
            for (path, reason) in &outcome.failures {
                println!("  failed: {path}: {reason}");
            }
            for change in &outcome.drift {
                println!("  since the scan {change}");
            }
            for path in &outcome.set_aside {
                println!("  set aside on the target: {path}");
            }
            if !outcome.dated_1980.is_empty() {
                println!(
                    "  {} files from before 1980 are dated 1980 on the target, which cannot store \
                     their time; result.json in the state folder lists them",
                    outcome.dated_1980.len()
                );
            }
            for path in &outcome.leftovers {
                println!("  on the target from an earlier plan: {path}");
            }
            if outcome.is_complete() {
                if outcome.source_rechecked {
                    println!("The contents of the whole source were compared.");
                }
                println!("Copied. Now lock and unlock the vault and run `verify`.");
            } else {
                println!("NOT complete. Settle the points above, then `scan` and `copy` again.");
            }
            Ok(outcome.is_complete())
        }
        Command::Verify {
            target,
            label,
            remounted: _,
            sample,
        } => {
            let state = State::open(&cli.state)?;
            let result = verify(&state, &target, &label, sample)?;
            println!(
                "{} files ({}) and {} folders checked, {} problems",
                result.files,
                show(result.bytes),
                result.folders,
                result.problems.len()
            );
            for (path, what) in &result.problems {
                println!("  {path}: {what}");
            }
            println!("{}", if result.passed() { "PASSED" } else { "FAILED" });
            Ok(result.passed())
        }
    }
}
