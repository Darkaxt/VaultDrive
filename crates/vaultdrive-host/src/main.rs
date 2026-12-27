//! `vaultdrive-host mount`: unlocks a vault and shows it as a drive until it is told to stop.
//!
//! The password is the first line of standard input. The program prints `MOUNTED X:` once the drive
//! is there and `LOCKED` when the vault is locked and the drive is gone, which happens on the line
//! `lock`, when the input ends, or when the storage of the vault disappears (`LOCKED storage-lost`).
//! If something hangs meanwhile, the program ends without that line; its end locks the vault too.
#[cfg(windows)]
mod app {
    use clap::{Parser, Subcommand};
    use std::collections::HashMap;
    use std::io::{self, IsTerminal, Read, Write};
    use std::os::windows::io::AsHandle;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::mpsc::{channel, Sender};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use vaultdrive_core::constants::VAULTCONFIG_FILENAME;
    use vaultdrive_core::fs::{
        noop_write_list, CryptoFs, CryptoFsOptions, EventSink, FilesystemEvent, WriteList,
    };
    use vaultdrive_core::{open_vault, MasterkeyFileAccess, Storage};
    use vaultdrive_host::announcer::Announcer;
    use vaultdrive_host::changes::Refresher;
    use vaultdrive_host::dir_watch::{DirWatch, Report};
    use vaultdrive_host::mount::Mount;
    use vaultdrive_host::session::{unsaved_message, Session, LOCK_PATIENCE};
    use vaultdrive_host::sys;
    use vaultdrive_host::view::{VaultView, LISTING_TTL};
    use vaultdrive_host::watch::{StorageWatch, INTERVAL};
    use vaultdrive_host::write_list::HostWriteList;
    use zeroize::Zeroizing;

    /// Longer than any password somebody types, and room that never has to grow: growing would leave
    /// a copy behind.
    const MAX_PASSWORD: usize = 4096;

    #[derive(Parser)]
    #[command(version, about = "Shows a Cryptomator vault as a Windows drive")]
    struct Args {
        #[command(subcommand)]
        command: Command,
    }

    #[derive(Subcommand)]
    enum Command {
        /// Unlocks a vault with the password in the first line of standard input and mounts it.
        /// The line `lock`, or the end of the input, locks it again.
        Mount {
            /// The folder with vault.cryptomator
            #[arg(long)]
            vault: PathBuf,
            /// The drive letter to use, for example V:
            #[arg(long, value_parser = drive_letter)]
            drive: String,
            /// Mount the drive read-only (D13)
            #[arg(long)]
            read_only: bool,
        },
    }

    fn drive_letter(text: &str) -> Result<String, String> {
        match text.trim_end_matches('\\').as_bytes() {
            [letter, b':'] if letter.is_ascii_alphabetic() => {
                Ok(format!("{}:", letter.to_ascii_uppercase() as char))
            }
            _ => Err("expected a letter and a colon, like V:".into()),
        }
    }

    enum Stop {
        Asked,
        StorageLost,
    }

    /// Why nothing was mounted: the exit code and what to say.
    struct Failure(u8, String);

    const UNLOCK_FAILED: u8 = 3;
    const NO_WINFSP: u8 = 4;
    const MOUNT_FAILED: u8 = 5;
    const STORAGE_LOST: u8 = 6;
    const ENDED_BY_FORCE: u8 = 7;
    /// How long taking the drive down may last once the keys are gone.
    const UNMOUNT_PATIENCE: Duration = Duration::from_secs(5);
    /// How long the drive waits for what other devices say.
    const FIRST_LOOK: Duration = Duration::from_secs(3);
    /// Long enough for a program to read on, too short for anybody to notice.
    const TRUST_CHECKS_FOR: Duration = Duration::from_millis(20);
    /// Long enough for one file after the other to be copied into a folder.
    const TRUST_FOLDERS_FOR: Duration = Duration::from_secs(1);
    const ARRIVING_TAKES: Duration = Duration::from_secs(60);

    // Not `println!`, which panics if nobody listens any more: the drive must still be taken down.
    fn say(line: &str) {
        let _ = writeln!(io::stdout(), "{line}");
    }

    fn complain(line: &str) {
        let _ = writeln!(io::stderr(), "{line}");
    }

    pub fn run() -> ExitCode {
        let Command::Mount {
            vault,
            drive,
            read_only,
        } = Args::parse().command;
        // Files are known by their whole path.
        let vault = std::path::absolute(&vault).unwrap_or(vault);
        match mount(&vault, &drive, read_only) {
            Ok(code) => ExitCode::from(code),
            Err(Failure(code, message)) => {
                complain(&format!("error: {message}"));
                ExitCode::from(code)
            }
        }
    }

    fn mount(vault: &Path, drive: &str, read_only: bool) -> Result<u8, Failure> {
        sys::load_winfsp().map_err(|e| {
            Failure(
                NO_WINFSP,
                format!("{e}. VaultDrive needs WinFsp 2 (https://winfsp.dev) to show a drive"),
            )
        })?;
        if Path::new(&format!("{drive}\\")).exists() {
            return Err(Failure(MOUNT_FAILED, format!("{drive} is already in use")));
        }
        let unlock_failed = |e: String| Failure(UNLOCK_FAILED, e);
        let mut input = Input::new().map_err(|e| unlock_failed(e.to_string()))?;
        let storage = Storage::local();
        let opened = {
            let password = input.line().map_err(|e| unlock_failed(e.to_string()))?;
            let password = std::str::from_utf8(&password)
                .map_err(|_| unlock_failed("the password is not UTF-8".into()))?;
            let access = MasterkeyFileAccess::new(Vec::new());
            open_vault(&storage, vault, &access, password)
                .map_err(|e| unlock_failed(e.to_string()))?
        };
        let (host_write_list, check_on_unlock): (Option<Arc<HostWriteList>>, usize) = if read_only {
            (None, 0)
        } else {
            let (list, check) = HostWriteList::open(vault).map_err(|e| {
                if e.kind() == io::ErrorKind::ResourceBusy {
                    Failure(MOUNT_FAILED, e.to_string())
                } else {
                    Failure(MOUNT_FAILED, format!("cannot open write list: {e}"))
                }
            })?;
            (Some(Arc::new(list)), check)
        };
        let write_list: Arc<dyn WriteList> = match &host_write_list {
            Some(list) => list.clone(),
            None => noop_write_list(),
        };
        let options = CryptoFsOptions {
            read_only,
            events: report_events(),
            write_list,
            trust_checks_for: TRUST_CHECKS_FOR,
            trust_folders_for: TRUST_FOLDERS_FOR,
            arriving_takes: ARRIVING_TAKES,
            ..CryptoFsOptions::default()
        };
        let view = VaultView::new(CryptoFs::open(opened, options), LISTING_TTL);
        let session = Arc::new(Session::new(view));

        let (stop, stopped) = channel();
        let lost = stop.clone();
        let root_file = vault.join(VAULTCONFIG_FILENAME);
        let watch = StorageWatch::start(
            INTERVAL,
            move || storage.metadata(&root_file).is_ok(),
            move || {
                let _ = lost.send(Stop::StorageLost);
            },
        );
        session.report_failures_to(watch.poke());
        // Before anybody can see the drive, so that nothing changes unnoticed.
        let refresher = Refresher::start(session.clone());
        let changes = watch_changes(vault, &session, &refresher);
        let announcer = Announcer::start(session.clone());
        // Before anybody can write: what other devices have open is not open for writing here.
        refresher.wait_for_first_look(FIRST_LOOK);

        let mount = Mount::new(session.clone(), drive)
            .map_err(|e| Failure(MOUNT_FAILED, format!("cannot mount {drive}: {e}")))?;
        say(&format!("MOUNTED {drive}"));
        if check_on_unlock > 0 {
            say(&format!("CHECK {check_on_unlock}"));
        }
        if !read_only {
            // D4: scan for leftover `.vdtmp` files on a background thread after unlocking.
            let scan_session = session.clone();
            let before = host_write_list.clone();
            std::thread::spawn(move || {
                let _ = scan_session.with(|view| {
                    let before = before.map(|list| list.replace_beacon(view.beacon_id()));
                    if let Some(Ok(Some(before))) = before {
                        let _ = view.end_beacon_of(&before); // there may be none
                    }
                    view.scan_leftovers()
                });
            });
        }
        std::thread::spawn(move || wait_for_lock(input, &stop));
        let why = stopped.recv().unwrap_or(Stop::Asked);

        let (code, line) = match why {
            Stop::Asked => (0, "LOCKED"),
            Stop::StorageLost => (STORAGE_LOST, "LOCKED storage-lost"),
        };
        let forced = if code == 0 { ENDED_BY_FORCE } else { code };
        // Whatever hangs from here on goes with the process, and so do the keys and the drive.
        let end = move || -> ! {
            complain(
                "warning: the storage does not answer; the program ends without waiting for it",
            );
            std::process::exit(forced.into())
        };
        std::thread::spawn(move || {
            std::thread::sleep(LOCK_PATIENCE + UNMOUNT_PATIENCE);
            end()
        });
        // The keys go first; whoever still reads gets an error instead of holding things up.
        drop((changes, refresher, announcer));
        let locked = session.lock(LOCK_PATIENCE);
        if let Err(e) = &locked.saved {
            complain(&unsaved_message(e));
        }
        if let Some(list) = &host_write_list {
            let remaining = list.remaining();
            if remaining > 0 {
                say(&format!("CHECK {remaining}"));
            }
        }
        if !locked.keys_gone {
            end();
        }
        mount.unmount();
        say(line); // only now: until the drive is gone the system may still show what it knows
        Ok(code)
    }

    /// Without a watch the drive still shows every change, only later.
    const DELAYED: &str = "warning: changes from other devices show up with a delay";

    fn watch_changes(
        vault: &Path,
        session: &Arc<Session>,
        refresher: &Refresher,
    ) -> Option<DirWatch> {
        let (reports, session) = (refresher.reports(), session.clone());
        let watch = DirWatch::start(vault, move |report| match report {
            Report::Changed(changes) => reports.changed_in_vault(changes),
            Report::Missed => reports.missed(),
            Report::Failed => {
                complain(DELAYED);
                session.look_at_storage();
            }
        });
        watch.inspect_err(|_| complain(DELAYED)).ok()
    }

    fn wait_for_lock(mut input: Input, stop: &Sender<Stop>) {
        while let Ok(line) = input.line() {
            if line.as_slice() == b"lock" {
                break;
            }
        }
        let _ = stop.send(Stop::Asked);
    }

    /// Standard input without the buffer of the standard library, which would keep the password.
    struct Input(std::fs::File);

    impl Input {
        fn new() -> io::Result<Self> {
            let stdin = io::stdin();
            if stdin.is_terminal() {
                return Err(io::Error::other(
                    "the password is read from a pipe, not from the keyboard, where it could be seen",
                ));
            }
            Ok(Self(stdin.as_handle().try_clone_to_owned()?.into()))
        }

        /// The next line without its end. The end of the input before any byte is an error.
        fn line(&mut self) -> io::Result<Zeroizing<Vec<u8>>> {
            let mut line = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD));
            let mut byte = Zeroizing::new([0u8]);
            loop {
                if self.0.read(&mut *byte)? == 0 {
                    if line.is_empty() {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    break;
                }
                if byte[0] == b'\n' {
                    break;
                }
                if line.len() == MAX_PASSWORD {
                    return Err(io::Error::other("the line is too long"));
                }
                line.push(byte[0]);
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            Ok(line)
        }
    }

    /// Prints event kinds (and counts for save/delete failures). No names from the vault ever go
    /// to stderr (Point 9).
    fn report_events() -> EventSink {
        let counts: Mutex<HashMap<&'static str, usize>> = Mutex::default();
        Arc::new(move |event: FilesystemEvent| {
            let kind = event.kind();
            let mut map = counts.lock().unwrap_or_else(|e| e.into_inner());
            let count = map.entry(kind).or_insert(0);
            *count += 1;
            match event {
                FilesystemEvent::SaveFailed { .. } | FilesystemEvent::DeleteFailed { .. } => {
                    complain(&format!("event: {kind} {count}"));
                }
                _ if *count == 1 => {
                    complain(&format!("event: {kind}"));
                }
                _ => {}
            }
        })
    }
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    app::run()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("vaultdrive-host runs on Windows only");
    std::process::exit(2);
}
