//! The unlocked vault, and locking it: the one place that owns the keys.
use crate::lock;
use crate::view::VaultView;
use crate::watch::Poke;
use std::io;
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long locking waits for reads that are on their way.
pub const LOCK_PATIENCE: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub struct Session {
    view: Mutex<Option<Arc<VaultView>>>,
    poke: Mutex<Option<Poke>>,
}

/// What became of the vault when it was locked.
#[derive(Debug)]
pub struct Locked {
    /// An error means that changes could not be saved, or not in time.
    pub saved: io::Result<()>,
    /// `false` if somebody still uses the vault after [`LOCK_PATIENCE`]; the keys go with them, or
    /// with the process.
    pub keys_gone: bool,
}

impl Session {
    pub fn new(view: VaultView) -> Self {
        Self {
            view: Mutex::new(Some(Arc::new(view))),
            poke: Mutex::new(None),
        }
    }

    /// Whom to tell about failures.
    pub fn report_failures_to(&self, poke: Poke) {
        *lock(&self.poke) = Some(poke);
    }

    pub fn is_locked(&self) -> bool {
        lock(&self.view).is_none()
    }

    /// Uses the vault, or fails at once if it is locked. A failure makes somebody look whether the
    /// storage is still there.
    pub fn with<T>(&self, work: impl FnOnce(&VaultView) -> io::Result<T>) -> io::Result<T> {
        let view = lock(&self.view).clone();
        let Some(view) = view else {
            return Err(locked());
        };
        let result = work(&view);
        drop(view);
        if self.is_locked() {
            return Err(locked()); // what was read must not get out any more
        }
        if result.is_err() {
            self.look_at_storage();
        }
        result
    }

    /// Something failed: makes somebody look whether the storage is still there.
    pub fn look_at_storage(&self) {
        if let Some(poke) = &*lock(&self.poke) {
            poke.poke();
        }
    }

    /// Closes every file and wipes the keys. Whatever is asked from now on fails.
    pub fn lock(&self, patience: Duration) -> Locked {
        let Some(view) = lock(&self.view).take() else {
            return Locked {
                saved: Ok(()),
                keys_gone: true,
            };
        };
        let started = Instant::now();
        // On a thread of its own: a read that hangs in the storage holds on to its file.
        let (saving, saved) = sync_channel(1);
        let (wiping, wiped) = sync_channel(1);
        std::thread::spawn(move || {
            let _ = saving.send(view.revoke());
            // Everything is saved now. But whoever was busy with the vault may still change something in
            // it, however late, and the last word has to come after that. Until then the others hear
            // what is known.
            while Arc::strong_count(&view) > 1 {
                let _ = view.send_beacon(Instant::now());
                std::thread::sleep(Duration::from_millis(5));
            }
            // If it fails, the other devices take the files for still open here for a while.
            let _ = view.end_beacon();
            drop(view); // the last one, so this wipes the keys
            let _ = wiping.send(());
        });
        let saved = saved
            .recv_timeout(patience)
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        let left = patience.saturating_sub(started.elapsed());
        Locked {
            saved,
            keys_gone: wiped.recv_timeout(left).is_ok(),
        }
    }
}

/// The error of everything that is asked of a locked vault.
fn locked() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "the vault is locked")
}

/// What to print when the last save failed. Only the kind: the text of an error may have a name from
/// the vault in it.
pub fn unsaved_message(err: &std::io::Error) -> String {
    format!("error: changes may be lost ({})", err.kind())
}
