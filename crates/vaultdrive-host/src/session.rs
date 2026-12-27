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
        let Some(mut view) = lock(&self.view).take() else {
            return Locked {
                saved: Ok(()),
                keys_gone: true,
            };
        };
        let started = Instant::now();
        // On a thread of its own: a read that hangs in the storage holds on to its file.
        let (done, revoked) = sync_channel(1);
        let other = view.clone();
        std::thread::spawn(move || {
            let saved = other.revoke();
            let _ = done.send(saved);
            // Whoever was busy with the vault when it was locked still changes something. The last word
            // has to come after that.
            let is_in_use = || Arc::strong_count(&other) > 2; // this one and that of `lock`
            while is_in_use() && started.elapsed() < patience * 3 / 4 {
                std::thread::sleep(Duration::from_millis(5));
            }
            // Whatever becomes of this, everything is saved. If it is missing, the other devices take
            // it for still open here for a while.
            let _ = other.end_beacon();
            drop(other);
        });
        let saved = revoked
            .recv_timeout(patience)
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        loop {
            // The last owner drops the keys, which wipes them.
            view = match Arc::try_unwrap(view) {
                Ok(view) => {
                    drop(view);
                    return Locked {
                        saved,
                        keys_gone: true,
                    };
                }
                Err(view) if started.elapsed() >= patience => {
                    drop(view);
                    return Locked {
                        saved,
                        keys_gone: false,
                    };
                }
                Err(view) => view,
            };
            std::thread::sleep(Duration::from_millis(5));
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
