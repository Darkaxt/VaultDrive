//! Notices that the storage of the vault is gone: a cloud drive restarts, or its user signs out.
use std::fmt;
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How often the storage is asked without a reason.
pub const INTERVAL: Duration = Duration::from_secs(2);
/// The storage is gone if it does not answer twice, this far apart.
const CONFIRMATION: Duration = Duration::from_millis(500);
/// A storage that takes longer than this to answer is as good as gone.
const PATIENCE: Duration = Duration::from_secs(15);
/// How soon a watch that waits for an answer notices that it has to end.
const STOP_CHECK: Duration = Duration::from_millis(50);

#[derive(PartialEq, Eq)]
enum Look {
    There,
    Missing,
    /// No answer yet, and no use asking again.
    Hangs,
    /// The watch was dropped meanwhile.
    Ending,
}

/// Asks for a look at the storage now, because something failed. Cheap, and any number of requests
/// leads to one look at a time.
#[derive(Debug, Clone)]
pub struct Poke(SyncSender<()>);

impl Poke {
    pub fn poke(&self) {
        let _ = self.0.try_send(()); // full: a look is already due
    }
}

/// Runs until it is dropped or the storage is gone.
pub struct StorageWatch {
    poke: Option<Poke>,
    stop: Option<SyncSender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl fmt::Debug for StorageWatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageWatch").finish_non_exhaustive()
    }
}

impl StorageWatch {
    /// `on_lost` is called at most once, on a thread of its own.
    pub fn start(
        interval: Duration,
        is_there: impl Fn() -> bool + Send + 'static,
        on_lost: impl FnOnce() + Send + 'static,
    ) -> Self {
        Self::with_patience(interval, PATIENCE, is_there, on_lost)
    }

    /// `is_there` may hang: it has a thread of its own, one question at a time, and is left behind
    /// if it does not come back.
    fn with_patience(
        interval: Duration,
        patience: Duration,
        is_there: impl Fn() -> bool + Send + 'static,
        on_lost: impl FnOnce() + Send + 'static,
    ) -> Self {
        let (poke, poked) = sync_channel(1);
        let (stop, stopped) = sync_channel::<()>(0);
        let (ask, asked) = sync_channel::<()>(1);
        let (answer, answers) = sync_channel(1);
        std::thread::spawn(move || {
            for () in asked {
                if answer.send(is_there()).is_err() {
                    return;
                }
            }
        });
        let thread = std::thread::spawn(move || {
            let stopping =
                |wait| !matches!(stopped.recv_timeout(wait), Err(RecvTimeoutError::Timeout));
            let look = || {
                let started = Instant::now();
                if ask.send(()).is_err() {
                    return Look::Missing;
                }
                loop {
                    if stopping(Duration::ZERO) {
                        return Look::Ending;
                    }
                    match answers.recv_timeout(STOP_CHECK) {
                        Ok(true) => return Look::There,
                        Ok(false) | Err(RecvTimeoutError::Disconnected) => return Look::Missing,
                        Err(RecvTimeoutError::Timeout) if started.elapsed() >= patience => {
                            return Look::Hangs;
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                    }
                }
            };
            loop {
                if poked.recv_timeout(interval) == Err(RecvTimeoutError::Disconnected) {
                    return;
                }
                let mut seen = look();
                if seen == Look::Missing {
                    if stopping(CONFIRMATION) {
                        return;
                    }
                    seen = look();
                }
                match seen {
                    Look::There => {}
                    Look::Missing | Look::Hangs => return on_lost(),
                    Look::Ending => return,
                }
            }
        });
        Self {
            poke: Some(Poke(poke)),
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    pub fn poke(&self) -> Poke {
        self.poke.clone().expect("present until dropped")
    }
}

impl Drop for StorageWatch {
    fn drop(&mut self) {
        self.stop = None;
        if let Some(poke) = self.poke.take() {
            poke.poke(); // clones may be left, so the end of the channel does not wake the thread
        }
        if let Some(thread) = self.thread.take() {
            if thread.thread().id() != std::thread::current().id() {
                let _ = thread.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc};

    const LONG: Duration = Duration::from_secs(60);
    const NEVER: Duration = Duration::from_secs(3600);

    #[test]
    fn a_lost_storage_is_noticed_by_itself_and_reported_once() {
        let (lost, noticed) = mpsc::channel();
        let _watch = StorageWatch::start(
            Duration::from_millis(5),
            || false,
            move || lost.send(()).unwrap(),
        );
        noticed.recv_timeout(LONG).unwrap();
        assert!(noticed.recv_timeout(LONG).is_err(), "the watch is over");
    }

    #[test]
    fn a_poke_does_not_wait_for_the_interval() {
        let (lost, noticed) = mpsc::channel();
        let watch = StorageWatch::start(NEVER, || false, move || lost.send(()).unwrap());
        watch.poke().poke();
        noticed.recv_timeout(LONG).unwrap();
    }

    #[test]
    fn one_missing_answer_is_not_a_loss() {
        let asked = Arc::new(AtomicUsize::new(0));
        let (answered, third) = mpsc::channel();
        let count = asked.clone();
        let (lost, noticed) = mpsc::channel::<()>();
        let watch = StorageWatch::start(
            Duration::from_millis(5),
            move || {
                let n = count.fetch_add(1, Ordering::SeqCst);
                if n == 3 {
                    let _ = answered.send(());
                }
                n != 0
            },
            move || lost.send(()).unwrap(),
        );
        third.recv_timeout(LONG).unwrap();
        drop(watch);
        assert!(noticed.recv().is_err(), "reported as lost");
        assert!(asked.load(Ordering::SeqCst) > 3);
    }

    #[test]
    fn ending_the_watch_does_not_wait_for_the_interval() {
        let watch = StorageWatch::start(NEVER, || true, || panic!("reported as lost"));
        let _still_held = watch.poke();
        let started = Instant::now();
        drop(watch);
        assert!(started.elapsed() < LONG);
    }

    #[test]
    fn a_storage_that_hangs_is_lost_and_does_not_hold_up_the_end() {
        for ends_first in [false, true] {
            let (go_on, may_go_on) = mpsc::channel::<()>();
            let (asked, is_asked) = mpsc::channel();
            let (lost, noticed) = mpsc::channel();
            let patience = if ends_first { NEVER } else { STOP_CHECK };
            let watch = StorageWatch::with_patience(
                Duration::from_millis(5),
                patience,
                move || {
                    let _ = asked.send(());
                    may_go_on.recv().is_ok()
                },
                move || lost.send(()).unwrap(),
            );
            is_asked.recv_timeout(LONG).unwrap();
            if ends_first {
                drop(watch);
                assert!(noticed.recv().is_err(), "reported as lost");
            } else {
                noticed.recv_timeout(LONG).unwrap();
                drop(watch);
            }
            assert!(is_asked.try_recv().is_err(), "asked again meanwhile");
            drop(go_on);
        }
    }
}
