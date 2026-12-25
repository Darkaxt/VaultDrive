//! Notices that the storage of the vault is gone: a cloud drive restarts, or its user signs out.
use std::fmt;
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender};
use std::thread::JoinHandle;
use std::time::Duration;

/// How often the storage is asked without a reason.
pub const INTERVAL: Duration = Duration::from_secs(2);
/// The storage is gone if it does not answer twice, this far apart.
const CONFIRMATION: Duration = Duration::from_millis(500);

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
        let (poke, poked) = sync_channel(1);
        let (stop, stopped) = sync_channel::<()>(0);
        let thread = std::thread::spawn(move || loop {
            match poked.recv_timeout(interval) {
                Ok(()) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            let stopping =
                |wait| !matches!(stopped.recv_timeout(wait), Err(RecvTimeoutError::Timeout));
            if stopping(Duration::ZERO) {
                return;
            }
            if is_there() {
                continue;
            }
            if stopping(CONFIRMATION) {
                return;
            }
            if !is_there() {
                return on_lost();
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
    use std::time::Instant;

    const PATIENCE: Duration = Duration::from_secs(60);
    const NEVER: Duration = Duration::from_secs(3600);

    #[test]
    fn a_lost_storage_is_noticed_by_itself_and_reported_once() {
        let (lost, noticed) = mpsc::channel();
        let _watch = StorageWatch::start(
            Duration::from_millis(5),
            || false,
            move || lost.send(()).unwrap(),
        );
        noticed.recv_timeout(PATIENCE).unwrap();
        assert!(noticed.recv_timeout(PATIENCE).is_err(), "the watch is over");
    }

    #[test]
    fn a_poke_does_not_wait_for_the_interval() {
        let (lost, noticed) = mpsc::channel();
        let watch = StorageWatch::start(NEVER, || false, move || lost.send(()).unwrap());
        watch.poke().poke();
        noticed.recv_timeout(PATIENCE).unwrap();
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
        third.recv_timeout(PATIENCE).unwrap();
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
        assert!(started.elapsed() < PATIENCE);
    }
}
