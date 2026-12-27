//! Writes the beacon through which other devices learn what is done here.
use crate::lock;
use crate::session::Session;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How often to look whether there is something to say.
const LOOK: Duration = Duration::from_secs(1);

type Ending = Arc<(Mutex<bool>, Condvar)>;

/// Runs until it is dropped or the vault is locked, which says goodbye by itself.
#[derive(Debug)]
pub struct Announcer(Ending);

impl Announcer {
    pub fn start(session: Arc<Session>) -> Self {
        let ending = Ending::default();
        let shared = ending.clone();
        std::thread::spawn(move || loop {
            let (ended, _) = shared
                .1
                .wait_timeout_while(lock(&shared.0), LOOK, |ended| !*ended)
                .unwrap_or_else(PoisonError::into_inner);
            if *ended || session.is_locked() {
                return;
            }
            drop(ended);
            // If it fails, the next one says it all.
            let _ = session.with(|view| view.send_beacon(Instant::now()));
        });
        Self(ending)
    }
}

impl Drop for Announcer {
    /// Does not wait: the storage may hang.
    fn drop(&mut self) {
        *lock(&self.0 .0) = true;
        self.0 .1.notify_all();
    }
}
