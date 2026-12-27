//! Keeps the drive up to date while other devices change the vault: takes the reports of a watch on
//! the ciphertext and has the directories they concern read again.
use crate::lock;
use crate::session::Session;
use crate::view::StoredChange;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Changes come in groups: one is waited for this long before anything is read.
const GATHER: Duration = Duration::from_millis(200);
/// A directory is read again only after this many times as long as reading it took, so that somebody
/// who fills it, here or elsewhere, is not slowed down.
const REST: u32 = 9;
const LONGEST_REST: Duration = Duration::from_secs(10);
/// More changes than this are not looked at one by one.
const MAX_WAITING: usize = 50_000;

#[derive(Debug, Default)]
struct Waiting {
    changes: HashSet<StoredChange>,
    /// Some were missed.
    everything: bool,
    ending: bool,
}

#[derive(Debug, Default)]
struct Shared {
    waiting: Mutex<Waiting>,
    news: Condvar,
}

/// Where the reports go. Returns at once, so that the watch loses nothing.
#[derive(Debug, Clone)]
pub struct Reports(Arc<Shared>);

impl Reports {
    pub fn changed(&self, changes: Vec<StoredChange>) {
        let mut waiting = lock(&self.0.waiting);
        if waiting.changes.len() + changes.len() > MAX_WAITING {
            waiting.everything = true;
        }
        if waiting.everything {
            waiting.changes.clear();
        } else {
            waiting.changes.extend(changes);
        }
        self.0.news.notify_all();
    }

    pub fn missed(&self) {
        let mut waiting = lock(&self.0.waiting);
        waiting.everything = true;
        waiting.changes.clear();
        self.0.news.notify_all();
    }
}

/// Runs until it is dropped or the vault is locked.
pub struct Refresher(Reports);

impl fmt::Debug for Refresher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Refresher").finish_non_exhaustive()
    }
}

impl Refresher {
    pub fn start(session: Arc<Session>) -> Self {
        let shared = Arc::new(Shared::default());
        let reports = Reports(shared.clone());
        std::thread::spawn(move || run(&shared, &session));
        Self(reports)
    }

    pub fn reports(&self) -> Reports {
        self.0.clone()
    }
}

impl Drop for Refresher {
    /// Does not wait: the storage may hang.
    fn drop(&mut self) {
        lock(&self.0 .0.waiting).ending = true;
        self.0 .0.news.notify_all();
    }
}

fn run(shared: &Shared, session: &Session) {
    let mut due: HashSet<PathBuf> = HashSet::new();
    let mut resting: HashMap<PathBuf, Instant> = HashMap::new();
    while let Some((changes, everything)) = next(shared, wait_time(&due, &resting)) {
        // In small steps, so that locking the vault never has to wait for all of it.
        let affected = session.with(|view| {
            Ok(if everything {
                view.forget_all()
            } else {
                view.affected(&changes)
            })
        });
        due.extend(affected.unwrap_or_default());
        let now = Instant::now();
        resting.retain(|_, until| *until > now);
        let ready: Vec<_> = due
            .iter()
            .filter(|dir| !resting.contains_key(*dir))
            .cloned()
            .collect();
        for dir in ready {
            if session.is_locked() || lock(&shared.waiting).ending {
                return;
            }
            due.remove(&dir);
            let started = Instant::now();
            let refreshed = session.with(|view| view.refresh(&dir));
            let mut rest = (started.elapsed() * REST).min(LONGEST_REST);
            if refreshed.is_err() {
                due.insert(dir.clone()); // still not known what changed
                rest = LONGEST_REST;
            }
            resting.insert(dir, Instant::now() + rest);
        }
        if session.is_locked() {
            return;
        }
    }
}

/// How long until the first directory that is due has rested; `None` if none is due.
fn wait_time(due: &HashSet<PathBuf>, resting: &HashMap<PathBuf, Instant>) -> Option<Duration> {
    let now = Instant::now();
    due.iter()
        .map(|dir| {
            resting
                .get(dir)
                .map_or(Duration::ZERO, |until| until.saturating_duration_since(now))
        })
        .min()
}

/// Waits for changes, at most `limit`, and gathers what comes right after them. `None` at the end.
fn next(shared: &Shared, limit: Option<Duration>) -> Option<(Vec<StoredChange>, bool)> {
    let idle = |w: &mut Waiting| !w.ending && !w.everything && w.changes.is_empty();
    let mut waiting = lock(&shared.waiting);
    waiting = match limit {
        None => shared
            .news
            .wait_while(waiting, idle)
            .unwrap_or_else(PoisonError::into_inner),
        Some(limit) => {
            shared
                .news
                .wait_timeout_while(waiting, limit, idle)
                .unwrap_or_else(PoisonError::into_inner)
                .0
        }
    };
    waiting = shared
        .news
        .wait_timeout_while(waiting, GATHER, |w| !w.ending)
        .unwrap_or_else(PoisonError::into_inner)
        .0;
    if waiting.ending {
        return None;
    }
    let everything = std::mem::take(&mut waiting.everything);
    Some((waiting.changes.drain().collect(), everything))
}
