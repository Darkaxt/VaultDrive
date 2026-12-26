//! The reads ahead that are on their way. Nobody may be waiting for them any more, but until they
//! end they hold a ciphertext file, so there are few of them and locking waits for all.
use std::sync::{Arc, Condvar, Mutex};

/// Of all files together. A file that gets none is read without.
const MAX_RUNNING: usize = 8;

#[derive(Debug, Default)]
pub struct ReadsAhead {
    state: Mutex<State>,
    ended: Condvar,
}

#[derive(Debug, Default)]
struct State {
    running: usize,
    /// No new ones: the vault is being locked.
    ended: bool,
}

/// One read; it counts until this is dropped.
pub(super) struct Running(Arc<ReadsAhead>);

impl ReadsAhead {
    pub(super) fn begin(self: &Arc<Self>) -> Option<Running> {
        let mut state = crate::fs::lock(&self.state);
        (!state.ended && state.running < MAX_RUNNING).then(|| {
            state.running += 1;
            Running(self.clone())
        })
    }

    /// Allows no more of them, also for files nobody finds any more because they were replaced, and
    /// returns when the last one has closed its file.
    pub fn end(&self) {
        let mut state = crate::fs::lock(&self.state);
        state.ended = true;
        while state.running > 0 {
            state = self.ended.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        crate::fs::lock(&self.0.state).running -= 1;
        self.0.ended.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::{discard_events, testutil, CryptoFsStats, OpenCryptoFiles, OpenOptions};
    use crate::storage::testing::{virtual_root, TestStorage};
    use crate::storage::Storage;
    use std::sync::{atomic::Ordering, mpsc};
    use std::time::Duration;

    #[test]
    fn a_read_ahead_that_hangs_outlives_its_file_but_is_waited_for() {
        const PIECE: usize = 128 * 1024;
        let (dir, cryptor, _) = testutil::new_vault(220);
        let backend = TestStorage::new(dir.path());
        let faults = backend.faults.clone();
        let files = OpenCryptoFiles::new(
            Storage::new(backend),
            cryptor,
            Arc::new(CryptoFsStats::default()),
            discard_events(),
            Arc::new(|| Box::new(crate::crypto::rng::OsRng)),
        );
        let path = virtual_root().join("f");
        let file = files.open(&path, OpenOptions::write_new()).unwrap();
        file.write_all_at(&vec![7; 16 * PIECE], 0).unwrap();
        file.close().unwrap();

        let file = files.open(&path, OpenOptions::read_only()).unwrap();
        let mut piece = vec![0; PIECE];
        file.read_exact_at(&mut piece, 0).unwrap();
        // The second request reads itself up to here, and leaves the next part to a thread.
        faults.hang_from.store(5 * PIECE as u64, Ordering::SeqCst);
        file.read_exact_at(&mut piece, PIECE as u64).unwrap();
        files.revoke_all().unwrap();
        file.close().unwrap();
        let (done, is_done) = mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                files.reads_ahead().end();
                done.send(()).unwrap();
            });
            assert!(is_done.recv_timeout(Duration::from_millis(100)).is_err());
            faults.hang_from.store(u64::MAX, Ordering::SeqCst);
            is_done.recv_timeout(Duration::from_secs(60)).unwrap();
        });
    }

    #[test]
    fn there_are_never_more_than_allowed() {
        let reads = Arc::new(ReadsAhead::default());
        let mut running: Vec<_> = (0..MAX_RUNNING).map(|_| reads.begin().unwrap()).collect();
        assert!(reads.begin().is_none());
        running.pop();
        assert!(reads.begin().is_some());
        running.clear();
        reads.end();
        assert!(reads.begin().is_none(), "begun after the end");
    }
}
