use super::*;
use crate::crypto::rng::DetRng;
use crate::crypto::stream::decrypt_all;
use crate::fs::{discard_events, testutil};
use std::sync::mpsc;
use std::time::Duration;

fn registry(cryptor: Arc<Cryptor>) -> OpenCryptoFiles {
    OpenCryptoFiles::new(
        Storage::local(),
        cryptor,
        Arc::new(CryptoFsStats::default()),
        discard_events(),
        Arc::new(|| Box::new(DetRng::default())),
    )
}

#[test]
fn handles_share_one_open_file_and_close_on_last_drop() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let files = registry(cryptor.clone());
    let path = dir.path().join("f");
    let a = files.open(&path, OpenOptions::write_new()).unwrap();
    a.write_all_at(b"hello world", 0).unwrap();
    assert_eq!(
        a.read_at(&mut [0u8; 1], 0).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied,
        "write-only handle"
    );
    let b = files.open(&path, OpenOptions::read_only()).unwrap();
    let mut buf = [0u8; 5];
    b.read_exact_at(&mut buf, 6).unwrap();
    assert_eq!(&buf, b"world");
    assert_eq!(files.len(), 1);
    assert!(Arc::ptr_eq(&a.file, &b.file));
    assert!(
        files.open(&path, OpenOptions::write_new()).is_err(),
        "CREATE_NEW on an open file"
    );
    drop(a);
    assert_eq!(files.len(), 1, "still open through b");
    assert!(b.write_at(b"x", 0).is_err(), "read-only handle");
    b.close().unwrap();
    assert_eq!(files.len(), 0);
    assert_eq!(
        decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
        b"hello world"
    );
}

#[test]
fn a_writable_handle_upgrades_a_read_only_open_file() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let files = registry(cryptor.clone());
    let path = dir.path().join("f");
    files
        .open(&path, OpenOptions::write_new())
        .unwrap()
        .close()
        .unwrap();
    let r = files.open(&path, OpenOptions::read_only()).unwrap();
    let w = files.open(&path, OpenOptions::read_write()).unwrap();
    w.write_all_at(b"data", 0).unwrap();
    assert_eq!(r.size(), 4);
    drop(w);
    drop(r);
    assert_eq!(
        decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
        b"data"
    );
}

/// Generous, because the tests also run on a cloud drive next to a build.
const PATIENCE: Duration = Duration::from_secs(60);

/// Fails the test instead of hanging forever when a lock-order regression deadlocks the
/// workers: every worker reports completion, and this waits at most [`PATIENCE`] for all of
/// them. A sender only drops without sending when its worker panicked before reporting, so a
/// `Disconnected` receive means "join and re-raise that panic", not "deadlock" -- an actual
/// `Timeout` is the only case that is one.
fn join_in_time(workers: Vec<std::thread::JoinHandle<()>>, done: mpsc::Receiver<()>) {
    for _ in 0..workers.len() {
        match done.recv_timeout(PATIENCE) {
            Ok(()) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("a worker did not finish in time (deadlock?)");
            }
            // a worker panicked; joining it below re-raises the actual panic payload
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    for worker in workers {
        if let Err(payload) = worker.join() {
            std::panic::resume_unwind(payload);
        }
    }
}

/// A worker that panics before reporting drops its sender, which disconnects the channel
/// immediately. Before the M5 fix that looked exactly like a hung worker and was reported as
/// "did not finish in time (deadlock?)"; now it re-raises the worker's own panic instead.
#[test]
#[should_panic(expected = "boom")]
fn join_in_time_reraises_a_workers_panic_instead_of_calling_it_a_deadlock() {
    let (tx, rx) = mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        let _tx = tx; // dropped by the unwind below, disconnecting `rx` without a send
        panic!("boom");
    });
    join_in_time(vec![worker], rx);
}

#[test]
fn concurrent_writes_and_releases_on_two_files_do_not_deadlock() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let files = Arc::new(registry(cryptor.clone()));
    let payload = |round: u32| format!("round {round:04}").into_bytes();
    let (tx, rx) = mpsc::channel();
    let mut workers = Vec::new();
    for name in ["a", "b"] {
        let (files, path, tx) = (files.clone(), dir.path().join(name), tx.clone());
        workers.push(std::thread::spawn(move || {
            for round in 0..200u32 {
                let options = if round == 0 {
                    OpenOptions::write_new()
                } else {
                    OpenOptions::read_write()
                };
                let handle = files.open(&path, options).expect("open");
                handle.write_all_at(&payload(round), 0).expect("write");
                handle.close().expect("close");
            }
            tx.send(()).expect("report");
        }));
    }
    drop(tx);
    join_in_time(workers, rx);

    assert_eq!(files.len(), 0, "every entry left the registry");
    for name in ["a", "b"] {
        assert_eq!(
            decrypt_all(&cryptor, &std::fs::read(dir.path().join(name)).unwrap()).unwrap(),
            payload(199)
        );
    }
}

#[test]
fn a_release_next_to_a_concurrent_open_of_the_same_path_keeps_the_data() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let files = Arc::new(registry(cryptor.clone()));
    let path = dir.path().join("shared");
    let payload = b"the same bytes every round";
    // start from a complete file, so a reader can always expect the full payload
    let first = files.open(&path, OpenOptions::write_new()).unwrap();
    first.write_all_at(payload, 0).unwrap();
    first.close().unwrap();

    let (tx, rx) = mpsc::channel();
    let mut workers = Vec::new();
    // one worker rewrites and releases; the entry leaves the registry whenever it wins the race
    let (w_files, w_path, w_tx) = (files.clone(), path.clone(), tx.clone());
    workers.push(std::thread::spawn(move || {
        for _ in 0..300 {
            let handle = w_files
                .open(&w_path, OpenOptions::read_write())
                .expect("open for writing");
            handle.write_all_at(payload, 0).expect("write");
            handle.close().expect("close");
        }
        w_tx.send(()).expect("report");
    }));
    // the other opens the same path in between and must never see a half-written file
    let (r_files, r_path, r_tx) = (files.clone(), path.clone(), tx.clone());
    workers.push(std::thread::spawn(move || {
        for _ in 0..300 {
            let handle = r_files
                .open(&r_path, OpenOptions::read_only())
                .expect("open for reading");
            assert_eq!(handle.size(), payload.len() as u64);
            let mut buf = vec![0u8; payload.len()];
            handle.read_exact_at(&mut buf, 0).expect("read");
            assert_eq!(buf, payload, "a concurrent release lost data");
            handle.close().expect("close");
        }
        r_tx.send(()).expect("report");
    }));
    drop(tx);
    join_in_time(workers, rx);

    assert_eq!(files.len(), 0);
    assert_eq!(
        decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
        payload
    );
}

#[test]
fn move_and_delete_update_open_files() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let files = registry(cryptor);
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    let h = files.open(&src, OpenOptions::write_new()).unwrap();
    // a failed rename or delete changes nothing
    let fail = || Err(io::Error::other("no"));
    files
        .move_file(&src, &dst, "/dst", false, fail)
        .unwrap_err();
    files.delete(&src, fail).unwrap_err();
    assert!(files.get(&src).unwrap().is_some());
    assert!(files.get(&dst).unwrap().is_none());

    files
        .move_file(&src, &dst, "/dst", false, || std::fs::rename(&src, &dst))
        .unwrap();
    assert!(files.get(&src).unwrap().is_none());
    assert_eq!(
        super::super::lock(&files.get(&dst).unwrap().unwrap()).path(),
        Some(dst.as_path())
    );
    // moving onto an open destination is refused unless it is to be replaced
    let other = dir.path().join("other");
    let o = files.open(&other, OpenOptions::write_new()).unwrap();
    assert_eq!(
        files
            .move_file(&dst, &other, "/other", false, || panic!("must not run"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    files
        .move_file(&dst, &other, "/other", true, || {
            std::fs::rename(&dst, &other)
        })
        .unwrap();
    assert_eq!(super::super::lock(&o.file).path(), None);
    assert_eq!(files.len(), 1);

    files
        .delete(&other, || std::fs::remove_file(&other))
        .unwrap();
    assert!(files.get(&other).unwrap().is_none());
    assert_eq!(super::super::lock(&h.file).path(), None);
    h.write_all_at(b"gone", 0).unwrap();
    h.close().unwrap();
    o.close().unwrap();
    files.flush_all().unwrap();
    assert_eq!(files.len(), 0);
}

#[test]
fn a_copy_sees_what_the_open_source_still_buffers() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let files = registry(cryptor.clone());
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    let h = files.open(&src, OpenOptions::write_new()).unwrap();
    h.write_all_at(b"buffered", 0).unwrap();
    files
        .copy_file(&src, &dst, || std::fs::copy(&src, &dst).map(|_| ()))
        .unwrap();
    assert_eq!(
        decrypt_all(&cryptor, &std::fs::read(&dst).unwrap()).unwrap(),
        b"buffered"
    );
    h.close().unwrap();
}

#[test]
fn a_replaced_file_leaves_the_registry_and_its_old_handles_cannot_write() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let files = registry(cryptor.clone());
    let path = dir.path().join("f");
    let incoming = dir.path().join("incoming");
    for (p, content) in [(&path, b"old"), (&incoming, b"new")] {
        let h = files.open(p, OpenOptions::write_new()).unwrap();
        h.write_all_at(content, 0).unwrap();
        h.close().unwrap();
    }
    let old = files.open(&path, OpenOptions::read_write()).unwrap();
    std::fs::rename(&incoming, &path).unwrap();

    let new = files.open(&path, OpenOptions::read_write()).unwrap();
    assert!(!Arc::ptr_eq(&old.file, &new.file));
    let mut buf = [0u8; 3];
    new.read_exact_at(&mut buf, 0).unwrap();
    assert_eq!(&buf, b"new");
    old.read_exact_at(&mut buf, 0).unwrap();
    assert_eq!(&buf, b"old");
    assert!(old.write_at(b"x", 0).is_err());
    old.close().unwrap_err();
    assert_eq!(files.len(), 1, "closing the old handle keeps the new entry");
    new.close().unwrap();
    assert_eq!(
        decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
        b"new"
    );
}

#[test]
fn revoked_files_are_saved_closed_and_refuse_everything() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let files = registry(cryptor.clone());
    let [path, replaced] = ["f", "replaced"].map(|n| dir.path().join(n));
    let handle = files.open(&path, OpenOptions::write_new()).unwrap();
    handle.write_all_at(b"unsaved", 0).unwrap();
    let old = files.open(&replaced, OpenOptions::write_new()).unwrap();
    old.write_all_at(b"old", 0).unwrap();
    old.flush().unwrap();
    files
        .delete(&replaced, || std::fs::remove_file(&replaced))
        .unwrap();

    files.revoke_all().unwrap();
    for handle in [&handle, &old] {
        assert!(handle.read_at(&mut [0; 4], 0).is_err());
        assert!(handle.write_at(b"x", 0).is_err());
        assert!(handle.truncate(0).is_err());
    }
    assert!(files.open(&path, OpenOptions::read_only()).is_err());
    assert!(files.is_empty());
    handle.close().unwrap();
    assert_eq!(
        decrypt_all(&cryptor, &std::fs::read(&path).unwrap()).unwrap(),
        b"unsaved"
    );
    // the ciphertext is closed: nothing keeps the file from being removed
    std::fs::remove_file(&path).unwrap();
    assert!(!path.exists());
}

/// Runs `work` on its own thread and fails if it does not finish.
fn in_time<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(work()));
    rx.recv_timeout(PATIENCE)
        .expect("it waited for another file")
}

#[test]
fn a_busy_file_does_not_hold_up_the_others() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let files = Arc::new(registry(cryptor));
    let [busy, other, renamed] = ["busy", "other", "renamed"].map(|n| dir.path().join(n));
    let handle = files.open(&busy, OpenOptions::write_new()).unwrap();
    // what a long read or flush of the file looks like to everybody else
    let in_use = super::super::lock(&handle.file);
    let waiting: Vec<_> = [OpenOptions::read_only(), OpenOptions::read_write()]
        .into_iter()
        .map(|options| {
            let (files, busy) = (files.clone(), busy.clone());
            std::thread::spawn(move || {
                files.get(&busy).unwrap();
                files.open(&busy, options).unwrap().close().unwrap();
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(100)); // let them reach the busy file
    let others = files.clone();
    in_time(move || {
        let h = others.open(&other, OpenOptions::write_new()).unwrap();
        h.write_all_at(b"x", 0).unwrap();
        assert!(others.get(&other).unwrap().is_some());
        others
            .move_file(&other, &renamed, "/renamed", false, || {
                std::fs::rename(&other, &renamed)
            })
            .unwrap();
        h.close().unwrap();
        others
            .delete(&renamed, || std::fs::remove_file(&renamed))
            .unwrap();
    });
    drop(in_use);
    for thread in waiting {
        thread.join().unwrap();
    }
    handle.close().unwrap();
    assert!(files.is_empty());
}

#[test]
fn renames_there_and_back_next_to_opens_and_closes_keep_the_data() {
    let (dir, cryptor, _) = testutil::new_vault(220);
    let files = Arc::new(registry(cryptor.clone()));
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    let first = files.open(&a, OpenOptions::write_new()).unwrap();
    first.write_all_at(b"0000", 0).unwrap();
    first.close().unwrap();
    let (tx, rx) = mpsc::channel();
    let mut workers = Vec::new();
    let (w_files, w_a, w_b, w_tx) = (files.clone(), a.clone(), b.clone(), tx.clone());
    workers.push(std::thread::spawn(move || {
        for _ in 0..100 {
            for (from, to) in [(&w_a, &w_b), (&w_b, &w_a)] {
                w_files
                    .move_file(from, to, "/f", false, || std::fs::rename(from, to))
                    .unwrap();
            }
        }
        w_tx.send(()).unwrap();
    }));
    let (o_files, o_a) = (files.clone(), a.clone());
    workers.push(std::thread::spawn(move || {
        for round in 0..300u32 {
            // the file may be under its other name right now
            if let Ok(h) = o_files.open(&o_a, OpenOptions::read_write()) {
                h.write_all_at(format!("{round:04}").as_bytes(), 0).unwrap();
                h.close().unwrap();
            }
        }
        tx.send(()).unwrap();
    }));
    join_in_time(workers, rx);
    assert!(files.is_empty());
    let content = decrypt_all(&cryptor, &std::fs::read(&a).unwrap()).unwrap();
    assert_eq!(content.len(), 4);
}
