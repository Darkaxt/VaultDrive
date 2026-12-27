use super::*;

fn node(content: usize, node: usize) -> String {
    format!("AA/{content:030}/{node:024}.c9r")
}

fn seen(len: u64) -> (u64, Option<SystemTime>) {
    (len, None)
}

/// What `from` says after `later`, heard by `to`.
fn tell(from: &Beacons, to: &Beacons, later: Duration) -> Vec<String> {
    let beacon = from.next(Instant::now() + later, Vec::new(), false);
    let beacon = beacon.expect("there is something to say");
    let last = lock(&from.own).last;
    lock(&from.own).sent = Some((last, Vec::new()));
    places(to.hear(beacon, seen(later.as_secs())))
}

fn places(changes: Vec<Change>) -> Vec<String> {
    changes.into_iter().map(|c| c.place).collect()
}

#[test]
fn every_change_is_heard_once() {
    let (here, there) = (Beacons::new(), Beacons::new());
    there.note(node(1, 1), Contents::Unmarked);
    there.note(node(1, 2), Contents::Unmarked);
    assert_eq!(tell(&there, &here, GAP), [node(1, 1), node(1, 2)]);
    assert!(there
        .next(Instant::now() + GAP * 9, Vec::new(), false)
        .is_none());
    there.note(node(1, 1), Contents::Unmarked);
    assert_eq!(tell(&there, &here, GAP * 2), [node(1, 1)]);
}

#[test]
fn many_changes_are_summed_up_but_none_is_missing() {
    let (here, there) = (Beacons::new(), Beacons::new());
    for i in 0..=MAX_NODES {
        there.note(node(i % 2, i), Contents::Unmarked);
    }
    let mut heard = tell(&there, &here, GAP);
    heard.sort();
    assert_eq!(heard, [format!("AA/{:030}", 0), format!("AA/{:030}", 1)]);
    for i in 0..=MAX_PLACES + MAX_NODES {
        there.note(node(i, 1), Contents::Unmarked);
    }
    assert!(tell(&there, &here, GAP * 2).contains(&String::new()));
}

#[test]
fn who_was_away_too_long_takes_everything_for_changed() {
    let (here, late, there) = (Beacons::new(), Beacons::new(), Beacons::new());
    there.note(node(1, 1), Contents::Unmarked);
    assert_eq!(tell(&there, &here, GAP), [node(1, 1)]);
    lock(&there.own).last += 1; // changes that are not mentioned any more
    lock(&there.own).since = 3;
    there.note(node(1, 2), Contents::Unmarked);
    assert_eq!(tell(&there, &here, GAP * 2), [""]);
    there.note(node(1, 3), Contents::Unmarked);
    assert_eq!(tell(&there, &here, GAP * 3), [node(1, 3)]);
    there.note(node(1, 4), Contents::Unmarked);
    assert_eq!(tell(&there, &late, GAP * 4), [""]);
}

#[test]
fn an_older_beacon_that_comes_back_says_nothing() {
    let (here, there) = (Beacons::new(), Beacons::new());
    let open = vec![node(1, 1)];
    let old = there.next(Instant::now(), open.clone(), false).unwrap();
    lock(&there.own).sent = Some((0, open));
    let new = there.next(Instant::now() + GAP, Vec::new(), true).unwrap();
    here.hear(old.clone(), seen(1));
    assert_eq!(here.user_of(&node(1, 1)), Some(there.id.clone()));
    here.hear(new, seen(2));
    here.hear(old, seen(3));
    assert_eq!(here.user_of(&node(1, 1)), None);
}

#[test]
fn an_open_file_is_mentioned_again_and_only_then() {
    let there = Beacons::new();
    let open = vec![node(1, 1)];
    let now = Instant::now();
    assert!(there.next(now, open.clone(), false).is_some());
    lock(&there.own).sent = Some((0, open.clone()));
    let again = |after| there.next(now + after, open.clone(), false).is_some();
    assert!(!again(REFRESH - GAP));
    assert!(again(REFRESH));
    const { assert!(REFRESH.as_secs() * 2 <= STALE.as_secs()) }
}

#[test]
fn a_mark_stays_until_the_contents_change_again() {
    let there = Beacons::new();
    let mark = Mark {
        offset: 1,
        bytes: [2; 16],
    };
    let said = |contents, later: u32| {
        there.note(node(1, 1), contents);
        let beacon = there.next(Instant::now() + GAP * later, Vec::new(), false);
        beacon.unwrap().changes[0].mark
    };
    assert_eq!(said(Contents::Marked(mark), 1), Some(mark));
    assert_eq!(said(Contents::Same, 3), Some(mark));
    assert_eq!(said(Contents::Unmarked, 5), None);
}

fn open_beacon(beat: u64, written: u64) -> Beacon {
    Beacon {
        id: new_beacon_id(),
        beat,
        written,
        open: vec![node(1, 1)],
        ..Beacon::default()
    }
}

fn time_left(beacons: &Beacons, id: &str) -> Duration {
    let until = lock(&beacons.others)[id].until;
    until.map_or(Duration::ZERO, |u| u.duration_since(Instant::now()))
}

#[test]
fn a_word_that_was_long_on_its_way_counts_for_less() {
    let now = milliseconds(SystemTime::now());
    let minutes = |n: u64| Duration::from_secs(n * 60);
    let hour = 3_600_000;
    for ahead in [0, hour] {
        let here = Beacons::new();
        let first = open_beacon(1, now + ahead);
        here.hear(first.clone(), seen(1));
        assert!(time_left(&here, &first.id) > minutes(9));
        let late = |beat, age: u64| Beacon {
            beat,
            written: now + ahead - age * 60_000,
            ..first.clone()
        };
        here.hear(late(2, 7), seen(2));
        let left = time_left(&here, &first.id);
        assert!(left > minutes(2) && left <= minutes(3), "{left:?}");
        here.hear(late(3, 11), seen(3));
        assert_eq!(here.user_of(&node(1, 1)), None);
    }
}

#[test]
fn a_beacon_that_comes_back_locks_for_as_long_as_it_would_have() {
    let here = Beacons::new();
    let beacon = open_beacon(1, milliseconds(SystemTime::now()) - 300_000);
    here.hear(beacon.clone(), seen(1));
    let left = time_left(&here, &beacon.id);
    assert!(here.user_of(&node(1, 1)).is_some());
    assert_eq!(here.lost(&beacon.id), 1);
    assert_eq!(here.lost(&beacon.id), 2);
    assert_eq!(here.user_of(&node(1, 1)), None);
    here.hear(beacon.clone(), seen(1));
    assert!(here.user_of(&node(1, 1)).is_some());
    assert!(time_left(&here, &beacon.id) <= left);
}

#[test]
fn a_folder_in_use_stands_for_what_is_in_it() {
    let here = Beacons::new();
    let beacon = Beacon {
        open: vec![content_of(&node(1, 1)).to_string()],
        ..open_beacon(1, milliseconds(SystemTime::now()))
    };
    here.hear(beacon, seen(1));
    assert!(here.user_of(&node(1, 2)).is_some());
    assert!(here.user_of(&node(2, 1)).is_none());
}

/// What was changed last may not be there yet when it is heard of, together with much that was missed.
#[test]
fn what_can_be_seen_arriving_is_looked_for_also_after_a_gap() {
    let (here, there) = (Beacons::new(), Beacons::new());
    let mark = Mark {
        offset: 1,
        bytes: [2; 16],
    };
    lock(&there.own).last = 1;
    lock(&there.own).since = 2;
    there.note(node(1, 1), Contents::Marked(mark));
    there.note(node(1, 2), Contents::Unmarked);
    let beacon = there.next(Instant::now(), Vec::new(), false).unwrap();
    let heard = here.hear(beacon, seen(1));
    let heard: Vec<_> = heard.into_iter().map(|c| (c.place, c.mark)).collect();
    assert_eq!(heard, [(String::new(), None), (node(1, 1), Some(mark))]);
}

#[test]
fn anything_in_use_stands_for_everything() {
    let here = Beacons::new();
    let beacon = Beacon {
        open: vec![String::new()],
        ..open_beacon(1, milliseconds(SystemTime::now()))
    };
    here.hear(beacon, seen(1));
    assert!(here.user_of(&node(7, 2)).is_some());
}
