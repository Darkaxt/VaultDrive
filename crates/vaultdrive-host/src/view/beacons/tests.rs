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
    to.hear(beacon, seen(later.as_secs()))
}

#[test]
fn every_change_is_heard_once() {
    let (here, there) = (Beacons::new(), Beacons::new());
    there.note(node(1, 1));
    there.note(node(1, 2));
    assert_eq!(tell(&there, &here, GAP), [node(1, 1), node(1, 2)]);
    assert!(there
        .next(Instant::now() + GAP * 9, Vec::new(), false)
        .is_none());
    there.note(node(1, 1));
    assert_eq!(tell(&there, &here, GAP * 2), [node(1, 1)]);
}

#[test]
fn many_changes_are_summed_up_but_none_is_missing() {
    let (here, there) = (Beacons::new(), Beacons::new());
    for i in 0..=MAX_NODES {
        there.note(node(i % 2, i));
    }
    let mut heard = tell(&there, &here, GAP);
    heard.sort();
    assert_eq!(heard, [format!("AA/{:030}", 0), format!("AA/{:030}", 1)]);
    for i in 0..=MAX_PLACES + MAX_NODES {
        there.note(node(i, 1));
    }
    assert!(tell(&there, &here, GAP * 2).contains(&String::new()));
}

#[test]
fn who_was_away_too_long_takes_everything_for_changed() {
    let (here, late, there) = (Beacons::new(), Beacons::new(), Beacons::new());
    there.note(node(1, 1));
    assert_eq!(tell(&there, &here, GAP), [node(1, 1)]);
    lock(&there.own).last += 1; // changes that are not mentioned any more
    lock(&there.own).since = 3;
    there.note(node(1, 2));
    assert_eq!(tell(&there, &here, GAP * 2), [""]);
    there.note(node(1, 3));
    assert_eq!(tell(&there, &here, GAP * 3), [node(1, 3)]);
    there.note(node(1, 4));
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
