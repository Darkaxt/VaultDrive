//! What other devices said they changed and may not have arrived here yet. A beacon is small and often
//! comes first; what it speaks of may follow without a trace, if size and time stay the same. So it is
//! looked for until it is there, and told again then.
use super::Place;
use crate::lock;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use vaultdrive_core::storage::Mark;

/// When to look for something with a mark for the first time; each time after that twice as late.
const SOON: Duration = Duration::from_secs(5);
/// And at the latest.
const SELDOM: Duration = Duration::from_secs(300);
/// Whose upload takes longer than this shows up only when a listing or a report says so.
const GIVE_UP: Duration = Duration::from_secs(24 * 3600);
/// If it was changed here since, it may never come.
const GIVE_UP_OWN: Duration = Duration::from_secs(600);
/// Without a mark nobody can see it arrive: it is told again after 1 and 10 minutes, 1, 4 and 24 hours.
/// Each time from the one before.
const UNSEEN: &[Duration] = &[
    Duration::from_secs(60),
    Duration::from_secs(9 * 60),
    Duration::from_secs(50 * 60),
    Duration::from_secs(3 * 3600),
    Duration::from_secs(20 * 3600),
];
/// For how long it is taken for what is reported meanwhile. It may be there for long, and what is
/// changed here is not to count as somebody else's all day.
const LIKELY: Duration = Duration::from_secs(600);
/// Reports of the change itself come within this time after it arrived.
const AFTERWARDS: Duration = Duration::from_secs(60);
/// Files that are looked into at a time.
pub(super) const LOOKS: usize = 20;
/// More than this are summed up.
const MAX_AWAITED: usize = 5000;

#[derive(Debug, Default)]
pub(super) struct Pending(Mutex<HashMap<Place, Awaited>>);

#[derive(Debug, Clone, Copy)]
struct Awaited {
    /// When to look, or when it was over.
    state: State,
    way: Way,
    heard: Instant,
    limit: Instant,
}

#[derive(Debug, Clone, Copy)]
enum State {
    Due(Instant),
    Over(Instant),
}

#[derive(Debug, Clone, Copy)]
enum Way {
    /// With the time since the last look.
    Mark(Mark, Duration),
    /// The times that are left.
    Unseen(&'static [Duration]),
}

impl Pending {
    pub fn expect(&self, place: Place, mark: Option<Mark>, now: Instant) {
        let (way, first) = match (mark, &place) {
            (Some(mark), Place::Node(_)) => (Way::Mark(mark, SOON), SOON),
            _ => (Way::Unseen(&UNSEEN[1..]), UNSEEN[0]),
        };
        let mut awaited = lock(&self.0);
        if awaited.len() >= MAX_AWAITED && !awaited.contains_key(&place) {
            awaited.clear();
            drop(awaited);
            return self.expect(Place::Anywhere, None, now);
        }
        let new = Awaited {
            state: State::Due(now + first),
            way,
            heard: now,
            limit: now + GIVE_UP,
        };
        awaited.insert(place, new);
    }

    /// It is there already.
    pub fn arrived(&self, place: Place, now: Instant) {
        let over = Awaited {
            state: State::Over(now),
            way: Way::Unseen(&[]),
            heard: now,
            limit: now,
        };
        lock(&self.0).insert(place, over);
    }

    /// `node` was changed here.
    pub fn changed_here(&self, node: &Path, now: Instant) {
        if let Some(awaited) = lock(&self.0).get_mut(&Place::Node(node.to_path_buf())) {
            awaited.limit = awaited.limit.min(now + GIVE_UP_OWN);
        }
    }

    /// Whether what is stored at `node` may be what another device put there, now or soon.
    pub fn is_expected(&self, node: &Path) -> bool {
        let content = node.parent().map(Path::to_path_buf).unwrap_or_default();
        let awaited = lock(&self.0);
        [
            Place::Node(node.to_path_buf()),
            Place::Content(content),
            Place::Anywhere,
        ]
        .iter()
        .filter_map(|place| awaited.get(place))
        .any(|a| match (a.state, a.way) {
            (State::Due(_), Way::Mark(..)) => true,
            (State::Due(_), Way::Unseen(_)) => a.heard.elapsed() < LIKELY,
            (State::Over(at), _) => at.elapsed() < AFTERWARDS,
        })
    }

    /// What is to be told again: it arrived, or it is not worth waiting for any more.
    pub fn take_due(&self, now: Instant, has_arrived: impl Fn(&Path, &Mark) -> bool) -> Vec<Place> {
        let mut due: Vec<(Instant, Place, Awaited)> = {
            let mut awaited = lock(&self.0);
            awaited.retain(|_, a| match a.state {
                State::Due(_) => true,
                State::Over(at) => now.saturating_duration_since(at) < AFTERWARDS,
            });
            let due = |(place, a): (&Place, &Awaited)| match a.state {
                State::Due(at) if at <= now => Some((at, place.clone(), *a)),
                _ => None,
            };
            awaited.iter().filter_map(due).collect()
        };
        due.sort_by_key(|(at, ..)| *at);
        due.truncate(LOOKS);
        let mut told = Vec::new();
        for (_, place, mut awaited) in due {
            let mut next = None;
            let is_told = match (&mut awaited.way, &place) {
                (Way::Mark(mark, wait), Place::Node(node)) if !has_arrived(node, &*mark) => {
                    *wait = (*wait * 2).min(SELDOM);
                    next = Some(*wait);
                    false
                }
                (Way::Unseen(rest), _) => {
                    if let [first, others @ ..] = *rest {
                        next = Some(*first);
                        *rest = others;
                    }
                    true
                }
                _ => true,
            };
            let next = next.filter(|_| now < awaited.limit);
            awaited.state = next.map_or(State::Over(now), |wait| State::Due(now + wait));
            if is_told || next.is_none() {
                told.push(place.clone());
            }
            lock(&self.0).insert(place, awaited);
        }
        told
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn node() -> PathBuf {
        PathBuf::from("d/AA/BB/node")
    }

    fn mark() -> Option<Mark> {
        Some(Mark {
            offset: 0,
            bytes: [1; 16],
        })
    }

    #[test]
    fn it_is_told_when_it_is_there_and_only_once() {
        let pending = Pending::default();
        let start = Instant::now();
        pending.expect(Place::Node(node()), mark(), start);
        let at = |seconds| start + Duration::from_secs(seconds);
        assert_eq!(pending.take_due(at(4), |_, _| true), []);
        assert_eq!(pending.take_due(at(5), |_, _| false), []);
        assert_eq!(pending.take_due(at(14), |_, _| true), [], "too soon");
        assert!(pending.is_expected(&node()));
        let there = [Place::Node(node())];
        assert_eq!(pending.take_due(at(3600), |_, _| true), there);
        assert_eq!(pending.take_due(at(9999), |_, _| true), []);
        assert!(!pending.is_expected(&node()));
    }

    #[test]
    fn what_never_comes_is_told_in_the_end() {
        for (changed_here, limit) in [(false, GIVE_UP), (true, GIVE_UP_OWN)] {
            let pending = Pending::default();
            let start = Instant::now();
            pending.expect(Place::Node(node()), mark(), start);
            if changed_here {
                pending.changed_here(&node(), start);
            }
            let mut now = start;
            while pending.take_due(now, |_, _| false).is_empty() {
                now += SOON;
                assert!(now < start + limit + SELDOM * 2);
            }
            assert!(now >= start + limit);
        }
    }

    #[test]
    fn without_a_mark_it_is_told_again_and_again_for_a_day() {
        for place in [
            Place::Node(node()),
            Place::Content("d/AA/BB".into()),
            Place::Anywhere,
        ] {
            let pending = Pending::default();
            let mut now = Instant::now();
            pending.expect(place.clone(), None, now);
            assert!(pending.is_expected(&node()));
            let there = [place];
            for wait in UNSEEN {
                now += *wait;
                assert_eq!(pending.take_due(now, |_, _| false), there);
                assert_eq!(pending.take_due(now, |_, _| false), []);
            }
            assert_eq!(pending.take_due(now + GIVE_UP, |_, _| false), []);
        }
        assert_eq!(UNSEEN.iter().sum::<Duration>(), GIVE_UP);
    }

    #[test]
    fn too_many_are_summed_up() {
        let pending = Pending::default();
        let now = Instant::now();
        for i in 0..=MAX_AWAITED {
            pending.expect(Place::Node(i.to_string().into()), mark(), now);
        }
        assert!(pending.is_expected(&node()));
        assert_eq!(
            pending.take_due(now + UNSEEN[0], |_, _| true),
            [Place::Anywhere]
        );
    }
}
