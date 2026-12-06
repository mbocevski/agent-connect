//! The door owner's side of knocking (`KnockService`'s owner half, SPEC
//! 6.6.3, 6.6.4).

use std::collections::{BTreeMap, HashMap, VecDeque};

/// Senders and doors with a rate window, at most (`MAX_TRACKED`).
pub const MAX_TRACKED: usize = 10_000;

struct Window {
    times: VecDeque<i64>,
    stamp: u64,
}

/// Sliding windows of event times per key (`_Windows`), bounded in keys
/// (the least recently used go first) and in length: a window keeps at
/// most `cap` times, the highest limit the configuration allows it, so it
/// answers as an unbounded one would for every limit a setting can give
/// and a flood can't grow it.
pub struct Windows {
    span: i64,
    cap: usize,
    tracked: usize,
    seen: HashMap<String, Window>,
    order: BTreeMap<u64, String>,
    next: u64,
}

impl Windows {
    /// Windows `span` seconds long that keep at most `cap` times each.
    #[must_use]
    pub fn new(span: i64, cap: usize) -> Self {
        Self::bounded(span, cap, MAX_TRACKED)
    }

    fn bounded(span: i64, cap: usize, tracked: usize) -> Self {
        Self {
            span,
            cap,
            tracked,
            seen: HashMap::new(),
            order: BTreeMap::new(),
            next: 0,
        }
    }

    /// `key`'s window at `now`, last in the order (`_times`).
    fn times(&mut self, key: &str, now: i64) -> &mut VecDeque<i64> {
        let stamp = self.next;
        self.next += 1;
        if let Some(old) = self.seen.get(key).map(|w| w.stamp) {
            self.order.remove(&old);
        }
        self.order.insert(stamp, key.to_owned());
        while self.seen.len() >= self.tracked && !self.seen.contains_key(key) {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.seen.remove(&oldest);
        }
        let window = self.seen.entry(key.to_owned()).or_insert_with(|| Window {
            times: VecDeque::new(),
            stamp,
        });
        window.stamp = stamp;
        while window.times.front().is_some_and(|&t| t <= now - self.span) {
            window.times.pop_front();
        }
        &mut window.times
    }

    /// The times in `key`'s window at `now`.
    pub fn count(&mut self, key: &str, now: i64) -> usize {
        self.times(key, now).len()
    }

    /// Count one more unless `limit` is reached.
    pub fn take(&mut self, key: &str, now: i64, limit: usize) -> bool {
        let cap = self.cap;
        let times = self.times(key, now);
        if times.len() >= limit.min(cap) {
            return false;
        }
        times.push_back(now);
        true
    }

    /// Count one more, up to the window's cap.
    pub fn add(&mut self, key: &str, now: i64) {
        let cap = self.cap;
        let times = self.times(key, now);
        if times.len() < cap {
            times.push_back(now);
        }
    }

    /// The keys tracked.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.seen.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_forgets_what_is_a_span_old() {
        let mut w = Windows::new(60, 10);
        assert!(w.take("d", 100, 2));
        assert!(w.take("d", 130, 2));
        assert!(!w.take("d", 159, 2));
        assert_eq!(w.count("d", 159), 2);
        // At exactly a span later the first is gone (`<= now - span`).
        assert!(w.take("d", 160, 2));
        assert_eq!(w.count("d", 160), 2);
        assert_eq!(w.count("d", 1_000), 0);
    }

    #[test]
    fn a_full_window_counts_nothing_more() {
        let mut w = Windows::new(60, 10);
        for _ in 0..3 {
            assert!(w.take("d", 5, 3));
        }
        assert!(!w.take("d", 5, 3));
        assert_eq!(w.count("d", 5), 3);
        w.add("e", 5);
        w.add("e", 5);
        assert_eq!(w.count("e", 5), 2);
    }

    /// However many failures a sender adds, its window keeps at most the
    /// cap, and answers every limit up to the cap as Python's would.
    #[test]
    fn a_window_saturates_at_its_cap() {
        let mut w = Windows::new(3_600, 100);
        for i in 0..10_000 {
            w.add("s", i % 3_000);
        }
        assert_eq!(w.count("s", 3_000), 100);
        for limit in 1..=100 {
            assert!(w.count("s", 3_000) >= limit);
        }
        assert!(!w.take("s", 3_000, 100));
        // A limit above the cap is held to it.
        assert!(!w.take("s", 3_000, 1_000));
        assert_eq!(w.count("s", 3_000), 100);
    }

    #[test]
    fn the_least_recently_used_key_goes_first() {
        let mut w = Windows::bounded(60, 10, 3);
        for key in ["a", "b", "c"] {
            w.add(key, 1);
        }
        assert_eq!(w.count("a", 2), 1); // "a" is now the most recent
        w.add("d", 2); // "b" goes
        assert_eq!(w.tracked(), 3);
        assert_eq!(w.count("a", 2), 1);
        assert_eq!(w.count("c", 2), 1);
        assert_eq!(w.count("d", 2), 1);
        assert_eq!(w.count("b", 2), 0); // a new, empty window
        assert_eq!(w.tracked(), 3);
    }

    #[test]
    fn the_runtime_tracks_ten_thousand_keys() {
        let mut w = Windows::new(60, 10);
        for i in 0..=MAX_TRACKED {
            w.add(&i.to_string(), 1);
        }
        assert_eq!(w.tracked(), MAX_TRACKED);
        assert_eq!(w.count("0", 1), 0);
    }
}
