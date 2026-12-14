//! The connections whose request line and headers haven't all arrived, and
//! which of them gives way to a new one (`ApiServer._admit`, `_victim`).
//!
//! Past [`MAX_PENDING`] unfinished connections, or [`MAX_PENDING_PER_PEER`]
//! of one peer's, one is closed (answered 503 `busy`) to let the new one
//! in. Below a hard limit, only one pending for [`EVICT_AFTER_MS`] gives
//! way, one that has sent nothing first; if none has waited that long, the
//! new one is let in over the limit. Past a hard limit
//! ([`MAX_PENDING_HARD`], [`MAX_PENDING_PER_PEER_HARD`]), waiting protects
//! nothing: the oldest that sent part of a request and stalled goes first.

/// Unfinished connections before one gives way (`MAX_PENDING`).
pub const MAX_PENDING: usize = 32;
/// Unfinished connections of one peer before one gives way.
pub const MAX_PENDING_PER_PEER: usize = 8;
/// Unfinished connections past which waiting protects none.
pub const MAX_PENDING_HARD: usize = 128;
/// One peer's unfinished connections past which waiting protects none.
pub const MAX_PENDING_PER_PEER_HARD: usize = 64;
/// How long an unfinished connection is safe from giving way, in ms
/// (`EVICT_AFTER`).
pub const EVICT_AFTER_MS: u64 = 500;

/// An unfinished connection, as the policy sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Its id.
    pub id: u64,
    /// Its peer's uid, where the socket reports one.
    pub peer: Option<u32>,
    /// When it was accepted, in ms.
    pub since_ms: u64,
    /// It has sent a byte.
    pub started: bool,
}

/// The one of `pool` (oldest first) to close (`_victim`).
fn victim(pool: &[&Entry], hard: bool, now_ms: u64) -> Option<u64> {
    if hard {
        let stalled = pool.iter().find(|e| e.started);
        return stalled.or_else(|| pool.first()).map(|e| e.id);
    }
    let waited: Vec<&&Entry> = pool
        .iter()
        .filter(|e| now_ms.saturating_sub(e.since_ms) >= EVICT_AFTER_MS)
        .collect();
    let quiet = waited.iter().find(|e| !e.started);
    quiet.or_else(|| waited.first()).map(|e| e.id)
}

/// Which pending connection, if any, gives way to a new one from `peer`
/// (`_admit`). `pending` is in the order they were accepted.
#[must_use]
pub fn give_way(pending: &[Entry], peer: Option<u32>, now_ms: u64) -> Option<u64> {
    let mine: Vec<&Entry> = pending.iter().filter(|e| e.peer == peer).collect();
    let mut chosen = None;
    if peer.is_some() && mine.len() >= MAX_PENDING_PER_PEER {
        chosen = victim(&mine, mine.len() >= MAX_PENDING_PER_PEER_HARD, now_ms);
    }
    if chosen.is_none() && pending.len() >= MAX_PENDING {
        // The peer with the most, the first of them in order on a tie.
        let count = |p: Option<u32>| pending.iter().filter(|e| e.peer == p).count();
        let most = pending.iter().map(|e| count(e.peer)).max().unwrap_or(0);
        let heaviest = pending
            .iter()
            .find(|e| count(e.peer) == most)
            .map(|e| e.peer);
        if let Some(heaviest) = heaviest {
            let theirs: Vec<&Entry> = pending.iter().filter(|e| e.peer == heaviest).collect();
            chosen = victim(&theirs, pending.len() >= MAX_PENDING_HARD, now_ms);
        }
    }
    chosen
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(n: usize, peer: Option<u32>, since_ms: u64, started: bool) -> Vec<Entry> {
        (0..n)
            .map(|i| Entry {
                id: i as u64,
                peer,
                since_ms,
                started,
            })
            .collect()
    }

    #[test]
    fn below_the_limits_nothing_gives_way() {
        assert_eq!(give_way(&entries(31, None, 0, false), None, 10_000), None);
        assert_eq!(
            give_way(&entries(7, Some(1), 0, false), Some(1), 10_000),
            None
        );
    }

    #[test]
    fn at_the_limit_a_quiet_one_that_waited_gives_way_first() {
        let mut pool = entries(32, None, 0, true);
        pool[5].started = false;
        assert_eq!(give_way(&pool, None, 500), Some(5));
        // None quiet: the oldest that waited.
        assert_eq!(give_way(&entries(32, None, 0, true), None, 500), Some(0));
        // None waited long enough: the new one is let in over the limit.
        assert_eq!(give_way(&entries(32, None, 0, false), None, 499), None);
    }

    #[test]
    fn one_peer_at_its_own_limit_gives_way_among_its_own() {
        let mut pool = entries(4, Some(2), 0, false);
        pool.extend((10..18).map(|i| Entry {
            id: i,
            peer: Some(1),
            since_ms: 0,
            started: true,
        }));
        assert_eq!(give_way(&pool, Some(1), 600), Some(10));
        // The overall limit falls on the peer with the most.
        let mut pool = entries(20, Some(2), 0, false);
        pool.extend((100..112).map(|i| Entry {
            id: i,
            peer: Some(3),
            since_ms: 0,
            started: false,
        }));
        assert_eq!(give_way(&pool, Some(4), 600), Some(0));
    }

    #[test]
    fn past_a_hard_limit_the_oldest_stalled_goes_whatever_its_wait() {
        let mut pool = entries(128, None, 10, false);
        pool[7].started = true;
        assert_eq!(give_way(&pool, None, 10), Some(7));
        assert_eq!(give_way(&entries(128, None, 10, false), None, 10), Some(0));
        let mut mine = entries(64, Some(9), 10, false);
        mine[3].started = true;
        assert_eq!(give_way(&mine, Some(9), 10), Some(3));
    }
}
