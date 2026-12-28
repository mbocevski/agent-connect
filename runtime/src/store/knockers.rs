//! The `knockers` table: whom the human told no, by identity (SPEC 6.6.3 step
//! 7). A rejected or lapsed knock pauses the identity for a while, on every
//! listing of this runtime. A block has no end, and is the human's alone.
//!
//! A row without a block goes [`KEPT_SECS`] after its pause ended. At most
//! [`MAX_PAUSED`] of them are kept, so a flood of new identities can't fill the
//! database: those that only lapsed go first, then those whose pause ends
//! first. A blocked one never goes by itself.

use super::{bad, int, opt_int, t, text};
use crate::platform::{SqlValue, StorageError, Tx};

const HOUR: i64 = 3_600;
const DAY: i64 = 24 * HOUR;

/// The pause after a lapse: usually nobody was looking, so it doesn't grow.
pub const LAPSE_PAUSE_SECS: i64 = HOUR;
/// The pause after the first rejection. Each further one doubles it.
pub const FIRST_PAUSE_SECS: i64 = DAY;
/// The longest pause.
pub const LONGEST_PAUSE_SECS: i64 = 30 * DAY;
/// How long what is counted outlives the pause.
pub const KEPT_SECS: i64 = 90 * DAY;
/// The most identities kept that aren't blocked.
pub const MAX_PAUSED: i64 = 4_096;

/// Why something is no identity that can be blocked.
pub const NOT_AN_IDENTITY: &str = "identity must be a whole identity (ac:v0: and 43 characters), \
     not a fingerprint or a key alone";

/// What this runtime remembers of an identity that knocked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Knocker {
    /// Its identity.
    pub identity: String,
    /// Its knocks that the human rejected.
    pub rejected: i64,
    /// Its knocks that lapsed while they waited for the human.
    pub lapsed: i64,
    /// Until when its knocks are dropped.
    pub paused_until: i64,
    /// Since when the human blocks it.
    pub blocked_at: Option<i64>,
}

/// Why a knock is dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The human blocked its identity.
    Blocked,
    /// Its identity is paused.
    Paused,
}

impl Refused {
    /// The audit row's reason.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Blocked => "knock_blocked",
            Self::Paused => "knock_paused",
        }
    }
}

impl Knocker {
    /// Whether a knock of it is dropped at `now`.
    #[must_use]
    pub fn refused(&self, now: i64) -> Option<Refused> {
        if self.blocked_at.is_some() {
            Some(Refused::Blocked)
        } else {
            (now < self.paused_until).then_some(Refused::Paused)
        }
    }
}

const COLUMNS: &str = "identity, rejected, lapsed, paused_until, blocked_at";

fn row_of(r: &[SqlValue]) -> Result<Knocker, StorageError> {
    let w = "knockers";
    let counted = |v: &SqlValue| int(v, w).and_then(|n| if n < 0 { Err(bad(w)) } else { Ok(n) });
    Ok(Knocker {
        identity: text(&r[0], w)?,
        rejected: counted(&r[1])?,
        lapsed: counted(&r[2])?,
        paused_until: int(&r[3], w)?,
        blocked_at: opt_int(&r[4], w)?,
    })
}

fn get(tx: &dyn Tx, identity: &str) -> Result<Option<Knocker>, StorageError> {
    let rows = tx.query(
        &format!("SELECT {COLUMNS} FROM knockers WHERE identity = ?"),
        &[t(identity)],
    )?;
    rows.first().map(|r| row_of(r)).transpose()
}

/// Whether the human blocks `identity`, also if the rest of its row doesn't
/// read.
///
/// # Errors
///
/// [`StorageError`].
pub fn blocked(tx: &dyn Tx, identity: &str) -> Result<bool, StorageError> {
    let rows = tx.query(
        "SELECT 1 FROM knockers WHERE identity = ? AND blocked_at IS NOT NULL",
        &[t(identity)],
    )?;
    Ok(!rows.is_empty())
}

/// The identities that are blocked or paused at `now`: the blocked first, then
/// by when the pause ends.
///
/// # Errors
///
/// [`StorageError`].
pub fn refused(tx: &dyn Tx, now: i64) -> Result<Vec<Knocker>, StorageError> {
    let rows = tx.query(
        &format!(
            "SELECT {COLUMNS} FROM knockers WHERE blocked_at IS NOT NULL OR paused_until > ? \
             ORDER BY blocked_at IS NULL, blocked_at, paused_until, identity"
        ),
        &[SqlValue::Integer(now)],
    )?;
    rows.iter().map(|r| row_of(r)).collect()
}

/// The pause after the rejection number `rejected`.
fn pause(rejected: i64) -> i64 {
    let doublings = u32::try_from(rejected.saturating_sub(1)).unwrap_or(u32::MAX);
    2_i64
        .checked_pow(doublings)
        .and_then(|times| FIRST_PAUSE_SECS.checked_mul(times))
        .map_or(LONGEST_PAUSE_SECS, |secs| secs.min(LONGEST_PAUSE_SECS))
}

/// The human rejected a knock of `identity`.
///
/// # Errors
///
/// [`StorageError`].
pub fn reject(tx: &mut dyn Tx, identity: &str, now: i64) -> Result<(), StorageError> {
    let mut known = known(tx, identity, now)?;
    known.rejected = known.rejected.saturating_add(1);
    let until = now.saturating_add(pause(known.rejected));
    known.paused_until = known.paused_until.max(until);
    put(tx, &known)?;
    make_room(tx, MAX_PAUSED)
}

/// A knock of `identity` lapsed while it waited for the human. A longer pause
/// stays as it is.
///
/// # Errors
///
/// [`StorageError`].
pub fn lapse(tx: &mut dyn Tx, identity: &str, now: i64) -> Result<(), StorageError> {
    let mut known = known(tx, identity, now)?;
    known.lapsed = known.lapsed.saturating_add(1);
    let until = now.saturating_add(LAPSE_PAUSE_SECS);
    known.paused_until = known.paused_until.max(until);
    put(tx, &known)?;
    make_room(tx, MAX_PAUSED)
}

/// The human blocks `identity`; `false` if it is blocked already.
///
/// # Errors
///
/// [`StorageError`].
pub fn block(tx: &mut dyn Tx, identity: &str, now: i64) -> Result<bool, StorageError> {
    let mut known = known(tx, identity, now)?;
    if known.blocked_at.is_some() {
        return Ok(false);
    }
    known.blocked_at = Some(now);
    put(tx, &known)?;
    Ok(true)
}

/// The human ends the block and the pause of `identity`, and what was counted
/// is forgotten; `false` if nothing was remembered.
///
/// # Errors
///
/// [`StorageError`].
pub fn unblock(tx: &mut dyn Tx, identity: &str) -> Result<bool, StorageError> {
    let done = tx.execute("DELETE FROM knockers WHERE identity = ?", &[t(identity)])?;
    Ok(done.changes == 1)
}

/// Forget those whose pause ended [`KEPT_SECS`] before `now`.
///
/// # Errors
///
/// [`StorageError`].
pub fn purge(tx: &mut dyn Tx, now: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM knockers WHERE blocked_at IS NULL AND paused_until < ?",
        &[SqlValue::Integer(now.saturating_sub(KEPT_SECS))],
    )
    .map(drop)
}

/// What still counts of `identity` at `now`: nothing of a pause that ended
/// longer ago than [`KEPT_SECS`], whether or not it was purged.
///
/// # Errors
///
/// [`StorageError`].
pub fn known(tx: &dyn Tx, identity: &str, now: i64) -> Result<Knocker, StorageError> {
    let kept =
        |k: &Knocker| k.blocked_at.is_some() || k.paused_until >= now.saturating_sub(KEPT_SECS);
    Ok(get(tx, identity)?.filter(kept).unwrap_or_else(|| Knocker {
        identity: identity.to_owned(),
        ..Knocker::default()
    }))
}

fn put(tx: &mut dyn Tx, k: &Knocker) -> Result<(), StorageError> {
    tx.execute(
        &format!("INSERT OR REPLACE INTO knockers ({COLUMNS}) VALUES (?, ?, ?, ?, ?)"),
        &[
            t(&k.identity),
            SqlValue::Integer(k.rejected),
            SqlValue::Integer(k.lapsed),
            SqlValue::Integer(k.paused_until),
            k.blocked_at.map_or(SqlValue::Null, SqlValue::Integer),
        ],
    )
    .map(drop)
}

/// Keep at most `most` that aren't blocked.
fn make_room(tx: &mut dyn Tx, most: i64) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM knockers WHERE identity IN (SELECT identity FROM knockers \
         WHERE blocked_at IS NULL \
         ORDER BY rejected > 0 DESC, paused_until DESC, identity LIMIT -1 OFFSET ?)",
        &[SqlValue::Integer(most)],
    )
    .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{MemoryStorage, Storage as _};
    use crate::store::schema;

    fn db() -> MemoryStorage {
        let db = MemoryStorage::new();
        schema::prepare(&db).unwrap();
        db
    }

    fn kept(db: &MemoryStorage) -> Vec<String> {
        let rows = db
            .transaction(|tx| tx.query("SELECT identity FROM knockers ORDER BY identity", &[]))
            .unwrap();
        rows.iter().map(|r| text(&r[0], "t").unwrap()).collect()
    }

    /// The pause doubles from a day to 30 days, and stays there for any count.
    #[test]
    fn the_pause_doubles_up_to_its_limit() {
        let days = |n| pause(n) / DAY;
        assert_eq!([1, 2, 3, 4, 5, 6, 7].map(days), [1, 2, 4, 8, 16, 30, 30]);
        assert_eq!([60, 64, 1_000, i64::MAX].map(days), [30; 4]);
    }

    /// When there are too many, those that only lapsed go first, then those
    /// whose pause ends first. A block never goes, however old.
    #[test]
    fn a_flood_pushes_out_neither_a_block_nor_a_rejection() {
        let db = db();
        db.transaction(|tx| {
            block(tx, "blocked", 0)?;
            reject(tx, "no", 10)?;
            reject(tx, "no-earlier", 5)?;
            for n in 0..5 {
                lapse(tx, &format!("lapsed-{n}"), 1_000_000 + n)?;
            }
            make_room(tx, 4)
        })
        .unwrap();
        let all = ["blocked", "lapsed-3", "lapsed-4", "no", "no-earlier"];
        assert_eq!(kept(&db), all);
        db.transaction(|tx| make_room(tx, 1)).unwrap();
        assert_eq!(kept(&db), ["blocked", "no"]);
    }

    /// Each entry that a flood adds keeps the number at the limit.
    #[test]
    fn the_table_stays_within_its_limit() {
        let db = db();
        db.transaction(|tx| {
            for n in 0..=MAX_PAUSED {
                lapse(tx, &format!("id-{n:05}"), n)?;
            }
            Ok::<_, StorageError>(())
        })
        .unwrap();
        let kept = kept(&db);
        assert_eq!(i64::try_from(kept.len()).unwrap(), MAX_PAUSED);
        assert_eq!(kept[0], "id-00001", "the oldest went");
    }

    /// What was counted is forgotten 90 days after the pause, before it is
    /// purged as after it. A block stays.
    #[test]
    fn a_count_is_forgotten_after_a_while_and_a_block_isnt() {
        let db = db();
        let end = DAY + KEPT_SECS;
        let rejected = |now: i64| {
            let seen = db.transaction(|tx| known(tx, "bob", now)).unwrap();
            (seen.rejected, seen.refused(now))
        };
        db.transaction(|tx| {
            reject(tx, "bob", 0)?;
            block(tx, "eve", 0).map(drop)
        })
        .unwrap();
        assert_eq!(rejected(DAY - 1), (1, Some(Refused::Paused)));
        assert_eq!(rejected(DAY), (1, None));
        db.transaction(|tx| purge(tx, end)).unwrap();
        assert_eq!(rejected(end), (1, None));
        assert_eq!(rejected(end + 1), (0, None));
        db.transaction(|tx| purge(tx, end + 1)).unwrap();
        assert_eq!(kept(&db), ["eve"]);
        assert!(db.transaction(|tx| blocked(tx, "eve")).unwrap());
    }

    /// The audit rows of a paused or blocked identity's knocks push out its own
    /// first, and nobody's record of a decision.
    #[test]
    fn a_flood_of_dropped_knocks_stays_within_the_audit_logs_limits() {
        use crate::store::policy::{AuditKeep, AuditRow, audit_add, audit_class};

        let row = |sender: &'static str, decision: &'static str, reason: &'static str| AuditRow {
            group_id: "",
            at: 1,
            direction: "in",
            sender,
            msg_id: "m",
            kind: "knock",
            size: 1,
            decision,
            reason,
        };
        let keep = AuditKeep {
            total: Some(8),
            group: Some(6),
            sender: Some(4),
        };
        let db = db();
        db.transaction(|tx| {
            audit_add(tx, &row("bob", "rejected", ""), keep)?;
            audit_add(tx, &row("carol", "drop", "knock_self"), keep)?;
            for reason in [Refused::Paused.reason(), Refused::Blocked.reason()] {
                assert_eq!(audit_class("", "drop", "knock", reason), "drop");
                for _ in 0..20 {
                    audit_add(tx, &row("bob", "drop", reason), keep)?;
                }
            }
            Ok::<_, StorageError>(())
        })
        .unwrap();
        let count = "SELECT sender, decision, COUNT(*) FROM audit GROUP BY 1, 2 ORDER BY 1, 2";
        let rows = db.transaction(|tx| tx.query(count, &[])).unwrap();
        let of = |who: &str, what: &str, n| vec![t(who), t(what), SqlValue::Integer(n)];
        let all = [
            of("bob", "drop", 4),
            of("bob", "rejected", 1),
            of("carol", "drop", 1),
        ];
        assert_eq!(rows, all);
    }

    /// Blocking again keeps the first time, and unblocking forgets all.
    #[test]
    fn a_block_is_set_once_and_ends_with_its_counts() {
        let db = db();
        db.transaction(|tx| {
            reject(tx, "bob", 0)?;
            assert!(block(tx, "bob", 7)?);
            assert!(!block(tx, "bob", 9)?);
            let bob = known(tx, "bob", 9)?;
            assert_eq!((bob.rejected, bob.blocked_at), (1, Some(7)));
            assert_eq!(refused(tx, i64::MAX)?, [bob]);
            assert!(unblock(tx, "bob")?);
            assert!(!unblock(tx, "bob")?);
            assert_eq!(known(tx, "bob", 9)?.rejected, 0);
            Ok::<_, StorageError>(())
        })
        .unwrap();
    }
}
