//! The owner's replay ledgers, as `agentconnect.runtime.ledger` keeps them:
//! one for invite join requests (SPEC §6.2, "Replays"), one for knocks (SPEC
//! §6.6.3 step 6).
//!
//! Neither request carries freshness of its own and the relay sees both, so
//! every request that passed the owner's checks is remembered by its id and
//! its key package ref, whatever happens to it next, until no copy can pass
//! the checks again. A remembered request is dropped silently.
//!
//! The core's bounded [`MemoryLedger`] answers "seen?"; its entries are kept
//! in a table of the encrypted store, written in the transaction that
//! records what the request led to. The in-memory ledger has no remove, so a
//! transaction that rolls back is followed by [`load`]. When the ledger is
//! full, new requests are refused (`busy`) and nothing live is evicted. Each
//! invite also has a share of the join ledger ([`join_quota`]). Purges run
//! on the clock's current time; loading purges nothing.

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::ledger::MemoryLedger;

use crate::config::MIN_JOIN_LEDGER_PER_INVITE;
use crate::platform::{StorageError, Tx};
use crate::store::{invites, ledger as knocks};

/// A knock ledger's ids are the 16 bytes of a `knock_id`.
pub const KNOCK_ID_LEN: usize = 16;

/// Which ledger (`Ledger`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ledger {
    /// Knocks, by their `knock_id`.
    Knock,
    /// Join requests, by their request id.
    Join,
}

impl Ledger {
    /// Its name, as the Python's `Ledger` literal spells it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Knock => "knock",
            Self::Join => "join",
        }
    }
}

/// What a request the ledger refuses is dropped as, by its error kind
/// (`REASONS`, with the Python's `{ledger}_check:{kind}` for any other).
#[must_use]
pub fn reason(ledger: Ledger, kind: &str) -> String {
    match (ledger, kind) {
        (Ledger::Knock, "replay") => "knock_replay".into(),
        (Ledger::Knock, "busy") => "knock_ledger_full".into(),
        (Ledger::Join, "replay") => "join_replay".into(),
        (Ledger::Join, "busy") => "join_ledger_full".into(),
        _ => format!("{}_check:{kind}", ledger.as_str()),
    }
}

/// A ledger failure: the store's, or the core's on an entry it holds.
#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    /// The store failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// A stored entry the core refuses (an id that isn't its ledger's,
    /// a key package ref that isn't base64url).
    #[error("ledger entry: {0}")]
    Core(#[from] CoreError),
}

/// The bytes the core keys an entry by (`entry_key`): a knock's raw
/// `knock_id`, a join's request id (the envelope's `msg_id`) as text.
///
/// # Errors
///
/// [`CoreError`] for a knock id that isn't canonical base64url.
pub fn entry_key(ledger: Ledger, entry_id: &str) -> Result<Vec<u8>, CoreError> {
    match ledger {
        Ledger::Knock => b64_decode(entry_id, "knock id"),
        Ledger::Join => Ok(entry_id.as_bytes().to_vec()),
    }
}

fn rows(tx: &dyn Tx, ledger: Ledger, now: i64) -> Result<Vec<(String, String, i64)>, StorageError> {
    match ledger {
        Ledger::Knock => knocks::ledger_rows(tx, now),
        Ledger::Join => invites::ledger_rows(tx, now),
    }
}

/// The ledger from the database (`load`), every row of it, even past a
/// lowered capacity: a request seen before a restart must never pass after
/// it. Loading purges nothing. A knock ledger takes only 16-byte ids.
///
/// # Errors
///
/// [`LedgerError`]: the store's, or a stored entry the core refuses.
pub fn load(tx: &dyn Tx, ledger: Ledger, capacity: usize) -> Result<MemoryLedger, LedgerError> {
    let rows = rows(tx, ledger, 0)?;
    let mut core = MemoryLedger::with_capacity(capacity.max(rows.len()));
    for (entry_id, kp_ref, forget_after) in rows {
        let id = entry_key(ledger, &entry_id)?;
        if ledger == Ledger::Knock && id.len() != KNOCK_ID_LEN {
            return Err(CoreError::Malformed("ledger id must be 16 bytes").into());
        }
        let forget_after = u64::try_from(forget_after).unwrap_or(0);
        core.insert(id, b64_decode(&kp_ref, "key package ref")?, forget_after)?;
    }
    Ok(core)
}

/// Inside the transaction that records the request (`remember`): `None` if
/// it is new (now remembered, in `core` by `remember_in` and in the store),
/// else the reason code to drop it with (`*_replay`, `*_ledger_full`, or
/// `{ledger}_check:{kind}` for any other refusal).
///
/// # Errors
///
/// [`StorageError`].
#[allow(clippy::too_many_arguments)]
pub fn remember(
    tx: &mut dyn Tx,
    ledger: Ledger,
    core: &mut MemoryLedger,
    remember_in: &mut dyn FnMut(&mut MemoryLedger) -> Result<(), CoreError>,
    entry_id: &str,
    kp_ref: &[u8],
    forget_after: i64,
    invite_id: Option<&str>,
) -> Result<Option<String>, StorageError> {
    if let Err(e) = remember_in(core) {
        return Ok(Some(reason(ledger, e.kind().as_str())));
    }
    let kp_ref = b64(kp_ref);
    match ledger {
        Ledger::Knock => knocks::ledger_add(tx, entry_id, &kp_ref, forget_after)?,
        Ledger::Join => invites::ledger_add(tx, entry_id, &kp_ref, forget_after, invite_id)?,
    }
    Ok(None)
}

/// How many entries one invite may hold in the join ledger (`join_quota`):
/// 4 times its uses, at least the configured minimum, at most `per_invite`
/// (`policy.join_ledger_per_invite`). A leaked link fills only its own
/// share.
#[must_use]
pub fn join_quota(max_uses: i64, per_invite: i64) -> i64 {
    (4 * max_uses)
        .max(MIN_JOIN_LEDGER_PER_INVITE)
        .min(per_invite)
}

/// Forget what expired before `now`, the clock's current time (`purge`).
///
/// # Errors
///
/// [`StorageError`].
pub fn purge(
    tx: &mut dyn Tx,
    ledger: Ledger,
    core: &mut MemoryLedger,
    now: i64,
) -> Result<(), StorageError> {
    match ledger {
        Ledger::Knock => knocks::ledger_purge(tx, now)?,
        Ledger::Join => invites::ledger_purge(tx, now)?,
    };
    core.purge(u64::try_from(now).unwrap_or(0));
    Ok(())
}
