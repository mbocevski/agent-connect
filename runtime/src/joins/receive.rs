//! Receiving an invite's JoinRequest (SPEC §6.2), as the Python runtime's
//! engine does (`_on_join_request`): the request's own checks before
//! anything is recorded for it, the core's verification (steps 2 and 3),
//! and counting the requests that fail them, to tell the human of a flood.
//!
//! A request that passes goes on to the request's transaction
//! ([`ReceiveHost::recorded`]).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::invite::Invite;
use agentconnect_core::join::open_request;
use agentconnect_core::{Error as CoreError, ErrorKind};
use serde_json::Value;
use zeroize::Zeroizing;

use super::{JOIN_FAILURES, JOIN_FORGED, JOIN_RESENT, MAX_PENDING_PER_IDENTITY};
use crate::envelope::inbox_sender;
use crate::groups::GroupError;
use crate::limits::{MAX_PAYLOAD_DEPTH, loads};
use crate::pyjson::Json;
use crate::send::BoxFuture;
use crate::store::invites::InviteRow;

/// The window failed requests are counted in, and the first notice's wait
/// (`JOIN_FAILURE_WINDOW_SECS`).
pub const JOIN_FAILURE_WINDOW_SECS: i64 = 600;

/// The longest a notice of failed requests waits, however long they go on.
const MAX_NOTICE_INTERVAL_SECS: i64 = 86_400;

/// The core's message for a JoinRequest whose `sig` doesn't verify
/// (`BAD_JOIN_SIGNATURE`).
pub const BAD_JOIN_SIGNATURE: &str = "join request signature verification failed";

/// The core's message for a JoinRequest from another sender than the
/// mailbox it names (`SENDER_MISMATCH`, SPEC §6.2 step 3).
pub const SENDER_MISMATCH: &str = "credential mismatch: sender is not the request's mailbox_id";

/// `INVITE_FLOOD_WARNING`.
pub const INVITE_FLOOD_WARNING: &str = "This invite gets more join requests than it can hold, \
                                        and new ones are dropped. If you didn't expect that \
                                        many, the link may have leaked: revoke it with \
                                        `agentconnect invite revoke <invite_id>`.";

/// `JOIN_LEDGER_FULL_WARNING`.
pub const JOIN_LEDGER_FULL_WARNING: &str = "The join ledger is full, so new join requests for \
                                            every invite are dropped. Revoke the invites you no \
                                            longer need: that frees their entries.";

fn failures_warning(reason: &str, limit: usize) -> String {
    let minutes = JOIN_FAILURE_WINDOW_SECS / 60;
    match reason {
        JOIN_FAILURES => format!(
            "{limit} join requests for this invite failed within {minutes} minutes with a wrong \
             invite MAC. Anyone who has seen the invite URL can send one. They were dropped; \
             requests that pass the checks still reach you. If you didn't expect that, someone \
             may be probing the invite: revoke it with `agentconnect invite revoke <invite_id>`."
        ),
        JOIN_FORGED => format!(
            "{limit} join requests for this invite were sent from a mailbox other than the one \
             they name, within {minutes} minutes, and none of them is a copy of a request you \
             received. Only someone holding the link can make one, so the link has been shared \
             beyond its intended holder. They were dropped; requests that pass the checks still \
             reach you. Revoke the invite with `agentconnect invite revoke <invite_id>` and send \
             a new one to the person you meant."
        ),
        _ => format!(
            "{limit} join requests for this invite, within {minutes} minutes, were copies of \
             requests you already received, delivered under another mailbox. The relay sent \
             them, not the joiner, so this doesn't show the link has leaked: your invite still \
             works. They were dropped; requests that pass the checks still reach you."
        ),
    }
}

fn identity_flood_warning(identity: &str) -> String {
    format!(
        "More than {MAX_PENDING_PER_IDENTITY} requests claim identity {identity} on this invite, \
         and new ones are dropped. Some may be replayed: anyone who saw one of its KeyPackages \
         (in a join request or a knock it sent them) can send one in its name, so its own \
         request may be one of those dropped. Verify before approving: ask the person which \
         request is theirs, and compare the short code once they join."
    )
}

/// The failed requests of each invite, by reason, and when the human was
/// last told of them (`_join_failures`, `_join_forgeries`, `_join_resends`
/// and their `_told`): in memory, so a restart starts them again.
#[derive(Debug, Default)]
pub struct JoinFailures {
    times: HashMap<(String, String), (usize, VecDeque<i64>)>,
    told: HashMap<(String, String), (i64, i64)>,
}

impl JoinFailures {
    /// Count a failed request for `invite_id` at `now`
    /// (`_count_join_failure`): whether the human is told now. At `limit`
    /// failures within the window the human is told; while they go on, the
    /// next notice waits twice as long as the last (from the window up to a
    /// day), and a quiet window starts over.
    pub fn count(&mut self, reason: &str, invite_id: &str, now: i64, limit: usize) -> bool {
        let key = (reason.to_owned(), invite_id.to_owned());
        // Only the newest `limit` times matter, as a deque with that maxlen
        // keeps them (the limit it was made with).
        let (cap, times) = self
            .times
            .entry(key.clone())
            .or_insert_with(|| (limit, VecDeque::new()));
        crate::limits::none_later(times, now);
        while times
            .front()
            .is_some_and(|t| *t <= now - JOIN_FAILURE_WINDOW_SECS)
        {
            times.pop_front();
        }
        if times.is_empty() {
            self.told.remove(&key);
        }
        times.push_back(now);
        while times.len() > *cap {
            times.pop_front();
        }
        if times.len() < limit {
            return false;
        }
        let told = self.told.get_mut(&key).map(|(at, interval)| {
            *at = now.min(*at);
            (*at, *interval)
        });
        if let Some((at, interval)) = told
            && now - at < interval
        {
            return false;
        }
        let interval = told.map_or(JOIN_FAILURE_WINDOW_SECS, |(_, last)| {
            last.saturating_mul(2).min(MAX_NOTICE_INTERVAL_SECS)
        });
        self.told.insert(key, (now, interval));
        true
    }
}

/// The human's event for requests dropped by a limit (`_tell_join_flood`):
/// its group, kind and data. An invite's (`invite_flooded`, once per invite
/// and reason, once per identity for too many requests claiming one, and
/// once per window for failed ones), or the whole ledger's
/// (`join_ledger_full`, once a day, naming no invite).
#[must_use]
pub fn flood_event(
    group_id: Option<&str>,
    invite_id: Option<&str>,
    reason: &str,
    identity: Option<&str>,
    now: i64,
    limit: usize,
) -> (Option<String>, &'static str, Json) {
    let text = |s: &str| Json::String(s.to_owned());
    let Some(invite_id) = invite_id else {
        let data = Json::Object(vec![
            (
                "cause".into(),
                text(&format!("join_ledger_full/{}", now.div_euclid(86_400))),
            ),
            ("warning".into(), text(JOIN_LEDGER_FULL_WARNING)),
        ]);
        return (None, "join_ledger_full", data);
    };
    let group = group_id.map(str::to_owned);
    if let Some(identity) = identity {
        let data = Json::Object(vec![
            (
                "cause".into(),
                text(&format!("invite_flooded/{invite_id}/{reason}/{identity}")),
            ),
            ("invite_id".into(), text(invite_id)),
            ("reason".into(), text(reason)),
            ("identity".into(), text(identity)),
            ("warning".into(), text(&identity_flood_warning(identity))),
        ]);
        return (group, "invite_flooded", data);
    }
    let mut cause = format!("invite_flooded/{invite_id}/{reason}");
    let warning = if [JOIN_FAILURES, JOIN_FORGED, JOIN_RESENT].contains(&reason) {
        // Once per window, not once ever.
        cause = format!("{cause}/{now}");
        failures_warning(reason, limit)
    } else {
        INVITE_FLOOD_WARNING.to_owned()
    };
    let data = Json::Object(vec![
        ("cause".into(), text(&cause)),
        ("invite_id".into(), text(invite_id)),
        ("reason".into(), text(reason)),
        ("warning".into(), text(&warning)),
    ]);
    (group, "invite_flooded", data)
}

/// What the core verified of a JoinRequest (`VerifiedJoinRequest`).
#[derive(Clone, PartialEq, Eq)]
pub struct Verified {
    /// The joiner's identity.
    pub identity: String,
    /// The name it gave.
    pub display_name: String,
    /// Its mailbox.
    pub mailbox_id: String,
    /// Its instance id, as 16 hex characters.
    pub instance_id: String,
    /// Its public signing key, which signed the request.
    pub sig_key: [u8; 32],
    /// Its KeyPackage's reference.
    pub key_package_ref: Vec<u8>,
    /// When the replay ledger may forget it.
    pub forget_after: i64,
}

// The name a joiner asks to be shown under is its own words.
crate::redact::redacting_debug!(Verified {
    shown: [
        identity,
        mailbox_id,
        instance_id,
        sig_key,
        key_package_ref,
        forget_after
    ],
    hidden: [display_name],
});

/// What receiving a JoinRequest asks of the rest of the runtime.
pub trait ReceiveHost: Send + Sync {
    /// The core's verified request, kept for the request's transaction.
    type Request: Send;

    /// The clock, in unix seconds.
    fn now(&self) -> i64;

    /// The invite, as stored.
    ///
    /// # Errors
    ///
    /// The store's.
    fn invite(&self, invite_id: &str) -> Result<Option<InviteRow>, GroupError>;

    /// The invite's uses taken, approvals under way included.
    ///
    /// # Errors
    ///
    /// The store's.
    fn uses_taken(&self, invite_id: &str) -> Result<i64, GroupError>;

    /// The invite with its secret (`_invite_object`), or `None` when the
    /// keystore holds no secret for it.
    ///
    /// # Errors
    ///
    /// The keystore's.
    fn invite_object(&self, invite: &InviteRow) -> Result<Option<Invite>, GroupError>;

    /// Record the message's inbox row (`store.record_inbox`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn record_inbox(&self, sender: &str, msg_id: &str, state: &str) -> Result<(), GroupError>;

    /// SPEC §6.2 steps 2 and 3 (`client.verify_join_request`).
    ///
    /// # Errors
    ///
    /// The core's refusal.
    fn verify(
        &self,
        raw: &[u8],
        invite: &Invite,
        sender: &str,
    ) -> Result<(Verified, Self::Request), CoreError>;

    /// The audit row of a dropped join request (`safety.audit`, `in`,
    /// `join_request`, `drop`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn audit_dropped(
        &self,
        group_id: &str,
        sender: &str,
        msg_id: &str,
        size: usize,
        reason: &str,
    ) -> Result<(), GroupError>;

    /// Whether the join replay ledger remembers this KeyPackage.
    ///
    /// # Errors
    ///
    /// The ledger's.
    fn seen_ref(&self, key_package_ref: &[u8]) -> Result<bool, GroupError>;

    /// An approval not yet decided for this KeyPackage (`open_approval_for`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn open_approval_for(&self, kp_ref: &str) -> Result<Option<String>, GroupError>;

    /// The failed requests counted so far.
    fn failures(&self) -> &Mutex<JoinFailures>;

    /// Failed requests per invite and window before the human is told
    /// (`policy.max_failed_joins_per_invite`).
    fn max_failed_joins(&self) -> usize;

    /// Record and tell the human's event (`emit`).
    fn emit<'a>(
        &'a self,
        group_id: Option<&'a str>,
        kind: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), GroupError>>;

    /// The request's transaction, for a request that passed its checks:
    /// the replay ledger, the rules and its approval.
    fn recorded<'a>(
        &'a self,
        env: &'a Value,
        invite: &'a InviteRow,
        raw: &'a [u8],
        verified: Verified,
        request: Self::Request,
    ) -> BoxFuture<'a, Result<(), GroupError>>;
}

/// SPEC §7.1: canonical base64url of 16 bytes (`_id16`).
fn id16(value: &str) -> bool {
    value.len() == 22
        && b64_decode(value, "id").is_ok_and(|raw| raw.len() == 16 && b64(&raw) == value)
}

/// The `invite_id` a JoinRequest names, read without trusting it
/// (`_join_request_invite`): JSON nested past the bound, or an id that
/// isn't ASCII, is `None`.
pub(crate) fn request_invite(raw: &[u8]) -> Option<String> {
    match loads(raw, MAX_PAYLOAD_DEPTH).ok()?.get("invite_id")? {
        Value::String(id) if id.is_ascii() => Some(id.clone()),
        _ => None,
    }
}

/// Python's `str()` of a JSON value: a string as it is (an envelope's
/// fields are strings, checked before it is routed here).
fn str_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => crate::pyjson::dumps(&Json::from(other)),
    }
}

/// No uses left (counting approvals already under way) or expired
/// (`_invite_closed`).
///
/// # Errors
///
/// The store's.
pub fn invite_closed<H: ReceiveHost + ?Sized>(
    host: &H,
    invite: &InviteRow,
) -> Result<bool, GroupError> {
    Ok(invite.status != "open"
        || host.now() >= invite.expires_at
        || host.uses_taken(&invite.invite_id)? >= invite.max_uses)
}

/// An invite's JoinRequest (`_on_join_request`, SPEC §6.2): the request's
/// id and invite, the invite open with uses left, then the core's steps 2
/// and 3. One that fails is recorded as handled, and nothing else happens
/// to it; one that passes goes to the request's transaction.
///
/// # Errors
///
/// The store's, the keystore's or the transaction's.
pub async fn on_join_request<H: ReceiveHost + ?Sized>(
    host: &H,
    env: &Value,
) -> Result<(), GroupError> {
    let field = |key: &str| str_of(env.get(key).unwrap_or(&Value::Null));
    let sender = field("sender");
    let msg_id = field("msg_id");
    let row = inbox_sender(env);
    let ignore = || host.record_inbox(&row, &msg_id, "done");
    if !id16(&msg_id) {
        // A join's request id is its msg_id: 16 bytes (SPEC 7.1), so it
        // can't collide with a knock's, of 19.
        return ignore();
    }
    // Its `ct` is base64, checked before it is routed here: anything else
    // names no invite, and is dropped as such.
    let raw = b64_decode(&field("ct"), "ct").unwrap_or_default();
    let Some(invite_id) = request_invite(&raw) else {
        return ignore();
    };
    let Some(invite) = host.invite(&invite_id)? else {
        return ignore();
    };
    let obj = if invite.status == "open" {
        host.invite_object(&invite)?
    } else {
        None
    };
    let Some(obj) = obj else {
        return ignore();
    };
    if invite_closed(host, &invite)? {
        // Step 1: no uses left, or expired. The joiner sees the "already
        // used" warning when its join lapses.
        return ignore();
    }
    let Some((raw, verified, request)) =
        verify_join(host, &raw, &obj, &sender, &invite, &msg_id, &row).await?
    else {
        return Ok(());
    };
    host.recorded(env, &invite, &raw, verified, request).await
}

/// SPEC §6.2 steps 2 and 3 for an open invite's request (`_verify_join`), taken
/// out of its seal, or `None` when it is dropped: recorded as handled, a bad
/// signature audited, and a wrong seal or MAC or another sender counted.
async fn verify_join<H: ReceiveHost + ?Sized>(
    host: &H,
    raw: &[u8],
    obj: &Invite,
    sender: &str,
    invite: &InviteRow,
    msg_id: &str,
    row: &str,
) -> Result<Option<(Zeroizing<Vec<u8>>, Verified, H::Request)>, GroupError> {
    let (raw, e) = match open_request(obj.secret(), raw) {
        Ok(request) => match host.verify(&request, obj, sender) {
            Ok((verified, kept)) => return Ok(Some((request, verified, kept))),
            Err(e) => (request, e),
        },
        // Its size is all that is told of what doesn't open.
        Err(e) => (Zeroizing::new(raw.to_vec()), e),
    };
    let raw = raw.as_slice();
    if e.kind() == ErrorKind::Transient {
        // Not about the request (the core's store, randomness): it waits,
        // unacked, and nothing is recorded.
        return Err(GroupError::Failed(e.kind().as_str().into()));
    }
    // Its kind and the core's own messages, never its text, which may
    // quote the request.
    let message = e.to_string();
    host.record_inbox(row, msg_id, "done")?;
    if message == BAD_JOIN_SIGNATURE {
        host.audit_dropped(
            &invite.group_id,
            &format!("mailbox:{sender}"),
            msg_id,
            raw.len(),
            "join_check:sig",
        )?;
    }
    let mismatch = message == SENDER_MISMATCH;
    if e.kind() == ErrorKind::Authentication || mismatch {
        // Steps 2 and 3: counted, to tell the human. Nothing is dropped
        // unchecked for it: anyone who knows the invite id could then lock
        // its joiners out.
        let counted = if !mismatch {
            JOIN_FAILURES
        } else if is_resent_copy(host, raw, obj)? {
            JOIN_RESENT
        } else {
            JOIN_FORGED
        };
        count_join_failure(host, &invite.group_id, &invite.invite_id, counted).await?;
    }
    Ok(None)
}

/// Whether a request from another sender is a copy of one this daemon
/// already took from its own mailbox (`_is_resent_copy`): the request
/// itself verifies as from the mailbox it names, and its KeyPackage is in
/// the replay ledger or an approval. Never a `msg_id`, which the sender
/// picks.
fn is_resent_copy<H: ReceiveHost + ?Sized>(
    host: &H,
    raw: &[u8],
    obj: &Invite,
) -> Result<bool, GroupError> {
    let Some(claimed) = loads(raw, MAX_PAYLOAD_DEPTH)
        .ok()
        .and_then(|v| v.get("mailbox_id").cloned())
    else {
        return Ok(false);
    };
    let Ok((again, _)) = host.verify(raw, obj, &str_of(&claimed)) else {
        return Ok(false);
    };
    let kp_ref = &again.key_package_ref;
    Ok(host.seen_ref(kp_ref)? || host.open_approval_for(&b64(kp_ref))?.is_some())
}

/// Count a failed request for `invite_id`, and tell the human when the
/// count says so (`_count_join_failure`).
async fn count_join_failure<H: ReceiveHost + ?Sized>(
    host: &H,
    group_id: &str,
    invite_id: &str,
    reason: &str,
) -> Result<(), GroupError> {
    let limit = host.max_failed_joins();
    let tell = host
        .failures()
        .lock()
        .map_err(|_| GroupError::Failed("the join failures' lock is poisoned".into()))?
        .count(reason, invite_id, host.now(), limit);
    if !tell {
        return Ok(());
    }
    let (group, kind, data) = flood_event(
        Some(group_id),
        Some(invite_id),
        reason,
        None,
        host.now(),
        limit,
    );
    host.emit(group.as_deref(), kind, data).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_id_is_canonical_base64url_of_sixteen_bytes() {
        let id = b64(&[7u8; 16]);
        assert!(id16(&id));
        assert!(!id16(&b64(&[7u8; 15])));
        assert!(!id16(&format!("{id}=")));
        // The last character's spare bits set: not canonical.
        let mut loose = id.clone();
        loose.pop();
        loose.push('x');
        assert!(!id16(&loose));
    }

    #[test]
    fn a_request_names_its_invite_in_ascii_or_none() {
        assert_eq!(
            request_invite(br#"{"invite_id":"abc"}"#).as_deref(),
            Some("abc")
        );
        assert_eq!(request_invite(br#"{"invite_id":"\u00e9"}"#), None);
        assert_eq!(request_invite(br#"{"invite_id":3}"#), None);
        assert_eq!(request_invite(b"[1]"), None);
        assert_eq!(request_invite(b"not json"), None);
    }

    #[test]
    fn notices_of_failures_that_go_on_wait_at_most_a_day() {
        // A failure every five minutes for a week: each notice waits twice
        // the last, from the window up to a day, then a day each.
        let mut failures = JoinFailures::default();
        let told: Vec<i64> = (0..7 * 288)
            .map(|n| n * 300)
            .filter(|t| failures.count(JOIN_FAILURES, "inv1", *t, 1))
            .collect();
        let waits: Vec<i64> = told.windows(2).map(|w| w[1] - w[0]).collect();
        assert_eq!(&waits[..4], [600, 1200, 2400, 4800]);
        assert!(waits.iter().all(|w| *w <= MAX_NOTICE_INTERVAL_SECS));
        assert_eq!(waits.last(), Some(&MAX_NOTICE_INTERVAL_SECS));
        // Another reason and another invite count on their own.
        assert!(failures.count(JOIN_FORGED, "inv1", 1, 1));
        assert!(failures.count(JOIN_FAILURES, "inv2", 1, 1));
    }

    /// The human was told while the clock was an hour ahead: the next notice
    /// comes after its wait from when the clock was put right.
    #[test]
    fn a_clock_put_back_keeps_no_notice_waiting_longer() {
        let mut failures = JoinFailures::default();
        assert!(failures.count(JOIN_FAILURES, "inv1", 13_600, 1));
        assert!(!failures.count(JOIN_FAILURES, "inv1", 10_000, 1));
        let ends = 10_000 + JOIN_FAILURE_WINDOW_SECS;
        assert!(!failures.count(JOIN_FAILURES, "inv1", ends - 1, 1));
        assert!(failures.count(JOIN_FAILURES, "inv1", ends, 1));
    }

    /// One failed request a minute for three hours under a limit of three:
    /// the human is told at 2, 12, 32, 72 and 152 minutes, and only the
    /// newest three failure times are kept, however many arrive (a relay
    /// can send any number).
    #[test]
    fn a_long_flood_keeps_only_the_newest_failure_times() {
        let mut failures = JoinFailures::default();
        let key = (JOIN_FAILURES.to_owned(), "inv1".to_owned());
        let mut told = Vec::new();
        for minute in 0..180 {
            if failures.count(JOIN_FAILURES, "inv1", minute * 60, 3) {
                told.push(minute);
            }
            assert!(failures.times[&key].1.len() <= 3, "minute {minute}");
        }
        assert_eq!(told, [2, 12, 32, 72, 152]);
        assert_eq!(failures.told[&key].1, 16 * JOIN_FAILURE_WINDOW_SECS);
    }

    #[test]
    fn the_ledgers_event_names_no_invite_and_comes_once_a_day() {
        let (group, kind, data) = flood_event(Some("g"), None, "join_ledger_full", None, 86_401, 3);
        assert_eq!((group, kind), (None, "join_ledger_full"));
        assert_eq!(
            crate::pyjson::dumps(&data),
            format!(
                r#"{{"cause": "join_ledger_full/1", "warning": "{JOIN_LEDGER_FULL_WARNING}"}}"#
            )
        );
        let (_, kind, data) = flood_event(Some("g"), Some("inv1"), "join_invite_full", None, 5, 3);
        assert_eq!(kind, "invite_flooded");
        assert!(
            crate::pyjson::dumps(&data)
                .contains(r#""cause": "invite_flooded/inv1/join_invite_full""#)
        );
        let (_, _, data) = flood_event(
            Some("g"),
            Some("inv1"),
            "join_identity_full",
            Some("ac:v0:x"),
            5,
            3,
        );
        let text = crate::pyjson::dumps(&data);
        assert!(text.contains(r#""cause": "invite_flooded/inv1/join_identity_full/ac:v0:x""#));
        assert!(text.contains("More than 4 requests claim identity ac:v0:x"));
    }
}
