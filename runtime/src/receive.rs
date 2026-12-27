//! Receiving a delivered envelope (SPEC §7.1, ADR-004): where each one goes
//! (`Engine._handle_env_inner`).
//!
//! [`route`] decides, from the envelope and three lookups, what handling an
//! envelope takes; the engine then does it. A malformed envelope is dropped
//! before the core sees it. One recorded already (a replay, or a redelivery
//! after a reconnect) is only settled and acked. A knock, a join request
//! and a Welcome have handlers of their own. A group message goes to its
//! group if this instance holds the group and it is active; one for a group
//! this instance may be about to join is parked until the Welcome arrives;
//! anything else is acked with no inbox row: nothing checked its sender,
//! and the key may be another message's (SPEC §7.1).

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::group::{MessageHeader, MessageKind};
use serde_json::Value;

use crate::envelope;
use crate::inbound::{BoxFuture, Failure, Kind};
use crate::pyjson::Json;

/// Where a delivered envelope goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// Malformed (the reason): dropped before the core sees it.
    Malformed(&'static str),
    /// Recorded already, in this state: settled and acked.
    Recorded(String),
    /// A knock on one of this owner's doors.
    Knock,
    /// A join request for one of this instance's invites; acked after.
    JoinRequest,
    /// A Welcome.
    Welcome,
    /// For a group this instance may be about to join: held, unacked.
    Park(String),
    /// For a group on record that this instance is about to rejoin: held as
    /// [`Route::Park`], apart from the groups that anybody can name.
    Hold {
        /// The group.
        group_id: String,
        /// This instance is out of sync with the group. It is still a member
        /// for the relay, so the group's traffic goes on while the rejoin
        /// waits for its approval: past the bounds the oldest held goes,
        /// acked, as it would without the rejoin.
        make_room: bool,
    },
    /// A message of an active group this instance holds.
    Group(String),
    /// A message of a group this instance left after a mismatch, its leave
    /// under way: for the core alone (SPEC §11.5), then acked with no inbox
    /// row, as [`Route::Dropped`].
    Follow(String),
    /// Acked, with no inbox row: nothing checked its sender, so the
    /// `(sender, msg_id)` key may be another message's (SPEC §7.1).
    Dropped,
}

/// What [`route`] asks the runtime.
pub trait Lookups {
    /// The inbox state of `sender`'s message `msg_id`, if recorded.
    ///
    /// # Errors
    ///
    /// The store's failure: the message is retried, never taken as new.
    fn inbox_state(&self, sender: &str, msg_id: &str) -> Result<Option<String>, Failure>;

    /// The status of the group `group_id`, if this instance holds it.
    ///
    /// # Errors
    ///
    /// The store's failure: the message is retried.
    fn group_status(&self, group_id: &str) -> Result<Option<String>, Failure>;

    /// Whether a join this instance started may still complete.
    fn may_join(&self) -> bool;

    /// Whether a message of `epoch` for the group, which this instance has
    /// on record, belongs to the membership that a join it started will bring
    /// back: the join names the group to rejoin, this instance is no working
    /// member of it, and the epoch comes after the one it holds.
    ///
    /// # Errors
    ///
    /// The store's failure: the message is retried.
    fn rejoins(&self, group_id: &str, epoch: Option<u64>) -> Result<bool, Failure>;

    /// Whether the group, no longer active, is still followed for the
    /// leave after a mismatch (`MismatchLeaves.keeps`), and wasn't joined
    /// again.
    ///
    /// # Errors
    ///
    /// The store's failure: the message is retried.
    fn follows(&self, group_id: &str) -> Result<bool, Failure>;
}

pub(crate) fn text<'a>(env: &'a Value, key: &str) -> Option<&'a str> {
    env.get(key).and_then(Value::as_str)
}

/// Where `env` goes (`_handle_env_inner`).
///
/// # Errors
///
/// The store's failure, as the Python's store raises it.
pub fn route(env: &Value, lookups: &dyn Lookups) -> Result<Route, Failure> {
    if let Some(problem) = envelope::problem(env) {
        return Ok(Route::Malformed(problem));
    }
    // Well formed: the ids and the kind are strings. A Welcome, a join
    // request and a knock are keyed in their own key spaces.
    let (sender, msg_id) = (envelope::inbox_sender(env), envelope::msg_id(env));
    if let Some(state) = lookups.inbox_state(&sender, &msg_id)? {
        return Ok(Route::Recorded(state));
    }
    Ok(match text(env, "kind").unwrap_or_default() {
        "knock" => Route::Knock,
        "join_request" => Route::JoinRequest,
        "welcome_wrapped" => Route::Welcome,
        "application" | "commit" | "proposal" => {
            let group_id = text(env, "group_id").unwrap_or_default();
            let epoch = env.get("epoch").and_then(Value::as_u64);
            match lookups.group_status(group_id)? {
                Some(status) if lookups.rejoins(group_id, epoch)? => Route::Hold {
                    group_id: group_id.to_owned(),
                    make_room: status == "active",
                },
                Some(status) if status == "active" => Route::Group(group_id.to_owned()),
                None if lookups.may_join() => Route::Park(group_id.to_owned()),
                Some(_) if lookups.follows(group_id)? => Route::Follow(group_id.to_owned()),
                _ => Route::Dropped,
            }
        }
        _ => Route::Dropped,
    })
}

/// What the checks before the core make of a group message
/// (`Engine._on_group_message`, up to `client.process`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BeforeCore {
    /// Its ciphertext doesn't decode: malformed (`ct`).
    Malformed,
    /// Its MLS header doesn't parse: the core refused it.
    Rejected,
    /// Its envelope disagrees with its header, and it isn't a commit or the
    /// kinds disagree (`kind_mismatch`): acked with no inbox row, and
    /// `relay_misbehaviour` ([`header_cause`]).
    Dropped {
        /// Why: the mismatch.
        reason: &'static str,
        /// A `commit` envelope at this instance's epoch whose content is
        /// no commit (`kind_mismatch`): the relay accepted it as one and
        /// moved on, and no member can merge it, so the group is also marked
        /// out of sync (`kind_mismatch`, [`kind_mismatch_cause`]), before the
        /// ack. One for an earlier epoch is only the alert.
        out_of_sync: bool,
    },
    /// A message other than a commit, sealed in an epoch after the one this
    /// instance holds: the group marked out of sync (`epoch_ahead`,
    /// [`epoch_ahead_cause`]), then acked with no inbox row.
    EpochAhead,
    /// A proposal whose epoch isn't the group's: acked with no inbox row,
    /// acked, and `relay_misbehaviour` (`epoch_mismatch`). `flagged`: its
    /// header, a commit's, named another group, reported first.
    OutOfEpoch {
        /// Whether `group_mismatch` is reported first.
        flagged: bool,
    },
    /// Processed by the core. `flagged`: a commit whose header names
    /// another group, reported (`relay_misbehaviour`, `group_mismatch`)
    /// before the core refuses it.
    Process {
        /// The ciphertext.
        ct: Vec<u8>,
        /// Whether `group_mismatch` is reported first.
        flagged: bool,
        /// The sender the core checks the MLS sender against (SPEC §7.1).
        sender: String,
    },
}

/// The envelope `kind` a message of this content type has.
pub(crate) fn kind_name(content: MessageKind) -> &'static str {
    match content {
        MessageKind::Application => "application",
        MessageKind::Proposal => "proposal",
        MessageKind::Commit => "commit",
    }
}

/// How a group envelope disagrees with its MLS header, or `None`
/// (`_header_mismatch`).
fn header_mismatch(env: &Value, group_id: &[u8], head: &MessageHeader) -> Option<&'static str> {
    if head.group_id != group_id {
        return Some("group_mismatch");
    }
    if text(env, "kind") != Some(kind_name(head.content_type)) {
        // The relay queues by kind (a handshake message may use its
        // reserve, SPEC §8.3) and can't see the content: they must agree.
        return Some("kind_mismatch");
    }
    (env.get("epoch").and_then(Value::as_u64) != Some(head.epoch)).then_some("epoch_mismatch")
}

/// The checks before the core (`_dropped_before_core`), for a message of
/// the group `group_id` (its id's bytes) at `group_epoch`, the epoch this
/// instance holds: the store's group row's epoch (`GroupRow.epoch`), not
/// the core's, as the Python compares against and names in causes, with
/// `peek` reading the unprotected MLS header and
/// `core_epoch` the group's epoch in the core (asked only for a proposal
/// and for a commit label on other content).
///
/// # Errors
///
/// The core's epoch read's failure (`_core_epoch_strict`): one that may
/// pass, so the message is retried before anything is done, never judged
/// against epoch 0.
pub fn before_core<E, F>(
    env: &Value,
    group_id: &[u8],
    group_epoch: u64,
    peek: impl FnOnce(&[u8]) -> Result<MessageHeader, E>,
    core_epoch: impl Fn() -> Result<u64, F>,
) -> Result<BeforeCore, F> {
    // SPEC §7.1: canonical unpadded base64url, nothing else.
    let Ok(ct) = b64_decode(text(env, "ct").unwrap_or_default(), "ct") else {
        return Ok(BeforeCore::Malformed);
    };
    // Peeking uses no key, so a dropped message consumes none.
    let Ok(head) = peek(&ct) else {
        return Ok(BeforeCore::Rejected);
    };
    let mismatch = header_mismatch(env, group_id, &head);
    if let Some(reason) = mismatch
        && (reason == "kind_mismatch" || head.content_type != MessageKind::Commit)
    {
        // An application message or a proposal is dropped unprocessed. So
        // is a commit whose envelope names another kind: every member drops
        // it, so nobody merges it. Any other commit is still processed
        // (dropping an authenticated commit would fork this instance).
        let moved = reason == "kind_mismatch"
            && text(env, "kind") == Some("commit")
            && env.get("epoch").and_then(Value::as_u64) == Some(core_epoch()?);
        return Ok(BeforeCore::Dropped {
            reason,
            out_of_sync: moved,
        });
    }
    // A commit of another group is reported here, and the core refuses it.
    let flagged = mismatch == Some("group_mismatch");
    if head.content_type != MessageKind::Commit && head.epoch > group_epoch {
        // Sealed in an epoch after this instance's, so it missed the commit
        // that started it (the relay delivers in order): not processed, no
        // inbox row. A commit from ahead is refused by the core.
        return Ok(BeforeCore::EpochAhead);
    }
    if text(env, "kind") == Some("proposal")
        && env.get("epoch").and_then(Value::as_u64) != Some(core_epoch()?)
    {
        return Ok(BeforeCore::OutOfEpoch { flagged });
    }
    Ok(BeforeCore::Process {
        ct,
        flagged,
        sender: text(env, "sender").unwrap_or_default().to_owned(),
    })
}

/// The alert's cause for a group envelope that disagrees with its MLS
/// header (`header_mismatch/{group}/{mismatch}/{epoch}`, SPEC §7.1): from
/// the group and the epoch this instance holds, never the message.
#[must_use]
pub fn header_cause(group_id: &str, mismatch: &str, epoch: u64) -> String {
    format!("header_mismatch/{group_id}/{mismatch}/{epoch}")
}

/// The out-of-sync mark's cause for a `commit` envelope at this instance's
/// epoch whose content is no commit
/// (`out_of_sync/{group}/kind_mismatch/{epoch}`, the envelope's epoch).
#[must_use]
pub fn kind_mismatch_cause(group_id: &str, epoch: u64) -> String {
    format!("out_of_sync/{group_id}/kind_mismatch/{epoch}")
}

/// The out-of-sync mark's cause for a message from an epoch ahead
/// (`out_of_sync/{group}/epoch_ahead/{epoch}`), from the epoch this
/// instance holds.
#[must_use]
pub fn epoch_ahead_cause(group_id: &str, epoch: u64) -> String {
    format!("out_of_sync/{group_id}/epoch_ahead/{epoch}")
}

/// The alert's cause for a proposal of another epoch
/// (`proposal_epoch/{group}/{epoch}`).
#[must_use]
pub fn proposal_cause(group_id: &str, epoch: u64) -> String {
    format!("proposal_epoch/{group_id}/{epoch}")
}

/// What a message the core refused means (`_on_group_message`, around
/// `client.process`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Another member's message under the envelope's sender (SPEC §7.1):
    /// the core changed nothing; acked, `relay_misbehaviour`
    /// (`sender_mismatch`) with this cause, and no inbox row, so the real
    /// message may still come.
    SenderMismatch {
        /// `sender_mismatch/{group}/{epoch}`, from the epoch this instance
        /// holds.
        cause: String,
    },
    /// Any other refusal (`_rejected`).
    Rejected,
}

/// What the core's refusal of kind `kind` means for a message of the group
/// `group_id`, at the epoch this instance holds.
#[must_use]
pub fn refused(kind: Option<&str>, group_id: &str, epoch: u64) -> Refused {
    if kind == Some("sender_mismatch") {
        return Refused::SenderMismatch {
            cause: format!("sender_mismatch/{group_id}/{epoch}"),
        };
    }
    Refused::Rejected
}

/// What acting on a routed envelope needs from the runtime: the calls
/// `Engine._handle_env_inner` makes once [`route`] decided.
pub trait Handling: Lookups + Sync {
    /// Drop a malformed envelope, for `problem` (`_malformed`).
    fn malformed<'a>(
        &'a self,
        env: &'a Value,
        problem: &'static str,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// Finish what follows a recorded message (`_settle_recorded`).
    ///
    /// # Errors
    ///
    /// Its journal entry isn't consumed: retried, and not acked.
    fn settle_recorded<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>>;

    /// Ack a message recorded in `state` ([`ack_recorded`]).
    fn ack_recorded<'a>(&'a self, env: &'a Value, state: &'a str) -> BoxFuture<'a, ()>;

    /// Ack the relay's copy.
    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()>;

    /// A knock for one of this runtime's doors (`knocks.on_knock`).
    fn knock<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>>;

    /// A join request for one of this runtime's invites
    /// (`_on_join_request`, which records its inbox row).
    fn join_request<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>>;

    /// A Welcome (`_on_welcome_env`).
    fn welcome<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>>;

    /// Keep a message for a group this runtime is joining (`_park`).
    fn park(&self, group_id: &str, env: &Value);

    /// Keep a message for a group this runtime is about to rejoin. With
    /// `make_room`, ack the oldest of the group kept if it has to go for it.
    fn hold(&self, group_id: &str, env: &Value, make_room: bool);

    /// Follow a message of a group left after a mismatch, for the core
    /// alone (`MismatchLeaves.follow`).
    fn follow<'a>(
        &'a self,
        group_id: &'a str,
        env: &'a Value,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// A message of an active group (`_on_group_message`, [`on_group_message`]).
    fn group_message<'a>(
        &'a self,
        group_id: &'a str,
        env: &'a Value,
    ) -> BoxFuture<'a, Result<(), Failure>>;
}

/// Act on a delivered envelope as `Engine._handle_env_inner` does: route it
/// ([`route`]), then malformed, recorded already (settled and acked again),
/// a knock, a join request (then acked), a Welcome, parked, a group's, one
/// followed for a leave after a mismatch (then acked), or dropped (acked,
/// with no inbox row: nothing checked its sender).
///
/// # Errors
///
/// The failure of what it was handed to.
pub async fn handle_env<H: Handling>(h: &H, env: &Value) -> Result<(), Failure> {
    match route(env, h)? {
        Route::Malformed(problem) => h.malformed(env, problem).await,
        Route::Recorded(state) => {
            h.settle_recorded(env).await?;
            h.ack_recorded(env, &state).await;
            let msg = crate::log::hid_str(text(env, "msg_id"));
            tracing::debug!(msg = %msg, "duplicate_ignored");
            Ok(())
        }
        Route::Knock => h.knock(env).await,
        Route::JoinRequest => {
            h.join_request(env).await?;
            h.ack(text(env, "msg_id").unwrap_or_default()).await;
            Ok(())
        }
        Route::Welcome => h.welcome(env).await,
        Route::Park(group_id) => {
            h.park(&group_id, env);
            Ok(())
        }
        Route::Hold {
            group_id,
            make_room,
        } => {
            h.hold(&group_id, env, make_room);
            Ok(())
        }
        Route::Group(group_id) => h.group_message(&group_id, env).await,
        Route::Follow(group_id) => {
            h.follow(&group_id, env).await?;
            h.ack(text(env, "msg_id").unwrap_or_default()).await;
            Ok(())
        }
        Route::Dropped => {
            h.ack(text(env, "msg_id").unwrap_or_default()).await;
            Ok(())
        }
    }
}

/// What a core failure means for the message, by its kind
/// (`_core_error`): `transient` for one that says nothing about the
/// message (storage, keys, randomness, an internal failure, a panic: the
/// node reports a panic as `transient`), `own_commit_lost` and `duplicate`
/// as they are, `unauthorized_commit` for `unauthorized`, and `rejected`
/// for any other, a refusal with no kind included.
#[must_use]
pub fn core_error(kind: Option<&str>) -> &'static str {
    match kind {
        Some("transient") => "transient",
        Some("own_commit_lost") => "own_commit_lost",
        Some("duplicate") => "duplicate",
        Some("unauthorized") => "unauthorized_commit",
        _ => "rejected",
    }
}

/// How the core refused a message it was given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreRefusal {
    /// The refusal's kind, if the core gave one (`sender_mismatch`, ...).
    pub kind: Option<String>,
    /// The core's own text for an unauthorized commit (`str(e)` in the
    /// Python), the `unauthorized_commit` event's `detail`: the policy
    /// rule it broke, never what the peer sent. `None` for any other kind.
    pub detail: Option<String>,
}

/// What a group message's way to the core needs from the runtime: the
/// calls `Engine._on_group_message` makes.
pub trait Grouping: Sync {
    /// Drop a malformed envelope, for `problem` (`_malformed`).
    fn malformed<'a>(
        &'a self,
        env: &'a Value,
        problem: &'static str,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// The core refused the message, or its header, for `refusal`
    /// (`_rejected`; what it means: [`core_error`]).
    fn rejected<'a>(
        &'a self,
        group_id: &'a str,
        env: &'a Value,
        refusal: &'a CoreRefusal,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// Ack the relay's copy.
    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()>;

    /// Raise `relay_misbehaviour` for `reason`, with `cause`.
    fn misbehaving<'a>(
        &'a self,
        group_id: &'a str,
        reason: &'a str,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// Mark the group out of sync, for `reason`, with `cause`.
    fn out_of_sync<'a>(
        &'a self,
        group_id: &'a str,
        reason: &'a str,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// The unprotected MLS header of `ct` (`ac.peek_header`); `None` if it
    /// doesn't parse.
    fn peek(&self, ct: &[u8]) -> Option<MessageHeader>;

    /// The epoch the core holds for the group, read strictly
    /// (`_core_epoch_strict`): a group the core doesn't hold, or a refusal,
    /// reads 0.
    ///
    /// # Errors
    ///
    /// A failure that may pass: the message is retried, never judged
    /// against epoch 0.
    fn core_epoch(&self, group_id: &[u8]) -> Result<u64, Failure>;

    /// Process `ct` in the core, journalled, the envelope's `sender` bound
    /// to the MLS sender (`client.process`): the event, or the refusal.
    ///
    /// # Errors
    ///
    /// The core's refusal.
    fn process(
        &self,
        group_id: &[u8],
        ct: &[u8],
        env: &Value,
        sender: &str,
    ) -> Result<Value, CoreRefusal>;

    /// Finish the processed message ([`finish`], `_finish`).
    fn finish<'a>(&'a self, env: &'a Value, event: Value) -> BoxFuture<'a, Result<(), Failure>>;
}

/// Take a message of the active group `group_id` (base64url, at
/// `group_epoch` in the store) to the core and on, as
/// `Engine._on_group_message` does: the checks before the core
/// ([`before_core`]), then the core, then [`Grouping::finish`]. A
/// `sender_mismatch` refusal is acked and raised as `relay_misbehaviour`
/// with no inbox row; any other refusal is `rejected`.
///
/// # Errors
///
/// The failure of what it was handed to.
pub async fn on_group_message<G: Grouping + ?Sized>(
    g: &G,
    group_id: &str,
    group_epoch: u64,
    env: &Value,
) -> Result<(), Failure> {
    let gid = b64_decode(group_id, "group_id").unwrap_or_default();
    let msg_id = text(env, "msg_id").unwrap_or_default();
    let dropped = |reason: &'static str, cause: String| async move {
        g.misbehaving(group_id, reason, &cause).await?;
        g.ack(msg_id).await;
        Ok(())
    };
    let flag = |flagged: bool| async move {
        if flagged {
            let cause = header_cause(group_id, "group_mismatch", group_epoch);
            g.misbehaving(group_id, "group_mismatch", &cause).await
        } else {
            Ok(())
        }
    };
    match before_core(
        env,
        &gid,
        group_epoch,
        |ct| g.peek(ct).ok_or(()),
        || g.core_epoch(&gid),
    )? {
        BeforeCore::Malformed => g.malformed(env, "ct").await,
        BeforeCore::Rejected => {
            g.rejected(
                group_id,
                env,
                &CoreRefusal {
                    kind: None,
                    detail: None,
                },
            )
            .await
        }
        BeforeCore::Dropped {
            reason,
            out_of_sync,
        } => {
            let header = header_cause(group_id, reason, group_epoch);
            if !out_of_sync {
                return dropped(reason, header).await;
            }
            // The alert and the mark come before the ack, where the Python
            // acks first: a mark that can't be written leaves the message
            // unacked, so its next delivery marks the group, never acked
            // with the mark lost.
            g.misbehaving(group_id, reason, &header).await?;
            let cause = kind_mismatch_cause(group_id, group_epoch);
            g.out_of_sync(group_id, "kind_mismatch", &cause).await?;
            g.ack(msg_id).await;
            Ok(())
        }
        BeforeCore::EpochAhead => {
            // The mark before the ack, as for a `kind_mismatch` above.
            let cause = epoch_ahead_cause(group_id, group_epoch);
            g.out_of_sync(group_id, "epoch_ahead", &cause).await?;
            g.ack(msg_id).await;
            Ok(())
        }
        BeforeCore::OutOfEpoch { flagged } => {
            flag(flagged).await?;
            dropped("epoch_mismatch", proposal_cause(group_id, group_epoch)).await
        }
        BeforeCore::Process {
            ct,
            flagged,
            sender,
        } => {
            flag(flagged).await?;
            match g.process(&gid, &ct, env, &sender) {
                Ok(event) => g.finish(env, event).await,
                Err(refusal) => match refused(refusal.kind.as_deref(), group_id, group_epoch) {
                    Refused::SenderMismatch { cause } => {
                        g.misbehaving(group_id, "sender_mismatch", &cause).await?;
                        g.ack(msg_id).await;
                        Ok(())
                    }
                    Refused::Rejected => g.rejected(group_id, env, &refusal).await,
                },
            }
        }
    }
}

/// Python's `str()` of a JSON value a relay sent, for the few places it
/// stringifies one (a frame's `msg_id`).
fn py_str(value: Option<&Value>) -> String {
    match value {
        None => String::new(),
        Some(Value::Null) => "None".into(),
        Some(Value::Bool(true)) => "True".into(),
        Some(Value::Bool(false)) => "False".into(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// A relay-sent value as event data (`serde_json` keeps no key order; the
/// values passed on here are scalars).
fn json_of(value: Option<&Value>) -> Json {
    match value {
        None | Some(Value::Null) => Json::Null,
        Some(Value::Bool(b)) => Json::Bool(*b),
        Some(Value::Number(n)) => Json::Number(n.clone()),
        Some(Value::String(s)) => Json::String(s.clone()),
        Some(Value::Array(items)) => Json::Array(items.iter().map(|v| json_of(Some(v))).collect()),
        Some(Value::Object(map)) => Json::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), json_of(Some(v))))
                .collect(),
        ),
    }
}

/// What handling one of the relay's frames needs from the runtime: the
/// calls `Engine._dispatch_frame` makes.
pub trait Dispatching: Sync {
    /// Finish what the processing journal holds (`_replay_journal`).
    fn replay_journal(&self) -> BoxFuture<'_, Result<(), Failure>>;

    /// Hand the adapters what they haven't taken (`_renotify`).
    fn renotify(&self) -> BoxFuture<'_, Result<(), Failure>>;

    /// A delivered envelope ([`handle_env`]).
    fn handle_env<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>>;

    /// The runtime is online, as of now (`_note_online`).
    fn note_online(&self);

    /// The connection the last frame given up came on (`_gave_up`).
    fn gave_up(&self) -> u64;

    /// The reconnect drain of `connection` is done with nothing given up
    /// (`_caught_up`): what waited for it may go (the outbox is woken).
    fn caught_up(&self, connection: u64);

    /// Wake the group timers (`groups.wake`).
    fn wake_groups(&self);

    /// Wake the leaves after a mismatch (`mismatch_leaves.wake`).
    fn wake_mismatch_leaves(&self);

    /// The epoch this instance holds for the group, if it holds it.
    fn group_epoch(&self, group_id: &str) -> Option<u64>;

    /// Raise `kind` for the group, with `cause` and `data` (`emit`).
    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// Mark the group out of sync, for `reason`, with `data` and no cause of
    /// its own (`mark_out_of_sync`).
    fn out_of_sync<'a>(
        &'a self,
        group_id: &'a str,
        reason: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// Hold the `queue_overflow` marker `frame` of the group, unacked, for a
    /// Welcome that may come: what was lost may be of the membership it gives,
    /// which can't be told yet. Whether it waits so; if not, it is told and
    /// acked now.
    ///
    /// # Errors
    ///
    /// The store's: the marker is retried.
    fn holds_marker(&self, group_id: &str, frame: &Value) -> Result<bool, Failure>;

    /// Whether the `queue_overflow` marker `frame` is of a loss from before this
    /// instance's rejoin of the group, which the new membership doesn't miss
    /// (SPEC §8.3). A loss of application messages is told then, unless one from
    /// before the rejoin was.
    ///
    /// # Errors
    ///
    /// The store's: the marker is retried.
    fn marker_from_before(&self, group_id: &str, frame: &Value) -> Result<bool, Failure>;

    /// Ack the relay's copy.
    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()>;
}

/// Handle one of the relay's frames as `Engine._dispatch_frame` does: the
/// journal replay (then the adapters are told again), a delivered envelope,
/// the reconnect drain caught up (online now; caught up unless a frame of
/// this connection was given up; the group timers and the leaves after a
/// mismatch woken), a queue overflow
/// (SPEC §8.3: application messages lost raise `application_gap` once per
/// group and epoch, anything else puts the group out of sync; acked either
/// way, unless it waits for a Welcome, [`Dispatching::holds_marker`]; one from
/// before a rejoin only acked, [`Dispatching::marker_from_before`]), and
/// anything else ignored.
///
/// # Errors
///
/// The failure of what it was handed to.
pub async fn dispatch_frame<D: Dispatching + ?Sized>(d: &D, frame: &Value) -> Result<(), Failure> {
    let t = frame.get("t").and_then(Value::as_str);
    match t {
        Some(crate::inbound::REPLAY_JOURNAL) => {
            d.replay_journal().await?;
            d.renotify().await
        }
        Some("deliver") if frame.get("env").is_some_and(Value::is_object) => {
            d.handle_env(&frame["env"]).await
        }
        Some(crate::relay::CAUGHT_UP) => {
            d.note_online();
            let connection = frame.get("connection").and_then(Value::as_u64).unwrap_or(0);
            if connection > d.gave_up() {
                d.caught_up(connection);
            }
            d.wake_groups();
            d.wake_mismatch_leaves();
            Ok(())
        }
        Some("queue_overflow") => {
            let group_id = text(frame, "group_id").unwrap_or_default();
            if d.marker_from_before(group_id, frame)? {
                d.ack(&py_str(frame.get("msg_id"))).await;
                return Ok(());
            }
            let epoch = d.group_epoch(group_id);
            let application = lost_application(frame);
            if epoch.is_some() && !application {
                // Now, whatever comes: the join it may wait for may never.
                d.out_of_sync(group_id, "queue_overflow", gap(frame))
                    .await?;
            }
            if d.holds_marker(group_id, frame)? {
                return Ok(());
            }
            if let Some(epoch) = epoch.filter(|_| application) {
                let cause = format!("application_gap/{group_id}/{epoch}");
                d.emit(group_id, "application_gap", &cause, gap(frame))
                    .await?;
            }
            d.ack(&py_str(frame.get("msg_id"))).await;
            Ok(())
        }
        _ => {
            // The type and the code are the relay's to choose.
            let t = crate::relay::known_type(t.unwrap_or_default());
            let code = frame
                .get("code")
                .and_then(Value::as_str)
                .map_or("", |c| crate::relay::RelayCode::from_relay(c).known());
            tracing::info!(t, code, "relay_frame_ignored");
            Ok(())
        }
    }
}

/// Whether the `queue_overflow` marker `frame` tells only of application
/// messages: the group's commits all arrived.
pub(crate) fn lost_application(frame: &Value) -> bool {
    text(frame, "lost") == Some("application")
}

/// What an event tells of the loss the `queue_overflow` marker `frame` is for.
pub(crate) fn gap(frame: &Value) -> Json {
    Json::Object(vec![
        ("msg_id".into(), marker_id(frame.get("msg_id"))),
        ("epoch".into(), marker_epoch(frame.get("epoch"))),
    ])
}

/// The id a `queue_overflow` marker names, as an event may tell it: the
/// relay wrote it, so anything that isn't an id's characters is `null`.
fn marker_id(value: Option<&Value>) -> Json {
    known_id(value).map_or(Json::Null, |id| Json::String(id.into()))
}

/// The text `value`, if it is an id's characters and no longer than one.
pub(crate) fn known_id(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str).filter(|id| {
        (1..=envelope::MAX_ID_LEN).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

/// The epoch a `queue_overflow` marker names, if it is one.
fn marker_epoch(value: Option<&Value>) -> Json {
    match value.and_then(Value::as_u64) {
        Some(_) => json_of(value),
        None => Json::Null,
    }
}

/// What dropping a malformed envelope needs from the runtime: the calls
/// `Engine._malformed` makes.
pub trait Malforming: Sync {
    /// The epoch this instance holds for the group, if it holds it.
    ///
    /// # Errors
    ///
    /// The store's failure: the envelope is retried, unacked.
    fn group_epoch(&self, group_id: &str) -> Result<Option<u64>, Failure>;

    /// Raise `kind` for the group, with `cause` and `data` (`emit`).
    fn emit<'a>(
        &'a self,
        group_id: &'a str,
        kind: &'a str,
        cause: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// Mark the group out of sync, for `reason`, with `cause`.
    fn out_of_sync<'a>(
        &'a self,
        group_id: &'a str,
        reason: &'a str,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// Tell the human of a malformed join request or Welcome
    /// (`_malformed_join`).
    fn malformed_join<'a>(
        &'a self,
        env: &'a Value,
        kind: &'a str,
        problem: &'a str,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// Ack the relay's copy.
    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()>;
}

/// Drop a malformed envelope as `Engine._malformed` does (SPEC §7.1): in a
/// group this instance holds, `relay_misbehaviour` once per group, problem
/// and epoch, and for a commit the group is out of sync too (it is behind
/// now); a malformed join request or Welcome is told with no group; then
/// the relay's copy is acked if its `msg_id` is text.
///
/// # Errors
///
/// The failure of what it was handed to.
pub async fn malformed<M: Malforming + ?Sized>(
    m: &M,
    env: &Value,
    problem: &'static str,
) -> Result<(), Failure> {
    tracing::info!(problem, "envelope_malformed");
    let kind = text(env, "kind");
    let held = match text(env, "group_id") {
        Some(g) => m.group_epoch(g)?.map(|e| (g, e)),
        None => None,
    };
    if let Some((group_id, epoch)) = held {
        let cause = format!("malformed_envelope/{group_id}/{problem}/{epoch}");
        let data = Json::Object(vec![
            ("reason".into(), Json::String("malformed_envelope".into())),
            ("problem".into(), Json::String(problem.into())),
        ]);
        m.emit(group_id, "relay_misbehaviour", &cause, data).await?;
        if kind == Some("commit") {
            let cause = format!("out_of_sync/{group_id}/commit_dropped/{epoch}");
            m.out_of_sync(group_id, "commit_dropped", &cause).await?;
        }
    } else if let Some(kind @ ("join_request" | "welcome_wrapped")) = kind {
        m.malformed_join(env, kind, problem).await?;
    }
    if let Some(msg_id) = text(env, "msg_id") {
        m.ack(msg_id).await;
    }
    Ok(())
}

/// The message a frame carries, to count its handlings by
/// (`Engine._frame_key`): `None` for any other frame, and for a message
/// recorded already (a redelivery, only acked). `inbox_state` answers the
/// inbox row of a sender's message; a lookup that fails counts as none.
pub fn frame_key(
    frame: &Value,
    inbox_state: impl Fn(&str, &str) -> Result<Option<String>, Failure>,
) -> Option<String> {
    let env = frame
        .get("env")
        .filter(|_| frame.get("t").and_then(Value::as_str) == Some("deliver"))?;
    let (Some(_), Some(msg_id)) = (text(env, "sender"), text(env, "msg_id")) else {
        return None;
    };
    let sender = envelope::inbox_sender(env);
    if let Ok(Some(_)) = inbox_state(&sender, msg_id) {
        return None;
    }
    Some(envelope::journal_key(&sender, msg_id))
}

/// The runtime's side of finishing a processed group message.
pub trait Finishing {
    /// The inbox state of `sender`'s message `msg_id`, if recorded.
    ///
    /// # Errors
    ///
    /// The store's failure: the message is retried, its effects never
    /// applied twice.
    fn inbox_state(&self, sender: &str, msg_id: &str) -> Result<Option<String>, Failure>;

    /// Finish what follows a recorded message's effects
    /// (`_settle_recorded`, [`crate::settle::settle_recorded`]);
    /// idempotent.
    ///
    /// # Errors
    ///
    /// Its journal entry isn't consumed: the message is retried.
    fn settle_recorded<'a>(&'a self, env: &'a Value) -> BoxFuture<'a, Result<(), Failure>>;

    /// Whether this instance holds the group and it is active.
    ///
    /// # Errors
    ///
    /// The store's failure: the message is retried.
    fn group_active(&self, group_id: &str) -> Result<bool, Failure>;

    /// In one transaction (`_apply`): record the message as dropped.
    ///
    /// # Errors
    ///
    /// The transaction's failure.
    fn apply_dropped(&self, path: &str, env: &Value) -> Result<String, Failure>;

    /// In one transaction (`_apply`): the effects (`_effects`) of `event`,
    /// the core's for the message; the inbox state recorded.
    ///
    /// # Errors
    ///
    /// The effects' failure; they rolled back.
    fn apply_effects(
        &self,
        path: &str,
        env: &Value,
        event: &Value,
        from_relay: bool,
    ) -> Result<String, Failure>;

    /// The cached view follows the core again (`_refresh`), whatever fails.
    fn refresh(&self, group_id: &str);

    /// The message fails alone (`_fail_message`), `event` the core's for
    /// it; the state recorded.
    fn fail_message<'a>(
        &'a self,
        env: &'a Value,
        event: &'a Value,
        failure: Failure,
    ) -> BoxFuture<'a, Result<String, Failure>>;

    /// Consume the message's journal entry (the core's refusals ignored).
    ///
    /// # Errors
    ///
    /// Any other failure.
    fn consume(&self, env: &Value) -> Result<(), Failure>;

    /// The entry of a message finished on `path` is consumed: a failpoint
    /// of the tests' (`<path>.after_consume`).
    ///
    /// # Errors
    ///
    /// A test's own.
    fn consumed(&self, _path: &str) -> Result<(), Failure> {
        Ok(())
    }

    /// Wake the delivery workers.
    fn wake_delivery(&self);

    /// Whether the group's pending messages are past their limits.
    fn pending_over(&self, group_id: &str) -> bool;

    /// Keep the relay's copy of the message until later.
    fn mark_unacked(&self, sender: &str, msg_id: &str);

    /// Ack the relay's copy.
    fn ack<'a>(&'a self, msg_id: &'a str) -> BoxFuture<'a, ()>;

    /// Tell whoever waits on the runtime that something happened.
    fn pulse(&self);
}

/// A message is recorded in `state`: the relay's copy can go, unless it is
/// pending while its group's pending messages are past their limits; then
/// it stays at the relay until delivered or drained (`_ack_recorded`).
pub async fn ack_recorded<F: Finishing + ?Sized>(
    f: &F,
    sender: &str,
    msg_id: &str,
    group_id: Option<&str>,
    state: Option<&str>,
) {
    if state == Some("pending")
        && let Some(group_id) = group_id
        && f.pending_over(group_id)
    {
        f.mark_unacked(sender, msg_id);
        f.wake_delivery();
        return;
    }
    f.ack(msg_id).await;
}

/// Record what `event`, the core's for a group message, means, once, then
/// consume its journal entry and ack the relay (`Engine._finish`,
/// ADR-004). The inbox row is written in the same transaction as every
/// other effect, so it marks the entry as applied: a replay after a crash
/// that followed that transaction only consumes the entry.
///
/// # Errors
///
/// A transient failure of the effects (the entry stays pending: retried,
/// or replayed), or one recording the message failed.
pub async fn finish<F: Finishing + ?Sized>(
    f: &F,
    env: &Value,
    event: &Value,
    from_relay: bool,
    path: &str,
) -> Result<(), Failure> {
    let (group_id, sender, msg_id) = (
        text(env, "group_id").unwrap_or_default(),
        text(env, "sender").unwrap_or_default(),
        text(env, "msg_id").unwrap_or_default(),
    );
    let mut state = f.inbox_state(sender, msg_id)?;
    if state.is_some() {
        f.settle_recorded(env).await?;
    } else if !f.group_active(group_id)? {
        state = Some(f.apply_dropped(path, env)?);
    } else {
        state = Some(match f.apply_effects(path, env, event, from_relay) {
            Ok(state) => state,
            Err(failure) => {
                // The effects rolled back, but the cached view must follow
                // the core now: local decisions use it.
                f.refresh(group_id);
                if matches!(
                    failure.kind,
                    Kind::Transient | Kind::WaitsUnbounded | Kind::NotServed
                ) {
                    return Err(failure);
                }
                // It would fail the same way on every retry and replay.
                f.fail_message(env, event, failure).await?
            }
        });
    }
    f.consume(env)?;
    f.consumed(path)?;
    if state.as_deref() == Some("pending") {
        f.wake_delivery();
    }
    if from_relay {
        ack_recorded(f, sender, msg_id, Some(group_id), state.as_deref()).await;
    }
    f.pulse();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::named_id;

    struct None_;

    impl Lookups for None_ {
        fn inbox_state(&self, _: &str, _: &str) -> Result<Option<String>, Failure> {
            Ok(None)
        }
        fn group_status(&self, _: &str) -> Result<Option<String>, Failure> {
            Ok(None)
        }
        fn follows(&self, _: &str) -> Result<bool, Failure> {
            Ok(false)
        }
        fn rejoins(&self, _: &str, _: Option<u64>) -> Result<bool, Failure> {
            Ok(false)
        }
        fn may_join(&self) -> bool {
            false
        }
    }

    /// A group the node holds, and a join in progress.
    struct Open;

    impl Lookups for Open {
        fn inbox_state(&self, _: &str, _: &str) -> Result<Option<String>, Failure> {
            Ok(None)
        }
        fn group_status(&self, _: &str) -> Result<Option<String>, Failure> {
            Ok(Some("active".into()))
        }
        fn follows(&self, _: &str) -> Result<bool, Failure> {
            Ok(false)
        }
        fn rejoins(&self, _: &str, _: Option<u64>) -> Result<bool, Failure> {
            Ok(false)
        }
        fn may_join(&self) -> bool {
            true
        }
    }

    /// Every kind the envelope check lets through has a route of its own: a
    /// kind added to `envelope::KINDS` with no arm in the router would be
    /// dropped here without a word, so this fails the day that happens.
    #[test]
    fn every_envelope_kind_has_a_route() {
        // An id: 22 characters, 16 bytes.
        let id = "A".repeat(envelope::ID16_CHARS);
        for kind in envelope::KINDS {
            let mut env = serde_json::json!({"v": 0, "kind": kind, "msg_id": id,
                "sender": "SenderMailbox-00000000", "ct": ""});
            match kind {
                "knock" => env["door_id"] = id.clone().into(),
                "join_request" => {}
                _ => {
                    env["group_id"] = id.clone().into();
                    env["epoch"] = 1.into();
                }
            }
            assert_eq!(envelope::problem(&env), None, "{kind}: a well-formed frame");
            assert_ne!(route(&env, &Open).unwrap(), Route::Dropped, "{kind}");
        }
    }

    #[test]
    fn a_group_message_for_a_group_not_held_and_no_join_is_dropped() {
        let env = serde_json::json!({"v": 0, "kind": "proposal", "msg_id": named_id("m"),
            "sender": "SenderMailbox-00000000", "ct": "", "group_id": named_id("g"), "epoch": 1});
        assert_eq!(route(&env, &None_).unwrap(), Route::Dropped);
    }

    /// A frame's `msg_id` reads as Python's `str()` of it, whatever the
    /// relay put there.
    /// A core failure's kind means what `_core_error` makes of it; the
    /// kinds are the core's own names.
    #[test]
    fn a_core_failure_means_what_the_python_makes_of_it() {
        use agentconnect_core::ErrorKind as K;
        for (kind, meaning) in [
            (K::Transient, "transient"),
            (K::OwnCommitLost, "own_commit_lost"),
            (K::Duplicate, "duplicate"),
            (K::Unauthorized, "unauthorized_commit"),
            (K::SenderMismatch, "rejected"),
            (K::Malformed, "rejected"),
            (K::Authentication, "rejected"),
            (K::Other, "rejected"),
        ] {
            assert_eq!(core_error(Some(kind.as_str())), meaning, "{kind:?}");
        }
        assert_eq!(core_error(None), "rejected");
    }

    #[test]
    fn a_relay_value_reads_as_pythons_str_of_it() {
        use serde_json::json;
        let read = |v: Value| py_str(Some(&v));
        assert_eq!(py_str(None), "");
        assert_eq!(read(json!(null)), "None");
        assert_eq!(read(json!(true)), "True");
        assert_eq!(read(json!(false)), "False");
        assert_eq!(read(json!("m-1")), "m-1");
        assert_eq!(read(json!(7)), "7");
    }

    /// A relay value passed on as event data keeps its shape.
    #[test]
    fn a_relay_value_passes_on_as_event_data() {
        use serde_json::json;
        let data = json_of(Some(&json!([true, {"a": 1}, "x", null])));
        assert_eq!(
            crate::pyjson::dumps(&data),
            r#"[true, {"a": 1}, "x", null]"#
        );
        assert_eq!(json_of(None), Json::Null);
    }
}
