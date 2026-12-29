//! Replaying the processing journal (ADR-004; `Engine._replay_journal`,
//! `_replay_entry`, `_fail_entry`): the entries the core holds but the
//! runtime didn't consume, because a crash or a failure came after the core
//! committed and before the runtime recorded the result.
//!
//! An entry's context is what the runtime wrote when it handed the message
//! to the core (`journal_context`): the envelope without its ciphertext,
//! where it came from, and a join's invite or knock. [`step`] reads it into
//! what finishing the entry takes, exactly as the Python runtime reads it;
//! a context it didn't write is dropped. [`replay`] goes through every
//! pending entry with the inbound worker's counting: an entry whose
//! handlings never finished fails alone, a transient failure (or any
//! failure of a Welcome's entry, whose group the core has joined) stops the
//! replay for the worker to retry it, and any other fails the entry alone
//! so the others go on.
//!
//! An entry whose failure can't even be recorded is settled bare
//! ([`fail_entry_bare`], `_fail_entry_bare`): its message is marked failed
//! and the entry consumed, with no report. A Welcome the core joined keeps
//! its group visible, recorded out of sync in the same transaction as the
//! message's inbox row, so neither is written without the other.

use serde_json::{Map, Value};

use crate::envelope;
use agentconnect_core::clock::Clock;

use crate::inbound::{Attempts, BoxFuture, Cause, Counter, Failure, Kind, MAX_ENTRY_ATTEMPTS};
use crate::limits::{self, MAX_PAYLOAD_DEPTH};
use crate::pyjson::Json;

/// What finishing a journal entry takes.
#[derive(Clone, PartialEq)]
pub enum Step {
    /// The context isn't one this runtime wrote: the entry is consumed.
    Drop,
    /// A knock's Welcome: the knock is finished with the joined group.
    KnockWelcome {
        /// The envelope, without its ciphertext.
        env: Map<String, Value>,
        /// The knock it answers.
        knock_id: String,
        /// The sender its row and entry are keyed by ([`entry_sender`]).
        sender: String,
    },
    /// An invite's Welcome: the join is finished.
    Welcome {
        /// The envelope, without its ciphertext.
        env: Map<String, Value>,
        /// The invite, as Python's `str()` spells what the context holds
        /// (`"None"` when it holds none).
        invite_id: String,
        /// The sender its row and entry are keyed by ([`entry_sender`]).
        sender: String,
    },
    /// The Welcome that answered a re-sync request: the return is finished.
    Return {
        /// The envelope, without its ciphertext.
        env: Map<String, Value>,
        /// The sender its row and entry are keyed by ([`entry_sender`]).
        sender: String,
    },
    /// A group message: its result is recorded, marked replayed.
    Message {
        /// The envelope, without its ciphertext.
        env: Map<String, Value>,
        /// Whether it came from the relay (`False` when the context
        /// doesn't say).
        from_relay: bool,
        /// `receive`, or `confirm` for an own commit confirmed at its ack.
        path: &'static str,
    },
}

/// A step prints without the envelope it carries: the decrypted message.
impl std::fmt::Debug for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::redact::Hidden;
        match self {
            Self::Drop => f.write_str("Drop"),
            Self::KnockWelcome {
                env: _,
                knock_id,
                sender,
            } => f
                .debug_struct("KnockWelcome")
                .field("env", &Hidden)
                .field("knock_id", knock_id)
                .field("sender", sender)
                .finish(),
            Self::Welcome {
                env: _,
                invite_id,
                sender,
            } => f
                .debug_struct("Welcome")
                .field("env", &Hidden)
                .field("invite_id", invite_id)
                .field("sender", sender)
                .finish(),
            Self::Return { env: _, sender } => f
                .debug_struct("Return")
                .field("env", &Hidden)
                .field("sender", sender)
                .finish(),
            Self::Message {
                env: _,
                from_relay,
                path,
            } => f
                .debug_struct("Message")
                .field("env", &Hidden)
                .field("from_relay", from_relay)
                .field("path", path)
                .finish(),
        }
    }
}

/// Python's truthiness of a JSON value.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// Python's `str()` of a JSON value, for an id the context names.
fn py_str(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".into(),
        Some(Value::Bool(true)) => "True".into(),
        Some(Value::Bool(false)) => "False".into(),
        Some(Value::String(s)) => s.clone(),
        // A number reads as JSON spells it; Python's repr of a list or an
        // object differs, and no runtime writes one there.
        Some(other) => crate::pyjson::loads(other.to_string().as_bytes(), MAX_PAYLOAD_DEPTH)
            .map_or_else(|_| other.to_string(), |j| crate::pyjson::dumps(&j)),
    }
}

/// The sender a Welcome's journal entry `key` for `env` is keyed by
/// (`entry_sender`): an older runtime journalled it, and recorded its row,
/// under the envelope's sender alone. Every other entry is keyed by
/// [`envelope::inbox_sender`].
#[must_use]
pub fn entry_sender(key: &str, env: &Value) -> String {
    let sender = envelope::inbox_sender(env);
    let msg_id = envelope::msg_id(env);
    let legacy = env
        .get("sender")
        .and_then(Value::as_str)
        .unwrap_or("None")
        .to_owned();
    if key != envelope::journal_key(&sender, &msg_id)
        && key == envelope::journal_key(&legacy, &msg_id)
    {
        return legacy;
    }
    sender
}

/// In the context of a Welcome that answered a re-sync request.
const RETURN: &str = "resync";

/// [`context`] of a Welcome that answered a re-sync request.
#[must_use]
pub fn return_context(env: &Value) -> Vec<u8> {
    let mut fields = context_fields(env, true);
    fields.push((RETURN.to_owned(), Json::Bool(true)));
    crate::send::canonical(&Json::Object(fields))
}

/// What finishing the entry `key` with this `context` takes
/// (`_replay_entry`).
#[must_use]
pub fn step(key: &str, context: &[u8], welcome: bool) -> Step {
    let Ok(Value::Object(ctx)) = limits::loads(context, MAX_PAYLOAD_DEPTH) else {
        return Step::Drop;
    };
    let Some(Value::Object(env)) = ctx.get("env") else {
        return Step::Drop;
    };
    let mut checked = env.clone();
    checked.insert("ct".into(), Value::String(String::new()));
    if envelope::problem(&Value::Object(checked)).is_some() {
        return Step::Drop;
    }
    let env = env.clone();
    if welcome {
        let sender = entry_sender(key, &Value::Object(env.clone()));
        if ctx.get(RETURN).is_some_and(truthy) {
            return Step::Return { env, sender };
        }
        if let Some(Value::String(knock_id)) = ctx.get("knock_id") {
            return Step::KnockWelcome {
                env,
                knock_id: knock_id.clone(),
                sender,
            };
        }
        return Step::Welcome {
            env,
            invite_id: py_str(ctx.get("invite_id")),
            sender,
        };
    }
    let from = ctx.get("from_relay");
    Step::Message {
        env,
        from_relay: from.is_some_and(truthy),
        path: if from.is_none_or(truthy) {
            "receive"
        } else {
            "confirm"
        },
    }
}

/// The runtime's side of a replay.
pub trait Journal {
    /// A pending entry.
    type Entry;

    /// The entries the core holds and the runtime hasn't consumed.
    ///
    /// # Errors
    ///
    /// The core's failure, as the inbound worker classes it.
    fn pending(&self) -> Result<Vec<Self::Entry>, Failure>;

    /// The entry's key.
    fn key(&self, entry: &Self::Entry) -> String;

    /// Whether it is a Welcome's entry.
    fn welcome(&self, entry: &Self::Entry) -> bool;

    /// Its context.
    fn context<'e>(&self, entry: &'e Self::Entry) -> &'e [u8];

    /// Finish the entry by `step` (for [`Step::Drop`], consume it).
    fn finish<'a>(
        &'a self,
        entry: &'a Self::Entry,
        step: Step,
    ) -> BoxFuture<'a, Result<(), Failure>>;

    /// The entry's message fails alone and the entry is consumed; whether
    /// it went (`_fail_entry`).
    fn fail_entry<'a>(&'a self, entry: &'a Self::Entry, cause: Cause) -> BoxFuture<'a, bool>;

    /// `entry` failed with `failure` and stays. Whether the replay goes on
    /// without it, instead of stopping there.
    fn set_aside(&self, entry: &Self::Entry, failure: &Failure) -> bool;

    /// Whether `entry` is passed over, for one before it that was set aside.
    fn passes_over(&self, entry: &Self::Entry) -> bool;

    /// The last resort when even that can't be recorded: the entry is
    /// settled bare ([`fail_entry_bare`]); whether it went.
    fn fail_entry_bare<'a>(&'a self, entry: &'a Self::Entry) -> BoxFuture<'a, bool>;
}

/// Finish every pending entry (`_replay_journal`). An error stops the
/// replay at the entry it returns, for the inbound worker to retry and to
/// count against that entry. A stop that says nothing about the entry
/// (nothing on the node serves it yet, or the secret store is locked)
/// gives back the handling it counted, as the worker does for a live
/// frame: such an entry, a Welcome waiting for its port, never runs out of
/// handlings however many times it is replayed, whoever calls the replay.
/// The runtime may set such an entry aside instead ([`Journal::set_aside`]),
/// and the replay goes on with the others.
///
/// # Errors
///
/// The failure that stopped it, with the entry it stopped at.
pub async fn replay<J: Journal, A: Attempts, C: Clock>(
    journal: &J,
    counter: &Counter<'_, A, C>,
) -> Result<(), (Failure, Option<J::Entry>)> {
    let entries = journal.pending().map_err(|f| (f, None))?;
    for entry in entries {
        if journal.passes_over(&entry) {
            continue;
        }
        let key = journal.key(&entry);
        if counter.count(Some(&key)) > MAX_ENTRY_ATTEMPTS {
            // Its handlings never finished: it fails alone, unreplayed;
            // if even that can't be recorded, it is settled bare.
            if journal.fail_entry(&entry, Cause::Exhausted).await
                || journal.fail_entry_bare(&entry).await
            {
                counter.uncount(Some(&key));
            }
            continue;
        }
        let welcome = journal.welcome(&entry);
        let step = step(&key, journal.context(&entry), welcome);
        match journal.finish(&entry, step).await {
            Ok(()) => counter.uncount(Some(&key)),
            Err(failure)
                if matches!(
                    failure.kind,
                    Kind::Transient | Kind::WaitsUnbounded | Kind::NotServed
                ) || welcome =>
            {
                // Retried by the inbound worker, which counts its give-ups
                // against this entry. A Welcome's entry stays whatever
                // failed: the core has joined. What says nothing about the
                // entry is never counted.
                if matches!(failure.kind, Kind::WaitsUnbounded | Kind::NotServed) {
                    counter.uncount(Some(&key));
                }
                if journal.set_aside(&entry, &failure) {
                    continue;
                }
                let failure = if welcome && failure.kind == Kind::Fails {
                    Failure {
                        kind: Kind::Kept,
                        ..failure
                    }
                } else {
                    failure
                };
                return Err((failure, Some(entry)));
            }
            Err(failure) => {
                // It fails alone: it must not stop the others.
                if journal.fail_entry(&entry, Cause::Failed(failure)).await {
                    counter.uncount(Some(&key));
                }
            }
        }
    }
    Ok(())
}

/// The context key that marks an entry written by a core whose commit
/// summaries report leaves (`SUMMARY_REPORTS_LEAVES`).
pub const SUMMARY_REPORTS_LEAVES: &str = "left_reported";

/// Whether the pending journal entry under `key` was written by a daemon
/// from before [`SUMMARY_REPORTS_LEAVES`] (`_journalled_by_an_older_daemon`):
/// its summary may predate the core's `left`, which then reads back empty.
/// `pending` is the core's pending entries, each its key and context bytes;
/// the first under `key` answers. A context that isn't JSON, or not an
/// object, is not an older daemon's.
#[must_use]
pub fn older_daemon<'e>(pending: impl IntoIterator<Item = (&'e str, &'e [u8])>, key: &str) -> bool {
    let Some((_, context)) = pending.into_iter().find(|(k, _)| *k == key) else {
        return false;
    };
    match crate::pyjson::loads(context, crate::limits::MAX_PAYLOAD_DEPTH) {
        Ok(ctx @ Json::Object(_)) => !ctx
            .get(SUMMARY_REPORTS_LEAVES)
            .is_some_and(crate::pyjson::truthy),
        _ => false,
    }
}

/// What finishing a journal entry after a restart needs
/// (`engine.journal_context`): the envelope without its ciphertext, whether
/// it came from the relay, the join's invite or knock if any, and the
/// leaves mark; canonical JSON (`engine.canonical`).
#[must_use]
pub fn context(
    env: &Value,
    from_relay: bool,
    invite_id: Option<&str>,
    knock_id: Option<&str>,
) -> Vec<u8> {
    let mut ctx = context_fields(env, from_relay);
    if let Some(invite_id) = invite_id {
        ctx.push(("invite_id".to_owned(), Json::String(invite_id.to_owned())));
    }
    if let Some(knock_id) = knock_id {
        ctx.push(("knock_id".to_owned(), Json::String(knock_id.to_owned())));
    }
    crate::send::canonical(&Json::Object(ctx))
}

/// What every context has.
fn context_fields(env: &Value, from_relay: bool) -> Vec<(String, Json)> {
    let envelope = match env {
        Value::Object(map) => Json::Object(
            map.iter()
                .filter(|(k, _)| k.as_str() != "ct")
                .map(|(k, v)| (k.clone(), json_of(v)))
                .collect(),
        ),
        other => json_of(other),
    };
    vec![
        ("env".to_owned(), envelope),
        ("from_relay".to_owned(), Json::Bool(from_relay)),
        (SUMMARY_REPORTS_LEAVES.to_owned(), Json::Bool(true)),
    ]
}

fn json_of(value: &Value) -> Json {
    match value {
        Value::Null => Json::Null,
        Value::Bool(b) => Json::Bool(*b),
        Value::Number(n) => Json::Number(n.clone()),
        Value::String(s) => Json::String(s.clone()),
        Value::Array(items) => Json::Array(items.iter().map(json_of).collect()),
        Value::Object(map) => {
            Json::Object(map.iter().map(|(k, v)| (k.clone(), json_of(v))).collect())
        }
    }
}

/// For a Welcome's entry (the core joined the group): the group, as its
/// base64url id, and the invite it was joined through (`None` for a
/// knock's, or a context that names none) (`Engine._joined`).
#[must_use]
pub fn joined(welcome: bool, group_id: &[u8], context: &[u8]) -> Option<(String, Option<String>)> {
    if !welcome {
        return None;
    }
    let invite_id = match limits::loads(context, MAX_PAYLOAD_DEPTH) {
        Ok(Value::Object(ctx)) => match ctx.get("invite_id") {
            Some(Value::String(id)) => Some(id.clone()),
            _ => None,
        },
        _ => None,
    };
    Some((agentconnect_core::encoding::b64(group_id), invite_id))
}

/// A write that settling an entry bare makes. The writes of one
/// [`Bare::atomically`] call are made in one transaction, or none is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Write {
    /// The message is marked failed in the inbox under `row`, unless it
    /// is recorded already under `sender` or `row` (`_record_failed`).
    RecordFailed {
        /// The sender its key is made of ([`envelope::inbox_sender`]).
        sender: String,
        /// The sender its row is recorded under: `sender` once the core
        /// checked it, else [`envelope::unchecked_sender`].
        row: String,
        /// Its id.
        msg_id: String,
        /// The group it names, if it names one as a string.
        group_id: Option<String>,
    },
    /// The core joined this group through a Welcome whose bookkeeping
    /// never succeeded: the group is recorded out of sync
    /// (`welcome_failed`) so the human sees it and can leave it, and its
    /// join, if it had an invite, is over (`_joined_out_of_sync`).
    JoinedOutOfSync {
        /// The group, base64url.
        group_id: String,
        /// The invite it was joined through, if any.
        invite_id: Option<String>,
    },
    /// The message before it is a commit of this group: if this records it as
    /// failed, the group is out of sync (`commit_unapplied`).
    CommitUnapplied {
        /// The group, base64url.
        group_id: String,
        /// For one that the core didn't merge, the epoch it is sealed in: one
        /// of an earlier epoch than the group's changes nothing.
        unmerged: Option<u64>,
    },
}

/// What settling an entry bare needs from the runtime.
pub trait Bare {
    /// A pending entry.
    type Entry;

    /// The entry's key.
    fn key(&self, entry: &Self::Entry) -> String;

    /// Whether it is a Welcome's entry.
    fn welcome(&self, entry: &Self::Entry) -> bool;

    /// The group the core recorded it under.
    fn group_id<'e>(&self, entry: &'e Self::Entry) -> &'e [u8];

    /// Its context.
    fn context<'e>(&self, entry: &'e Self::Entry) -> &'e [u8];

    /// Make `writes` in one transaction: all of them, or none.
    ///
    /// # Errors
    ///
    /// Any: none of them is made.
    fn atomically(&self, writes: Vec<Write>) -> BoxFuture<'_, Result<(), String>>;

    /// Consume the entry `key` in the core's journal, under `group_id` for
    /// a group message's (`journal_consume`).
    ///
    /// # Errors
    ///
    /// The core's failure: the entry stays.
    fn consume(&self, key: &str, group_id: Option<&[u8]>) -> Result<(), String>;

    /// Delete the secrets of joins that ended (`_forget_join_secrets`).
    ///
    /// # Errors
    ///
    /// Any.
    fn forget_join_secrets(&self) -> Result<(), String>;
}

/// The last resort for an entry whose failure couldn't be recorded
/// (`Engine._fail_entry_bare`): its message, if the context names one, is
/// marked failed in the inbox, and the entry is consumed, with no audit
/// row or `message_failed`. A Welcome the core joined keeps its membership
/// visible: the group is recorded out of sync, in the same transaction as
/// the message's inbox row, so if the group can't be recorded neither is
/// the row (a later sight of the message would take it as recorded and
/// consume the entry with no group). So is the group of a commit. Whether it
/// went; if not, nothing after the failed write is done and the entry stays.
pub async fn fail_entry_bare<B: Bare>(host: &B, entry: &B::Entry) -> bool {
    let env = match limits::loads(host.context(entry), MAX_PAYLOAD_DEPTH) {
        Ok(Value::Object(mut ctx)) => ctx.remove("env"),
        _ => None,
    };
    let named = match &env {
        Some(Value::Object(env)) => match (env.get("sender"), env.get("msg_id")) {
            (Some(Value::String(_)), Some(Value::String(msg_id))) => {
                // Journalled, so the core checked its sender: its own key.
                // A sender no record keeps as it came is keyed by its digest.
                let env = Value::Object(env.clone());
                let sender = envelope::inbox_sender(&crate::failed::sanitized(&env));
                Some(Write::RecordFailed {
                    row: sender.clone(),
                    sender,
                    msg_id: msg_id.clone(),
                    group_id: env
                        .get("group_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                })
            }
            _ => None,
        },
        _ => None,
    };
    let welcome = host.welcome(entry);
    let joined = joined(welcome, host.group_id(entry), host.context(entry));
    // The group the log names: the joined one, else the message's.
    let logged = match (&joined, &named) {
        (Some((group_id, _)), _) => Some(group_id.clone()),
        (None, Some(Write::RecordFailed { group_id, .. })) => group_id.clone(),
        _ => None,
    };
    let commit = !welcome && env.as_ref().and_then(|e| e.get("kind")) == Some(&"commit".into());
    let follows = match joined {
        Some((group_id, invite_id)) => Some(Write::JoinedOutOfSync {
            group_id,
            invite_id,
        }),
        None if commit && named.is_some() => Some(Write::CommitUnapplied {
            group_id: agentconnect_core::encoding::b64(host.group_id(entry)),
            unmerged: None,
        }),
        None => None,
    };
    let writes: Vec<Write> = named.into_iter().chain(follows).collect();
    let unsettled = |error: &str| {
        let tag = crate::log::hid_str(Some(&host.key(entry)));
        tracing::error!(error, entry = %tag, "journal_entry_unsettled");
        false
    };
    if !writes.is_empty() && host.atomically(writes).await.is_err() {
        return unsettled("StorageError");
    }
    let group_id = (!welcome).then(|| host.group_id(entry));
    if host.consume(&host.key(entry), group_id).is_err() {
        return unsettled("CoreError");
    }
    if welcome && host.forget_join_secrets().is_err() {
        return unsettled("KeystoreError");
    }
    tracing::error!(group = %crate::log::hid_str(logged.as_deref()), "message_failed_unreported");
    true
}

#[cfg(test)]
mod tests;
