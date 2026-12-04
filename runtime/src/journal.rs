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

/// What finishing a journal entry takes.
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    /// The context isn't one this runtime wrote: the entry is consumed.
    Drop,
    /// A knock's Welcome: the knock is finished with the joined group.
    KnockWelcome {
        /// The envelope, without its ciphertext.
        env: Map<String, Value>,
        /// The knock it answers.
        knock_id: String,
    },
    /// An invite's Welcome: the join is finished.
    Welcome {
        /// The envelope, without its ciphertext.
        env: Map<String, Value>,
        /// The invite, as Python's `str()` spells what the context holds
        /// (`"None"` when it holds none).
        invite_id: String,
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

/// What finishing an entry with this `context` takes (`_replay_entry`).
#[must_use]
pub fn step(context: &[u8], welcome: bool) -> Step {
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
        if let Some(Value::String(knock_id)) = ctx.get("knock_id") {
            return Step::KnockWelcome {
                env,
                knock_id: knock_id.clone(),
            };
        }
        return Step::Welcome {
            env,
            invite_id: py_str(ctx.get("invite_id")),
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

    /// The last resort when even that can't be recorded: the entry is
    /// settled bare ([`fail_entry_bare`]); whether it went.
    fn fail_entry_bare<'a>(&'a self, entry: &'a Self::Entry) -> BoxFuture<'a, bool>;
}

/// Finish every pending entry (`_replay_journal`). An error stops the
/// replay at the entry it returns, for the inbound worker to retry and to
/// count against that entry.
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
        let step = step(journal.context(&entry), welcome);
        match journal.finish(&entry, step).await {
            Ok(()) => counter.uncount(Some(&key)),
            Err(failure)
                if matches!(failure.kind, Kind::Transient | Kind::WaitsUnbounded) || welcome =>
            {
                // Retried by the inbound worker, which counts its give-ups
                // against this entry. A Welcome's entry stays whatever
                // failed: the core has joined.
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
    /// The message is marked failed in the inbox, unless it is recorded
    /// already (`_record_failed`).
    RecordFailed {
        /// Its sender.
        sender: String,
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
/// consume the entry with no group). Whether it went; if not, nothing
/// after the failed write is done and the entry stays.
pub async fn fail_entry_bare<B: Bare>(host: &B, entry: &B::Entry) -> bool {
    let env = match limits::loads(host.context(entry), MAX_PAYLOAD_DEPTH) {
        Ok(Value::Object(mut ctx)) => ctx.remove("env"),
        _ => None,
    };
    let named = match &env {
        Some(Value::Object(env)) => match (env.get("sender"), env.get("msg_id")) {
            (Some(Value::String(sender)), Some(Value::String(msg_id))) => {
                Some(Write::RecordFailed {
                    sender: sender.clone(),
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
    let writes = match joined(welcome, host.group_id(entry), host.context(entry)) {
        Some((group_id, invite_id)) => named
            .into_iter()
            .chain([Write::JoinedOutOfSync {
                group_id,
                invite_id,
            }])
            .collect(),
        None => named.into_iter().collect::<Vec<_>>(),
    };
    if !writes.is_empty() && host.atomically(writes).await.is_err() {
        return false;
    }
    let group_id = (!welcome).then(|| host.group_id(entry));
    if host.consume(&host.key(entry), group_id).is_err() {
        return false;
    }
    !welcome || host.forget_join_secrets().is_ok()
}

#[cfg(test)]
mod tests;
