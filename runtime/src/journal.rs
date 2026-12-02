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
            // Its handlings never finished: it fails alone, unreplayed.
            if journal.fail_entry(&entry, Cause::Exhausted).await {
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

#[cfg(test)]
mod tests;
