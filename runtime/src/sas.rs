//! SAS runs (SPEC §11): the commit-then-reveal exchange behind the short
//! code, as `agentconnect.runtime.sas` runs it.
//!
//! A run is between this instance and one instance of another member. Its
//! human starts it; the daemon sends its commitment, pairs the run with the
//! first commitment addressed to it from an instance of the peer, reveals
//! its nonce once the run is paired, the relay accepted its own commitment and
//! the peer named that commitment, checks the peer's reveal and derives the code with the core
//! (`agentconnect_core::sas`). Every ceremony message stays in the runtime:
//! none reaches an adapter.
//!
//! **Comparing the code is a human action** (AGENTS.md, SPEC §11.5). The
//! events of a run are human-only by type ([`SAS_EVENTS`]): no agent token,
//! adapter or SDK agent sees a code, a run or a prompt.
//!
//! This module holds the run's limits and texts and its checks on what a peer
//! sends; [`crate::store::sas`] keeps what a run writes to the store.
//! `testdata/runtime-sas-leaves.json` holds the Python's answers;
//! `tests/sas_leaves_vectors.rs` checks this module against them.

use agentconnect_core::encoding::b64_decode;
use serde_json::Value;

pub mod run;

pub use crate::tokens::Human;

/// A run's commitment (SPEC §11.3 step 1).
pub const SAS_COMMIT: &str = "control.sas_commit";
/// A run's reveal of its nonce (step 3).
pub const SAS_REVEAL: &str = "control.sas_reveal";
/// Names the peer's commitment that a run paired with after its own went out
/// (step 2).
pub const SAS_PAIR: &str = "control.sas_pair";
/// A commitment given up before its reveal.
pub const SAS_CANCEL: &str = "control.sas_cancel";
/// The ceremony's kinds: taken by the runtime, never delivered.
pub const SAS_KINDS: [&str; 4] = [SAS_COMMIT, SAS_REVEAL, SAS_CANCEL, SAS_PAIR];

/// How long a run waits for its code (SPEC §11.3), in seconds.
pub const RUN_TIMEOUT_SECS: i64 = 600;
/// How long a commitment held before a run is kept, in seconds.
pub const HELD_TTL_SECS: i64 = 600;
/// When an unpaired run tells its human so, in seconds after its start.
pub const UNPAIRED_NOTICE_SECS: i64 = 60;
/// How long after its code a run's human may answer "same" (SPEC §11.5),
/// in seconds.
pub const SAME_WINDOW_SECS: i64 = 600;
/// How long another instance of this identity committing to a peer blocks
/// a run with it (step 1), in seconds.
pub const SIBLING_WINDOW_SECS: i64 = 600;
/// How many times one command's run starts again after an epoch change.
pub const MAX_RESTARTS: u32 = 3;
/// Tries of a run's step that meets a core failure that may pass (its
/// begin, or its code) before the run ends `failed`; the run's own
/// deadline ends it sooner. The SAS timer tries again on its next pass.
pub const MAX_STEP_TRIES: u32 = 8;
/// The warnings with a peer at which runs with it stop.
pub const WARNING_STOP: i64 = 2;
/// Ceremony messages a minute from one sending instance.
pub const BUDGET: usize = 12;
/// The budget's window, in seconds.
pub const BUDGET_WINDOW_SECS: i64 = 60;
/// How long, in all, a run may defer this instance's cadence Update (SPEC
/// §3.1, §11.3), in seconds.
pub const UPDATE_DEFER_SECS: i64 = 600;
/// How long a run that showed a code leaves a tombstone (its group and
/// peer) once forgotten, so a labels report for it can still be acted on
/// (SPEC §11.5; `ENDED_KEEP_SECS`).
pub const ENDED_KEEP_SECS: i64 = 7 * 24 * 3600;
/// The greatest epoch a run is carried in (a JSON-safe integer).
pub use agentconnect_core::sas::MAX_EPOCH;
/// A nonce's and a commitment's length in bytes.
pub use agentconnect_core::sas::NONCE_LEN;
/// An identity key's length in bytes (SPEC §2).
const KEY_LEN: usize = 32;

/// Events no agent sees (SPEC §11.5): a prompt, a run's progress and its
/// code.
pub const SAS_EVENTS: [&str; 7] = [
    "sas_aborted",
    "sas_code",
    "sas_paired",
    "sas_requested",
    "sas_stopped",
    "sas_unpaired",
    "verifications_reset",
];

/// The events a human's handle for comparing codes gives, and no other
/// (ADR-011 §7): [`SAS_EVENTS`], and what became of the leave after "the
/// codes differ".
pub const COMPARISON_EVENTS: [&str; 8] = [
    "mismatch_leave",
    "sas_aborted",
    "sas_code",
    "sas_paired",
    "sas_requested",
    "sas_stopped",
    "sas_unpaired",
    "verifications_reset",
];

/// Aborts that are warnings at any time (SPEC §11.3, "Warnings and the
/// abort count"); after this instance's reveal every abort but
/// [`OWN_ENDS`] is one.
pub const ALWAYS_WARNING: [&str; 2] = ["bad_reveal", "out_of_order"];
/// Ends the human asked for: never warnings.
pub const OWN_ENDS: [&str; 3] = ["cancelled", "group_gone", "mismatch"];
/// A ceremony message couldn't be sealed: a proposal waits for its commit.
pub const PROPOSAL_PENDING: &str = "proposal_pending";

/// What the human reads when runs with a peer stopped (`{name}`, the
/// peer's name; `{committers}`, who ended them, or nothing).
pub const STOP_TEXT: &str = "Comparisons with {name} ended twice without a code. This is what an \
attacker in the middle produces, but also what a relay that drops messages, or an ordinary commit \
by another member, produces.{committers} If {name}'s human says they saw a code, or you can't \
finish a comparison, treat it as different codes.";
/// What the human reads about a run that doesn't pair (`{name}`).
pub const UNPAIRED_TEXT: &str = "If {name} says they have started, your daemons don't see the \
same group. Treat this as different codes.";
/// What the human reads about a run that ended as a warning.
pub const WARNING_TEXT: &str = "The comparison ended the way an attacker in the middle ends a run \
it can't win. It can also be a relay that drops messages, or another member's commit.";
/// What the human reads when the labels show replicas paired crosswise
/// (`{name}`).
pub const REPLICAS_TEXT: &str = "The labels name other instances of you and of {name}: two \
comparisons paired crosswise. This counts as a warning. Start again, both naming the instance: \
`agentconnect verify <group> <member> --instance <id>`.";

/// The bytes of `value` if it is canonical unpadded base64url of `size`
/// bytes (SPEC §7.1), else `None`: a peer's commitment, nonce or answer.
#[must_use]
pub fn canonical_b64(value: &Value, size: usize) -> Option<Vec<u8>> {
    let text = value.as_str()?;
    b64_decode(text, "sas").ok().filter(|raw| raw.len() == size)
}

/// Whether `value` is `ac:v0:` and the canonical base64url of a 32-byte key
/// (SPEC §2, §11.2): a run's peer.
#[must_use]
pub fn canonical_identity(value: &Value) -> bool {
    value
        .as_str()
        .and_then(|s| s.strip_prefix("ac:v0:"))
        .is_some_and(|key| canonical_b64(&Value::from(key), KEY_LEN).is_some())
}

/// An instance's label (SPEC §11.4): the first 8 characters of its hex id.
#[must_use]
pub fn label(instance_hex: &str) -> String {
    instance_hex.chars().take(8).collect()
}
