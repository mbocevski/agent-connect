//! The AgentConnect runtime in Rust (ADR-011): what `agentconnect/runtime/`
//! does in Python today, written once for every host.
//!
//! The runtime owns the state machines and their order of operations. It
//! makes no OS calls of its own and listens on no socket: everything it
//! needs from its host comes through the [`platform`] traits, each with a
//! test implementation and, where it is thin, a native one.
//!
//! It is ported path by path (ADR-011). Each module's own documentation says
//! what of the Python runtime it ports; the module list below is the index.
//!
//! "The same behaviour" is checked, not only asserted: the Python modules
//! write their answers for seeded random and edge inputs to
//! `testdata/runtime-leaves.json`, and `tests/leaf_vectors.rs` checks that
//! this crate answers the same.
//!
//! # Design rules from spike A
//!
//! Spike A (`docs/spikes/rust-python-boundary.md`) found that a Rust runtime
//! driving Python adapters keeps every guarantee the Python runtime gives
//! only under three rules, which the single-threaded Python runtime never
//! needed. They are rules on this crate's types, not on review:
//!
//! 1. **One batching dispatcher crosses into Python.** Every call from the
//!    runtime into Python, and every result a Python handler hands back,
//!    goes through one dispatcher thread that takes the GIL once per batch.
//!    No `tokio` worker takes the GIL per hand-over or per completion.
//! 2. **No call into Python while the store lock is held.** The lock order
//!    is the GIL before the store lock, everywhere. [`platform::Storage`]
//!    makes this a type: a transaction is a synchronous closure, so it
//!    can't await, and so can't wait on the dispatcher, while it holds the
//!    store.
//! 3. **Steps atomic with adapter code run on the Python loop thread.** The
//!    end of a connection (dropping pending rows, `withdraw` from every
//!    adapter) is one loop callback, and each hand-over starts with a check
//!    on the loop thread, then starts the handler eagerly.
//!
//! And `aclose()` waits for the handlers it cancelled to stop, not only
//! for its own workers. The harness's `rust` host runs the #212 scenarios
//! and pi-connect's unchanged, with `faulthandler` on (harness/CONTRACT.md).
//!
//! # Shutting down
//!
//! A host closes the runtime's storage (the [`platform::Storage`] seam and
//! the MLS store) and stops the runtime's blocking threads before it
//! returns from `main`. SQLCipher frees its crypto provider and private
//! heap at exit, in an `atexit` handler and a `.fini_array` destructor that
//! no build option turns off, so a thread still inside SQLCipher when the
//! process exits crashes it. OpenSSL's own exit-time cleanup is off
//! (`agentconnect_core::db::init_sqlite`).

#![warn(clippy::pedantic, missing_docs)]
// No read of the process's environment outside the tests (clippy.toml).
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]
// The config's JSON form (config::Config::to_json) is one json! literal.
#![recursion_limit = "256"]

pub mod admissions;
pub mod after_commit;
pub mod agent_card;
#[cfg(feature = "sqlite")]
pub mod api_server;
pub mod approvals;
pub mod backoff;
pub mod budget;
pub mod capabilities;
#[cfg(feature = "native")]
pub mod card_keys;
pub mod commit;
pub mod config;
#[cfg(feature = "native")]
pub mod data_dir;
pub mod deliver;
pub mod delivery;
#[cfg(feature = "sqlite")]
pub mod delivery_queue;
pub mod device_key;
pub mod directory;
pub mod effects;
pub mod emit;
pub mod envelope;
pub mod errors;
pub mod evaluation;
pub mod expire;
pub mod failed;
pub mod floor;
pub mod forkwatch;
pub mod frame;
pub mod freshness;
pub mod gated;
pub mod group_routes;
pub mod groups;
pub mod held;
pub mod identity;
pub mod inbound;
pub mod introductions;
pub mod invites;
#[cfg(feature = "native")]
pub mod isolation;
pub mod joins;
pub mod journal;
pub mod knocks;
pub mod last_heard;
pub mod ledger;
#[cfg(feature = "native")]
pub(crate) mod leftovers;
pub mod limits;
pub mod listing;
pub mod log;
pub mod make;
pub mod names;
#[cfg(feature = "sqlite")]
pub mod node;
pub mod notify;
pub mod outbox;
pub mod owner_domains;
pub mod ownerfile;
pub mod payloads;
pub mod platform;
pub mod policy;
pub mod pyjson;
pub mod receive;
pub mod recipients;
pub(crate) mod redact;
pub mod relay;
pub mod resync;
pub mod retention;
pub mod rules;
pub mod runner;
pub mod safety;
pub mod sas;
pub mod schemas;
pub mod send;
pub mod settle;
pub mod silent;
#[cfg(feature = "sqlite")]
pub mod sse;
pub mod store;
pub mod succession;
pub mod targets;
pub mod tier;
pub mod tokens;
pub mod triggered;
pub mod trust;
#[cfg(feature = "sqlite")]
pub mod vfs_data_dir;
pub mod violations;
pub mod welcome;
pub mod worker;
