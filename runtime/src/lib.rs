//! The AgentConnect runtime in Rust (ADR-011): what `agentconnect/runtime/`
//! does in Python today, written once for every host.
//!
//! The runtime owns the state machines and their order of operations. It
//! makes no OS calls of its own and listens on no socket: everything it
//! needs from its host comes through the [`platform`] traits, each with a
//! test implementation and, where it is thin, a native one.
//!
//! Ported so far (ADR-011, phase 1), each with the Python module's tests:
//!
//! - [`backoff`]: exponential backoff with jitter (`agentconnect.backoff`)
//! - [`identity`]: the identity, its instance and the database key, from
//!   the keystore (`agentconnect.identity`)
//! - [`limits`]: the SPEC §10.2 endpoint limits and the §7.2 kind, part and
//!   depth checks (`agentconnect.limits`)
//! - [`policy`]: the safety policy's settings and decisions (SPEC §10),
//!   with the store left out (`agentconnect.policy`)
//! - [`relay`]: the relay client, its WebSocket session and signed REST
//!   calls (`agentconnect.relay`), over [`platform::Transport`];
//!   [`platform::NativeTransport`] is the native one
//! - [`schemas`]: the schemas of the kinds that carry no content: controls,
//!   Agent Cards and task cancellations (`agentconnect.schemas`)
//!
//! The engine's records (phase 2): [`store`] reads and writes the Python
//! store's tables through the storage seam, typed, one table at a time as
//! each path is ported.
//!
//! Discovery (phase 2f): [`directory`], the requests to a pinned directory
//! and what its answers mean (`agentconnect.directory_client`);
//! [`ownerfile`], the checks on an answer from a host that untrusted text
//! names (`agentconnect.ownerfile`); and [`listing`], the human's listing
//! drafts and their preview (`agentconnect.runtime.listing`), with the API
//! errors they answer with ([`errors`]); and [`owner_domains`], the door
//! owner's verdicts on an owner-domain claim
//! (`agentconnect.runtime.owner_domains`).
//!
//! And the native storage (phase 1b): [`data_dir`] opens a data directory
//! the Python runtime made, both databases under the same keys, with no
//! migration; [`platform::SqlCipherStorage`] is the daemon database behind
//! the [`platform::Storage`] seam. `tests/data_dir.rs` opens
//! `testdata/data-dir/`, which `scripts/gen_data_dir_fixture.py` makes with
//! the Python runtime.
//!
//! "The same behaviour" is checked, not only asserted: the Python modules
//! write their answers for seeded random and edge inputs to
//! `testdata/runtime-leaves.json` (`scripts/gen_runtime_vectors.py`), and
//! `tests/leaf_vectors.rs` checks that this crate answers the same.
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
// The config's JSON form (config::Config::to_json) is one json! literal.
#![recursion_limit = "256"]

pub mod backoff;
pub mod config;
#[cfg(feature = "native")]
pub mod data_dir;
pub mod deliver;
pub mod delivery;
pub mod directory;
pub mod effects;
pub mod emit;
pub mod envelope;
pub mod errors;
pub mod expire;
pub mod identity;
pub mod inbound;
pub mod journal;
pub mod limits;
pub mod listing;
pub mod make;
pub mod notify;
pub mod owner_domains;
pub mod ownerfile;
pub mod platform;
pub mod policy;
pub mod pyjson;
pub mod receive;
pub mod relay;
pub mod retention;
pub mod runner;
pub mod schemas;
pub mod settle;
pub mod store;
pub mod violations;
