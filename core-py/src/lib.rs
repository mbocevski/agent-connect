//! Python bindings for `agentconnect-core`, exposed as `agentconnect_core._native`.
//!
//! Synchronous, bytes in and bytes out. MLS work runs with the GIL
//! released. Errors from the core are raised as `AgentConnectError`.
//!
//! No panic crosses into Python: every binding runs under `catch_unwind`
//! and a panic is raised as `CoreError` (an `Exception`, unlike PyO3's
//! `PanicException`). A `Client` whose operation panicked drops its cached
//! groups, which are reloaded from storage on next use, so the client stays
//! usable. Every operation runs in one store transaction that a panic rolls
//! back, so the stored state is what it was before the operation.
//!
//! Test-only entry points are named `_..._for_testing`: seeded randomness
//! (keys from a 64-bit seed are guessable) and a settable clock. Production
//! code never needs them.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LockResult, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agentconnect_core as core;
use agentconnect_core::clock::Clock;
use agentconnect_core::db::SqlValue;
use agentconnect_core::group::{CommitOut, CommitSummary, Event, MemberInfo};
use agentconnect_core::{DbKey, EncryptedDb, Group, MemoryStore, SqliteStore};
use pyo3::create_exception;
use pyo3::exceptions::{
    PyException, PyOSError, PyRuntimeError, PyTimeoutError, PyTypeError, PyValueError,
};
use pyo3::prelude::*;
use pyo3::sync::MutexExt as _;
use pyo3::types::{PyBytes, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};
use zeroize::Zeroizing;

mod discovery;
mod exit;
mod json;
mod keys;
mod node;
mod runtime;

create_exception!(
    _native,
    AgentConnectError,
    PyValueError,
    "An error from the AgentConnect core."
);

create_exception!(
    _native,
    DataDirLockedError,
    PyRuntimeError,
    "Another runtime holds the data directory: `holder` is its kind (daemon, \
     embedded or mcp) and `pid` its process, as the lock's note names them \
     (None without one), and `path` the directory."
);

create_exception!(
    _native,
    DataDirAccessError,
    PyOSError,
    "The data directory is another OS user's."
);

create_exception!(
    _native,
    CallInterruptedError,
    PyRuntimeError,
    "The node stopped while the call was under way: it may have taken effect."
);

create_exception!(
    _native,
    StopOverdueError,
    PyTimeoutError,
    "A node's stop takes far longer than it may: what it waits for. It goes on \
     in the background, and the data directory stays locked until it ends."
);

create_exception!(
    _native,
    KeystoreError,
    PyRuntimeError,
    "The keystore refused or failed: what is wrong and what to do, in its own \
     words, never a key."
);

create_exception!(
    _native,
    SchemaTooNewError,
    PyRuntimeError,
    "A database is at a schema version newer than this runtime's: `path` is \
     the file, `found` its version and `known` the newest this runtime knows."
);

create_exception!(
    _native,
    SchemaTooOldError,
    PyRuntimeError,
    "A database was written by AgentConnect 0.1.x, which this runtime doesn't \
     take over: `path` is the file, `found` its schema version (None if its key \
     isn't where this start looks). Nothing was written to it."
);

create_exception!(
    _native,
    AdapterSendError,
    PyException,
    "The node refused an adapter's send. Its `code` is the refusal's short \
     name, which callers branch on, and its `status` the local API's."
);

create_exception!(
    _native,
    IsolationError,
    PyValueError,
    "The separate-OS-user mode can't run safely with this setup."
);

create_exception!(
    _native,
    CoreError,
    PyException,
    "An internal failure (a panic) inside the AgentConnect core. The operation \
     did not complete. A Client drops its cached group state and reloads it \
     from storage on next use."
);

/// The core error as `AgentConnectError(message)` with a `kind` attribute:
/// the stable `ErrorKind` name, which callers branch on instead of the
/// message.
fn err(e: core::Error) -> PyErr {
    with_kind(e.to_string(), e.kind().as_str())
}

/// An `AgentConnectError` for a bad argument from Python (`kind`
/// `"malformed"`).
fn bad_arg(message: impl Into<String>) -> PyErr {
    with_kind(message.into(), core::ErrorKind::Malformed.as_str())
}

fn with_kind(message: String, kind: &'static str) -> PyErr {
    let py_err = AgentConnectError::new_err(message);
    Python::attach(|py| {
        // Setting an attribute on a fresh exception instance can't fail in
        // practice; if it did, the error is still raised, without `kind`.
        let _ = py_err.value(py).setattr("kind", kind);
    });
    py_err
}

fn panicked() -> PyErr {
    // The panic payload is not included: it could carry data we must not
    // surface (AGENTS.md: no secrets or bodies in errors).
    CoreError::new_err("the core panicked; the operation did not complete")
}

/// Runs a binding body, turning a panic into `CoreError`.
fn guarded<T>(f: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err(panicked()))
}

type CoreResult<T> = core::Result<T>;

#[cfg(feature = "test-hooks")]
fn panic_on_request() -> CoreResult<()> {
    panic!("panic requested by a test")
}

fn array<const N: usize>(b: &[u8], what: &'static str) -> PyResult<[u8; N]> {
    b.try_into()
        .map_err(|_| bad_arg(format!("{what} must be {N} bytes")))
}

/// A 32-byte secret copied straight into a zeroizing buffer.
fn secret32(b: &[u8]) -> PyResult<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    if b.len() != 32 {
        return Err(bad_arg("secret must be 32 bytes"));
    }
    out.copy_from_slice(b);
    Ok(out)
}

#[cfg(feature = "test-hooks")]
/// The latest time the test clock accepts: 9999-12-31T23:59:59Z.
const MAX_TEST_TIME: u64 = 253_402_300_799;

#[cfg(feature = "test-hooks")]
fn test_time(now: u64) -> PyResult<u64> {
    if now == 0 || now > MAX_TEST_TIME {
        return Err(bad_arg(
            "time must be between 1 and 253402300799 (Unix seconds)",
        ));
    }
    Ok(now)
}

/// System time, or a fixed time set from Python (the test build only).
#[derive(Debug, Default)]
struct SettableClock {
    fixed_secs: AtomicU64,
}

impl Clock for SettableClock {
    fn now(&self) -> SystemTime {
        match self.fixed_secs.load(Ordering::SeqCst) {
            0 => SystemTime::now(),
            s => UNIX_EPOCH
                .checked_add(Duration::from_secs(s))
                .unwrap_or_else(SystemTime::now),
        }
    }
}

/// A long-lived identity key `IK`.
#[pyclass(frozen, module = "agentconnect_core._native")]
struct Identity(core::Identity);

#[pymethods]
impl Identity {
    /// A fresh identity from OS randomness.
    #[staticmethod]
    fn generate() -> PyResult<Self> {
        guarded(|| {
            let rng = core::Rng::os().map_err(err)?;
            Ok(Self(core::Identity::generate(&rng).map_err(err)?))
        })
    }

    /// **Tests only**: an identity from a 64-bit seed (guessable keys).
    #[cfg(feature = "test-hooks")]
    #[staticmethod]
    fn _generate_for_testing(seed: u64) -> PyResult<Self> {
        guarded(|| {
            Ok(Self(
                core::Identity::generate(&core::Rng::from_u64(seed)).map_err(err)?,
            ))
        })
    }

    /// Restores an identity from its 32-byte secret.
    #[staticmethod]
    fn from_secret_bytes(secret: &[u8]) -> PyResult<Self> {
        guarded(|| Ok(Self(core::Identity::from_secret_bytes(&*secret32(secret)?))))
    }

    /// The 32-byte secret (store it encrypted).
    fn secret_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| Ok(PyBytes::new(py, self.0.secret_bytes().as_slice())))
    }

    #[getter]
    fn public_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| Ok(PyBytes::new(py, &self.0.public_key())))
    }

    #[getter]
    fn id(&self) -> PyResult<String> {
        guarded(|| Ok(self.0.id()))
    }

    #[getter]
    fn fingerprint(&self) -> PyResult<String> {
        guarded(|| Ok(self.0.fingerprint()))
    }

    /// A new instance (signing key + certificate) from OS randomness.
    fn create_instance(&self) -> PyResult<Instance> {
        guarded(|| {
            let rng = core::Rng::os().map_err(err)?;
            let inst = self
                .0
                .create_instance(&rng, &core::clock::SystemClock)
                .map_err(err)?;
            Ok(Instance(inst))
        })
    }

    /// **Tests only**: an instance from a 64-bit seed and/or created at a
    /// fixed time `now` (Unix seconds).
    #[cfg(feature = "test-hooks")]
    #[pyo3(signature = (seed=None, now=None))]
    fn _create_instance_for_testing(
        &self,
        seed: Option<u64>,
        now: Option<u64>,
    ) -> PyResult<Instance> {
        guarded(|| {
            let clock = SettableClock::default();
            if let Some(n) = now {
                clock.fixed_secs.store(test_time(n)?, Ordering::SeqCst);
            }
            let rng = match seed {
                Some(s) => core::Rng::from_u64(s),
                None => core::Rng::os().map_err(err)?,
            };
            Ok(Instance(self.0.create_instance(&rng, &clock).map_err(err)?))
        })
    }

    /// A succession vote (ADR-008) by this identity, signed with `IK`: to
    /// replace the owner of `policy` (the group's `ac_group_policy`, JCS)
    /// with `new_owner`, in the policy's round and at this identity's
    /// counter there, valid from `issued_at` for `lifetime_secs` (1 s to
    /// 7 days). Returns the vote's JCS.
    #[pyo3(signature = (policy, group_id, new_owner, *, issued_at, lifetime_secs))]
    fn sign_succession_vote<'py>(
        &self,
        py: Python<'py>,
        policy: &[u8],
        group_id: &[u8],
        new_owner: &str,
        issued_at: u64,
        lifetime_secs: u64,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let gid: [u8; 16] = array(group_id, "group_id")?;
        let vote = guarded(|| {
            let policy = core::GroupPolicy::from_json(policy).map_err(err)?;
            core::succession::SuccessionVote::sign(
                &self.0,
                &policy,
                &gid,
                new_owner,
                issued_at,
                lifetime_secs,
            )
            .map_err(err)
        })?;
        Ok(PyBytes::new(py, &vote.to_json()))
    }

    fn __repr__(&self) -> PyResult<String> {
        guarded(|| Ok(format!("Identity({})", self.0.id())))
    }
}

/// One instance of an identity: signing key `SK` and its certificate.
#[pyclass(frozen, module = "agentconnect_core._native")]
struct Instance(core::Instance);

#[pymethods]
impl Instance {
    #[staticmethod]
    fn from_secret_bytes(data: &[u8]) -> PyResult<Self> {
        guarded(|| Ok(Self(core::Instance::from_secret_bytes(data).map_err(err)?)))
    }

    /// Secret key and certificate (store it encrypted).
    fn to_secret_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| Ok(PyBytes::new(py, &self.0.to_secret_bytes().map_err(err)?)))
    }

    #[getter]
    fn identity(&self) -> PyResult<String> {
        guarded(|| Ok(self.0.identity().to_owned()))
    }

    #[getter]
    fn instance_id(&self) -> PyResult<u64> {
        guarded(|| Ok(self.0.instance_id()))
    }

    #[getter]
    fn instance_id_hex(&self) -> PyResult<String> {
        guarded(|| Ok(self.0.cert().instance_id_hex()))
    }

    #[getter]
    fn mailbox_id(&self) -> PyResult<String> {
        guarded(|| Ok(self.0.mailbox_id()))
    }

    #[getter]
    fn public_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| Ok(PyBytes::new(py, &self.0.public_key())))
    }

    /// The device key: `public_key` as the text a replica invite is pinned to.
    #[getter]
    fn device_key(&self) -> PyResult<String> {
        guarded(|| {
            Ok(agentconnect_runtime::device_key::device_key(
                &self.0.public_key(),
            ))
        })
    }

    #[getter]
    fn cert_json<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| Ok(PyBytes::new(py, &self.0.cert().to_json().map_err(err)?)))
    }

    /// Answers the relay's WebSocket challenge (SPEC §8.2). Signing happens in
    /// the core, and only domain-separated relay messages are signed. (The
    /// key itself still reaches Python through `to_secret_bytes`, which the
    /// daemon uses to persist the instance.)
    fn sign_relay_challenge<'py>(
        &self,
        py: Python<'py>,
        nonce: &[u8],
        relay_host: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let sig = guarded(|| self.0.sign_relay_challenge(nonce, relay_host).map_err(err))?;
        Ok(PyBytes::new(py, &sig))
    }

    /// Signs a relay REST request (SPEC §8.1.1). Use a fresh `ts` per request.
    fn sign_relay_request<'py>(
        &self,
        py: Python<'py>,
        method: &str,
        path: &str,
        ts: u64,
        body: &[u8],
        relay_host: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let sig = guarded(|| {
            self.0
                .sign_relay_request(method, path, ts, body, relay_host)
                .map_err(err)
        })?;
        Ok(PyBytes::new(py, &sig))
    }

    fn __repr__(&self) -> PyResult<String> {
        guarded(|| Ok(format!("{:?}", self.0)))
    }
}

/// An invite held by the instance that created it.
#[pyclass(frozen, module = "agentconnect_core._native")]
struct Invite(core::Invite);

#[pymethods]
impl Invite {
    /// Restores an invite the daemon stored.
    #[staticmethod]
    fn from_parts(
        relay_host: String,
        invite_id: &[u8],
        secret: &[u8],
        expires_at: u64,
    ) -> PyResult<Self> {
        guarded(|| {
            let s =
                core::InviteSecret::from_parts(array(invite_id, "invite_id")?, &*secret32(secret)?);
            Ok(Self(core::Invite::from_parts(relay_host, s, expires_at)))
        })
    }

    #[getter]
    fn url(&self) -> PyResult<String> {
        guarded(|| Ok(self.0.url()))
    }

    #[getter]
    fn relay_host(&self) -> PyResult<String> {
        guarded(|| Ok(self.0.relay_host().to_owned()))
    }

    #[getter]
    fn invite_id<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| Ok(PyBytes::new(py, self.0.secret().id())))
    }

    #[getter]
    fn invite_id_b64(&self) -> PyResult<String> {
        guarded(|| Ok(self.0.secret().id_b64()))
    }

    #[getter]
    fn expires_at(&self) -> PyResult<u64> {
        guarded(|| Ok(self.0.expires_at()))
    }

    /// The invite secret (store it encrypted; it belongs only in the URL fragment).
    fn secret_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| Ok(PyBytes::new(py, self.0.secret().secret())))
    }

    fn __repr__(&self) -> PyResult<String> {
        guarded(|| Ok(format!("Invite({})", self.0.secret().id_b64())))
    }
}

/// A parsed invite URL (joiner side).
#[pyclass(frozen, module = "agentconnect_core._native")]
struct InviteLink(core::InviteLink);

#[pymethods]
impl InviteLink {
    #[getter]
    fn url(&self) -> PyResult<String> {
        guarded(|| Ok(self.0.url()))
    }

    #[getter]
    fn relay_host(&self) -> PyResult<String> {
        guarded(|| Ok(self.0.relay_host().to_owned()))
    }

    /// Whether the link asks for a sealed join request (`j=1`, SPEC §6.1).
    #[getter]
    fn seals(&self) -> bool {
        self.0.seals()
    }

    #[getter]
    fn invite_id<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| Ok(PyBytes::new(py, self.0.secret().id())))
    }

    #[getter]
    fn invite_id_b64(&self) -> PyResult<String> {
        guarded(|| Ok(self.0.secret().id_b64()))
    }

    fn secret_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| Ok(PyBytes::new(py, self.0.secret().secret())))
    }

    fn __repr__(&self) -> PyResult<String> {
        guarded(|| Ok(format!("InviteLink({})", self.0.secret().id_b64())))
    }
}

/// A short authentication string.
#[pyclass(frozen, module = "agentconnect_core._native")]
struct Sas(core::Sas);

#[pymethods]
impl Sas {
    #[getter]
    fn bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| Ok(PyBytes::new(py, &self.0.bytes())))
    }

    #[getter]
    fn emoji_indices(&self) -> PyResult<Vec<u32>> {
        // Vec<u8> would become `bytes`; indices are a list of ints.
        guarded(|| {
            Ok(self
                .0
                .emoji_indices()
                .iter()
                .map(|i| u32::from(*i))
                .collect())
        })
    }

    #[getter]
    fn decimal(&self) -> PyResult<String> {
        guarded(|| Ok(self.0.decimal()))
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.0 == other.0
    }

    fn __hash__(&self) -> PyResult<u64> {
        guarded(|| {
            let mut b = [0u8; 8];
            b[..6].copy_from_slice(&self.0.bytes());
            Ok(u64::from_be_bytes(b))
        })
    }

    /// Without the code, which is for the two humans who compare it.
    fn __repr__(&self) -> &'static str {
        "Sas(..)"
    }
}

/// This instance's nonce for one SAS run (SPEC §11.2). The bytes stay in
/// Rust, are wiped when the object is dropped and never show in `repr`;
/// `reveal()` hands them out once, for the reveal message. The code is
/// derived from the bytes in Rust (`Client.sas_code`), not from `reveal()`.
#[pyclass(frozen, module = "agentconnect_core._native")]
struct SasNonce {
    nonce: core::SasNonce,
    revealed: std::sync::atomic::AtomicBool,
}

impl SasNonce {
    fn new(nonce: core::SasNonce) -> Self {
        Self {
            nonce,
            revealed: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

#[pymethods]
impl SasNonce {
    /// The nonce bytes, for the reveal (SPEC §11.3 step 3), once: a second
    /// call raises. After the reveal the nonce is spent.
    fn reveal<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        if self
            .revealed
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(bad_arg("this SAS nonce was already revealed"));
        }
        guarded(|| Ok(PyBytes::new(py, self.nonce.expose())))
    }

    fn __repr__(&self) -> &'static str {
        "SasNonce(..)"
    }
}

fn nonce32(nonce: &[u8]) -> PyResult<[u8; 32]> {
    nonce
        .try_into()
        .map_err(|_| bad_arg("a SAS nonce is 32 bytes"))
}

/// A JoinRequest that passed verification, for `Client.add_member` (which
/// may be retried with it, e.g. after an `epoch_conflict`).
#[pyclass(frozen, module = "agentconnect_core._native")]
struct VerifiedJoinRequest {
    inner: core::VerifiedJoinRequest,
    identity: String,
    instance_id: u64,
    display_name: String,
    mailbox_id: String,
    key_package_ref: Vec<u8>,
}

#[pymethods]
impl VerifiedJoinRequest {
    /// The KeyPackageRef (RFC 9420 §5.2): identical for a replayed request.
    #[getter]
    fn key_package_ref<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.key_package_ref)
    }

    #[getter]
    fn identity(&self) -> String {
        self.identity.clone()
    }

    #[getter]
    fn instance_id(&self) -> u64 {
        self.instance_id
    }

    #[getter]
    fn display_name(&self) -> String {
        self.display_name.clone()
    }

    #[getter]
    fn mailbox_id(&self) -> String {
        self.mailbox_id.clone()
    }

    /// Until when the inviter must remember this request: its invite's
    /// `expires_at` plus `LEDGER_GRACE_SECS`.
    #[getter]
    fn forget_after(&self) -> u64 {
        self.inner.forget_after()
    }

    /// SPEC §6.2 "Replays": raises `AgentConnectError` with kind `replay`
    /// if `ledger` has seen `request_id` (the approval's id) or this
    /// request's KeyPackage (`busy` if it is full), else records both.
    /// Call it for every verified request before anything else.
    fn remember_in(&self, ledger: &mut ReplayLedger, request_id: &[u8]) -> PyResult<()> {
        guarded(|| {
            ledger.check_id(request_id)?;
            self.inner
                .remember_in(&mut ledger.inner, request_id)
                .map_err(err)
        })
    }
}

/// The owner's replay ledger (SPEC §6.2, §6.6.3 step 6): ids and
/// KeyPackageRefs of the JoinRequests or knocks it has seen, each until its
/// `forget_after`. A daemon that must survive restarts stores the entries
/// itself, in its encrypted store.
#[pyclass(module = "agentconnect_core._native")]
pub(crate) struct ReplayLedger {
    pub(crate) inner: core::ledger::MemoryLedger,
    id_len: Option<usize>,
}

impl ReplayLedger {
    /// An id of the wrong length for this ledger (a knock ledger takes the
    /// 16-byte `knock_id` only) is refused (kind `malformed`).
    pub(crate) fn check_id(&self, id: &[u8]) -> PyResult<()> {
        match self.id_len {
            Some(n) if id.len() != n => Err(bad_arg(format!("ledger id must be {n} bytes"))),
            _ => Ok(()),
        }
    }
}

#[pymethods]
impl ReplayLedger {
    /// An empty ledger of at most `capacity` entries (default 65536). When
    /// full, a new request is refused with kind `busy`; nothing live is
    /// ever evicted. With `id_len`, every id must have that many bytes (16
    /// for a knock ledger).
    #[new]
    #[pyo3(signature = (capacity=None, *, id_len=None))]
    fn new(capacity: Option<usize>, id_len: Option<usize>) -> Self {
        Self {
            inner: capacity.map_or_else(
                core::ledger::MemoryLedger::default,
                core::ledger::MemoryLedger::with_capacity,
            ),
            id_len,
        }
    }

    #[getter]
    fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Whether `id` or `key_package_ref` is remembered.
    fn seen(&self, id: &[u8], key_package_ref: &[u8]) -> PyResult<bool> {
        guarded(|| core::ledger::ReplayLedger::seen(&self.inner, id, key_package_ref).map_err(err))
    }

    /// Whether `key_package_ref` is remembered, whatever id it came with.
    fn seen_ref(&self, key_package_ref: &[u8]) -> PyResult<bool> {
        guarded(|| core::ledger::ReplayLedger::seen_ref(&self.inner, key_package_ref).map_err(err))
    }

    /// `[(id, key_package_ref, forget_after)]`, for the daemon to persist
    /// in its encrypted store. It MUST persist them.
    fn entries<'py>(
        &self,
        py: Python<'py>,
    ) -> Vec<(Bound<'py, PyBytes>, Bound<'py, PyBytes>, u64)> {
        self.inner
            .entries()
            .into_iter()
            .map(|e| {
                (
                    PyBytes::new(py, &e.id),
                    PyBytes::new(py, &e.key_package_ref),
                    e.forget_after,
                )
            })
            .collect()
    }

    /// Restores one persisted entry. Raises (kind `busy`) when full, and
    /// (kind `malformed`) for an id of the wrong length.
    fn insert(&mut self, id: &[u8], key_package_ref: &[u8], forget_after: u64) -> PyResult<()> {
        guarded(|| {
            self.check_id(id)?;
            self.inner
                .insert(id.to_vec(), key_package_ref.to_vec(), forget_after)
                .map_err(err)
        })
    }

    /// Forgets entries whose `forget_after` is before `now` (the clock's
    /// current time).
    fn purge(&mut self, now: u64) {
        self.inner.purge(now);
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }
}

enum Inner {
    Memory(core::Client<MemoryStore>),
    Sqlite(core::Client<SqliteStore>),
}

struct State {
    inner: Inner,
    groups: HashMap<Vec<u8>, Group>,
}

/// One instance's MLS state over an encrypted SQLite file (or memory,
/// `path=None`).
#[pyclass(frozen, module = "agentconnect_core._native")]
struct Client {
    state: Mutex<State>,
    /// The clock the core client reads, for a test to set.
    #[cfg(feature = "test-hooks")]
    clock: Arc<SettableClock>,
}

/// Runs `$body` with the client's core client and group cache, under the
/// state lock and `catch_unwind`. A panic drops the cached groups (they are
/// reloaded from storage) and is raised as `CoreError`.
///
/// Inside `py.detach` as it is; a caller that holds the GIL passes its `py`,
/// so that it lets the GIL go while it waits for the lock. The error is made
/// once the lock is free: making one takes the GIL, which another thread may
/// hold.
macro_rules! with_client {
    ($self:ident, |$c:ident, $groups:ident| $body:expr) => {
        with_client!(@under $self.lock(), |$c, $groups| $body)
    };
    ($self:ident, $py:ident, |$c:ident, $groups:ident| $body:expr) => {
        with_client!(@under $self.lock_attached($py), |$c, $groups| $body)
    };
    (@under $guard:expr, |$c:ident, $groups:ident| $body:expr) => {{
        let mut guard = $guard;
        let result = catch_unwind(AssertUnwindSafe(|| -> CoreResult<_> {
            let State {
                inner,
                groups: $groups,
            } = &mut *guard;
            match inner {
                Inner::Memory($c) => $body,
                Inner::Sqlite($c) => $body,
            }
        }));
        if result.is_err() {
            guard.groups.clear();
        }
        drop(guard);
        match result {
            Ok(r) => r.map_err(err),
            Err(_) => Err(panicked()),
        }
    }};
}

fn group<'a, S: core::Store>(
    client: &core::Client<S>,
    groups: &'a mut HashMap<Vec<u8>, Group>,
    id: &[u8],
) -> CoreResult<&'a mut Group> {
    if !groups.contains_key(id) {
        let g = client
            .load_group(id)?
            .ok_or(core::Error::Malformed("unknown group id"))?;
        groups.insert(id.to_vec(), g);
    }
    groups
        .get_mut(id)
        .ok_or(core::Error::Internal("group cache"))
}

fn member<'py>(py: Python<'py>, m: &MemberInfo) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("leaf_index", m.leaf_index)?;
    d.set_item("identity", &m.identity)?;
    d.set_item("instance_id", m.instance_id)?;
    d.set_item("instance_id_hex", m.instance_id_hex())?;
    d.set_item("mailbox_id", &m.mailbox_id)?;
    d.set_item("signature_key", PyBytes::new(py, &m.signature_key))?;
    Ok(d)
}

fn members<'py>(py: Python<'py>, ms: &[MemberInfo]) -> PyResult<Bound<'py, PyList>> {
    PyList::new(
        py,
        ms.iter()
            .map(|m| member(py, m))
            .collect::<PyResult<Vec<_>>>()?,
    )
}

fn routing<'py>(py: Python<'py>, r: &core::Routing) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("add", r.add.clone())?;
    d.set_item("remove", r.remove.clone())?;
    Ok(d)
}

fn summary<'py>(py: Python<'py>, s: &CommitSummary) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("epoch", s.epoch)?;
    d.set_item("committer", member(py, &s.committer)?)?;
    d.set_item("added", members(py, &s.added)?)?;
    d.set_item("removed", members(py, &s.removed)?)?;
    d.set_item("left", members(py, &s.left)?)?;
    d.set_item("policy_changed", s.policy_changed)?;
    let policy_json = |p: &Option<core::GroupPolicy>| -> PyResult<Option<Bound<'py, PyBytes>>> {
        p.as_ref()
            .map(|p| p.to_json().map(|j| PyBytes::new(py, &j)).map_err(err))
            .transpose()
    };
    d.set_item("previous_policy", policy_json(&s.previous_policy)?)?;
    d.set_item("policy", policy_json(&s.policy)?)?;
    if !s.voters.is_empty() {
        d.set_item("voters", &s.voters)?;
    }
    d.set_item("discarded_own_pending", s.discarded_own_pending)?;
    d.set_item("routing", routing(py, &s.routing())?)?;
    Ok(d)
}

fn commit_out<'py>(py: Python<'py>, c: &CommitOut) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("commit", PyBytes::new(py, &c.commit))?;
    d.set_item("msg_id", &c.msg_id)?;
    d.set_item("epoch", c.epoch)?;
    d.set_item("routing", routing(py, &c.routing)?)?;
    d.set_item("welcome", c.welcome.as_ref().map(|w| PyBytes::new(py, w)))?;
    Ok(d)
}

fn application<'py>(py: Python<'py>, m: &core::ApplicationMessage) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("type", "application")?;
    d.set_item("sender", member(py, &m.sender)?)?;
    d.set_item("epoch", m.epoch)?;
    d.set_item("plaintext", PyBytes::new(py, &m.plaintext))?;
    Ok(d)
}

fn event<'py>(py: Python<'py>, e: &Event) -> PyResult<Bound<'py, PyDict>> {
    let with_summary = |kind: &str, s: &CommitSummary| -> PyResult<Bound<'py, PyDict>> {
        let d = summary(py, s)?;
        d.set_item("type", kind)?;
        Ok(d)
    };
    match e {
        Event::Application(m) => application(py, m),
        Event::Commit(s) => with_summary("commit", s),
        Event::OwnCommitConfirmed(s) => with_summary("own_commit_confirmed", s),
        Event::Removed(s) => with_summary("removed", s),
        Event::LeaveProposed(m) => {
            let d = PyDict::new(py);
            d.set_item("type", "leave_proposed")?;
            d.set_item("member", member(py, m)?)?;
            Ok(d)
        }
        _ => {
            let d = PyDict::new(py);
            d.set_item("type", "own_echo")?;
            Ok(d)
        }
    }
}

impl Client {
    /// The state lock, for a thread without the GIL. Bodies run under
    /// `catch_unwind`, so the lock is not poisoned by core panics; if it ever
    /// is, the cache is dropped and the state reused.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.unpoisoned(self.state.lock())
    }

    /// [`Client::lock`], for a thread that holds the GIL: it lets the GIL go
    /// while it waits.
    fn lock_attached(&self, py: Python<'_>) -> MutexGuard<'_, State> {
        self.unpoisoned(self.state.lock_py_attached(py))
    }

    fn unpoisoned<'a>(
        &'a self,
        locked: LockResult<MutexGuard<'a, State>>,
    ) -> MutexGuard<'a, State> {
        locked.unwrap_or_else(|poisoned| {
            let mut g = poisoned.into_inner();
            g.groups.clear();
            self.state.clear_poison();
            g
        })
    }

    fn with_rng(
        path: Option<String>,
        instance: &[u8],
        db_key: Option<&[u8]>,
        rng: core::Rng,
    ) -> PyResult<Self> {
        let clock = Arc::new(SettableClock::default());
        let c = clock.clone();
        let inner = (|| -> CoreResult<Inner> {
            let inst = core::Instance::from_secret_bytes(instance)?;
            Ok(match (path, db_key) {
                (Some(p), Some(k)) => Inner::Sqlite(core::Client::new(
                    SqliteStore::open(std::path::Path::new(&p), &DbKey::from_bytes(k)?)?,
                    rng,
                    inst,
                    c,
                )?),
                (Some(_), None) => {
                    return Err(core::Error::Malformed(
                        "database key (required for an on-disk store)",
                    ));
                }
                (None, Some(_)) => {
                    return Err(core::Error::Malformed(
                        "database key (an in-memory store takes none)",
                    ));
                }
                (None, None) => Inner::Memory(core::Client::new(MemoryStore::new(), rng, inst, c)?),
            })
        })()
        .map_err(err)?;
        Ok(Self {
            state: Mutex::new(State {
                inner,
                groups: HashMap::new(),
            }),
            #[cfg(feature = "test-hooks")]
            clock,
        })
    }
}

#[pymethods]
impl Client {
    /// State in an encrypted SQLite file at `path` under the 32-byte
    /// `db_key` (required), or in memory with `path=None` and no key (tests).
    #[new]
    #[pyo3(signature = (path, instance, db_key=None))]
    fn new(
        py: Python<'_>,
        path: Option<String>,
        instance: &[u8],
        db_key: Option<&[u8]>,
    ) -> PyResult<Self> {
        py.detach(|| {
            guarded(|| {
                let rng = core::Rng::os().map_err(err)?;
                Self::with_rng(path, instance, db_key, rng)
            })
        })
    }

    /// **Tests only**: a client whose randomness comes from a 64-bit seed.
    #[cfg(feature = "test-hooks")]
    #[staticmethod]
    #[pyo3(signature = (path, instance, seed, db_key=None))]
    fn _seeded_for_testing(
        py: Python<'_>,
        path: Option<String>,
        instance: &[u8],
        seed: u64,
        db_key: Option<&[u8]>,
    ) -> PyResult<Self> {
        py.detach(|| guarded(|| Self::with_rng(path, instance, db_key, core::Rng::from_u64(seed))))
    }

    /// **Tests only**: fix the client's clock at `now` (Unix seconds), or
    /// `None` for system time.
    #[cfg(feature = "test-hooks")]
    #[pyo3(signature = (now))]
    fn _set_time_for_testing(&self, now: Option<u64>) -> PyResult<()> {
        guarded(|| {
            let secs = now.map(test_time).transpose()?.unwrap_or(0);
            self.clock.fixed_secs.store(secs, Ordering::SeqCst);
            Ok(())
        })
    }

    /// **Tests only**: panics inside the core while holding the client's
    /// state, to exercise panic recovery.
    #[cfg(feature = "test-hooks")]
    fn _panic_for_testing(&self, py: Python<'_>) -> PyResult<()> {
        with_client!(self, py, |_c, _g| panic_on_request())
    }

    #[getter]
    fn identity(&self, py: Python<'_>) -> PyResult<String> {
        with_client!(self, py, |c, _g| Ok(c.instance().identity().to_owned()))
    }

    #[getter]
    fn mailbox_id(&self, py: Python<'_>) -> PyResult<String> {
        with_client!(self, py, |c, _g| Ok(c.instance().mailbox_id()))
    }

    #[getter]
    fn instance_id_hex(&self, py: Python<'_>) -> PyResult<String> {
        with_client!(self, py, |c, _g| Ok(c.instance().cert().instance_id_hex()))
    }

    /// Creates a group with this instance as owner; returns the group id.
    /// With `policy` (canonical JSON bytes, naming this identity as owner),
    /// the group starts with it instead of the defaults.
    #[pyo3(signature = (name, purpose, policy=None))]
    fn create_group<'py>(
        &self,
        py: Python<'py>,
        name: &str,
        purpose: &str,
        policy: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let id = py.detach(|| {
            with_client!(self, |c, groups| {
                let g = match policy {
                    Some(p) => c.create_group_with_policy(
                        name,
                        purpose,
                        &core::GroupPolicy::from_json(p)?,
                    )?,
                    None => c.create_group(name, purpose)?,
                };
                let id = g.group_id().to_vec();
                groups.insert(id.clone(), g);
                Ok(id)
            })
        })?;
        Ok(PyBytes::new(py, &id))
    }

    /// Creates an invite for `relay_host` valid for `ttl_secs`.
    #[pyo3(signature = (relay_host, ttl_secs=86_400))]
    fn create_invite(&self, py: Python<'_>, relay_host: &str, ttl_secs: u64) -> PyResult<Invite> {
        with_client!(self, py, |c, _g| core::Invite::create(
            c.rng(),
            c.clock(),
            relay_host,
            Duration::from_secs(ttl_secs)
        ))
        .map(Invite)
    }

    /// Creates a JoinRequest (JSON bytes) for a parsed invite link.
    fn create_join_request<'py>(
        &self,
        py: Python<'py>,
        link: &InviteLink,
        display_name: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let json =
            py.detach(|| with_client!(self, |c, _g| c.join_request_for(&link.0, display_name)))?;
        Ok(PyBytes::new(py, &json))
    }

    /// Verifies a JoinRequest (JSON bytes) against one of our invites;
    /// `sender` is the envelope's relay-authenticated sender, which must be
    /// the mailbox the request names (SPEC §6.2 step 3).
    fn verify_join_request(
        &self,
        py: Python<'_>,
        request: &[u8],
        invite: &Invite,
        sender: &str,
    ) -> PyResult<VerifiedJoinRequest> {
        let v = py.detach(|| {
            with_client!(self, |c, _g| {
                let request = core::join::open_request(invite.0.secret(), request)?;
                let req = core::JoinRequest::from_json(&request)?;
                c.verify_join_request(&req, &invite.0, sender)
            })
        })?;
        Ok(VerifiedJoinRequest {
            identity: v.identity().to_owned(),
            instance_id: v.instance_id(),
            display_name: v.display_name().to_owned(),
            mailbox_id: v.mailbox_id().to_owned(),
            key_package_ref: v.key_package_ref().to_vec(),
            inner: v,
        })
    }

    /// Builds a sealed, signed knock on a door (SPEC §6.6.2): returns the
    /// sealed bytes (the `knock` envelope's `ct`) and the pending knock to
    /// keep until it joins or lapses. `ts` is the caller's clock (Unix
    /// seconds); without it, the client's. `owner_domain` is the claim of
    /// SPEC §6.6.2, which only the knocker's human may set.
    #[pyo3(signature = (door_id, door_key, display_name, note=None, *, ts=None, owner_domain=None))]
    #[allow(clippy::too_many_arguments)]
    fn create_knock<'py>(
        &self,
        py: Python<'py>,
        door_id: &[u8],
        door_key: &[u8],
        display_name: &str,
        note: Option<&str>,
        ts: Option<u64>,
        owner_domain: Option<&str>,
    ) -> PyResult<(Bound<'py, PyBytes>, discovery::PendingKnock)> {
        let id: [u8; 16] = array(door_id, "door id")?;
        let (sealed, knock) = py.detach(|| {
            with_client!(self, |c, _g| match ts {
                Some(ts) => {
                    c.create_knock_claiming_at(&id, door_key, display_name, note, owner_domain, ts)
                }
                None => c.create_knock_claiming(&id, door_key, display_name, note, owner_domain),
            })
        })?;
        Ok((PyBytes::new(py, &sealed), discovery::PendingKnock(knock)))
    }

    /// An introduction of `introduced` to `recipient` in the group of two
    /// `group_id` (ADR-007 Decision 5), signed by this instance, valid from
    /// `issued_at` for `lifetime_secs` (1 to 3600). `origin` is `"human"`
    /// or `"agent"`. Returns the canonical JCS object.
    #[pyo3(signature = (group_id, recipient, introduced, *, issued_at, lifetime_secs, origin))]
    #[allow(clippy::too_many_arguments)]
    fn create_introduction<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        recipient: &str,
        introduced: &str,
        issued_at: u64,
        lifetime_secs: u64,
        origin: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let gid: [u8; 16] = array(group_id, "group id")?;
        let origin = core::introduction::Origin::parse(origin).map_err(err)?;
        let intro = py.detach(|| {
            with_client!(self, |c, _g| c.create_introduction(
                &gid,
                recipient,
                introduced,
                issued_at,
                lifetime_secs,
                origin
            ))
        })?;
        Ok(PyBytes::new(py, &intro.to_json()))
    }

    /// Rebuilds a knock this owner verified earlier from
    /// `VerifiedKnock.to_secret_bytes()`: the KeyPackage (still unused) and
    /// signature checks run again, the door and time checks don't.
    fn restore_knock(&self, py: Python<'_>, data: &[u8]) -> PyResult<discovery::VerifiedKnock> {
        py.detach(|| with_client!(self, |c, _g| c.restore_knock(data)))
            .map(discovery::VerifiedKnock)
    }

    /// The approved knock's Add (SPEC §6.6.4), committed in the fresh group
    /// `group_id` (pending until confirmed); `welcome` is wrapped under the
    /// knock key. Refused, on the client's clock, after the knock's
    /// `lapses_at` (kind `expired`).
    fn add_knock<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        knock: &discovery::VerifiedKnock,
    ) -> PyResult<Bound<'py, PyDict>> {
        let out = py.detach(|| {
            with_client!(self, |c, groups| group(c, groups, group_id)?
                .add_knocker(c, &knock.0))
        })?;
        commit_out(py, &out)
    }

    /// Joins from the Welcome of a knock on the listing of `identity` named
    /// `name` (SPEC §6.6.5). Returns the group id. Kind `expired`: past the
    /// knock's `gives_up_at` on the client's clock. Kind `welcome_mismatch`:
    /// the Welcome opened but is not that group; the KeyPackage is spent.
    /// With `key`, journalled with `context` as `join` is. `known` (required)
    /// lists the group ids the caller has a record of; a Welcome for one of
    /// them is refused, since a knock makes a new group.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (pending, identity, name, wrapped_welcome, *, known, key=None, context=None))]
    fn join_knock<'py>(
        &self,
        py: Python<'py>,
        pending: &discovery::PendingKnock,
        identity: &str,
        name: &str,
        wrapped_welcome: &[u8],
        known: Vec<Vec<u8>>,
        key: Option<&str>,
        context: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let expected = core::knock::KnockExpectation {
            identity: identity.to_owned(),
            name: name.to_owned(),
        };
        let knock = pending.0.clone();
        let id = py.detach(|| {
            with_client!(self, |c, groups| {
                let g = match key {
                    Some(k) => {
                        c.join_knock_journaled_checked(
                            &knock,
                            &expected,
                            wrapped_welcome,
                            k,
                            context.unwrap_or_default(),
                            &known,
                        )?
                        .value
                    }
                    None => c.join_knock_checked(&knock, &expected, wrapped_welcome, &known)?,
                };
                let id = g.group_id().to_vec();
                groups.insert(id.clone(), g);
                Ok(id)
            })
        })?;
        Ok(PyBytes::new(py, &id))
    }

    /// A fresh door (SPEC §6.6.1) from this client's randomness.
    fn generate_door(&self, py: Python<'_>, expires_at: u64) -> PyResult<discovery::Door> {
        with_client!(self, py, |c, _g| core::knock::Door::generate(
            c.rng(),
            expires_at
        ))
        .map(discovery::Door)
    }

    /// **Tests only**: `add_knock` without its checks, adding the
    /// KeyPackages of the `extra` knocks too: the Welcomes a broken owner
    /// could send (a group that isn't fresh, three leaves), for testing that
    /// knockers refuse them.
    #[cfg(feature = "test-hooks")]
    #[pyo3(signature = (group_id, knock, extra=Vec::new()))]
    fn _add_knock_unchecked_for_testing<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        knock: &discovery::VerifiedKnock,
        extra: Vec<PyRef<'py, discovery::VerifiedKnock>>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let extra: Vec<&core::knock::VerifiedKnock> = extra.iter().map(|k| &k.0).collect();
        let out = with_client!(self, py, |c, groups| group(c, groups, group_id)?
            .add_knocker_unchecked(c, &knock.0, &extra))?;
        commit_out(py, &out)
    }

    /// **Tests only**: `create_group` with a group id the caller chooses
    /// (another group given an existing group's id, SPEC §9.1).
    #[cfg(feature = "test-hooks")]
    fn _create_group_with_id_for_testing<'py>(
        &self,
        py: Python<'py>,
        name: &str,
        purpose: &str,
        group_id: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let id = with_client!(self, py, |c, groups| {
            let g = c.create_group_with_id_for_testing(name, purpose, group_id)?;
            let id = g.group_id().to_vec();
            groups.insert(id.clone(), g);
            Ok(id)
        })?;
        Ok(PyBytes::new(py, &id))
    }

    /// **Tests only**: records a KeyPackageRef as used, as merging an Add
    /// of it would.
    #[cfg(feature = "test-hooks")]
    fn _mark_key_package_used_for_testing(&self, py: Python<'_>, kp_ref: &[u8]) -> PyResult<()> {
        with_client!(self, py, |c, _g| c
            .mark_key_package_used_for_testing(kp_ref))
    }

    /// Deletes a lapsed (or joined) knock's KeyPackage private keys
    /// (SPEC §6.6.6). Drop the `PendingKnock` and its stored copy too.
    fn forget_knock(&self, py: Python<'_>, pending: &discovery::PendingKnock) -> PyResult<()> {
        let k = pending.0.clone();
        py.detach(|| with_client!(self, |c, _g| c.forget_knock(&k)))
    }

    /// Deletes the private keys of a KeyPackage this instance made (TLS
    /// bytes) that will never be used.
    fn delete_key_package(&self, py: Python<'_>, key_package: &[u8]) -> PyResult<()> {
        py.detach(|| with_client!(self, |c, _g| c.delete_key_package(key_package)))
    }

    /// The owner's checks 4–5 (SPEC §6.6.3) on an opened knock: the
    /// KeyPackage (including that it is unused) and the signature.
    fn verify_knock(
        &self,
        py: Python<'_>,
        opened: &discovery::OpenedKnock,
    ) -> PyResult<discovery::VerifiedKnock> {
        let o = opened.0.clone();
        py.detach(|| with_client!(self, |c, _g| c.verify_knock(o.clone())))
            .map(discovery::VerifiedKnock)
    }

    /// Commits the Add (pending until confirmed) and wraps the Welcome.
    #[pyo3(signature = (group_id, request, invite, switch_floor=true))]
    fn add_member<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        request: &VerifiedJoinRequest,
        invite: &Invite,
        switch_floor: bool,
    ) -> PyResult<Bound<'py, PyDict>> {
        let out = py.detach(|| {
            with_client!(self, |c, groups| group(c, groups, group_id)?.add_member(
                c,
                &request.inner,
                &invite.0,
                switch_floor
            ))
        })?;
        commit_out(py, &out)
    }

    /// Joins from a wrapped Welcome, checking it against the InviteMeta
    /// (relay JSON) shown to the human. Returns the group id.
    ///
    /// With `key`, the join is journalled (ADR-004) with `context`: joining
    /// again under the same key returns the same group instead of failing.
    /// `known` (required) lists the group ids the caller has a record of: a
    /// Welcome for one of them is refused (`a Welcome for a group id already
    /// in use`) unless it is `rejoin`, `(group_id, created_by, roster)`: the group
    /// this join rejoins (SPEC §8, §9.1), whose held state it replaces if
    /// the Welcome is that group, by that creator, from a member of that roster.
    #[pyo3(signature = (link, invite_meta, wrapped_welcome, *, known, key=None, context=None, rejoin=None))]
    #[allow(clippy::too_many_arguments)]
    fn join<'py>(
        &self,
        py: Python<'py>,
        link: &InviteLink,
        invite_meta: &[u8],
        wrapped_welcome: &[u8],
        known: Vec<Vec<u8>>,
        key: Option<&str>,
        context: Option<&[u8]>,
        rejoin: Option<(Vec<u8>, String, Vec<String>)>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let rejoin = rejoin.map(|(group_id, created_by, roster)| core::Rejoin {
            group_id,
            created_by,
            roster,
            joined_at: None,
        });
        let id = py.detach(|| {
            with_client!(self, |c, groups| {
                let meta = core::InviteMeta::from_json(invite_meta)?;
                let g = match key {
                    Some(k) => {
                        c.join_journaled_rejoining(
                            link.0.secret(),
                            &meta,
                            wrapped_welcome,
                            k,
                            context.unwrap_or_default(),
                            &known,
                            rejoin.as_ref(),
                        )?
                        .value
                    }
                    None => c.join_checked(
                        link.0.secret(),
                        &meta,
                        wrapped_welcome,
                        &known,
                        rejoin.as_ref(),
                    )?,
                };
                let id = g.group_id().to_vec();
                groups.insert(id.clone(), g);
                Ok(id)
            })
        })?;
        Ok(PyBytes::new(py, &id))
    }

    /// Processes one MLS message; returns an event dict.
    ///
    /// With `key` (the caller's id for the message, e.g. `sender/msg_id`),
    /// the event is journalled with `context` in the same transaction as
    /// the state change (ADR-004), and the dict has `replayed`: true when
    /// it is the journalled result of an earlier call under this key.
    /// `sender` is the envelope's sender mailbox: a message whose leaf is
    /// another member's is refused (`sender_mismatch`, SPEC §7.1) with
    /// nothing processed or journalled. A journalled call must take it.
    #[pyo3(signature = (group_id, message, key=None, context=None, sender=None))]
    fn process<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        message: &[u8],
        key: Option<&str>,
        context: Option<&[u8]>,
        sender: Option<&str>,
    ) -> PyResult<Bound<'py, PyDict>> {
        if key.is_some() && sender.is_none() {
            return Err(PyValueError::new_err(
                "a key needs a sender: a journalled message is checked against its sender",
            ));
        }
        let (e, replayed) = py.detach(|| {
            with_client!(self, |c, groups| {
                let g = group(c, groups, group_id)?;
                match (key, sender) {
                    (Some(k), Some(from)) => g
                        .process_journaled(c, k, from, context.unwrap_or_default(), message)
                        .map(|j| (j.value, Some(j.replayed))),
                    (_, Some(from)) => g.process_from(c, from, message).map(|e| (e, None)),
                    (_, None) => g.process(c, message).map(|e| (e, None)),
                }
            })
        })?;
        let d = event(py, &e)?;
        if let Some(r) = replayed {
            d.set_item("replayed", r)?;
        }
        Ok(d)
    }

    /// Journal entries not consumed yet, oldest first: dicts with
    /// `group_id`, `key`, `welcome`, `context` and `event` (an event dict,
    /// or `None` for a Welcome and for an entry that doesn't decode).
    fn journal_pending<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let entries = with_client!(self, py, |c, _g| c.journal_pending())?;
        let out = PyList::empty(py);
        for e in &entries {
            let d = PyDict::new(py);
            d.set_item("group_id", PyBytes::new(py, &e.group_id))?;
            d.set_item("key", &e.key)?;
            d.set_item("welcome", e.welcome)?;
            d.set_item("context", PyBytes::new(py, &e.context))?;
            match &e.event {
                Some(ev) => d.set_item("event", event(py, ev)?)?,
                None => d.set_item("event", py.None())?,
            }
            out.append(d)?;
        }
        Ok(out)
    }

    /// Consumes a journal entry (its result and context are deleted, its
    /// key kept to recognise a redelivery). `group_id=None` for a Welcome
    /// entry. Returns whether the entry exists.
    #[pyo3(signature = (key, group_id=None))]
    fn journal_consume(
        &self,
        py: Python<'_>,
        key: &str,
        group_id: Option<&[u8]>,
    ) -> PyResult<bool> {
        with_client!(self, py, |c, _g| c.journal_consume(group_id, key))
    }

    /// Deletes consumed journal entries older than `before` (Unix seconds).
    fn journal_purge(&self, py: Python<'_>, before: u64) -> PyResult<u64> {
        with_client!(self, py, |c, _g| c.journal_purge(before))
    }

    /// **Tests only**: arm a core failpoint (`action` is `"error"` or
    /// `"panic"`) to fire `times` times.
    #[cfg(feature = "test-hooks")]
    #[pyo3(signature = (name, action="error", times=1))]
    fn _arm_failpoint_for_testing(
        &self,
        py: Python<'_>,
        name: &str,
        action: &str,
        times: u32,
    ) -> PyResult<()> {
        let action = match action {
            "error" => core::failpoint::Action::Error,
            "panic" => core::failpoint::Action::Panic,
            _ => return Err(bad_arg("action must be error or panic")),
        };
        with_client!(self, py, |c, _g| c.failpoints().arm(name, action, times))
    }

    /// **Tests only**: disarm every core failpoint.
    #[cfg(feature = "test-hooks")]
    fn _clear_failpoints_for_testing(&self, py: Python<'_>) -> PyResult<()> {
        with_client!(self, py, |c, _g| {
            c.failpoints().clear();
            Ok(())
        })
    }

    /// Encrypts an inner message (JSON bytes).
    fn seal<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        inner: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let ct = py.detach(|| {
            with_client!(self, |c, groups| group(c, groups, group_id)?.seal(c, inner))
        })?;
        Ok(PyBytes::new(py, &ct))
    }

    /// Decrypts an application message.
    fn open<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        ciphertext: &[u8],
    ) -> PyResult<Bound<'py, PyDict>> {
        let m = py.detach(|| {
            with_client!(self, |c, groups| group(c, groups, group_id)?
                .open(c, ciphertext))
        })?;
        application(py, &m)
    }

    /// A fresh nonce for a SAS run, from this client's RNG (SPEC §11.2).
    fn sas_nonce(&self, py: Python<'_>) -> PyResult<SasNonce> {
        with_client!(self, py, |c, _g| core::SasNonce::generate(c.rng())).map(SasNonce::new)
    }

    /// This instance's commitment for a run with `peer` in the group's
    /// current epoch (SPEC §11.2).
    fn sas_commitment<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        peer: &str,
        nonce: &SasNonce,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let c = with_client!(self, py, |c, groups| group(c, groups, group_id)
            .map(|g| g.sas_commitment(c, peer, &nonce.nonce)))?;
        Ok(PyBytes::new(py, &c))
    }

    /// The code of a completed SAS run in `epoch` (SPEC §11.4): refused
    /// unless `epoch` is the group's current epoch.
    #[allow(clippy::too_many_arguments)]
    fn sas_code(
        &self,
        py: Python<'_>,
        group_id: &[u8],
        epoch: u64,
        own: &SasNonce,
        peer_identity: &str,
        peer_instance: u64,
        peer_nonce: &[u8],
    ) -> PyResult<Sas> {
        let peer_nonce = nonce32(peer_nonce)?;
        with_client!(self, py, |c, groups| group(c, groups, group_id)?.sas_code(
            c,
            epoch,
            &own.nonce,
            peer_identity,
            peer_instance,
            &peer_nonce
        ))
        .map(Sas)
    }

    /// **Tests only**: a fingerprint of the group state (its epoch
    /// authenticator), for checking that members converged. Never a code.
    #[cfg(feature = "test-hooks")]
    fn _state_fingerprint_for_testing<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let f = with_client!(self, py, |c, groups| group(c, groups, group_id)
            .map(|g| g.state_fingerprint_for_testing()))?;
        Ok(PyBytes::new(py, &f))
    }

    fn epoch(&self, py: Python<'_>, group_id: &[u8]) -> PyResult<u64> {
        with_client!(self, py, |c, groups| group(c, groups, group_id)
            .map(|g| g.epoch()))
    }

    fn members<'py>(&self, py: Python<'py>, group_id: &[u8]) -> PyResult<Bound<'py, PyList>> {
        let ms = with_client!(self, py, |c, groups| group(c, groups, group_id)?.members())?;
        members(py, &ms)
    }

    /// `ac_group_policy` as JCS JSON bytes.
    fn policy<'py>(&self, py: Python<'py>, group_id: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let p = with_client!(self, py, |c, groups| group(c, groups, group_id)?
            .policy()?
            .to_json())?;
        Ok(PyBytes::new(py, &p))
    }

    /// `ac_group_meta` as JCS JSON bytes.
    fn meta<'py>(&self, py: Python<'py>, group_id: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let m = with_client!(self, py, |c, groups| group(c, groups, group_id)?
            .meta()?
            .to_json())?;
        Ok(PyBytes::new(py, &m))
    }

    /// The identity of the member whose Welcome this client joined the group
    /// by (the Welcome's sender leaf, not a name it claimed), or None.
    fn welcome_sender(&self, py: Python<'_>, group_id: &[u8]) -> PyResult<Option<String>> {
        with_client!(self, py, |c, _groups| Ok(c.welcome_sender(group_id)?))
    }

    fn has_pending_commit(&self, py: Python<'_>, group_id: &[u8]) -> PyResult<bool> {
        with_client!(self, py, |c, groups| group(c, groups, group_id)
            .map(|g| g.has_pending_commit()))
    }

    /// Whether ``commit``, byte for byte, is this instance's own commit that
    /// started the current epoch (merged on ``accepted`` or from its fan-out
    /// copy).
    fn own_commit_merged(&self, py: Python<'_>, group_id: &[u8], commit: &[u8]) -> PyResult<bool> {
        with_client!(self, py, |c, groups| {
            let g = group(c, groups, group_id)?;
            Ok(g.own_commit_merged(c, commit)?)
        })
    }

    /// Whether a proposal (a leave) waits for the next commit: until then
    /// no application message can be sealed.
    fn has_pending_proposals(&self, py: Python<'_>, group_id: &[u8]) -> PyResult<bool> {
        with_client!(self, py, |c, groups| group(c, groups, group_id)
            .map(|g| g.has_pending_proposals()))
    }

    fn remove<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        identity: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        let out = py.detach(|| {
            with_client!(self, |c, groups| group(c, groups, group_id)?
                .remove(c, identity))
        })?;
        commit_out(py, &out)
    }

    /// Commits the removal of the instances with these ids (16 lowercase
    /// hex characters each), e.g. a dead replica (SPEC §9.2).
    fn remove_instances<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        instance_ids: Vec<String>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let out = py.detach(|| {
            with_client!(self, |c, groups| {
                let g = group(c, groups, group_id)?;
                let members = g.members()?;
                let mut leaves = Vec::new();
                for want in &instance_ids {
                    let found: Vec<u32> = members
                        .iter()
                        .filter(|m| m.instance_id_hex() == *want)
                        .map(|m| m.leaf_index)
                        .collect();
                    if found.is_empty() {
                        return Err(core::Error::UnknownMember);
                    }
                    leaves.extend(found);
                }
                g.remove_instances(c, &leaves)
            })
        })?;
        commit_out(py, &out)
    }

    /// The members whose leave proposal is pending in this epoch (this
    /// instance's own included), in leaf order.
    fn pending_leaves<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
    ) -> PyResult<Bound<'py, PyList>> {
        let ms = with_client!(self, py, |c, groups| group(c, groups, group_id)?
            .pending_leaves())?;
        members(py, &ms)
    }

    /// Raises the error `set_policy(group_id, policy)` would raise for this
    /// instance now, without building a commit; returns `None` if it would
    /// pass.
    fn check_policy_change(&self, py: Python<'_>, group_id: &[u8], policy: &[u8]) -> PyResult<()> {
        with_client!(self, py, |c, groups| {
            let p = core::GroupPolicy::from_json(policy)?;
            group(c, groups, group_id)?.check_policy_change(c, &p)
        })
    }

    /// **Tests only**: a commit built and merged without any local check
    /// (KeyPackage TLS bytes to add, leaf indices to remove, raw policy and
    /// meta bytes for a GroupContextExtensions proposal): what a malicious
    /// member could send, which honest members must reject.
    #[cfg(feature = "test-hooks")]
    #[pyo3(signature = (group_id, adds=Vec::new(), remove_leaves=Vec::new(), policy=None, meta=None))]
    fn _commit_unchecked_for_testing<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        adds: Vec<Vec<u8>>,
        remove_leaves: Vec<u32>,
        policy: Option<&[u8]>,
        meta: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let out = with_client!(self, py, |c, groups| group(c, groups, group_id)?
            .commit_unchecked(c, &adds, &remove_leaves, meta, policy))?;
        commit_out(py, &out)
    }

    /// **Tests only**: an unchecked commit carrying `votes` (each a vote's
    /// JCS, checked for nothing) as its `ac_succession_votes`.
    #[cfg(feature = "test-hooks")]
    fn _succession_commit_unchecked_for_testing<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        votes: Vec<Vec<u8>>,
        remove_leaves: Vec<u32>,
        policy: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let out = with_client!(self, py, |c, groups| {
            let votes = votes
                .iter()
                .map(|v| core::succession::SuccessionVote::from_json(v))
                .collect::<core::Result<Vec<_>>>()?;
            let json = core::succession::SuccessionVotes { votes }.to_json();
            group(c, groups, group_id)?.commit_unchecked_with_votes(
                c,
                &json,
                &remove_leaves,
                policy,
            )
        })?;
        commit_out(py, &out)
    }

    fn update<'py>(&self, py: Python<'py>, group_id: &[u8]) -> PyResult<Bound<'py, PyDict>> {
        let out =
            py.detach(|| with_client!(self, |c, groups| group(c, groups, group_id)?.update(c)))?;
        commit_out(py, &out)
    }

    /// Commits a succession (ADR-008) with `votes` (each a vote's JCS):
    /// only an admin, and only votes that pass on this client's clock.
    fn succession_commit<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        votes: Vec<Vec<u8>>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let out = py.detach(|| {
            with_client!(self, |c, groups| {
                let votes = votes
                    .iter()
                    .map(|v| core::succession::SuccessionVote::from_json(v))
                    .collect::<core::Result<Vec<_>>>()?;
                group(c, groups, group_id)?.succession_commit(c, &votes)
            })
        })?;
        commit_out(py, &out)
    }

    /// The owner's "present" commit: only the succession round, raised.
    fn present<'py>(&self, py: Python<'py>, group_id: &[u8]) -> PyResult<Bound<'py, PyDict>> {
        let out =
            py.detach(|| with_client!(self, |c, groups| group(c, groups, group_id)?.present(c)))?;
        commit_out(py, &out)
    }

    /// An admin withdraws every succession vote it made: its own
    /// `vote_seq` entry, raised by one.
    fn withdraw_votes<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
    ) -> PyResult<Bound<'py, PyDict>> {
        let out = py.detach(|| {
            with_client!(self, |c, groups| group(c, groups, group_id)?
                .withdraw_votes(c))
        })?;
        commit_out(py, &out)
    }

    /// Commits a new policy (canonical JSON bytes).
    fn set_policy<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        policy: &[u8],
    ) -> PyResult<Bound<'py, PyDict>> {
        let out = py.detach(|| {
            with_client!(self, |c, groups| {
                let p = core::GroupPolicy::from_json(policy)?;
                group(c, groups, group_id)?.set_policy(c, &p)
            })
        })?;
        commit_out(py, &out)
    }

    fn commit_pending_proposals<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
    ) -> PyResult<Bound<'py, PyDict>> {
        let out = py.detach(|| {
            with_client!(self, |c, groups| group(c, groups, group_id)?
                .commit_pending_proposals(c))
        })?;
        commit_out(py, &out)
    }

    /// Our own Remove proposal (`kind: proposal`).
    fn propose_leave<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let p = py.detach(|| {
            with_client!(self, |c, groups| group(c, groups, group_id)?
                .propose_leave(c))
        })?;
        Ok(PyBytes::new(py, &p))
    }

    /// Merges the pending commit on the relay's `accepted{msg_id}`.
    ///
    /// With `key`, journalled like `process` (use the key the commit's
    /// fan-out copy is processed under); the dict then has `replayed`.
    #[pyo3(signature = (group_id, msg_id, key=None, context=None))]
    fn confirm_pending_commit<'py>(
        &self,
        py: Python<'py>,
        group_id: &[u8],
        msg_id: &str,
        key: Option<&str>,
        context: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let (s, replayed) = py.detach(|| {
            with_client!(self, |c, groups| {
                let g = group(c, groups, group_id)?;
                match key {
                    Some(k) => g
                        .confirm_pending_commit_journaled(c, msg_id, k, context.unwrap_or_default())
                        .map(|j| (j.value, Some(j.replayed))),
                    None => g.confirm_pending_commit(c, msg_id).map(|s| (s, None)),
                }
            })
        })?;
        let d = summary(py, &s)?;
        if let Some(r) = replayed {
            d.set_item("replayed", r)?;
        }
        Ok(d)
    }

    fn discard_pending_commit(&self, py: Python<'_>, group_id: &[u8]) -> PyResult<()> {
        with_client!(self, py, |c, groups| group(c, groups, group_id)?
            .discard_pending_commit(c))
    }

    /// Deletes the group's local state.
    fn delete_group(&self, py: Python<'_>, group_id: &[u8]) -> PyResult<()> {
        with_client!(self, py, |c, groups| {
            group(c, groups, group_id)?;
            match groups.remove(group_id) {
                Some(g) => g.delete(c),
                None => Ok(()),
            }
        })
    }
}

/// **Tests only**: SPEC §9.2 commit authorisation on the facts of a
/// commit as written in `testdata/group-policy.json` (JSON bytes), against
/// the policy in force and the policy the commit introduces (canonical JSON
/// bytes). Raises the error a receiver would reject the commit with.
/// Only with the `test-hooks` feature, which the release wheel leaves off.
#[cfg(feature = "test-hooks")]
#[pyfunction]
#[pyo3(signature = (policy, facts, new_policy=None))]
fn _authorize_for_testing(policy: &[u8], facts: &[u8], new_policy: Option<&[u8]>) -> PyResult<()> {
    guarded(|| {
        let in_force = core::GroupPolicy::from_json(policy).map_err(err)?;
        let new_policy = new_policy
            .map(core::GroupPolicy::from_json)
            .transpose()
            .map_err(err)?;
        core::policy::authorize_facts_for_testing(&in_force, new_policy, facts).map_err(err)
    })
}

/// Parses an invite URL (SPEC §4.1).
#[pyfunction]
fn parse_invite_url(url: &str) -> PyResult<InviteLink> {
    guarded(|| core::InviteLink::parse(url).map(InviteLink).map_err(err))
}

/// The JoinRequest MAC (SPEC §6.1) under the invite's `join_key`, which is
/// derived and dropped inside the core.
#[pyfunction]
fn join_request_mac<'py>(
    py: Python<'py>,
    invite_id: &[u8],
    secret: &[u8],
    key_package: &[u8],
    mailbox_id: &str,
    display_name: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    guarded(|| {
        let invite =
            core::InviteSecret::from_parts(array(invite_id, "invite_id")?, &*secret32(secret)?);
        let mac = core::join::join_request_mac(
            &invite.join_key(),
            &core::join::MacInput {
                invite_id: invite.id(),
                key_package,
                mailbox_id,
                display_name,
            },
        );
        Ok(PyBytes::new(py, &mac))
    })
}

/// Opens a WrappedWelcome (SPEC §6.4) under the invite's `welcome_key`.
#[pyfunction]
fn unwrap_welcome<'py>(
    py: Python<'py>,
    invite_id: &[u8],
    secret: &[u8],
    wrapped: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    guarded(|| {
        let s = core::InviteSecret::from_parts(array(invite_id, "invite_id")?, &*secret32(secret)?);
        Ok(PyBytes::new(py, &s.unwrap_welcome(wrapped).map_err(err)?))
    })
}

/// Wraps the identity for a replica's host (SPEC §9.4): `(file, code)`
/// under a fresh random key. Show the code once and never store it: the
/// file alone doesn't open.
#[pyfunction]
fn wrap_identity_export<'py>(
    py: Python<'py>,
    identity: &Identity,
) -> PyResult<(Bound<'py, PyBytes>, String)> {
    guarded(|| {
        let rng = core::Rng::os().map_err(err)?;
        let out = core::export::wrap_identity_export(&identity.0, &rng).map_err(err)?;
        Ok((PyBytes::new(py, &out.file), out.code.as_str().to_owned()))
    })
}

/// Opens an identity export with its code (SPEC §9.4).
#[pyfunction]
fn unwrap_identity_export(data: &[u8], code: &str) -> PyResult<Identity> {
    guarded(|| {
        core::export::unwrap_identity_export(data, code)
            .map(Identity)
            .map_err(err)
    })
}

/// The identity an export file names, read without its code.
#[pyfunction]
fn identity_export_identity(data: &[u8]) -> PyResult<String> {
    guarded(|| core::export::identity_export_identity(data).map_err(err))
}

/// The unprotected `PrivateMessage` header of an MLS message:
/// `{"group_id": bytes, "epoch": int, "content_type": "application" |
/// "proposal" | "commit"}` (SPEC §7.1). Validates the input as
/// `Client.process` does; uses no keys and no storage, so it consumes
/// nothing. The header is unauthenticated until the message is processed.
#[pyfunction]
fn peek_header<'py>(py: Python<'py>, message: &[u8]) -> PyResult<Bound<'py, PyDict>> {
    guarded(|| {
        let head = core::group::peek_header(message).map_err(err)?;
        let d = PyDict::new(py);
        d.set_item("group_id", PyBytes::new(py, &head.group_id))?;
        d.set_item("epoch", head.epoch)?;
        d.set_item("content_type", head.content_type.as_str())?;
        Ok(d)
    })
}

/// A SAS commitment (SPEC §11.2): a peer's, to check its reveal, or a
/// vector's.
#[pyfunction]
fn sas_commitment<'py>(
    py: Python<'py>,
    group_id: &[u8],
    epoch: u64,
    sender: &str,
    sender_instance: u64,
    peer: &str,
    nonce: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let nonce = nonce32(nonce)?;
    guarded(|| {
        Ok(PyBytes::new(
            py,
            &core::sas::commitment(group_id, epoch, sender, sender_instance, peer, &nonce),
        ))
    })
}

/// The code of a run from a given epoch authenticator (SPEC §11.4).
/// **Vectors**: a group derives codes with `Client.sas_code`.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn derive_sas(
    epoch_authenticator: &[u8],
    group_id: &[u8],
    epoch: u64,
    a_identity: &str,
    a_instance: u64,
    a_nonce: &[u8],
    b_identity: &str,
    b_instance: u64,
    b_nonce: &[u8],
) -> PyResult<Sas> {
    let (na, nb) = (nonce32(a_nonce)?, nonce32(b_nonce)?);
    guarded(|| {
        let a = core::Participant {
            identity: a_identity,
            instance_id: a_instance,
            nonce: &na,
        };
        let b = core::Participant {
            identity: b_identity,
            instance_id: b_instance,
            nonce: &nb,
        };
        core::Sas::derive(epoch_authenticator, group_id, epoch, &a, &b)
            .map(Sas)
            .map_err(err)
    })
}

fn sql_value(v: &Bound<'_, PyAny>) -> PyResult<SqlValue> {
    if v.is_none() {
        return Ok(SqlValue::Null);
    }
    if let Ok(b) = v.cast::<PyBytes>() {
        return Ok(SqlValue::Blob(b.as_bytes().to_vec()));
    }
    if let Ok(s) = v.cast::<PyString>() {
        return Ok(SqlValue::Text(s.to_str()?.to_owned()));
    }
    if v.cast::<PyFloat>().is_ok() {
        return Ok(SqlValue::Real(v.extract::<f64>()?));
    }
    if v.cast::<PyInt>().is_ok() {
        return Ok(SqlValue::Integer(v.extract::<i64>()?));
    }
    Err(PyTypeError::new_err(
        "SQL parameters must be None, int, float, str or bytes",
    ))
}

fn py_value<'py>(py: Python<'py>, v: &SqlValue) -> PyResult<Bound<'py, PyAny>> {
    Ok(match v {
        SqlValue::Null => py.None().into_bound(py),
        SqlValue::Integer(i) => i.into_pyobject(py)?.into_any(),
        SqlValue::Real(f) => f.into_pyobject(py)?.into_any(),
        SqlValue::Text(s) => PyString::new(py, s).into_any(),
        SqlValue::Blob(b) => PyBytes::new(py, b).into_any(),
    })
}

fn sql_params(params: &[Bound<'_, PyAny>]) -> PyResult<Vec<SqlValue>> {
    params.iter().map(sql_value).collect()
}

/// The daemon's own database (ADR-003): SQLCipher, keyed with a key the core
/// derives from the 32-byte `db_key` (the MLS store's key) under
/// `"agentconnect/v0/daemon-db-key"`, so the derived key never reaches
/// Python. There is no unencrypted mode: a wrong key, or a cleartext file,
/// raises `AgentConnectError`.
#[pyclass(frozen, module = "agentconnect_core._native")]
struct Database(EncryptedDb);

#[pymethods]
impl Database {
    #[new]
    fn new(py: Python<'_>, path: &str, db_key: &[u8]) -> PyResult<Self> {
        py.detach(|| {
            guarded(|| {
                let root = DbKey::from_bytes(db_key).map_err(err)?;
                let key = root.derive(core::db::DAEMON_DB_INFO);
                Ok(Self(
                    EncryptedDb::open(std::path::Path::new(path), &key).map_err(err)?,
                ))
            })
        })
    }

    /// Runs one statement and returns its rows as tuples.
    #[pyo3(signature = (sql, params=Vec::new()))]
    fn query<'py>(
        &self,
        py: Python<'py>,
        sql: &str,
        params: Vec<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyList>> {
        guarded(|| {
            let rows = self.0.query(sql, &sql_params(&params)?).map_err(err)?;
            let out = PyList::empty(py);
            for row in &rows {
                let values = row
                    .iter()
                    .map(|v| py_value(py, v))
                    .collect::<PyResult<Vec<_>>>()?;
                out.append(PyTuple::new(py, values)?)?;
            }
            Ok(out)
        })
    }

    /// Runs one statement for its effect: `(changes, last_insert_rowid)`.
    #[pyo3(signature = (sql, params=Vec::new()))]
    fn execute(&self, sql: &str, params: Vec<Bound<'_, PyAny>>) -> PyResult<(u64, i64)> {
        guarded(|| {
            let done = self.0.execute(sql, &sql_params(&params)?).map_err(err)?;
            Ok((done.changes, done.last_insert_rowid))
        })
    }

    /// Runs `;`-separated statements without parameters.
    fn execute_script(&self, sql: &str) -> PyResult<()> {
        guarded(|| self.0.execute_batch(sql).map_err(err))
    }

    /// Closes the database; later calls raise `AgentConnectError`.
    fn close(&self) -> PyResult<()> {
        guarded(|| self.0.close().map_err(err))
    }

    fn __repr__(&self) -> &'static str {
        "Database(...)"
    }
}

/// Re-encrypts the store at `path` from `old_key` to `new_key` (32 bytes
/// each). No `Client` may have the store open while this runs.
#[pyfunction]
fn rekey_store(py: Python<'_>, path: &str, old_key: &[u8], new_key: &[u8]) -> PyResult<()> {
    py.detach(|| {
        guarded(|| {
            let old = DbKey::from_bytes(old_key).map_err(err)?;
            let new = DbKey::from_bytes(new_key).map_err(err)?;
            SqliteStore::rekey(std::path::Path::new(path), &old, &new).map_err(err)
        })
    })
}

/// The padding bucket for an application plaintext length, or None.
#[pyfunction]
fn padding_bucket(plaintext_len: usize) -> PyResult<Option<usize>> {
    guarded(|| Ok(core::padding::bucket_for(plaintext_len)))
}

/// Verifies an instance certificate (signature only) and returns its fields.
#[pyfunction]
fn verify_instance_cert<'py>(py: Python<'py>, cert_json: &[u8]) -> PyResult<Bound<'py, PyDict>> {
    guarded(|| {
        let cert = core::InstanceCert::from_json(cert_json).map_err(err)?;
        cert.verify().map_err(err)?;
        let d = PyDict::new(py);
        d.set_item("identity", &cert.identity)?;
        d.set_item("instance_id", cert.instance_id_hex())?;
        d.set_item("sig_key", PyBytes::new(py, &cert.sig_key))?;
        d.set_item("created_at", cert.created_at)?;
        d.set_item(
            "signing_input",
            PyBytes::new(py, &cert.signing_input().map_err(err)?),
        )?;
        Ok(d)
    })
}

/// `ac:v0:<b64url IK.pub>`.
#[pyfunction]
fn identity_id(ik_pub: &[u8]) -> PyResult<String> {
    guarded(|| Ok(core::identity::identity_id(&array(ik_pub, "ik_pub")?)))
}

/// The SPEC §9.1 defaults for a new group owned by `owner`, as the
/// policy's canonical JSON (`Client.create_group` takes it).
#[pyfunction]
fn default_group_policy<'py>(py: Python<'py>, owner: &str) -> PyResult<Bound<'py, PyBytes>> {
    let policy = core::GroupPolicy::default_for(owner);
    policy.validate().map_err(err)?;
    Ok(PyBytes::new(py, &policy.to_json().map_err(err)?))
}

/// The runtime's text for a group paused with `reason` (and optional
/// `max_agent_turns`), naming `agentconnect group resume <group_id>`.
#[pyfunction]
#[pyo3(signature = (reason, max_agent_turns = None, group_id = ""))]
fn pause_message(reason: &str, max_agent_turns: Option<u64>, group_id: &str) -> String {
    agentconnect_runtime::groups::pause_message(reason, max_agent_turns, group_id)
}

/// The identity fingerprint (SPEC §2).
#[pyfunction]
fn fingerprint(ik_pub: &[u8]) -> PyResult<String> {
    guarded(|| Ok(core::identity::fingerprint(&array(ik_pub, "ik_pub")?)))
}

/// The mailbox id of an instance key (SPEC §2).
#[pyfunction]
fn mailbox_id(sig_key: &[u8]) -> PyResult<String> {
    guarded(|| Ok(core::identity::mailbox_id(sig_key)))
}

/// The canonical relay host (SPEC §8.1.1): no userinfo, lower-cased,
/// explicit port kept. Raises `AgentConnectError` for an invalid host.
#[pyfunction]
fn canonical_relay_host(host: &str) -> PyResult<String> {
    guarded(|| core::identity::canonical_relay_host(host).map_err(err))
}

/// Whether `value` is a mailbox id's shape (SPEC §2): exactly 22 characters
/// of the base64url alphabet. The one test the relay and every receiver
/// make of an envelope's `sender`.
#[pyfunction]
fn is_mailbox_id(value: &str) -> bool {
    core::identity::is_mailbox_id(value)
}

/// Whether `value` is single-line text of 1 to `max` characters (SPEC
/// §13.1.2), the rule the relay registers an invite's names with.
#[pyfunction]
fn is_one_line_text(value: &str, max: usize) -> bool {
    core::listing::is_one_line_text(value, max)
}

/// An exceeded Agent Card limit: `(limit, value, max)`.
type OverLimit = (&'static str, usize, usize);

/// Why the runtime won't send an Agent Card, given as JSON text
/// (`agentconnect_runtime::capabilities::card_refusal`): the warning for its
/// owner and, when it is over a limit, `(limit, value, max)`. `None` if it
/// can be sent.
#[pyfunction]
fn card_refusal(card_json: &str) -> Option<(String, Option<OverLimit>)> {
    use agentconnect_runtime::capabilities::CardRefusal;
    let refusal = agentconnect_runtime::pyjson::loads(
        card_json.as_bytes(),
        agentconnect_runtime::limits::MAX_PAYLOAD_DEPTH,
    )
    .map_or(Some(CardRefusal::Malformed), |card| {
        agentconnect_runtime::capabilities::card_refusal(&card)
    })?;
    let over = match refusal {
        CardRefusal::Limit(over) => Some((over.limit, over.value, over.max)),
        CardRefusal::Malformed => None,
    };
    Some((refusal.warning(), over))
}

/// Parses an introduction and runs checks 2 to 6 of ADR-007 Decision 5
/// against what the recipient knows: its group, the inner message's
/// `sender`, `instance_id` and `origin`, this identity `me`, the sender
/// leaf's `sig_key` and `now`. Returns the introduction's fields.
#[pyfunction]
#[pyo3(signature = (data, *, group_id, sender, instance_id, origin, me, sig_key, now))]
#[allow(clippy::too_many_arguments)]
fn verify_introduction<'py>(
    py: Python<'py>,
    data: &[u8],
    group_id: &[u8],
    sender: &str,
    instance_id: &str,
    origin: &str,
    me: &str,
    sig_key: &[u8],
    now: u64,
) -> PyResult<Bound<'py, PyDict>> {
    use core::introduction::{Context, Introduction, Origin};
    let key: [u8; 32] = array(sig_key, "sig_key")?;
    let origin = Origin::parse(origin).map_err(err)?;
    let intro = guarded(|| {
        Introduction::verify(
            data,
            &Context {
                group_id,
                sender,
                instance_id,
                origin,
                me,
                sig_key: &key,
                now,
            },
        )
        .map_err(err)
    })?;
    let d = PyDict::new(py);
    d.set_item("intro_id", PyBytes::new(py, &intro.intro_id))?;
    d.set_item("group_id", PyBytes::new(py, &intro.group_id))?;
    d.set_item("introducer", intro.introducer)?;
    d.set_item("instance_id", intro.instance_id)?;
    d.set_item("recipient", intro.recipient)?;
    d.set_item("introduced", intro.introduced)?;
    d.set_item("issued_at", intro.issued_at)?;
    d.set_item("expires_at", intro.expires_at)?;
    d.set_item("origin", intro.origin.as_str())?;
    Ok(d)
}

/// Parses a request to be let back into a group (ADR-014, SPEC §9.6) and
/// checks it for a commit made in `commit_epoch` of the group `group_id`
/// that would replace the leaf with the certificate `cert` (its JCS), the
/// `signature_key` `sig_key` and the `encryption_key` whose SHA-256 is
/// `key_hash`. No check uses a clock. Returns the request's fields and its
/// `digest`.
#[pyfunction]
#[pyo3(signature = (data, *, group_id, commit_epoch, cert, sig_key, key_hash))]
fn verify_resync_request<'py>(
    py: Python<'py>,
    data: &[u8],
    group_id: &[u8],
    commit_epoch: u64,
    cert: &[u8],
    sig_key: &[u8],
    key_hash: &[u8],
) -> PyResult<Bound<'py, PyDict>> {
    use core::resync::{ReplacedLeaf, ResyncRequest};
    let sig_key: [u8; 32] = array(sig_key, "sig_key")?;
    let key_hash: [u8; 32] = array(key_hash, "key_hash")?;
    let leaf = ReplacedLeaf {
        cert,
        sig_key: &sig_key,
        key_hash: &key_hash,
    };
    let request = guarded(|| {
        let request = ResyncRequest::from_json(data).map_err(err)?;
        request.check(group_id, commit_epoch, &leaf).map_err(err)?;
        Ok(request)
    })?;
    let leaves: Vec<_> = request.leaves.iter().map(|l| PyBytes::new(py, l)).collect();
    let d = PyDict::new(py);
    d.set_item("group_id", PyBytes::new(py, &request.group_id))?;
    d.set_item("epoch", request.epoch)?;
    d.set_item("last_sent", request.last_sent)?;
    d.set_item("leaves", leaves)?;
    d.set_item("key_package", PyBytes::new(py, &request.key_package))?;
    d.set_item("issued_at", request.issued_at)?;
    d.set_item("expires_at", request.expires_at)?;
    d.set_item("digest", PyBytes::new(py, &request.digest()))?;
    Ok(d)
}

/// Opens the `ct` of a `resync_request` envelope (ADR-014, SPEC §9.6) with
/// the outer fields `group_id`, `epoch` and `sender`, and the `keys` of
/// epochs the member still has. Returns the request's JCS, which
/// `verify_resync_request` has to check, or `None` if no key opens it.
#[pyfunction]
#[pyo3(signature = (ct, *, group_id, epoch, sender, keys))]
fn open_resync_request<'py>(
    py: Python<'py>,
    ct: &[u8],
    group_id: &[u8],
    epoch: u64,
    sender: &str,
    keys: HashMap<u64, Vec<u8>>,
) -> PyResult<Option<Bound<'py, PyBytes>>> {
    use core::resync::seal::{Outer, ResyncKey, open_request};
    let group_id: [u8; 16] = array(group_id, "group_id")?;
    let keys = keys
        .into_iter()
        .map(|(epoch, key)| {
            let key = secret32(&Zeroizing::new(key))?;
            Ok((epoch, ResyncKey::new(&key)))
        })
        .collect::<PyResult<HashMap<_, _>>>()?;
    let outer = Outer {
        group_id: &group_id,
        epoch,
        sender,
    };
    let request =
        guarded(|| open_request(&outer, |epoch| keys.get(&epoch).cloned(), ct).map_err(err))?;
    Ok(request.map(|r| PyBytes::new(py, &r.to_json())))
}

/// Opens the request that a commit made in `commit_epoch` answers, with that
/// epoch's `key` (ADR-014, SPEC §9.6). Returns the request's JCS.
#[pyfunction]
#[pyo3(signature = (sealed, *, group_id, commit_epoch, key))]
fn open_resync_commit<'py>(
    py: Python<'py>,
    sealed: &[u8],
    group_id: &[u8],
    commit_epoch: u64,
    key: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    use core::resync::seal::{ResyncKey, open_from_commit};
    let group_id: [u8; 16] = array(group_id, "group_id")?;
    let key = secret32(key)?;
    let key = ResyncKey::new(&key);
    let request = guarded(|| open_from_commit(&group_id, commit_epoch, &key, sealed).map_err(err))?;
    Ok(PyBytes::new(py, &request.to_json()))
}

/// Parses a succession vote (ADR-008) and checks it under `policy` (the
/// group's `ac_group_policy`, JCS) for the group `group_id`: the checks
/// that use no clock, and with `now` also the receiver's clock checks.
/// Returns the vote's fields.
#[pyfunction]
#[pyo3(signature = (data, *, policy, group_id, now=None))]
fn verify_succession_vote<'py>(
    py: Python<'py>,
    data: &[u8],
    policy: &[u8],
    group_id: &[u8],
    now: Option<u64>,
) -> PyResult<Bound<'py, PyDict>> {
    use core::policy::GroupPolicy;
    use core::succession::SuccessionVote;
    let vote = guarded(|| {
        let policy = GroupPolicy::from_json(policy).map_err(err)?;
        let vote = SuccessionVote::from_json(data).map_err(err)?;
        match now {
            Some(now) => vote.check_received(&policy, group_id, now),
            None => vote.check(&policy, group_id),
        }
        .map_err(err)?;
        Ok(vote)
    })?;
    let d = PyDict::new(py);
    d.set_item("group_id", PyBytes::new(py, &vote.group_id))?;
    d.set_item("voter", vote.voter)?;
    d.set_item("old_owner", vote.old_owner)?;
    d.set_item("new_owner", vote.new_owner)?;
    d.set_item("round", vote.round)?;
    d.set_item("seq", vote.seq)?;
    d.set_item("issued_at", vote.issued_at)?;
    d.set_item("expires_at", vote.expires_at)?;
    Ok(d)
}

/// Parses a succession commit's `ac_succession_votes` and makes the commit
/// check under `policy` (JCS) for the group `group_id` (ADR-008, SPEC §9.2):
/// no clock. Returns `(old_owner, new_owner)`.
#[pyfunction]
#[pyo3(signature = (data, *, policy, group_id))]
fn verify_succession_votes(
    data: &[u8],
    policy: &[u8],
    group_id: &[u8],
) -> PyResult<(String, String)> {
    use core::policy::GroupPolicy;
    use core::succession::SuccessionVotes;
    guarded(|| {
        let policy = GroupPolicy::from_json(policy).map_err(err)?;
        SuccessionVotes::from_json(data)
            .and_then(|votes| votes.check(&policy, group_id))
            .map_err(err)
    })
}

/// Return True if `v` is a protocol version this build can speak.
#[pyfunction]
fn supports_protocol(v: u32) -> bool {
    core::supports_protocol(v)
}

/// **Tests only** (the test-hooks build): with `AC_TEST_NODE_LOG=1` when
/// the extension loads, every record a node logs at info or above goes to
/// stderr as one JSON line, redacted as the runtime redacts it
/// (`agentconnect_runtime::log`: identifiers as hid tags, content fields
/// replaced). Unstamped: a test node's time is the clock its test drives,
/// and the lines are in the order they were written. A line that can't be
/// written (stderr closed, a pipe nobody reads) is dropped: a logger never
/// panics through the node code that logged. Without the feature neither
/// this nor the variable's name is in the extension
/// (scripts/check_wheel_hooks.py fails a wheel that has it).
#[cfg(feature = "test-hooks")]
#[allow(
    clippy::disallowed_methods,
    reason = "tests only, and read as the extension loads, before any node runs"
)]
fn log_nodes_to_stderr_if_asked() {
    if std::env::var_os("AC_TEST_NODE_LOG").is_some_and(|v| v == "1") {
        let collector = agentconnect_runtime::log::Collector::new(
            tracing::Level::INFO,
            |record: agentconnect_runtime::log::Record| {
                agentconnect_core::panic::write_stderr_line(&record.line(""));
            },
        );
        // Already set in this process (a second load): the first one stays.
        let _ = tracing::subscriber::set_global_default(collector);
    }
}

/// **Tests only**: log `event` at `level` (`info` or `warning`) with a
/// content field `body` and a plain `note`, as a node's code logs one, for
/// the forwarding tests. Only with the `test-hooks` feature.
#[cfg(feature = "test-hooks")]
#[pyfunction]
fn _log_for_testing(level: &str, event: &str, body: &str, note: &str) {
    if level == "warning" {
        tracing::warn!(body, note, "{event}");
    } else {
        tracing::info!(body, note, "{event}");
    }
}

/// Hand what a node logs at info or above to `sink`, a host's writer
/// (`agentconnect.log.forward_node_logs`), called as `sink(level, event,
/// logger, fields_json)` for each record in order. Records are already
/// redacted by the log seam. A node's workers never wait for the host: they
/// hand each record to a bounded queue ([`agentconnect_runtime::log::Forwarder`])
/// that one thread of its own empties under the GIL, the oldest going,
/// counted, when it is full. Once the interpreter is shutting down nothing is
/// written. `False`, with nothing changed, when the process already sends the
/// records elsewhere (a second call, or the test-hooks stderr bridge) or the
/// thread can't be started.
#[pyfunction]
fn forward_node_logs(sink: Py<PyAny>) -> bool {
    use agentconnect_runtime::log::{forward_to, level_name};
    forward_to(tracing::Level::INFO, move |forwarder| {
        loop {
            let batch = forwarder.take();
            let written = exit::attach(exit::Doing::Logs, |py| {
                for record in batch {
                    let fields: serde_json::Map<String, serde_json::Value> =
                        record.fields.into_iter().collect();
                    let fields = serde_json::Value::Object(fields).to_string();
                    // A sink that raises loses its record, never the writer.
                    let _ = sink.call1(
                        py,
                        (
                            level_name(record.level),
                            record.event,
                            record.logger,
                            fields,
                        ),
                    );
                }
            });
            if written.is_none() {
                return; // the interpreter is gone or going
            }
        }
    })
}

#[pymodule]
#[pyo3(name = "_native")]
fn native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // A panic is reported by its thread and location only: its message can
    // carry data (`agentconnect_core::panic`).
    agentconnect_runtime::log::install_panic_hook();
    #[cfg(feature = "test-hooks")]
    log_nodes_to_stderr_if_asked();
    exit::register(m)?;
    m.add("PROTOCOL_VERSION", core::PROTOCOL_VERSION)?;
    m.add("CIPHERSUITE_V0", core::CIPHERSUITE_V0)?;
    m.add("PADDING_BUCKETS", core::padding::BUCKETS.to_vec())?;
    m.add(
        "MAX_CARD_SIGNATURES",
        agentconnect_runtime::schemas::MAX_SIGNATURES,
    )?;
    m.add("DB_KEY_LEN", core::provider::DB_KEY_LEN)?;
    // The directory this build was made from, so the tests can tell a binding
    // another checkout built from their own. Only with `test-hooks`: the path
    // names the home directory of whoever builds, which a release wheel must
    // not carry (scripts/check_wheel_hooks.py fails a wheel that has it).
    #[cfg(feature = "test-hooks")]
    m.add("_BUILT_FROM_FOR_TESTING", env!("CARGO_MANIFEST_DIR"))?;
    m.add("MAX_IDENTITY_EXPORT_LEN", core::export::MAX_EXPORT_LEN)?;
    m.add(
        "DEFAULT_LEDGER_CAPACITY",
        core::ledger::DEFAULT_LEDGER_CAPACITY,
    )?;
    m.add("LEDGER_GRACE_SECS", core::ledger::LEDGER_GRACE_SECS)?;
    m.add("AgentConnectError", m.py().get_type::<AgentConnectError>())?;
    m.add("CoreError", m.py().get_type::<CoreError>())?;
    m.add(
        "DataDirLockedError",
        m.py().get_type::<DataDirLockedError>(),
    )?;
    m.add(
        "CallInterruptedError",
        m.py().get_type::<CallInterruptedError>(),
    )?;
    m.add("StopOverdueError", m.py().get_type::<StopOverdueError>())?;
    m.add("AdapterSendError", m.py().get_type::<AdapterSendError>())?;
    m.add(
        "DataDirAccessError",
        m.py().get_type::<DataDirAccessError>(),
    )?;
    m.add("IsolationError", m.py().get_type::<IsolationError>())?;
    m.add("KeystoreError", m.py().get_type::<KeystoreError>())?;
    m.add("SchemaTooNewError", m.py().get_type::<SchemaTooNewError>())?;
    m.add("SchemaTooOldError", m.py().get_type::<SchemaTooOldError>())?;
    m.add_class::<runtime::Runtime>()?;
    m.add_class::<node::Node>()?;
    m.add_class::<keys::IdentityKeys>()?;
    m.add_class::<node::DeliveryQueue>()?;
    m.add_class::<node::A2AStore>()?;
    m.add_class::<node::CapabilitiesChanged>()?;
    m.add_class::<node::DeliverableCheck>()?;
    m.add_class::<node::TakenBatch>()?;
    m.add_class::<node::AdapterSend>()?;
    m.add_class::<node::AdapterReceipt>()?;
    m.add_class::<node::EventQueue>()?;
    m.add_class::<node::HandledIds>()?;
    m.add_class::<Identity>()?;
    m.add_class::<Instance>()?;
    m.add_class::<Invite>()?;
    m.add_class::<InviteLink>()?;
    m.add_class::<Sas>()?;
    m.add_class::<SasNonce>()?;
    m.add_class::<VerifiedJoinRequest>()?;
    m.add_class::<ReplayLedger>()?;
    m.add_class::<Client>()?;
    m.add_class::<Database>()?;
    discovery::register(m)?;
    for f in [
        wrap_pyfunction!(forward_node_logs, m)?,
        wrap_pyfunction!(supports_protocol, m)?,
        wrap_pyfunction!(verify_introduction, m)?,
        wrap_pyfunction!(verify_resync_request, m)?,
        wrap_pyfunction!(open_resync_request, m)?,
        wrap_pyfunction!(open_resync_commit, m)?,
        wrap_pyfunction!(verify_succession_vote, m)?,
        wrap_pyfunction!(verify_succession_votes, m)?,
        wrap_pyfunction!(parse_invite_url, m)?,
        wrap_pyfunction!(join_request_mac, m)?,
        wrap_pyfunction!(unwrap_welcome, m)?,
        wrap_pyfunction!(wrap_identity_export, m)?,
        wrap_pyfunction!(unwrap_identity_export, m)?,
        wrap_pyfunction!(identity_export_identity, m)?,
        wrap_pyfunction!(derive_sas, m)?,
        wrap_pyfunction!(sas_commitment, m)?,
        wrap_pyfunction!(peek_header, m)?,
        wrap_pyfunction!(padding_bucket, m)?,
        wrap_pyfunction!(rekey_store, m)?,
        wrap_pyfunction!(verify_instance_cert, m)?,
        wrap_pyfunction!(identity_id, m)?,
        wrap_pyfunction!(default_group_policy, m)?,
        wrap_pyfunction!(pause_message, m)?,
        wrap_pyfunction!(fingerprint, m)?,
        wrap_pyfunction!(mailbox_id, m)?,
        wrap_pyfunction!(canonical_relay_host, m)?,
        wrap_pyfunction!(is_mailbox_id, m)?,
        wrap_pyfunction!(is_one_line_text, m)?,
        wrap_pyfunction!(json::load_json, m)?,
        wrap_pyfunction!(json::part_kind, m)?,
        wrap_pyfunction!(card_refusal, m)?,
    ] {
        m.add_function(f)?;
    }
    #[cfg(feature = "test-hooks")]
    m.add_function(wrap_pyfunction!(_authorize_for_testing, m)?)?;
    #[cfg(feature = "test-hooks")]
    m.add_function(wrap_pyfunction!(_log_for_testing, m)?)?;
    #[cfg(feature = "test-hooks")]
    m.add_function(wrap_pyfunction!(exit::_exit_limit_for_testing, m)?)?;
    #[cfg(feature = "test-hooks")]
    for f in [
        wrap_pyfunction!(node::drop_gate::_arm_drop_gate_for_testing, m)?,
        wrap_pyfunction!(node::drop_gate::_drop_gate_for_testing, m)?,
        wrap_pyfunction!(node::drop_gate::_open_drop_gate_for_testing, m)?,
        wrap_pyfunction!(node::_in_the_runtime_for_testing, m)?,
        wrap_pyfunction!(exit::late::_end_late_for_testing, m)?,
        wrap_pyfunction!(node::adapters::_node_dispatchers_for_testing, m)?,
    ] {
        m.add_function(f)?;
    }
    Ok(())
}
