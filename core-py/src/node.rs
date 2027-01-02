//! The Rust runtime's node as the Python hosts open it (ADR-011 §3,
//! phase 3): [`Node`] opens a data directory on the node
//! (`agentconnect_runtime::node`), starts its workers on the binding's
//! tokio runtime, and stops it, closing both databases and releasing the
//! data directory's lock before its awaitable resolves.
//!
//! The node runs on the binding's own tokio runtime, as the delivery
//! boundary does ([`crate::runtime`]): starting it spawns its workers and
//! returns, and no tokio worker takes the GIL.
//!
//! **Keys.** [`Node::open`] opens the keystore the config names
//! (`daemon.keystore`: the key files, the OS keyring, or `auto`), after it
//! has taken the data directory's lock, and a keystore that can't be opened
//! fails the open. Keys held in memory (`volatile_keys`) exist only in the
//! `test-hooks` build's [`Node::_open_for_testing`]: a release build can't
//! open a node on them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

#[cfg(feature = "test-hooks")]
use agentconnect_core::clock::FakeClock;
use agentconnect_core::clock::{Clock, SystemClock};
use agentconnect_runtime::api_server::head::{self, Bad};
use agentconnect_runtime::api_server::router::Router;
use agentconnect_runtime::api_server::{Answer, Conn, Routes, STOP_GRACE_MS, Server, Watch};
use agentconnect_runtime::card_keys::KeysError;
use agentconnect_runtime::config::{Config, py_repr};
use agentconnect_runtime::data_dir::{DAEMON_DB, Holder, LockError};
use agentconnect_runtime::delivery::{Adapter, Settings};
use agentconnect_runtime::delivery_queue::ADAPTER_NAME;
use agentconnect_runtime::identity::IdentityError;
use agentconnect_runtime::node::{self, Node as RustNode, NodeError, Options, STOP_FLUSH, step};
use agentconnect_runtime::platform::proxy::Env;
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, NativeTransport, Spawn, StorageError, TokioSpawn, TokioTimer,
    url_origin,
};
use agentconnect_runtime::pyjson::dumps;
use agentconnect_runtime::sse;
use agentconnect_runtime::tokens::TokenError;
use pyo3::IntoPyObjectExt as _;
use pyo3::exceptions::{PyOSError, PyPermissionError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use serde_json::{Map, Value};
use tokio::sync::{oneshot, watch};
use zeroize::{Zeroize, Zeroizing};

use self::calls::Calls;
use crate::runtime::lock_attached;
use crate::{
    CallInterruptedError, DataDirAccessError, DataDirLockedError, IsolationError, KeystoreError,
    SchemaTooNewError, SchemaTooOldError, StopOverdueError,
};

/// What a data directory whose databases have no key is refused with.
const DB_KEY_GONE: &str = "the database key isn't among the keys: they may be in an OS keyring \
     that this session can't reach";

mod a2a;
pub(crate) mod adapters;
mod calls;
mod deliverable;
mod events;
mod handled;
mod queue;
mod send;
#[cfg(feature = "test-hooks")]
mod testing;
mod timer;

pub use a2a::{A2AStore, CapabilitiesChanged};
pub use deliverable::DeliverableCheck;
pub use events::EventQueue;
pub use handled::HandledIds;
pub use queue::{DeliveryQueue, TakenBatch};
pub use send::{AdapterReceipt, AdapterSend};
use timer::NodeTimer;

type Native = RustNode<NativeTransport, NodeTimer>;

/// A host's own adapters, and the names a group goes to if it gave any.
type HostAdapters<'a> = (&'a [Py<PyAny>], Option<Vec<String>>);

fn rt() -> &'static tokio::runtime::Runtime {
    pyo3_async_runtimes::tokio::get_runtime()
}

/// The names a host gave for the adapters a group goes to, checked: each
/// one `registered` (by name, with whether it is a restricted tier's
/// endpoint, which only the tier's groups go to), none twice, and, when the
/// config lists adapters (`listed`), none it doesn't list. The config is the
/// human's, so a host can't send messages past it.
fn checked_names(
    names: Vec<String>,
    registered: &BTreeMap<String, bool>,
    listed: &[String],
) -> PyResult<Vec<String>> {
    let mut seen = std::collections::HashSet::new();
    for name in &names {
        let restricted = registered.get(name);
        let why = if restricted.is_none() {
            format!("deliver_to: no adapter is named {}", py_repr(name))
        } else if restricted == Some(&true) {
            format!(
                "deliver_to: {} is a restricted tier's endpoint: only its groups deliver there",
                py_repr(name)
            )
        } else if !seen.insert(name) {
            format!("deliver_to names {} more than once", py_repr(name))
        } else if !listed.is_empty() && !listed.contains(name) {
            format!(
                "deliver_to: the config's adapters don't include {}",
                py_repr(name)
            )
        } else {
            continue;
        };
        return Err(PyValueError::new_err(why));
    }
    Ok(names)
}

/// `err` with `attributes` set on it.
fn with_attributes<'py>(
    py: Python<'py>,
    err: PyErr,
    attributes: impl IntoIterator<Item = (&'static str, PyResult<Bound<'py, PyAny>>)>,
) -> PyErr {
    let value = err.value(py);
    for (name, attribute) in attributes {
        if let Err(e) = attribute.and_then(|a| value.setattr(name, a)) {
            return e;
        }
    }
    err
}

/// Why the lock on `dir` wasn't taken: who holds it, or what is wrong with
/// the directory or its lock file.
fn lock_error(py: Python<'_>, e: &LockError, dir: &Path) -> PyErr {
    match e {
        LockError::Locked { kind, pid, .. } => with_attributes(
            py,
            DataDirLockedError::new_err(e.to_string()),
            [
                ("holder", kind.map(Holder::word).into_bound_py_any(py)),
                ("pid", pid.into_bound_py_any(py)),
                ("path", dir.into_bound_py_any(py)),
            ],
        ),
        LockError::OtherUser(_) | LockError::Access(_) => {
            DataDirAccessError::new_err(e.to_string())
        }
        LockError::Io(why) => PyOSError::new_err(why.clone()),
    }
}

/// Why the node didn't open on the data directory `dir`: never a key, a
/// token, what a file holds or a message.
fn open_error(py: Python<'_>, e: &NodeError, dir: &Path) -> PyErr {
    match e {
        NodeError::Lock(e) => lock_error(py, e, dir),
        // The Python store's words, with the file.
        NodeError::Storage(StorageError::UnknownSchema { found, known }) => {
            let path = dir.join(DAEMON_DB);
            let err = SchemaTooNewError::new_err(format!(
                "{} was written by a newer AgentConnect (database schema {found}; this version \
                 knows {known}): run the newer version. A copy of the data directory from \
                 before the upgrade can be restored only if the newer version has sent and \
                 received nothing and no group has changed since",
                path.display()
            ));
            with_attributes(
                py,
                err,
                [
                    ("path", path.into_bound_py_any(py)),
                    ("found", found.into_bound_py_any(py)),
                    ("known", known.into_bound_py_any(py)),
                ],
            )
        }
        // Why, with the file in place of "the database".
        NodeError::Storage(
            old @ (StorageError::RetiredSchema { .. } | StorageError::RetiredKeys { .. }),
        ) => {
            let found = match old {
                StorageError::RetiredSchema { found } => Some(*found),
                _ => None,
            };
            let path = dir.join(DAEMON_DB);
            let why = old
                .to_string()
                .replacen("the database", &path.display().to_string(), 1);
            with_attributes(
                py,
                SchemaTooOldError::new_err(why),
                [
                    ("path", path.into_bound_py_any(py)),
                    ("found", found.into_bound_py_any(py)),
                ],
            )
        }
        NodeError::Identity(IdentityError::DbKeyMissing) => PyValueError::new_err(DB_KEY_GONE),
        // What isn't safe, in the Python runtime's words.
        NodeError::Isolation(e) => IsolationError::new_err(e.to_string()),
        NodeError::NoRelay => PyValueError::new_err("the config names no relay"),
        // The keystore's own words, as below.
        NodeError::Identity(IdentityError::KeyStore(e)) => KeystoreError::new_err(e.to_string()),
        NodeError::Identity(_) => PyRuntimeError::new_err("the identity didn't load"),
        NodeError::Storage(_) => PyRuntimeError::new_err("a database didn't open"),
        NodeError::Core(e) => PyRuntimeError::new_err(format!("core: {}", e.kind().as_str())),
        NodeError::Relay(_) => PyRuntimeError::new_err("the relay link didn't open"),
        NodeError::Rng(_) => PyRuntimeError::new_err("no randomness"),
        // The file and what is wrong with it, never what it holds.
        NodeError::Tokens(e @ TokenError::NotPrivate(_)) => {
            PyPermissionError::new_err(e.to_string())
        }
        NodeError::Tokens(e @ TokenError::Io(_)) => PyOSError::new_err(e.to_string()),
        NodeError::CardKeys { path, reason } => PyValueError::new_err(format!(
            "the card keys file {} didn't load: {}",
            path.display(),
            card_keys_reason(reason)
        )),
        // The keystore's own words: what is wrong and what to do, never a
        // key, what an entry holds or a path.
        NodeError::Keystore(e) => KeystoreError::new_err(e.to_string()),
    }
}

/// Why the card keys file didn't load, in our own words: what to fix, never
/// anything read from the file (a key's `kid` among it).
fn card_keys_reason(e: &KeysError) -> String {
    match e {
        KeysError::Unreadable(_) => "it can't be read".to_owned(),
        KeysError::BadAlgorithm(_) => "a key's `alg` can't be used".to_owned(),
        KeysError::PrivateKey { member, .. } => {
            format!("a key holds private key material (`{member}`): pin public keys only")
        }
        // An entry's place and what is wrong with it, nothing it holds.
        KeysError::NotJson
        | KeysError::NotAnObject
        | KeysError::NoKeys
        | KeysError::NotAList
        | KeysError::Empty
        | KeysError::NoUsableKey(_) => e.to_string(),
    }
}

/// `text` with each of the config's URL values shown as the transport's
/// `Debug` shows a URL ([`url_origin`]): its scheme and host when it is
/// well formed and has no `@` after the scheme, else `<redacted>` or
/// `<not a URL>`. A config error quotes the value it refused (as Python's
/// `repr` does, [`py_repr`]), and a relay, webhook, agent or directory URL
/// may carry a password (`user:pass@`) or a token in its path or query,
/// even when it is too malformed to look like a URL. The message is never
/// parsed. Each value is replaced wherever it appears, quoted, and bare
/// unless it is a plain word, longest first. The values replaced are:
/// - every value of a URL key in the tables (`url`, or a key ending in
///   `_url`, at any depth);
/// - every value of an environment variable ending in `_URL`;
/// - any other string in either that holds `://`, `@`, `?` or `#`, a
///   table's key included (an unknown key is quoted bare).
fn redact_urls(
    text: &str,
    tables: &Map<String, Value>,
    environ: &BTreeMap<String, String>,
) -> String {
    fn url_like(v: &str) -> bool {
        v.contains("://") || v.contains(['@', '?', '#'])
    }
    fn strings<'a>(key: &'a str, value: &'a Value, out: &mut Vec<&'a str>) {
        // A key quoted by a refusal (an unknown one) is redacted as a value.
        if url_like(key) {
            out.push(key);
        }
        match value {
            Value::String(s) if key == "url" || key.ends_with("_url") || url_like(s) => {
                out.push(s);
            }
            Value::Array(items) => items.iter().for_each(|v| strings(key, v, out)),
            Value::Object(map) => map.iter().for_each(|(k, v)| strings(k, v, out)),
            _ => {}
        }
    }
    let mut values = Vec::new();
    tables.iter().for_each(|(k, v)| strings(k, v, &mut values));
    values.extend(
        environ
            .iter()
            .filter(|(k, v)| k.ends_with("_URL") || url_like(v))
            .map(|(_, v)| v.as_str()),
    );
    values.retain(|v| !v.is_empty());
    values.sort_by_key(|v| std::cmp::Reverse(v.len()));
    values.dedup();
    let mut out = text.to_owned();
    for value in values {
        let shown = url_origin(value);
        out = out.replace(&py_repr(value), &py_repr(&shown));
        if value.contains(|c: char| !c.is_alphanumeric()) {
            out = out.replace(value, &shown);
        }
    }
    out
}

/// Who holds the lock, as its note names it.
fn holder(name: &str) -> PyResult<Holder> {
    match name {
        "daemon" => Ok(Holder::Daemon),
        "embedded" => Ok(Holder::Embedded),
        "mcp" => Ok(Holder::Mcp),
        _ => Err(PyValueError::new_err("holder is daemon, embedded or mcp")),
    }
}

/// The keys the node opens with, held in memory only: each secret is
/// copied into a buffer wiped when the store drops it. The caller's bytes
/// are the caller's; the binding keeps no copy of its own outside the
/// store.
fn volatile(keys: &Bound<'_, PyDict>) -> PyResult<MemoryKeyStore> {
    let store = MemoryKeyStore::new();
    for (name, secret) in keys.iter() {
        let name: String = name.extract()?;
        let secret = secret
            .cast::<PyBytes>()
            .map_err(|_| PyValueError::new_err("each key is bytes"))?;
        let secret = Zeroizing::new(secret.as_bytes().to_vec());
        store
            .put(&name, &secret)
            .map_err(|_| PyRuntimeError::new_err("a key couldn't be kept"))?;
    }
    Ok(store)
}

/// An open node.
#[derive(Clone)]
struct Open {
    node: Arc<Native>,
    /// Its one router: the server and [`Node::call`] both route through it,
    /// so a request through either counts against the same caps. It holds
    /// the node, so the two go together.
    router: Router<NativeTransport, NodeTimer>,
}

/// How far a node's one start got.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Started {
    No,
    /// One start has the node, and gives its adapters what goes by their
    /// names. It may still fail and leave the node startable.
    Claimed,
    /// Whatever followed: never run a second time.
    Yes,
}

/// A node, as a Python host opens it.
#[pyclass(module = "agentconnect_core._native", weakref)]
pub struct Node {
    /// The node while it is open: the stop takes it.
    node: Mutex<Option<Open>>,
    config: Config,
    started: Mutex<Started>,
    /// The local API's server, once [`Node::serve`] started it.
    server: Mutex<Option<Server>>,
    /// The host's Python adapters' boundary, once [`Node::start`] registered
    /// any: closed, and its dispatcher thread joined, when the node stops.
    boundary: Mutex<Option<Arc<adapters::Boundary>>>,
    /// The stop under way or done, once [`Node::stop`] began one. Its sender
    /// dropped before it ended is a stop that failed.
    stop: Mutex<Option<watch::Receiver<Stop>>>,
    /// The [`Node::call`]s under way, which the stop ends.
    calls: Arc<Calls>,
    /// The timer, on the clock a test drives (`_open_for_testing`);
    /// `None` on the system's time.
    #[cfg(feature = "test-hooks")]
    manual: Option<Arc<agentconnect_runtime::platform::ManualTimer>>,
    /// The API server's own clock, once a test gave it one
    /// ([`Node::_set_api_clock_for_testing`]); `None` on the system's time.
    #[cfg(feature = "test-hooks")]
    api_clock: Mutex<Option<Arc<agentconnect_runtime::platform::ManualTimer>>>,
    /// The host's Python adapters as the node registered them, for
    /// [`Node::_hand_over_for_testing`].
    #[cfg(feature = "test-hooks")]
    python_adapters: Mutex<Vec<Arc<dyn Adapter>>>,
}

/// Where a stop is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stop {
    UnderWay,
    /// It goes on, but one of its steps takes far longer than it may: which.
    Overdue(String),
    Ended,
}

/// What [`Node::open`] reads the config from, as the host gave it.
struct Opening<'a> {
    tables_json: &'a str,
    config_path: PathBuf,
    root_owned: bool,
    environ: BTreeMap<String, String>,
    holder: &'a str,
    /// The relay's REST base URL when it isn't the WebSocket URL's
    /// (`relay_rest_url`, which has no config key): tests only.
    rest_url: Option<String>,
}

impl Opening<'_> {
    /// Open the node on `clock` and `timer`, with `testing`'s seeded
    /// randomness if any: its keys in `volatile_keys`, held in memory, or
    /// with none given in the keystore the config names.
    fn open(
        self,
        py: Python<'_>,
        volatile_keys: Option<&Bound<'_, PyDict>>,
        clock: Arc<dyn Clock>,
        timer: NodeTimer,
        testing: Option<agentconnect_runtime::identity::Seeded>,
    ) -> PyResult<Node> {
        let tables: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(self.tables_json)
                .map_err(|_| PyValueError::new_err("tables_json is a JSON object"))?;
        let mut config =
            Config::from_tables(&tables, self.root_owned, &self.config_path, &self.environ)
                .map_err(|e| {
                    PyValueError::new_err(redact_urls(&e.to_string(), &tables, &self.environ))
                })?;
        if self.rest_url.is_some() {
            config.relay_rest_url = self.rest_url;
        }
        let keys: Option<Arc<dyn KeyStore>> = match volatile_keys {
            Some(given) => Some(Arc::new(volatile(given)?)),
            None => None,
        };
        let options = Options {
            testing,
            holder: holder(self.holder)?,
            keystore_kind: "volatile",
            backoff_rng: None,
        };
        let proxy_env = Env::of(self.environ);
        let opened = py.detach(|| {
            let _entered = rt().enter();
            let transport =
                NativeTransport::for_relay(&config.relay_url, proxy_env).map_err(Err)?;
            let (timer, transport) = (Arc::new(timer), Arc::new(transport));
            match keys {
                Some(keys) => RustNode::open(&config, keys, clock, timer, transport, options),
                // The configured keystore, opened under the data
                // directory's lock; never anything in its place.
                None => RustNode::open_configured(&config, clock, timer, transport, options),
            }
            .map_err(Ok)
        });
        let node = match opened {
            Ok(node) => node,
            Err(Ok(e)) => return Err(open_error(py, &e, &config.data_dir)),
            // What to do about it, as for a config the node refuses.
            Err(Err(e)) => return Err(PyValueError::new_err(e.to_string())),
        };
        let node = Arc::new(node);
        let router = Router::new(Arc::clone(&node));
        Ok(Node {
            node: Mutex::new(Some(Open { node, router })),
            config,
            started: Mutex::new(Started::No),
            server: Mutex::new(None),
            boundary: Mutex::new(None),
            stop: Mutex::new(None),
            calls: Calls::new(),
            #[cfg(feature = "test-hooks")]
            manual: None,
            #[cfg(feature = "test-hooks")]
            api_clock: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            python_adapters: Mutex::new(Vec::new()),
        })
    }
}

/// The host's adapters as registered, refused when one has the name of
/// another, the delivery queue's included, or of the node's own SSE hubs.
fn named_apart(
    registered: &adapters::Registered,
    deliveries: bool,
    sse: bool,
) -> PyResult<BTreeMap<String, bool>> {
    // The event stream reads the node's own hubs only: one under their names
    // would take messages it never streams.
    if let Some(hub) = registered
        .adapters
        .iter()
        .find(|a| [sse::ADAPTER_NAME, sse::RESTRICTED_NAME].contains(&a.name()))
    {
        return Err(PyValueError::new_err(format!(
            "adapter {} has the name of the node's own SSE hub: \
             start the node with sse=True for it",
            py_repr(hub.name())
        )));
    }
    let mut names = BTreeMap::new();
    if deliveries {
        names.insert(ADAPTER_NAME.to_owned(), false);
    }
    if sse {
        names.insert(sse::ADAPTER_NAME.to_owned(), false);
    }
    for adapter in &registered.adapters {
        let restricted = adapter.restricted();
        if names
            .insert(adapter.name().to_owned(), restricted)
            .is_some()
        {
            return Err(PyValueError::new_err(format!(
                "two adapters are named {}",
                py_repr(adapter.name())
            )));
        }
    }
    Ok(names)
}

/// Why the local API can't be served `at` its address, as Python's own
/// calls raise it: the system's error with its number, from which `OSError`
/// picks the subclass (`PermissionError`), and what the runtime refuses
/// itself (a file where the socket goes) by its kind, which has none.
fn serve_error(py: Python<'_>, e: std::io::Error, at: &str) -> PyErr {
    let Some(number) = e.raw_os_error() else {
        return e.into();
    };
    let why = py
        .import("os")
        .and_then(|os| os.call_method1("strerror", (number,)))
        .and_then(|why| why.extract::<String>())
        .unwrap_or_else(|_| e.to_string());
    PyOSError::new_err((
        number,
        format!("the local API can't be served at {at}: {why}"),
    ))
}

#[pymethods]
impl Node {
    /// Open the data directory the config names, from the config file's
    /// tables as the host parsed them (`tables_json`, a JSON object),
    /// `config_path` and `environ` as the config reads them, and whether a
    /// root-owned file gave them (`root_owned`). The host vouches for
    /// `root_owned`, which standing rules need: it is a fact of the file as
    /// the host read it, and the node has only the tables. A later look at
    /// `config_path` could find another file put there since. The relay's
    /// proxy is the one `environ` names too, for as long as the node is open:
    /// the process's own environment isn't read for it.
    ///
    /// Its keys are in the keystore the config names (`daemon.keystore`),
    /// opened once the data directory's lock is held, which is taken only
    /// after the separate-OS-user setup was checked; a keystore that can't
    /// be opened, or that refuses a key, raises `KeystoreError` (a
    /// `RuntimeError`) saying why, and nothing else is opened in its place.
    ///
    /// Raises `DataDirLockedError` when another runtime holds the data
    /// directory, saying which; `DataDirAccessError` (an `OSError`) for
    /// another user's directory; `OSError` for a lock file or a token file
    /// it can't use, `PermissionError` for a token file that isn't this
    /// user's alone; `SchemaTooNewError` for a database newer than this
    /// runtime, `SchemaTooOldError` for one that 0.1.x wrote;
    /// `IsolationError` (a `ValueError`) for a separate-OS-user
    /// setup that isn't safe; `ValueError` for a config or keys it can't
    /// use; and `RuntimeError` otherwise. No error holds a key or a token. A
    /// config the node refuses says why as the Python's config does, which
    /// may quote the host's own value (a relay URL, say).
    #[staticmethod]
    #[pyo3(signature = (tables_json, *, config_path, root_owned, environ, holder="daemon"))]
    #[allow(clippy::needless_pass_by_value)]
    fn open<'py>(
        py: Python<'py>,
        tables_json: &str,
        config_path: PathBuf,
        root_owned: bool,
        environ: BTreeMap<String, String>,
        holder: &str,
    ) -> PyResult<Bound<'py, Self>> {
        let opening = Opening {
            tables_json,
            config_path,
            root_owned,
            environ,
            holder,
            rest_url: None,
        };
        let node = opening.open(
            py,
            None,
            Arc::new(SystemClock),
            NodeTimer::System(TokioTimer),
            None,
        )?;
        crate::exit::opened(py, node)
    }

    /// **Tests only** (the `test-hooks` build): [`Node::open`] with seeded
    /// randomness (`seed`, as the Python runtime's `Options.testing`) and a
    /// clock the test drives, starting at `now_secs` after the Unix epoch
    /// ([`Node::_advance_for_testing`]). `relay_rest_url` is the relay's
    /// REST base URL when the WebSocket URL is a test's proxy that doesn't
    /// pass REST on. `volatile_keys`, if given, are the keys it opens with,
    /// held in memory only (a secret written while it runs is lost when it
    /// stops); with none, it opens the keystore the config names, as
    /// [`Node::open`] does, so a test can reopen it with its keys. Keys and
    /// ids from a seed are guessable; no host opens a node so.
    #[cfg(feature = "test-hooks")]
    #[staticmethod]
    #[pyo3(signature = (tables_json, *, config_path, root_owned, environ, seed, now_secs, volatile_keys=None, holder="daemon", relay_rest_url=None))]
    #[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
    fn _open_for_testing<'py>(
        py: Python<'py>,
        tables_json: &str,
        config_path: PathBuf,
        root_owned: bool,
        environ: BTreeMap<String, String>,
        seed: u64,
        now_secs: f64,
        volatile_keys: Option<&Bound<'_, PyDict>>,
        holder: &str,
        relay_rest_url: Option<String>,
    ) -> PyResult<Bound<'py, Self>> {
        let start = std::time::Duration::try_from_secs_f64(now_secs)
            .map_err(|_| PyValueError::new_err("now_secs is a time after the Unix epoch"))?;
        let clock = Arc::new(FakeClock::new(start));
        let manual = Arc::new(agentconnect_runtime::platform::ManualTimer::new(
            Arc::clone(&clock),
        ));
        let opening = Opening {
            tables_json,
            config_path,
            root_owned,
            environ,
            holder,
            rest_url: relay_rest_url,
        };
        let mut node = opening.open(
            py,
            volatile_keys,
            Arc::clone(&clock) as Arc<dyn Clock>,
            NodeTimer::Test(Arc::clone(&manual)),
            Some(agentconnect_runtime::identity::Seeded::new(seed)),
        )?;
        node.manual = Some(manual);
        crate::exit::opened(py, node)
    }

    /// **Tests only** (the `test-hooks` build): move the clock of a node
    /// opened with [`Node::_open_for_testing`] forward by `seconds`.
    ///
    /// Raises `RuntimeError` for a node on the system clock, `ValueError`
    /// for a negative or unreadable `seconds`.
    #[cfg(feature = "test-hooks")]
    fn _advance_for_testing(&self, py: Python<'_>, seconds: f64) -> PyResult<()> {
        let manual = self
            .manual
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("the node runs on the system clock"))?;
        let by = std::time::Duration::try_from_secs_f64(seconds)
            .map_err(|_| PyValueError::new_err("seconds is a duration"))?;
        // The clock moves and every sleeper now due wakes. The timer's
        // lock is taken without the GIL, so a thread that holds it never
        // waits on Python.
        py.detach(|| manual.advance(by));
        Ok(())
    }

    /// **Tests only** (the `test-hooks` build): [`Node::_advance_for_testing`]
    /// if the node hands nothing to an adapter now, and whether it did; a
    /// hand-over under way would be cut off by a jump past its timeout.
    ///
    /// Raises as [`Node::_advance_for_testing`] does, and `RuntimeError` for a
    /// node that isn't running.
    #[cfg(feature = "test-hooks")]
    fn _advance_between_hand_overs_for_testing(
        &self,
        py: Python<'_>,
        seconds: f64,
    ) -> PyResult<bool> {
        let manual = self
            .manual
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("the node runs on the system clock"))?;
        let by = std::time::Duration::try_from_secs_f64(seconds)
            .map_err(|_| PyValueError::new_err("seconds is a duration"))?;
        let node = self.running(py)?;
        Ok(py.detach(|| node.between_hand_overs_for_tests(|| manual.advance(by))))
    }

    /// **Tests only** (the `test-hooks` build): have [`Node::serve`] take the
    /// API server's deadlines, and its certificate's dates and renewal, from
    /// a clock of its own, which starts at `now_secs` after the Unix epoch
    /// and moves only with [`Node::_advance_api_for_testing`]. The clock the
    /// node itself runs on is another.
    ///
    /// Raises `RuntimeError` once the node serves, `ValueError` for an
    /// unreadable `now_secs`.
    #[cfg(feature = "test-hooks")]
    fn _set_api_clock_for_testing(&self, py: Python<'_>, now_secs: f64) -> PyResult<()> {
        let clock = testing::api_clock(now_secs)?;
        // The server's lock is held, so `serve` can't read the clock between.
        let server = lock_attached(py, &self.server);
        if server.is_some() {
            return Err(PyRuntimeError::new_err("the node serves already"));
        }
        *lock_attached(py, &self.api_clock) = Some(clock);
        Ok(())
    }

    /// **Tests only** (the `test-hooks` build): move the API server's test
    /// clock forward by `seconds`.
    ///
    /// Raises `RuntimeError` when it has none, `ValueError` for a negative
    /// or unreadable `seconds`.
    #[cfg(feature = "test-hooks")]
    fn _advance_api_for_testing(&self, py: Python<'_>, seconds: f64) -> PyResult<()> {
        let by = Duration::try_from_secs_f64(seconds)
            .map_err(|_| PyValueError::new_err("seconds is a duration"))?;
        let clock = self.api_test_clock(py)?;
        py.detach(|| clock.advance(by));
        Ok(())
    }

    /// **Tests only** (the `test-hooks` build): how many of the API server's
    /// sleeps wait on its test clock: the certificate's renewal, and each
    /// open connection's deadline. It answers after the node stopped too.
    ///
    /// Raises `RuntimeError` when the server has no test clock.
    #[cfg(feature = "test-hooks")]
    fn _api_sleepers_for_testing(&self, py: Python<'_>) -> PyResult<usize> {
        Ok(self.api_test_clock(py)?.waiting())
    }

    /// **Tests only** (the `test-hooks` build): make the node's next pass of
    /// the failpoint `name` fail (`"raise"`), cut the node off there
    /// (`"crash"`) or kill this process (`"kill"`). `core.<point>` is one of
    /// its core's: a failure of the store there, or a panic.
    ///
    /// Raises `ValueError` for a failpoint the node or its core doesn't have.
    #[cfg(feature = "test-hooks")]
    fn _arm_node_failpoint_for_testing(
        &self,
        py: Python<'_>,
        name: &str,
        action: &str,
    ) -> PyResult<()> {
        let node = self.running(py)?;
        py.detach(|| testing::arm(&node, name, action))
    }

    /// **Tests only** (the `test-hooks` build): have the node ask its groups
    /// for a way back when it is out of sync, as no release does yet. Between
    /// the open and the start, each time the node is opened. No release may do
    /// it before a node that came back sends nothing of its agent's until the
    /// group is confirmed (ADR-014).
    ///
    /// Raises `RuntimeError` for a node that was started, and for one that is
    /// in a group which it joined without this.
    #[cfg(feature = "test-hooks")]
    fn _enable_resync_for_testing(&self, py: Python<'_>) -> PyResult<()> {
        let node = self.running(py)?;
        let started = lock_attached(py, &self.started);
        if *started != Started::No {
            return Err(PyRuntimeError::new_err("the node was started already"));
        }
        py.detach(|| node.enable_resync_for_tests())
            .map_err(PyRuntimeError::new_err)
    }

    /// **Tests only** (the `test-hooks` build): the node's failpoints that
    /// fired, in order, then its core's as `core.<point>`.
    #[cfg(feature = "test-hooks")]
    fn _node_failpoints_fired_for_testing(&self, py: Python<'_>) -> PyResult<Vec<String>> {
        let node = self.running(py)?;
        Ok(py.detach(|| node.fired_for_tests()))
    }

    /// **Tests only** (the `test-hooks` build): the state of the inbox row
    /// recorded under `(sender, msg_id)`, or `None`. A read only, with the
    /// GIL released while it waits for the node's store.
    #[cfg(feature = "test-hooks")]
    fn _inbox_state_for_testing(
        &self,
        py: Python<'_>,
        sender: &str,
        msg_id: &str,
    ) -> PyResult<Option<String>> {
        let node = self.running(py)?;
        py.detach(|| testing::inbox_state(&node, sender, msg_id))
    }

    /// **Tests only** (the `test-hooks` build): queue an inner message past
    /// the sender's own checks, as a peer that doesn't enforce them would
    /// send it. `fields` is a JSON object: its `kind` and `body`, and any
    /// other field of the inner message in place of the instance's own. The
    /// outbox seals and sends it. Its message id.
    ///
    /// Raises `ValueError` when `fields` isn't a JSON object.
    #[cfg(feature = "test-hooks")]
    fn _queue_inner_for_testing(
        &self,
        py: Python<'_>,
        group_id: &str,
        fields: &str,
    ) -> PyResult<String> {
        let node = self.running(py)?;
        py.detach(|| testing::queue_inner(&node, group_id, fields))
    }

    /// **Tests only** (the `test-hooks` build): hand the registered Python
    /// adapter `name` one delivery (`view` and `delivery` as JSON text),
    /// as the delivery worker does after its own check; the awaitable
    /// resolves to `"ack"` or `"retry"`.
    #[cfg(feature = "test-hooks")]
    fn _hand_over_for_testing<'py>(
        &self,
        py: Python<'py>,
        name: &str,
        view: &str,
        delivery: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let parse = |text: &str| {
            agentconnect_runtime::pyjson::loads(text.as_bytes(), 64)
                .map_err(|_| PyValueError::new_err("not JSON"))
        };
        let (view, delivery) = (parse(view)?, parse(delivery)?);
        let adapter = lock_attached(py, &self.python_adapters)
            .iter()
            .find(|a| a.name() == name)
            .cloned()
            .ok_or_else(|| PyValueError::new_err("no Python adapter of that name"))?;
        let outcome = adapter.deliver(&view, &delivery).outcome;
        crate::exit::future_into_py(py, async move {
            Ok(match outcome.await {
                agentconnect_runtime::delivery::Outcome::Ack => "ack",
                agentconnect_runtime::delivery::Outcome::Retry => "retry",
            })
        })
    }

    /// **Tests only** (the `test-hooks` build): the group's state
    /// fingerprint, its epoch authenticator, as the Python client's
    /// `_state_fingerprint_for_testing` gives it; `None` for a group the
    /// core doesn't hold. A read only.
    #[cfg(feature = "test-hooks")]
    fn _state_fingerprint_for_testing<'py>(
        &self,
        py: Python<'py>,
        group_id: &str,
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let node = self.running(py)?;
        // The core's lock can be held by the node's own work: wait for it
        // without the GIL, so the test's other Python threads run meanwhile.
        let fingerprint = py.detach(|| testing::state_fingerprint(&node, group_id))?;
        Ok(fingerprint.map(|f| PyBytes::new(py, &f)))
    }

    /// **Tests only** (the `test-hooks` build): how many seconds the clock
    /// of a node opened with [`Node::_open_for_testing`] is from its
    /// earliest waiting sleeper, or `None` when nothing waits: `0` when one
    /// is due now. A test advances by it to run what waits next. A guard
    /// isn't counted: the look at the connection, the end of a take's wait.
    ///
    /// Raises `RuntimeError` for a node on the system clock.
    #[cfg(feature = "test-hooks")]
    fn _next_wake_for_testing(&self, py: Python<'_>) -> PyResult<Option<f64>> {
        let manual = self
            .manual
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("the node runs on the system clock"))?;
        // The timer's lock, without the GIL, as an advance takes it.
        let due = py.detach(|| {
            manual.next_wake().map(|at| {
                at.duration_since(agentconnect_runtime::platform::Timer::now(&**manual))
                    .unwrap_or_default()
            })
        });
        Ok(due.map(|d| d.as_secs_f64()))
    }

    /// This node's identity.
    #[getter]
    fn me(&self, py: Python<'_>) -> PyResult<String> {
        Ok(self.running(py)?.me())
    }

    /// Where the local API is served (`ApiServer.address`): the socket's
    /// path, or `https://127.0.0.1:<port>` on loopback TCP; `None` while it
    /// isn't served.
    #[getter]
    fn address(&self, py: Python<'_>) -> Option<String> {
        lock_attached(py, &self.server)
            .as_ref()
            .map(Server::address)
    }

    /// The ids an in-process agent's handlers finished with (the Python's
    /// `Runtime.handled`). Take it while the node is open: it goes on
    /// answering while the node stops, until its databases close. Raises
    /// `RuntimeError` once the stop was called.
    #[getter]
    fn handled(&self, py: Python<'_>) -> PyResult<HandledIds> {
        Ok(HandledIds {
            node: Arc::downgrade(&self.running(py)?),
        })
    }

    /// Whether the node is open: started or not, and not yet stopped.
    #[getter]
    fn is_open(&self, py: Python<'_>) -> bool {
        lock_attached(py, &self.node).is_some()
    }

    /// Start the node: run its workers and its listing manager. Whether
    /// rules count and whether a restricted tier is served is what the open
    /// found of the config, nothing a host says. With
    /// `deliveries`, the node's delivery queue is its adapter (`mcp`, the
    /// MCP host's), and its delivery workers hand it each message; without
    /// it, no adapter runs. A host with Python adapters calls
    /// `start_with_adapters` instead.
    ///
    /// With `sse`, the node's own SSE hub is one of its adapters (`sse`), and
    /// the event stream (`GET /v0/events` as `text/event-stream`) reads it;
    /// when the config has restricted users the tier's hub, on a feed of its
    /// own, is too (`restricted-sse`). Without, the stream answers 409
    /// `no_sse_adapter`. The host passes it when the config lists `sse`, as
    /// the Python daemon builds its adapters.
    ///
    /// With `sse`, a group delivers to the adapters the config lists; without,
    /// to the delivery queue only, or to nothing.
    ///
    /// Raises `RuntimeError` when the node was started already or stopped.
    #[pyo3(signature = (*, deliveries=false, sse=false))]
    fn start(&self, py: Python<'_>, deliveries: bool, sse: bool) -> PyResult<()> {
        self.launch(py, (deliveries, sse), None).map(drop)
    }

    /// `start`, with the host's Python adapters. The node starts in the
    /// call. What the call answers is for the host to await: it runs each
    /// adapter's own start (`on_outbound`), in order, giving it a send that
    /// is this adapter's alone. One that fails ends the wait with its
    /// error, and the host stops the node, as after any start that failed.
    /// No adapter is given a delivery or an event before all of them have
    /// returned, so one that isn't ready can't acknowledge what it can't act
    /// on yet; an `on_outbound` mustn't wait for a delivery itself.
    ///
    /// `adapters` are each the adapter's node face
    /// (`agentconnect._node_adapter.NodeAdapter`), given each delivery and
    /// event on the running asyncio loop this is called from. One with
    /// `withdraw`, `bind_store` or `bind_clock` is refused; the refusal
    /// goes by those names only, and keeping nothing otherwise is the
    /// adapter's author's promise. One that waits before it hands a
    /// delivery over (`bind_deliverable`) is given the node's check of
    /// whether it is still due, and one that keeps its events until a
    /// callback took them (`bind_events`) its own queue in the node's store.
    /// A group delivers to the adapters the config lists (`daemon.adapters`,
    /// else `daemon.default_adapter`), as the Python runtime does.
    ///
    /// `deliver_to` names the adapters a group goes to, in order, the
    /// host's own names included, which the config can't say. A config that
    /// lists adapters wins: only those can be named. With no names, or an
    /// empty list, a group goes where the config says; one that lists none
    /// means the first adapter registered, the node's own queue and event
    /// stream before the host's.
    /// A group's own list, and a restricted tier's endpoints, stay above it.
    ///
    /// Raises `ValueError` for an adapter that can't register (naming it,
    /// and the hook, or the delivery queue's name, which none may have), one
    /// named as the node's own SSE hubs are, whether or not they start, two
    /// adapters of one name, or a `deliver_to` name that none of them has,
    /// that is a restricted tier's endpoint, that is given twice or that the
    /// config leaves out, before anything starts; `RuntimeError` without a
    /// running loop, and
    /// when the node was started already or stopped.
    #[pyo3(signature = (adapters, *, deliveries=false, sse=false, deliver_to=None))]
    fn start_with_adapters<'py>(
        &self,
        py: Python<'py>,
        adapters: Vec<Py<PyAny>>,
        deliveries: bool,
        sse: bool,
        deliver_to: Option<Vec<String>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let (boundary, starts) = self
            .launch(py, (deliveries, sse), Some((&adapters, deliver_to)))?
            .ok_or_else(|| PyRuntimeError::new_err("the adapters didn't start"))?;
        let node = Arc::downgrade(&self.running(py)?);
        boundary.starts(py, starts, node)
    }

    /// The node's delivery queue, which the MCP host's sessions take from:
    /// take, ack and release only. Its withdrawal is the node's, in the
    /// step that ends a connection.
    ///
    /// Raises `RuntimeError` when the node is stopped.
    fn delivery_queue(&self, py: Python<'_>) -> PyResult<DeliveryQueue> {
        Ok(DeliveryQueue {
            queue: self.running(py)?.delivery_queue(),
        })
    }

    /// Serve the local API on the node's socket (`ApiServer.start`): the
    /// runtime's own server and route table over this node, on the socket
    /// the config names (`api.socket`, or `agentconnectd.sock` in the data
    /// directory, or the agents' directory in the separate-OS-user mode).
    /// With `api.tcp_port` set it serves `127.0.0.1:<port>` instead, over
    /// TLS with the certificate kept in the data directory, which clients
    /// pin (`api-tls.crt`, `api-tls.key`, `api-tls.sha256`), renewed while
    /// it runs; `address` says where.
    /// The socket is bound as the Python daemon binds it: mode 0600, in a
    /// private directory where its path is too long, never over a file
    /// that isn't a socket; with the mode on, each connection is let in by
    /// the peer gate the open checked and made. Each request is admitted by its
    /// token. Stopping the node stops the server and removes the socket.
    ///
    /// Raises `RuntimeError` before the node started, after it stopped, or
    /// when it serves already; and `OSError` for a socket it can't bind, with
    /// the system's `errno` and as its subclass.
    fn serve(&self, py: Python<'_>) -> PyResult<()> {
        // The server's lock first, as `stop` takes it: a stop can't slip in
        // between reading the node and keeping the server it starts.
        let mut server = lock_attached(py, &self.server);
        let Open { node, router } = self.opened(py)?;
        if *lock_attached(py, &self.started) != Started::Yes {
            return Err(PyRuntimeError::new_err("the node serves once it started"));
        }
        if server.is_some() {
            return Err(PyRuntimeError::new_err("the node serves already"));
        }
        let gate = node.gate();
        let tcp_port = u16::try_from(self.config.api_tcp_port)
            .map_err(|_| PyValueError::new_err("api.tcp_port must be 0..65535"))?;
        let (socket, data_dir) = (self.config.socket_path(), self.config.data_dir.clone());
        let at = if tcp_port == 0 {
            socket.display().to_string()
        } else {
            format!("127.0.0.1:{tcp_port}")
        };
        let timer = Arc::new(self.api_timer(py));
        // The bind, and on loopback TCP the certificate (a key made, files
        // written), without the GIL.
        let started = py
            .detach(|| {
                let _entered = rt().enter();
                if tcp_port == 0 {
                    Server::start(&socket, router, gate, timer)
                } else {
                    Server::start_tcp(tcp_port, &data_dir, router, gate, timer)
                }
            })
            .map_err(|e| serve_error(py, e, &at))?;
        *server = Some(started);
        Ok(())
    }

    /// Stop the node (`Runtime.stop`): give queued sends up to `flush`
    /// seconds to go out while the relay is connected, the local API still
    /// answering meanwhile, then stop the API's server and the node: its
    /// workers end, both databases close and the data directory's lock is
    /// released, all before the awaitable resolves. What hasn't gone out
    /// stays in the outbox for the next start. Stopping a stopped node does
    /// nothing.
    ///
    /// Every [`Node::call`] still waiting ends first, before the flush, with
    /// `CallInterruptedError`, and none begins from here on.
    ///
    /// Cancelled, the awaitable ends at once, and the stop goes on without
    /// it: the rest of the flush is skipped, and every later step runs. So
    /// the databases may still be open and the data directory locked when a
    /// cancelled stop's caller goes on, where `Runtime.stop` ends only once
    /// both are let go. A stop called while another is under way waits for
    /// that one's end (its own `flush` counts for nothing): a host that cuts
    /// the flush short cancels its stop, then awaits another. Cancelling
    /// one that only waits changes nothing for the stop under way.
    ///
    /// The Python adapters' calls still running after that get `grace`
    /// seconds to finish before they are cancelled (`None`: the node's own
    /// 5 s): 0 for a host that has waited for its handlers itself.
    ///
    /// Raises `ValueError` for a `flush` or `grace` that is no length of
    /// time; none is waited for at 0 or below. Raises `StopOverdueError` when a
    /// step of the stop lasts 10 s past its own limit, which the log names
    /// after 5 s: the stop goes on in the background then, and the data
    /// directory stays locked until it ends.
    #[pyo3(signature = (*, flush=STOP_FLUSH.as_secs_f64(), grace=None))]
    fn stop<'py>(
        &self,
        py: Python<'py>,
        flush: f64,
        grace: Option<f64>,
    ) -> PyResult<Bound<'py, PyAny>> {
        // Refused before anything is taken: the node goes on.
        let flush = seconds("flush", flush)?;
        let grace = grace.map(|g| seconds("grace", g)).transpose()?;
        let (waiting, cancelled) = oneshot::channel::<()>();
        let ended = self.begin_stop(py, flush, grace, cancelled);
        crate::exit::future_into_py(py, async move {
            let _waiting = waiting; // dropped with this future: cancelled
            stop_ended(ended).await
        })
    }

    /// Serve one local-API request on the node as a client on its socket
    /// sends it: `method`, `target` (the path and its query), the token it
    /// presents (`None` for none) and `body` (`None` for none). It goes
    /// through the server's head parsing and the router, as a request on the
    /// socket does, so who a route lets in is the router's table's alone and
    /// nothing given here can widen it. `restricted_socket` picks the socket,
    /// and the caller is the peer that socket's token is for, as the gate
    /// admits it: the human's token is taken on the main socket, the
    /// restricted tier's on the restricted one. Answers `(status, json)`: the
    /// route's answer, or `{code, message}` as the server writes a refusal.
    ///
    /// Raises `RuntimeError` when called from inside the binding's own
    /// runtime, where waiting on it would deadlock, and once the node is
    /// stopped: that call never ran. Raises `CallInterruptedError`, a
    /// `RuntimeError` too, when the node stops while the call waits. It ends
    /// where it is: the relay may have its request, and what it wrote before
    /// stays, so it may have taken effect.
    #[pyo3(signature = (method, target, *, token, restricted_socket, body=None))]
    fn call<'py>(
        &self,
        py: Python<'py>,
        method: &str,
        target: &str,
        token: Option<String>,
        restricted_socket: bool,
        body: Option<&[u8]>,
    ) -> PyResult<(u16, Bound<'py, PyBytes>)> {
        let token = token.map(Zeroizing::new);
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(PyRuntimeError::new_err(
                "Node.call runs on a Python thread, not inside the binding's runtime",
            ));
        }
        // Counted before it takes the node: a stop waits for every call that
        // has it, whichever of them comes first.
        let under_way = self.calls.begin().ok_or_else(stopped_error)?;
        let router = self.opened(py)?.router;
        #[cfg(feature = "test-hooks")]
        py.detach(drop_gate::wait);
        let request = Call {
            method,
            target,
            token: token.as_ref().map(|t| t.as_str()),
            restricted_socket,
            body: body.unwrap_or_default().to_vec(),
        };
        let answer = py
            .detach(move || {
                let answer = rt().block_on(under_way.run(routed(&router, request)));
                // It holds the node: gone before the call is off the count,
                // which the stop waits for.
                drop(router);
                drop(under_way);
                answer
            })
            .ok_or_else(|| {
                CallInterruptedError::new_err(
                    "the node stopped while the call was under way: it may have taken effect",
                )
            })?;
        Ok((
            answer.status,
            PyBytes::new(py, dumps(&answer.payload).as_bytes()),
        ))
    }

    fn __repr__(&self, py: Python<'_>) -> String {
        let state = if !self.is_open(py) {
            "stopped"
        } else if *lock_attached(py, &self.started) == Started::Yes {
            "running"
        } else {
            "open"
        };
        format!("Node({state})")
    }
}

/// One request for [`Node::call`]. Its `Debug` names no value: the token
/// is one.
struct Call<'r> {
    method: &'r str,
    target: &'r str,
    token: Option<&'r str>,
    restricted_socket: bool,
    body: Vec<u8>,
}

impl std::fmt::Debug for Call<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Call")
    }
}

/// The answer to `call` on `node`: its head parsed as the server parses
/// one, then routed and run by the router, as a request on the socket is.
async fn routed(router: &Router<NativeTransport, NodeTimer>, call: Call<'_>) -> Answer {
    // None may end its line early: a space, CR or LF in the method or the
    // target, or any control character in the token, would let the caller
    // write a header of its own.
    let unsafe_char = |c: char| c == ' ' || c == '\r' || c == '\n';
    if call.method.contains(unsafe_char)
        || call.target.contains(unsafe_char)
        || call.token.is_some_and(|t| t.chars().any(char::is_control))
    {
        let (status, code, message) = Bad::Malformed.answer();
        return Answer::error(status, code, message);
    }
    let authorization = Zeroizing::new(
        call.token
            .map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n")),
    );
    let text = Zeroizing::new(format!(
        "{} {} HTTP/1.1\r\n{}Content-Length: {}\r\n\r\n",
        call.method,
        call.target,
        authorization.as_str(),
        call.body.len(),
    ));
    let mut head = match head::parse(text.as_bytes()) {
        Ok(head) => head,
        Err(bad) => {
            let (status, code, message) = bad.answer();
            return Answer::error(status, code, message);
        }
    };
    let conn = Conn {
        restricted: call.restricted_socket,
        peer: None,
        human_allowed: !call.restricted_socket,
        restricted_allowed: call.restricted_socket,
    };
    let routed = router.route(&head, &conn);
    // The router keeps the token it admitted: the head's copy goes now.
    for (_, value) in &mut head.headers {
        value.zeroize();
    }
    match routed {
        Err(refused) => refused,
        Ok(routed) => router
            .run(routed, call.body, Watch::detached())
            .await
            // A detached watch's client never leaves, so it is answered.
            .unwrap_or_else(|| Answer::error(500, "internal", "internal error")),
    }
}

impl Node {
    /// Begin the stop, or join the one under way: what this returns tells
    /// where it is. `cancelled` resolving cuts the flush short.
    fn begin_stop(
        &self,
        py: Python<'_>,
        flush: Duration,
        grace: Option<Duration>,
        cancelled: oneshot::Receiver<()>,
    ) -> watch::Receiver<Stop> {
        // Both taken under the server's lock, as `serve` reads them.
        // Whether a stop is under way is read and set under it too: of two
        // at once, one stops the node and the other waits for it.
        let mut taken = lock_attached(py, &self.server);
        let mut stop = lock_attached(py, &self.stop);
        if let Some(ended) = stop.clone() {
            // Let go before Python runs: it may give another thread the GIL.
            drop((stop, taken));
            return ended;
        }
        let (end, ended) = watch::channel(Stop::UnderWay);
        *stop = Some(ended.clone());
        let open = lock_attached(py, &self.node).take();
        // Its router goes now, so the stop's last reference is the node's own.
        let (server, node) = (taken.take(), open.map(|open| open.node));
        drop((stop, taken));
        self.calls.stop();
        let calls = Arc::clone(&self.calls);
        #[cfg(feature = "test-hooks")]
        let manual = self.manual.clone();
        let boundary = lock_attached(py, &self.boundary).take();
        let stopping = crate::exit::stopping();
        if let Some(node) = &node {
            node.stop_step(step::HOST_CALLS, Duration::ZERO);
        }
        let end = watched(node.as_ref(), end);
        // A task of its own: a cancelled awaitable drops its future, and a
        // stop dropped part way would leave the workers running and the
        // data directory locked.
        node::apart(rt().handle(), async move {
            // The calls before anything they use: one ended part way still
            // has the node to let go of what it holds.
            calls.ended().await;
            // The flush before the server: what the API answers meanwhile
            // is as true as before the stop.
            if let Some(node) = &node {
                node.stop_step(step::FLUSH, flush);
                #[cfg(feature = "test-hooks")]
                let flushed = flush_test_node(node, manual.as_deref(), flush);
                #[cfg(not(feature = "test-hooks"))]
                let flushed = node.flush(flush);
                tokio::select! {
                    () = flushed => {}
                    _ = cancelled => {}
                }
            }
            // Then the server, before the node: no request reaches a node
            // whose workers are ending.
            if let Some(server) = server {
                if let Some(node) = &node {
                    node.stop_step(step::API_SERVER, Duration::from_millis(STOP_GRACE_MS));
                }
                server.stop().await;
            }
            if let Some(node) = node {
                #[cfg(feature = "test-hooks")]
                stop_test_node(node, manual, grace).await;
                #[cfg(not(feature = "test-hooks"))]
                stopped(node, grace).await;
            }
            // Its handlers have stopped, or were given up on by the gate's
            // deadlines: the dispatcher's thread ends and is joined, off the
            // runtime's workers.
            closed(boundary).await;
            end.send_replace(Stop::Ended);
            drop(stopping);
        });
        ended
    }

    /// Begin the stop as the interpreter exits, for a host that didn't:
    /// without a flush, and with the adapters' closes only started, as no
    /// loop runs them any more. The exit waits for it to end.
    pub(crate) fn stop_at_exit(&self, py: Python<'_>) {
        if let Some(boundary) = lock_attached(py, &self.boundary).as_ref() {
            boundary.leave();
        }
        let (_, cancelled) = oneshot::channel();
        self.begin_stop(py, Duration::ZERO, None, cancelled);
    }

    /// Start the node, for `start` and `start_with_adapters`: with
    /// `adapters`, their boundary and their own starts, still to be run.
    fn launch(
        &self,
        py: Python<'_>,
        (deliveries, sse): (bool, bool),
        adapters: Option<HostAdapters<'_>>,
    ) -> PyResult<Option<(Arc<adapters::Boundary>, Vec<adapters::Start>)>> {
        let node = self.running(py)?;
        let config = self.config.adapter_names();
        // The host's adapters are read and refused before anything starts,
        // so a refused one leaves the node as it was, startable; and before
        // the start's lock is taken, as reading them calls into Python, which
        // may let another thread's start take the GIL meanwhile.
        let python = if let Some((adapters, deliver_to)) = adapters {
            // Each delivery is checked again at its handler's start, on the
            // loop thread: the worker's check came earlier, in a step of its
            // own, and a revoke may have committed since.
            let weak = Arc::downgrade(&node);
            let checked = weak.clone();
            let deliverable: adapters::Deliverable =
                Arc::new(move |group, sender, instance, msg_id| {
                    let node = checked.upgrade().ok_or(())?;
                    node.deliverable(group, sender, instance, msg_id)
                        .map_err(drop)
                });
            let boundary = adapters::Boundary::start(py, Some(deliverable))?;
            let registered =
                adapters::register_all(py, adapters, &boundary, &weak).and_then(|registered| {
                    let names = named_apart(&registered, deliveries, sse)?;
                    // An empty list names nothing, as none given.
                    let named = deliver_to
                        .filter(|to| !to.is_empty())
                        .map(|to| checked_names(to, &names, &config))
                        .transpose()?;
                    Ok((registered, named))
                });
            match registered {
                Ok((registered, named)) => Some((boundary, registered, named)),
                Err(e) => {
                    py.detach(|| boundary.close());
                    return Err(e);
                }
            }
        } else {
            None
        };
        // Claimed before the adapters get what goes by their names: a second
        // start's never hold what is the running ones'. Bound without the
        // lock, as that calls into Python too.
        let claimed = {
            let mut started = lock_attached(py, &self.started);
            let first = *started == Started::No;
            if first {
                *started = Started::Claimed;
            }
            first
        };
        let bound = if !claimed {
            Err(PyRuntimeError::new_err("a node starts once"))
        } else if let Some((_, registered, _)) = &python {
            // A stop may have taken the node while Python ran.
            adapters::bind_named(py, registered, &Arc::downgrade(&node))
                .and_then(|()| self.running(py).map(drop))
        } else {
            Ok(())
        };
        let mut started = lock_attached(py, &self.started);
        if let Err(e) = bound {
            if claimed {
                *started = Started::No;
            }
            drop(started);
            if let Some((boundary, _, _)) = python {
                py.detach(|| boundary.close());
            }
            return Err(e);
        }
        // Started from here, whatever follows: a start that fails part way
        // may have spawned workers, and is never run a second time. The
        // boundary is kept from here too, so the stop closes it whatever
        // fails below.
        *started = Started::Yes;
        if let Some((boundary, _, _)) = &python {
            *lock_attached(py, &self.boundary) = Some(Arc::clone(boundary));
            node.defer_adapters_ready();
        }
        let spawn = TokioSpawn::new(rt().handle().clone());
        let _entered = rt().enter();
        // Before the workers: a journalled or arriving Welcome that answers a
        // knock of this node asks it.
        node.start_knocker(&self.config);
        node.start(&spawn);
        node.start_listings(&self.config, &spawn)
            .map_err(|_| PyRuntimeError::new_err("the listings didn't start"))?;
        // The adapters start whatever the host has, none included, as the
        // Python runtime starts its deliveries: a group's view reads them.
        let (mut adapters, mut names): (Vec<Arc<dyn Adapter>>, Vec<String>) = if deliveries {
            (vec![node.delivery_queue()], vec![ADAPTER_NAME.to_owned()])
        } else {
            (Vec::new(), Vec::new())
        };
        if sse {
            adapters.push(node.sse_hub(false));
            if !self.config.isolation_restricted_users.is_empty() {
                adapters.push(node.sse_hub(true));
            }
        }
        if sse {
            names.clone_from(&config);
        }
        let mut starting = None;
        if let Some((boundary, registered, named)) = python {
            #[cfg(feature = "test-hooks")]
            lock_attached(py, &self.python_adapters).clone_from(&registered.adapters);
            adapters.extend(registered.adapters);
            names = named.unwrap_or(config);
            starting = Some((boundary, registered.starts));
        }
        let spawn: Arc<dyn Spawn> = Arc::new(spawn);
        let settings = Settings {
            // 1 to 3600: the config refuses any other.
            timeout: Duration::from_secs(self.config.sdk_handler_timeout.unsigned_abs()),
            ..Settings::default()
        };
        node.start_adapters(adapters, settings, names, &spawn)
            .map_err(|_| PyRuntimeError::new_err("the adapters didn't start"))?;
        Ok(starting)
    }

    /// What the API server takes its deadlines and its certificate's dates
    /// from: the system's time, whatever clock a test node's routes read,
    /// unless a test gave the server its own.
    #[cfg_attr(
        not(feature = "test-hooks"),
        allow(clippy::unused_self, unused_variables)
    )]
    fn api_timer(&self, py: Python<'_>) -> NodeTimer {
        #[cfg(feature = "test-hooks")]
        if let Some(clock) = &*lock_attached(py, &self.api_clock) {
            return NodeTimer::Test(Arc::clone(clock));
        }
        NodeTimer::System(TokioTimer)
    }

    /// The API server's test clock.
    #[cfg(feature = "test-hooks")]
    fn api_test_clock(
        &self,
        py: Python<'_>,
    ) -> PyResult<Arc<agentconnect_runtime::platform::ManualTimer>> {
        lock_attached(py, &self.api_clock)
            .clone()
            .ok_or_else(|| PyRuntimeError::new_err("the API server runs on the system clock"))
    }

    fn opened(&self, py: Python<'_>) -> PyResult<Open> {
        lock_attached(py, &self.node)
            .clone()
            .ok_or_else(stopped_error)
    }

    fn running(&self, py: Python<'_>) -> PyResult<Arc<Native>> {
        Ok(self.opened(py)?.node)
    }
}

/// Wait for the stop that `ended` tells of, or until it is overdue.
async fn stop_ended(mut ended: watch::Receiver<Stop>) -> PyResult<()> {
    let at = ended.wait_for(|e| *e != Stop::UnderWay).await;
    match at.as_deref() {
        Ok(Stop::Overdue(what)) => Err(StopOverdueError::new_err(format!(
            "the stop still waits for {what}; it goes on in the background, and the \
             data directory stays locked until it ends"
        ))),
        Ok(_) => Ok(()),
        Err(_) => Err(PyRuntimeError::new_err("the node's stop failed")),
    }
}

/// `end` for the stop of `node`, which its watch marks as overdue from a task
/// of its own: a stop blocked in the store can't tell by itself.
fn watched(node: Option<&Arc<Native>>, end: watch::Sender<Stop>) -> Arc<watch::Sender<Stop>> {
    let end = Arc::new(end);
    if let Some(node) = node {
        let overdue = node.stop_watch().overdue();
        let (told, mut ended) = (Arc::downgrade(&end), end.subscribe());
        rt().spawn(async move {
            tokio::select! {
                biased;
                // Ended, or failed: the stop's sender is gone.
                _ = ended.wait_for(|e| *e == Stop::Ended) => {}
                what = overdue => {
                    if let Some(told) = told.upgrade() {
                        told.send_if_modified(|e| {
                            let late = *e == Stop::UnderWay;
                            if late {
                                *e = Stop::Overdue(what);
                            }
                            late
                        });
                    }
                }
            }
        });
    }
    end
}

/// What `m` holds, for its only user.
fn unlocked<T>(m: &mut Mutex<T>) -> &mut T {
    m.get_mut().unwrap_or_else(PoisonError::into_inner)
}

fn stopped_error() -> PyErr {
    PyRuntimeError::new_err("the node is stopped")
}

/// A length of time a host gives in seconds; none at 0 or below.
fn seconds(name: &str, given: f64) -> PyResult<Duration> {
    if given <= 0.0 {
        return Ok(Duration::ZERO);
    }
    Duration::try_from_secs_f64(given)
        .map_err(|_| PyValueError::new_err(format!("{name} must be a number of seconds")))
}

/// Stop `node` and wait until nothing holds it: its databases close and the
/// lock goes with the last reference.
async fn stopped(node: Arc<Native>, grace: Option<Duration>) {
    node.stop_within(grace).await;
    drop(node);
}

/// End the adapters' dispatcher and join its thread, off the runtime's
/// workers.
async fn closed(boundary: Option<Arc<adapters::Boundary>>) {
    if let Some(boundary) = boundary {
        let _ = tokio::task::spawn_blocking(move || boundary.close()).await;
    }
}

/// How long a test node's flush or stop may last on the system's time before
/// its manual timer is moved to the next wait due. A relay on this machine
/// answers a send, and an adapter closes, well within it: so the clock stands
/// still unless something isn't going to end by itself.
#[cfg(feature = "test-hooks")]
const DRIVE_TICK: Duration = Duration::from_secs(1);

/// [`RustNode::flush`], for a node that may run on a test's clock, whose
/// limit would otherwise never pass once the test only awaits the stop.
#[cfg(feature = "test-hooks")]
async fn flush_test_node(
    node: &Arc<Native>,
    manual: Option<&agentconnect_runtime::platform::ManualTimer>,
    within: Duration,
) {
    match manual {
        Some(manual) => {
            manual
                .drive(node.flush(within), within.max(DRIVE_TICK))
                .await
        }
        None => node.flush(within).await,
    }
}

/// [`stopped`], for a node that may run on a test's clock: its manual
/// timer is driven while the stop is under way, so a wait on that clock in
/// the stop (a grace for a handler that never answers) ends, and a test's
/// teardown or the interpreter's exit doesn't wait for good.
#[cfg(feature = "test-hooks")]
async fn stop_test_node(
    node: Arc<Native>,
    manual: Option<Arc<agentconnect_runtime::platform::ManualTimer>>,
    grace: Option<Duration>,
) {
    // A step that blocks its thread as soon as the watch was told of it, as
    // one inside the store does when the disk doesn't answer.
    node.stop_step("a test's gate", Duration::ZERO);
    drop_gate::wait();
    match manual {
        Some(manual) => manual.drive(stopped(node, grace), DRIVE_TICK).await,
        None => stopped(node, grace).await,
    }
}

impl Drop for Node {
    /// A node dropped without being stopped is stopped here, before the
    /// drop returns: no worker is left inside SQLCipher when the
    /// interpreter exits. Queued sends aren't waited for, nor are the
    /// adapters' closes, which are only started. A stop that is overdue goes
    /// on in the background, as [`Node::stop`]'s does.
    fn drop(&mut self) {
        // Nothing else has the node here, so its locks are free.
        if let Some(server) = unlocked(&mut self.server).take() {
            Python::attach(|py| py.detach(|| rt().block_on(server.stop())));
        }
        if let Some(boundary) = unlocked(&mut self.boundary).as_ref() {
            boundary.leave();
        }
        // Its router goes now, so the stop's last reference is the node's own.
        let mut boundary = unlocked(&mut self.boundary).take();
        if let Some(node) = unlocked(&mut self.node).take().map(|open| open.node) {
            #[cfg(feature = "test-hooks")]
            let manual = self.manual.clone();
            let overdue = node.stop_watch().overdue();
            // Without the GIL while it waits: the runtime's other tasks
            // (another binding's awaitable) may need it to finish.
            Python::attach(|py| {
                py.detach(|| {
                    #[cfg(feature = "test-hooks")]
                    let stop = stop_test_node(node, manual, None);
                    #[cfg(not(feature = "test-hooks"))]
                    let stop = stopped(node, None);
                    let stop = node::apart(rt().handle(), stop);
                    if let Some(stop) = rt().block_on(node::unless_overdue(stop, overdue)) {
                        let boundary = boundary.take();
                        let stopping = crate::exit::stopping();
                        rt().spawn(async move {
                            let _ = stop.await;
                            closed(boundary).await;
                            drop(stopping);
                        });
                    }
                });
            });
        }
        if let Some(boundary) = boundary {
            // Without the GIL: the dispatcher takes it for its last batch.
            Python::attach(|py| py.detach(|| boundary.close()));
        }
    }
}

/// **Tests only**: call `f` on a thread inside the binding's runtime, where
/// [`Node::call`] refuses to wait. Only with the `test-hooks` feature,
/// which the release wheel leaves off.
#[cfg(feature = "test-hooks")]
#[pyfunction]
pub(crate) fn _in_the_runtime_for_testing(py: Python<'_>, f: Py<PyAny>) -> PyResult<Py<PyAny>> {
    py.detach(|| rt().block_on(async move { Python::attach(|py| f.call0(py)) }))
}

/// **Tests only**: a gate a node's drop waits at, where it has let the GIL
/// go, until another Python thread opens it; a [`Node::call`] waits there
/// too, once it has the node. The gate opens only from
/// Python, so it opens only if the drop doesn't hold the GIL; otherwise it
/// gives up after [`drop_gate::PATIENCE`] and says so. Only with the
/// `test-hooks` feature, which the release wheel leaves off.
#[cfg(feature = "test-hooks")]
pub(crate) mod drop_gate {
    use std::sync::{Condvar, Mutex, PoisonError};
    use std::time::Duration;

    use pyo3::prelude::*;

    use super::lock_attached;

    static STATE: Mutex<&'static str> = Mutex::new("off");
    static CHANGED: Condvar = Condvar::new();
    /// How long an armed drop waits to be let through.
    pub(crate) const PATIENCE: Duration = Duration::from_secs(10);

    /// Waits here if the gate is armed, until it is opened or
    /// [`PATIENCE`] runs out.
    pub(super) fn wait() {
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        if *state != "armed" {
            return;
        }
        *state = "waiting";
        let (mut state, _) = CHANGED
            .wait_timeout_while(state, PATIENCE, |s| *s == "waiting")
            .unwrap_or_else(PoisonError::into_inner);
        if *state == "waiting" {
            *state = "timed out";
        }
    }

    /// Arms the gate: the next node dropped, or called, waits at it.
    #[pyfunction]
    pub(crate) fn _arm_drop_gate_for_testing(py: Python<'_>) {
        *lock_attached(py, &STATE) = "armed";
    }

    /// The gate's state: off, armed, waiting, opened or timed out.
    #[pyfunction]
    pub(crate) fn _drop_gate_for_testing(py: Python<'_>) -> &'static str {
        *lock_attached(py, &STATE)
    }

    /// Lets a waiting drop through; does nothing otherwise.
    #[pyfunction]
    pub(crate) fn _open_drop_gate_for_testing(py: Python<'_>) {
        let mut state = lock_attached(py, &STATE);
        if *state == "waiting" {
            *state = "opened";
            CHANGED.notify_all();
        }
    }
}
