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
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[cfg(feature = "test-hooks")]
use agentconnect_core::clock::FakeClock;
use agentconnect_core::clock::{Clock, SystemClock};
use agentconnect_runtime::api_server::Server;
use agentconnect_runtime::api_server::router::Router;
use agentconnect_runtime::card_keys::KeysError;
use agentconnect_runtime::config::{Config, py_repr};
use agentconnect_runtime::data_dir::Holder;
use agentconnect_runtime::delivery::{Adapter, Settings};
use agentconnect_runtime::delivery_queue::ADAPTER_NAME;
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::identity::IdentityError;
use agentconnect_runtime::isolation::{self, SystemAccounts};
use agentconnect_runtime::limits::MAX_DEPTH;
use agentconnect_runtime::node::api::{Access, Isolation, Peer};
use agentconnect_runtime::node::{Node as RustNode, NodeError, Options};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, NativeTransport, Spawn, StorageError, TokioSpawn, TokioTimer,
    url_origin,
};
use agentconnect_runtime::pyjson::{Json, dumps, loads};
use agentconnect_runtime::tokens::Presented;
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::{DataDirLockedError, SchemaTooNewError};

pub(crate) mod adapters;
mod queue;
mod routes;
#[cfg(feature = "test-hooks")]
mod testing;
mod timer;

pub use queue::DeliveryQueue;
use timer::NodeTimer;

type Native = RustNode<NativeTransport, NodeTimer>;

fn rt() -> &'static tokio::runtime::Runtime {
    pyo3_async_runtimes::tokio::get_runtime()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why the node didn't open, by kind: never a key, a path's content or a
/// message.
fn open_error(e: &NodeError) -> PyErr {
    match e {
        NodeError::Lock(_) => {
            DataDirLockedError::new_err("another runtime holds the data directory")
        }
        NodeError::Storage(StorageError::UnknownSchema { found, known }) => {
            SchemaTooNewError::new_err(format!(
                "the database is at schema version {found}, newer than this runtime's {known}"
            ))
        }
        NodeError::Identity(IdentityError::DbKeyMissing) => {
            PyValueError::new_err("the database key isn't among the keys")
        }
        NodeError::NoRelay => PyValueError::new_err("the config names no relay"),
        NodeError::Identity(_) => PyRuntimeError::new_err("the identity didn't load"),
        NodeError::Storage(_) => PyRuntimeError::new_err("a database didn't open"),
        NodeError::Core(e) => PyRuntimeError::new_err(format!("core: {}", e.kind().as_str())),
        NodeError::Relay(_) => PyRuntimeError::new_err("the relay link didn't open"),
        NodeError::Rng(_) => PyRuntimeError::new_err("no randomness"),
        NodeError::Tokens(_) => PyRuntimeError::new_err("the local API's tokens didn't load"),
        NodeError::CardKeys(e) => PyValueError::new_err(card_keys_reason(e)),
        // The keystore's own words: its kind, never a key, a name or a path.
        NodeError::Keystore(e) => PyRuntimeError::new_err(e.to_string()),
    }
}

/// Why the card keys file didn't load, in our own words: what to fix, never
/// anything read from the file (a key's `kid` among it).
fn card_keys_reason(e: &KeysError) -> String {
    let why = match e {
        KeysError::Unreadable(_) => "it can't be read".to_owned(),
        KeysError::NotJson => "it isn't JSON".to_owned(),
        KeysError::NotAList => "its `keys` isn't a list".to_owned(),
        KeysError::BadAlgorithm(_) => "a key's `alg` can't be used".to_owned(),
        KeysError::PrivateKey { member, .. } => {
            format!("a key holds private key material (`{member}`): pin public keys only")
        }
    };
    format!("the card keys file didn't load: {why}")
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

/// A node, as a Python host opens it.
#[pyclass(module = "agentconnect_core._native")]
pub struct Node {
    node: Mutex<Option<Arc<Native>>>,
    config: Config,
    started: Mutex<bool>,
    /// The local API's server, once [`Node::serve`] started it.
    server: Mutex<Option<Server>>,
    /// The host's Python adapters' boundary, once [`Node::start`] registered
    /// any: closed, and its dispatcher thread joined, when the node stops.
    boundary: Mutex<Option<Arc<adapters::Boundary>>>,
    /// The timer, on the clock a test drives (`_open_for_testing`);
    /// `None` on the system's time.
    #[cfg(feature = "test-hooks")]
    manual: Option<Arc<agentconnect_runtime::platform::ManualTimer>>,
    /// The host's Python adapters as the node registered them, for
    /// [`Node::_hand_over_for_testing`].
    #[cfg(feature = "test-hooks")]
    python_adapters: Mutex<Vec<Arc<dyn Adapter>>>,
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
        let opened = py.detach(|| {
            let _entered = rt().enter();
            let transport = NativeTransport::new().map_err(|_| None)?;
            let (timer, transport) = (Arc::new(timer), Arc::new(transport));
            match keys {
                Some(keys) => RustNode::open(&config, keys, clock, timer, transport, options),
                // The configured keystore, opened under the data
                // directory's lock; never anything in its place.
                None => RustNode::open_configured(&config, clock, timer, transport, options),
            }
            .map_err(Some)
        });
        let node = match opened {
            Ok(node) => node,
            Err(Some(e)) => return Err(open_error(&e)),
            Err(None) => return Err(PyRuntimeError::new_err("no transport")),
        };
        Ok(Node {
            node: Mutex::new(Some(Arc::new(node))),
            config,
            started: Mutex::new(false),
            server: Mutex::new(None),
            boundary: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            manual: None,
            #[cfg(feature = "test-hooks")]
            python_adapters: Mutex::new(Vec::new()),
        })
    }
}

#[pymethods]
impl Node {
    /// Open the data directory the config names, from the config file's
    /// tables as the host parsed them (`tables_json`, a JSON object),
    /// `config_path` and `environ` as the config reads them, and whether a
    /// root-owned file gave them (`root_owned`).
    ///
    /// Its keys are in the keystore the config names (`daemon.keystore`),
    /// opened once the data directory's lock is held; a keystore that can't
    /// be opened raises `RuntimeError` saying its kind, and nothing else is
    /// opened in its place.
    ///
    /// Raises `DataDirLockedError` when another runtime holds the data
    /// directory, `SchemaTooNewError` for a database newer than this
    /// runtime, `ValueError` for a config or keys it can't use, and
    /// `RuntimeError` otherwise. The node's errors say their kind only; a
    /// config the node refuses says why as the Python's config does, which
    /// may quote the host's own value (a relay URL, say).
    #[staticmethod]
    #[pyo3(signature = (tables_json, *, config_path, root_owned, environ, holder="daemon"))]
    #[allow(clippy::needless_pass_by_value)]
    fn open(
        py: Python<'_>,
        tables_json: &str,
        config_path: PathBuf,
        root_owned: bool,
        environ: BTreeMap<String, String>,
        holder: &str,
    ) -> PyResult<Self> {
        let opening = Opening {
            tables_json,
            config_path,
            root_owned,
            environ,
            holder,
            rest_url: None,
        };
        opening.open(
            py,
            None,
            Arc::new(SystemClock),
            NodeTimer::System(TokioTimer),
            None,
        )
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
    fn _open_for_testing(
        py: Python<'_>,
        tables_json: &str,
        config_path: PathBuf,
        root_owned: bool,
        environ: BTreeMap<String, String>,
        seed: u64,
        now_secs: f64,
        volatile_keys: Option<&Bound<'_, PyDict>>,
        holder: &str,
        relay_rest_url: Option<String>,
    ) -> PyResult<Self> {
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
        Ok(node)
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
        let node = self.running()?;
        py.detach(|| testing::inbox_state(&node, sender, msg_id))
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
        let adapter = lock(&self.python_adapters)
            .iter()
            .find(|a| a.name() == name)
            .cloned()
            .ok_or_else(|| PyValueError::new_err("no Python adapter of that name"))?;
        let outcome = adapter.deliver(&view, &delivery).outcome;
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            Ok(match outcome.await {
                agentconnect_runtime::delivery::Outcome::Ack => "ack",
                agentconnect_runtime::delivery::Outcome::Retry => "retry",
            })
        })
    }

    /// This node's identity.
    #[getter]
    fn me(&self) -> PyResult<String> {
        Ok(self.running()?.me())
    }

    /// Where the local API is served (`ApiServer.address`): the socket's
    /// path, or `https://127.0.0.1:<port>` on loopback TCP; `None` while it
    /// isn't served.
    #[getter]
    fn address(&self) -> Option<String> {
        lock(&self.server).as_ref().map(Server::address)
    }

    /// Whether the node is open: started or not, and not yet stopped.
    #[getter]
    fn is_open(&self) -> bool {
        lock(&self.node).is_some()
    }

    /// Start the node: set what the host's start-up check found (the
    /// rules count, a restricted tier is served), then run its workers and
    /// its listing manager. The isolation is set first, as the start reads
    /// it (rules that count for nothing here are told to the human). With
    /// `deliveries`, the node's delivery queue is its adapter (`mcp`, the
    /// MCP host's), and its delivery workers hand it each message.
    ///
    /// `adapters` are the host's Python adapters, each its node face
    /// (`agentconnect._node_adapter.NodeAdapter`), given each delivery and
    /// event on the running asyncio loop the start is called from. One with
    /// `withdraw`, `bind_store`, `bind_clock`, `bind_deliverable` or
    /// `on_outbound` is refused; the refusal goes by those names only, and
    /// keeping nothing otherwise is the adapter's author's promise. With any, a group delivers to the adapters the config lists
    /// (`daemon.adapters`, else `daemon.default_adapter`), as the Python
    /// runtime does; with none, to the delivery queue only, or to nothing.
    ///
    /// Raises `ValueError` for an adapter that can't register (naming it,
    /// and the hook), or two adapters of one name, the queue's included,
    /// before anything starts; `RuntimeError` for adapters without a
    /// running loop, and when the node was started already or stopped.
    #[pyo3(signature = (rules_active, serves_restricted, *, deliveries=false, adapters=Vec::new()))]
    fn start(
        &self,
        py: Python<'_>,
        rules_active: bool,
        serves_restricted: bool,
        deliveries: bool,
        adapters: Vec<Py<PyAny>>,
    ) -> PyResult<()> {
        let node = self.running()?;
        // The host's adapters are read and refused before anything starts,
        // so a refused one leaves the node as it was, startable; and before
        // the start's lock is taken, as reading them calls into Python, which
        // may let another thread's start take the GIL meanwhile.
        let python = if adapters.is_empty() {
            None
        } else {
            // Each delivery is checked again at its handler's start, on the
            // loop thread: the worker's check came earlier, in a step of its
            // own, and a revoke may have committed since.
            let weak = Arc::downgrade(&node);
            let deliverable: adapters::Deliverable =
                Arc::new(move |group, sender, instance, msg_id| {
                    let node = weak.upgrade().ok_or(())?;
                    node.deliverable(group, sender, instance, msg_id)
                        .map_err(drop)
                });
            let boundary = adapters::Boundary::start(py, Some(deliverable))?;
            let registered =
                adapters::register_all(py, &adapters, &boundary).and_then(|registered| {
                    let mut names = std::collections::HashSet::new();
                    if deliveries {
                        names.insert(ADAPTER_NAME.to_owned());
                    }
                    match registered
                        .iter()
                        .find(|a| !names.insert(a.name().to_owned()))
                    {
                        Some(twice) => Err(PyValueError::new_err(format!(
                            "two adapters are named {}",
                            py_repr(twice.name())
                        ))),
                        None => Ok(registered),
                    }
                });
            match registered {
                Ok(registered) => Some((boundary, registered)),
                Err(e) => {
                    py.detach(|| boundary.close());
                    return Err(e);
                }
            }
        };
        let mut started = lock(&self.started);
        if *started {
            drop(started);
            if let Some((boundary, _)) = python {
                py.detach(|| boundary.close());
            }
            return Err(PyRuntimeError::new_err("a node starts once"));
        }
        // Started from here, whatever follows: a start that fails part way
        // may have spawned workers, and is never run a second time. The
        // boundary is kept from here too, so the stop closes it whatever
        // fails below.
        *started = true;
        let python = python.map(|(boundary, registered)| {
            *lock(&self.boundary) = Some(Arc::clone(&boundary));
            registered
        });
        node.set_isolation(Isolation {
            rules_active,
            serves_restricted,
        })
        .map_err(|_| PyRuntimeError::new_err("the isolation is set once"))?;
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
        if let Some(registered) = python {
            #[cfg(feature = "test-hooks")]
            lock(&self.python_adapters).clone_from(&registered);
            adapters.extend(registered);
            names = self.config.adapter_names();
        }
        let spawn: Arc<dyn Spawn> = Arc::new(spawn);
        node.start_adapters(adapters, Settings::default(), names, &spawn)
            .map_err(|_| PyRuntimeError::new_err("the adapters didn't start"))?;
        Ok(())
    }

    /// The node's delivery queue, which the MCP host's sessions take from:
    /// take, ack and release only. Its withdrawal is the node's, in the
    /// step that ends a connection.
    ///
    /// Raises `RuntimeError` when the node is stopped.
    fn delivery_queue(&self) -> PyResult<DeliveryQueue> {
        Ok(DeliveryQueue {
            queue: self.running()?.delivery_queue(),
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
    /// the peer gate the config sets up. Each request is admitted by its
    /// token. Stopping the node stops the server and removes the socket.
    ///
    /// Raises `RuntimeError` before the node started, after it stopped, or
    /// when it serves already; `OSError` for a socket it can't bind; and
    /// `ValueError` for a separate-OS-user setup that isn't safe.
    fn serve(&self, py: Python<'_>) -> PyResult<()> {
        // The server's lock first, as `stop` takes it: a stop can't slip in
        // between reading the node and keeping the server it starts.
        let mut server = lock(&self.server);
        let node = self.running()?;
        if !*lock(&self.started) {
            return Err(PyRuntimeError::new_err("the node serves once it started"));
        }
        if server.is_some() {
            return Err(PyRuntimeError::new_err("the node serves already"));
        }
        let gate = isolation::gate(&self.config, isolation::euid(), &SystemAccounts)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let tcp_port = u16::try_from(self.config.api_tcp_port)
            .map_err(|_| PyValueError::new_err("api.tcp_port must be 0..65535"))?;
        let (socket, data_dir) = (self.config.socket_path(), self.config.data_dir.clone());
        // The bind, and on loopback TCP the certificate (a key made, files
        // written), without the GIL.
        let started = py
            .detach(|| {
                let _entered = rt().enter();
                // Its deadlines, and the certificate's dates, on the system's
                // time, as `TokioTimer` sleeps, whatever clock a test node's
                // routes read.
                let timer = Arc::new(TokioTimer);
                if tcp_port == 0 {
                    Server::start(&socket, Router::new(node), gate, timer)
                } else {
                    Server::start_tcp(tcp_port, &data_dir, Router::new(node), gate, timer)
                }
            })
            .map_err(|e| pyo3::exceptions::PyOSError::new_err(e.to_string()))?;
        *server = Some(started);
        Ok(())
    }

    /// Stop the node: its workers end, both databases close and the data
    /// directory's lock is released, all before the awaitable resolves.
    /// Stopping a stopped node does nothing.
    fn stop<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        // Both taken under the server's lock, as `serve` reads them.
        let (server, node) = {
            let mut server = lock(&self.server);
            (server.take(), lock(&self.node).take())
        };
        #[cfg(feature = "test-hooks")]
        let manual = self.manual.clone();
        let boundary = lock(&self.boundary).take();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            // The server first: no request reaches a node that is stopping.
            if let Some(server) = server {
                server.stop().await;
            }
            if let Some(node) = node {
                #[cfg(feature = "test-hooks")]
                stop_test_node(node, manual).await;
                #[cfg(not(feature = "test-hooks"))]
                stopped(node).await;
            }
            // Its handlers have stopped, or were given up on by the gate's
            // deadlines: the dispatcher's thread ends and is joined, off the
            // runtime's workers.
            if let Some(boundary) = boundary {
                let _ = tokio::task::spawn_blocking(move || boundary.close()).await;
            }
            Ok(())
        })
    }

    /// Serve one local-API request on the node: `handler` is the Python
    /// server's `RouteSpec` handler, `human` and `restricted` its access,
    /// the three peer flags what the separate-OS-user gate found of the
    /// connection, `params` the path and query parameters, and `body` the
    /// request's body (`None` for none). The token is admitted here, so the
    /// human's proof never leaves the call. Answers `(status, json)`: the
    /// route's answer, or `{code, message}` as the Python server writes a
    /// refusal. A handler that isn't on the node answers `501 not_ported`.
    ///
    /// Raises `RuntimeError` when called from inside the binding's own
    /// runtime, where waiting on it would deadlock.
    #[pyo3(signature = (
        handler, *, token, human, restricted, restricted_socket, human_allowed,
        restricted_allowed, params, body=None,
    ))]
    #[expect(clippy::too_many_arguments, reason = "one per field of the request")]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "the access and the peer's flags"
    )]
    fn call<'py>(
        &self,
        py: Python<'py>,
        handler: &str,
        token: Option<String>,
        human: bool,
        restricted: bool,
        restricted_socket: bool,
        human_allowed: bool,
        restricted_allowed: bool,
        params: routes::Params,
        body: Option<&[u8]>,
    ) -> PyResult<(u16, Bound<'py, PyBytes>)> {
        let token = token.map(Presented::new);
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(PyRuntimeError::new_err(
                "Node.call runs on a Python thread, not inside the binding's runtime",
            ));
        }
        let node = self.running()?;
        let request = Request {
            handler,
            token: token.as_ref(),
            access: Access { human, restricted },
            peer: Peer {
                restricted_socket,
                human_allowed,
                restricted_allowed,
            },
            params: &params,
            body,
        };
        let (status, data) = py.detach(|| answer(&node, &request));
        Ok((status, PyBytes::new(py, data.as_bytes())))
    }

    /// The routes on the node: each `RouteSpec` handler with a row, and
    /// who its row lets in, `(human, restricted)`. The Python server's
    /// table is checked against it.
    #[staticmethod]
    fn routes() -> BTreeMap<&'static str, (bool, bool)> {
        routes::HANDLERS
            .iter()
            .filter_map(|h| routes::row(h).map(|r| (*h, (r.access.human, r.access.restricted))))
            .collect()
    }

    fn __repr__(&self) -> String {
        let state = if lock(&self.node).is_none() {
            "stopped"
        } else if *lock(&self.started) {
            "running"
        } else {
            "open"
        };
        format!("Node({state})")
    }
}

/// One request for [`Node::call`], with nothing of its values in `Debug`.
struct Request<'r> {
    handler: &'r str,
    token: Option<&'r Presented>,
    access: Access,
    peer: Peer,
    params: &'r routes::Params,
    body: Option<&'r [u8]>,
}

/// The Python server's limit on a request's body (`MAX_BODY`).
const MAX_BODY: usize = 1 << 20;

/// `(status, json)` for `request`: its route's answer, or the refusal.
fn answer(node: &Native, request: &Request<'_>) -> (u16, String) {
    let answered = serve(node, request);
    match answered {
        Ok(json) => (200, dumps(&json)),
        Err(e) => {
            let payload = Json::Object(vec![
                ("code".into(), Json::String(e.code)),
                ("message".into(), Json::String(e.message)),
            ]);
            (e.status, dumps(&payload))
        }
    }
}

fn serve(node: &Native, request: &Request<'_>) -> Result<Json, ApiError> {
    let Some(row) = routes::row(request.handler) else {
        return Err(ApiError::new(
            501,
            "not_ported",
            "this route isn't on the node yet",
        ));
    };
    // The Python server's table is checked, never trusted alone: a route it
    // would let more callers into than its row does is a bug there.
    let given = request.access;
    if (row.access.human && !given.human) || (given.restricted && !row.access.restricted) {
        eprintln!(
            "agentconnect: api_access_weaker_than_the_node handler={}",
            request.handler
        );
        return Err(ApiError::new(500, "internal", "internal error"));
    }
    if request.body.is_some_and(|b| b.len() > MAX_BODY) {
        return Err(ApiError::new(413, "too_large", "body too large"));
    }
    let caller = node.admit(request.token, row.access, request.peer)?;
    let body = match request.body {
        None | Some([]) => Json::Object(Vec::new()),
        Some(text) => match loads(text, MAX_DEPTH) {
            Ok(json @ Json::Object(_)) => json,
            Ok(_) => {
                return Err(ApiError::new(
                    400,
                    "bad_request",
                    "body must be a JSON object",
                ));
            }
            Err(_) => return Err(ApiError::new(400, "bad_request", "body is not JSON")),
        },
    };
    (row.serve)(node, &caller, request.params, &body)
}

impl Node {
    fn running(&self) -> PyResult<Arc<Native>> {
        lock(&self.node)
            .clone()
            .ok_or_else(|| PyRuntimeError::new_err("the node is stopped"))
    }
}

/// Stop `node` and wait until nothing holds it: its databases close and the
/// lock goes with the last reference.
async fn stopped(node: Arc<Native>) {
    node.stop().await;
    drop(node);
}

/// How long a test node's stop may make no progress before its manual
/// timer is moved to the next wait due.
#[cfg(feature = "test-hooks")]
const DRIVE_TICK: std::time::Duration = std::time::Duration::from_millis(10);

/// [`stopped`], for a node that may run on a test's clock: its manual
/// timer is driven while the stop is under way, so a wait on that clock in
/// the stop (a grace for a handler that never answers) ends, and a test's
/// teardown or the interpreter's exit doesn't wait for good.
#[cfg(feature = "test-hooks")]
async fn stop_test_node(
    node: Arc<Native>,
    manual: Option<Arc<agentconnect_runtime::platform::ManualTimer>>,
) {
    match manual {
        Some(manual) => manual.drive(stopped(node), DRIVE_TICK).await,
        None => stopped(node).await,
    }
}

impl Drop for Node {
    /// A node dropped without being stopped is stopped here, before the
    /// drop returns: no worker is left inside SQLCipher when the
    /// interpreter exits.
    fn drop(&mut self) {
        if let Some(server) = lock(&self.server).take() {
            Python::attach(|py| py.detach(|| rt().block_on(server.stop())));
        }
        if let Some(node) = lock(&self.node).take() {
            #[cfg(feature = "test-hooks")]
            let manual = self.manual.clone();
            // Without the GIL while it waits: the runtime's other tasks
            // (another binding's awaitable) may need it to finish.
            Python::attach(|py| {
                py.detach(|| {
                    #[cfg(feature = "test-hooks")]
                    drop_gate::wait();
                    #[cfg(feature = "test-hooks")]
                    rt().block_on(stop_test_node(node, manual));
                    #[cfg(not(feature = "test-hooks"))]
                    rt().block_on(stopped(node));
                });
            });
        }
        if let Some(boundary) = lock(&self.boundary).take() {
            // Without the GIL: the dispatcher takes it for its last batch.
            Python::attach(|py| py.detach(|| boundary.close()));
        }
    }
}

/// **Tests only**: set `node`'s isolation before its start, so the start's
/// own setting of it fails after the start began, as a start that fails
/// part way does. Only with the `test-hooks` feature, which the release
/// wheel leaves off.
#[cfg(feature = "test-hooks")]
#[pyfunction]
pub(crate) fn _set_isolation_for_testing(node: &Node) -> PyResult<()> {
    node.running()?
        .set_isolation(Isolation::default())
        .map_err(|_| PyRuntimeError::new_err("the isolation is set once"))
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
/// go, until another Python thread opens it. The gate opens only from
/// Python, so it opens only if the drop doesn't hold the GIL; otherwise it
/// gives up after [`drop_gate::PATIENCE`] and says so. Only with the
/// `test-hooks` feature, which the release wheel leaves off.
#[cfg(feature = "test-hooks")]
pub(crate) mod drop_gate {
    use std::sync::{Condvar, Mutex, PoisonError};
    use std::time::Duration;

    use pyo3::prelude::*;

    use super::lock;

    static STATE: Mutex<&'static str> = Mutex::new("off");
    static CHANGED: Condvar = Condvar::new();
    /// How long an armed drop waits to be let through.
    pub(crate) const PATIENCE: Duration = Duration::from_secs(10);

    /// Waits here if the gate is armed, until it is opened or
    /// [`PATIENCE`] runs out.
    pub(super) fn wait() {
        let mut state = lock(&STATE);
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

    /// Arms the gate: the next node dropped waits at it.
    #[pyfunction]
    pub(crate) fn _arm_drop_gate_for_testing() {
        *lock(&STATE) = "armed";
    }

    /// The gate's state: off, armed, waiting, opened or timed out.
    #[pyfunction]
    pub(crate) fn _drop_gate_for_testing() -> &'static str {
        *lock(&STATE)
    }

    /// Lets a waiting drop through; does nothing otherwise.
    #[pyfunction]
    pub(crate) fn _open_drop_gate_for_testing() {
        let mut state = lock(&STATE);
        if *state == "waiting" {
            *state = "opened";
            CHANGED.notify_all();
        }
    }
}
