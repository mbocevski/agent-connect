//! The node in the browser host: opened on the host's keystore and storage
//! ([`BrowserHost::open_node`]), started once its keys are durable, called
//! through handles, stopped by whoever opened it ([`BrowserNode`]).
//!
//! There are two handles, and which one a call comes through says who is
//! calling: nothing in a call can. The agent's ([`AgentHandle`]) reaches
//! routes of the local API as the agent. The human's ([`HumanHandle`]) exists
//! only if the application asks for it when it opens the node, and only from
//! there: neither handle leads to the other. Each opens what is on its closed
//! list and nothing else ([`BROWSER_AGENT`], [`BROWSER_PERSON`]; ADR-011,
//! decision 7; SPEC §11.5).
//!
//! The handles keep an agent, and an application's mistake, from acting as
//! the human. They are no boundary against code that runs in the page's
//! origin: that can do whatever the page can (SPEC §12).

use std::path::Path;
use std::sync::Arc;

use agentconnect_core::encoding::b64;
use agentconnect_core::{Rng, VfsFiles};
use agentconnect_runtime::api_server::head::Head;
use agentconnect_runtime::api_server::router::Router;
use agentconnect_runtime::api_server::routes::{self, BROWSER_AGENT, BROWSER_PERSON, Entry, Found};
use agentconnect_runtime::api_server::{Answer, Conn, Routes as _, Watch};
use agentconnect_runtime::config::Config;
use agentconnect_runtime::delivery::Settings;
use agentconnect_runtime::delivery_queue;
use agentconnect_runtime::node::api::{Access, Caller, Peer, PersonsReading};
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::Spawn;
use agentconnect_runtime::tokens::Presented;
use serde_json::{Map, Value};
use wasm_bindgen::prelude::wasm_bindgen;
use zeroize::Zeroizing;

use crate::browser::DateClock;
use crate::end::{self, guarded};
use crate::host::{BrowserHost, HostError};
use crate::keystore::BrowserKeyStore;
use crate::transport::{BrowserSpawn, BrowserTimer, BrowserTransport};

type Inner = Node<BrowserTransport, BrowserTimer>;

/// The settings a browser member has (`docs/config.md`): a section, and its
/// keys (`None`: all of them). The rest belong to a native host, or to parts
/// left out here (listings, directories, knocks): refused rather than
/// ignored.
const SETTINGS: Settable = &[
    ("relay", Some(&["url"])),
    ("daemon", Some(&["display_name"])),
    ("policy", None),
];

/// Sections, each with its keys.
pub(crate) type Settable = &'static [(&'static str, Option<&'static [&'static str]>)];

/// Whether a member can be opened with `settings`: before anything is stored.
///
/// # Errors
///
/// [`HostError::Setting`] and [`HostError::Config`], as
/// [`BrowserHost::open_node`].
pub(crate) fn check_settings(settings: &Map<String, Value>) -> Result<(), HostError> {
    config(settings, SETTINGS).map(drop)
}

/// A member's settings, checked: those in `settable`.
fn config(settings: &Map<String, Value>, settable: Settable) -> Result<Config, HostError> {
    for (section, value) in settings {
        let known = settable.iter().find(|(name, _)| name == section);
        let Some((_, keys)) = known else {
            return Err(HostError::Setting(section.clone()));
        };
        if let (Some(keys), Some(given)) = (keys, value.as_object())
            && let Some(key) = given.keys().find(|k| !keys.contains(&k.as_str()))
        {
            return Err(HostError::Setting(format!("{section}.{key}")));
        }
    }
    // The paths it derives name nothing here: the host opens the databases.
    let home = [("HOME".to_owned(), "/".to_owned())].into();
    let config = Config::from_tables(settings, false, Path::new("/config.toml"), &home)
        .map_err(|e| HostError::Config(e.to_string()))?;
    // The parser ignores a key it doesn't know in `policy`: here a misspelt
    // protection is told.
    let known = |key: &str| {
        key == "auto_approve"
            || config.policy_knobs.contains_key(key)
            || config.policy_limits.iter().any(|(name, _)| *name == key)
    };
    let policy = settings.get("policy").and_then(Value::as_object);
    if let Some(key) = policy.and_then(|given| given.keys().find(|key| !known(key))) {
        return Err(HostError::Setting(format!("policy.{key}")));
    }
    Inner::opens_on(&config)?;
    Ok(config)
}

/// What an open node gives its application.
#[derive(Debug)]
pub struct OpenedNode {
    /// The node itself, to stop it.
    pub node: BrowserNode,
    /// The agent's handle.
    pub agent: AgentHandle,
    /// The human's, if it was asked for.
    pub human: Option<HumanHandle>,
}

impl BrowserHost {
    /// Open the member's node on the databases in the SQLite VFS `vfs`,
    /// whose files are `files`, and start it: once, for as long as this host
    /// lives. The relay hears of the member only after its keys are durable.
    /// `human` asks for the human's handle, which can't be had later.
    ///
    /// # Errors
    ///
    /// [`HostError`]: [`HostError::Opened`] for a second open, a setting a
    /// browser member doesn't have, or what the keystore, the storage or
    /// the node refuses. Nothing runs then.
    pub async fn open_node(
        &self,
        vfs: &str,
        files: &dyn VfsFiles,
        settings: &Map<String, Value>,
        human: bool,
    ) -> Result<OpenedNode, HostError> {
        let options = Options::default();
        self.open_node_with(vfs, files, (settings, SETTINGS), human, options)
            .await
    }

    pub(crate) async fn open_node_with(
        &self,
        vfs: &str,
        files: &dyn VfsFiles,
        (settings, settable): (&Map<String, Value>, Settable),
        human: bool,
        options: Options,
    ) -> Result<OpenedNode, HostError> {
        let config = config(settings, settable)?;
        self.open_once()?;
        let databases = self.data_dir(vfs, files).await?;
        let random = |e: agentconnect_core::Error| HostError::Randomness(e.to_string());
        // Each handle's token, for this node's own router only: made anew at
        // each open, and never stored. Without a human's no caller is the
        // human.
        let fresh = || {
            let mut raw = Zeroizing::new([0u8; 32]);
            Rng::os()
                .and_then(|rng| rng.fill(raw.as_mut()))
                .map_err(random)?;
            Ok::<_, HostError>(Zeroizing::new(b64(raw.as_ref())))
        };
        let token = fresh()?;
        let human = human.then(fresh).transpose()?;
        let presented = |token: &Zeroizing<String>| Presented::new(token.to_string());
        let node = Arc::new(Inner::open_on(
            &config,
            self.shared_keys(),
            Arc::new(DateClock),
            Arc::new(BrowserTimer),
            Arc::new(BrowserTransport),
            Options {
                keystore_kind: "browser",
                ..options
            },
            databases,
            (&presented(&token), human.as_ref().map(presented).as_ref()),
        )?);
        // The identity and the instance, new at a first start, before
        // anything of them reaches the relay.
        self.keys()
            .flush()
            .await
            .map_err(|e| HostError::Storage(crate::storage::backend(e)))?;
        // Nothing else tells the page that a node ended by itself.
        let ended = node.ended_by_itself();
        crate::end::spawn(async move {
            if let Some(trouble) = ended.await {
                end::end(trouble.into());
            }
        });
        node.start(&BrowserSpawn);
        let spawn: Arc<dyn Spawn> = Arc::new(BrowserSpawn);
        node.start_adapters(
            vec![node.delivery_queue()],
            Settings::default(),
            vec![delivery_queue::ADAPTER_NAME.to_owned()],
            &spawn,
        )
        .unwrap_or_else(|e| unreachable!("one adapter, constant settings: {e}"));
        let router = Router::new(Arc::clone(&node));
        Ok(OpenedNode {
            human: human.map(|token| HumanHandle {
                node: Arc::clone(&node),
                router: router.clone(),
                token,
                read: PersonsReading::default(),
            }),
            agent: AgentHandle { router, token },
            node: BrowserNode {
                node,
                keys: self.shared_keys(),
            },
        })
    }
}

/// An open node, for whoever opened it.
pub struct BrowserNode {
    node: Arc<Inner>,
    keys: Arc<BrowserKeyStore>,
}

impl std::fmt::Debug for BrowserNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BrowserNode")
    }
}

impl BrowserNode {
    /// The member's identity (`ac:v0:…`).
    #[must_use]
    pub fn identity(&self) -> String {
        self.node.me()
    }

    /// Stop it ([`Node::stop`]): its workers end and its databases close.
    /// Calls through a handle are refused from then on.
    ///
    /// # Errors
    ///
    /// [`HostError::Storage`] if the keystore's last writes don't reach
    /// IndexedDB; the node has stopped all the same.
    pub async fn stop(self) -> Result<(), HostError> {
        self.node.stop().await;
        self.keys
            .flush()
            .await
            .map_err(|e| HostError::Storage(crate::storage::backend(e)))
    }

    #[cfg(feature = "testing")]
    pub(crate) fn inner(&self) -> &Arc<Inner> {
        &self.node
    }
}

/// An answer as a handle gives it: `{"status", "body"}`.
fn shown(answer: &Answer) -> String {
    format!(
        "{{\"status\": {}, \"body\": {}}}",
        answer.status,
        agentconnect_runtime::pyjson::dumps(&answer.payload)
    )
}

/// What `target` names for `method`, if the closed list `open` has it.
fn listed(open: &[(&str, &str)], method: &str, target: &str) -> Option<Listed> {
    match routes::find(method, target) {
        Found::Route(entry, _, query)
            if open.contains(&(entry.method.as_str(), entry.path.as_str())) =>
        {
            Some((entry, query))
        }
        _ => None,
    }
}

/// A route and its query.
type Listed = (&'static Entry, Vec<(String, String)>);

/// Why the agent's handle refuses the rest.
const HUMANS: &str = "only a human does this, never the agent";
const NOT_HERE: &str = "a browser member can't do this: use a native AgentConnect";

/// The agent's handle: the routes of the local API (`docs/api.md`) in
/// [`BROWSER_AGENT`], as the agent has them. A route that is the human's
/// answers `403 human_only`, and any other `403 not_permitted`.
#[wasm_bindgen]
pub struct AgentHandle {
    router: Router<BrowserTransport, BrowserTimer>,
    token: Zeroizing<String>,
}

impl std::fmt::Debug for AgentHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AgentHandle")
    }
}

#[wasm_bindgen]
impl AgentHandle {
    /// Call `method` on `target` (a path and its query) with the JSON
    /// `body` (empty: none). The answer is `{"status", "body"}`. A route
    /// that streams isn't served: messages come from `GET /v0/deliveries`,
    /// events from `GET /v0/events`.
    pub async fn call(&self, method: String, target: String, body: String) -> String {
        if end::ended().is_some() {
            return shown(&Answer::error(503, "not_running", ENDED));
        }
        if listed(&BROWSER_AGENT, &method, &target).is_none() {
            let humans =
                matches!(routes::find(&method, &target), Found::Route(entry, ..) if entry.human);
            let (code, text) = if humans {
                ("human_only", HUMANS)
            } else {
                ("not_permitted", NOT_HERE)
            };
            return shown(&Answer::error(403, code, text));
        }
        // Neither the human nor the restricted tier comes through here.
        let answer = called(&self.router, &self.token, false, (method, target, body)).await;
        shown(&answer)
    }
}

/// What the router answers a handle's call, made with its `token`; whether
/// the handle is the `human`'s. The call says neither.
async fn called(
    router: &Router<BrowserTransport, BrowserTimer>,
    token: &str,
    human: bool,
    (method, target, body): (String, String, String),
) -> Answer {
    let head = Head {
        method,
        target,
        headers: vec![("authorization".to_owned(), format!("Bearer {token}"))],
        length: body.len(),
    };
    let conn = Conn {
        restricted: false,
        peer: None,
        human_allowed: human,
        restricted_allowed: false,
    };
    match router.route(&head, &conn) {
        Err(refused) => refused,
        // Without an answer if the module ends meanwhile: nobody knows
        // then, and the page says so (`js/supervisor.js`).
        Ok(route) => guarded(router.run(route, body.into_bytes(), Watch::detached()))
            .await
            .unwrap_or_else(|| {
                Answer::error(400, "bad_request", "streams aren't served in a browser")
            }),
    }
}

/// Why no handle answers once the module has ended ([`crate::end`]).
const ENDED: &str = "this node has ended: open it again in a new worker";

/// Why the human's handle refuses the rest.
const CLOSED: &str = "not in a browser: this handle compares short codes, leaves a group or \
                      stays in it, and gives the person's events. Approve, remove and change \
                      settings with a native AgentConnect";

/// The human's handle: it opens [`BROWSER_PERSON`] and refuses everything
/// else. Of the events it gives the person's.
#[wasm_bindgen]
pub struct HumanHandle {
    node: Arc<Inner>,
    router: Router<BrowserTransport, BrowserTimer>,
    token: Zeroizing<String>,
    read: PersonsReading,
}

impl std::fmt::Debug for HumanHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HumanHandle")
    }
}

#[wasm_bindgen]
impl HumanHandle {
    /// Call `method` on `target` with `body`, as [`AgentHandle::call`].
    /// `GET /v0/events?after=` gives the person's events
    /// (`emit::BROWSER_EVENTS`), in `read_to` the next `after`, which marks
    /// them read, and in `more` whether there are others. `asks` is what waits
    /// for the person's answer, whatever `after` is.
    /// Any route but these answers `403 human_only`.
    pub async fn call(&self, method: String, target: String, body: String) -> String {
        shown(&self.answer(method, target, body).await)
    }
}

impl HumanHandle {
    async fn answer(&self, method: String, target: String, body: String) -> Answer {
        let closed = || Answer::error(403, "human_only", CLOSED);
        let Some((entry, query)) = listed(&BROWSER_PERSON, &method, &target) else {
            return closed();
        };
        if end::ended().is_some() {
            return Answer::error(503, "not_running", ENDED);
        }
        if entry.path == "/v0/events" {
            return self.events(&query);
        }
        called(&self.router, &self.token, true, (method, target, body)).await
    }

    fn events(&self, query: &[(String, String)]) -> Answer {
        // As the router lets a caller in.
        let access = Access {
            human: true,
            restricted: false,
        };
        let peer = Peer {
            restricted_socket: false,
            human_allowed: true,
            restricted_allowed: false,
        };
        let after = query.iter().find(|(k, _)| k == "after");
        let token = Presented::new(self.token.to_string());
        match self.node.admit(Some(&token), access, peer) {
            Ok(Caller::Human(human)) => self
                .node
                .persons_events(&human, after.map(|(_, v)| v.as_str()), &self.read)
                .map_or_else(Answer::from, |payload| Answer {
                    status: 200,
                    payload,
                }),
            Ok(_) => Answer::error(403, "human_only", CLOSED),
            Err(refused) => refused.into(),
        }
    }
}
