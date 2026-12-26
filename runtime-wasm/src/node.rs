//! The node in the browser host: opened on the host's keystore and storage
//! ([`BrowserHost::open_node`]), started once its keys are durable, called
//! through handles, stopped by whoever opened it ([`BrowserNode`]).
//!
//! There are two handles, and which one a call comes through says who is
//! calling: nothing in a call can. The agent's ([`AgentHandle`]) reaches
//! the local API's routes as the agent. The human's ([`HumanHandle`]) exists
//! only if the application asks for it when it opens the node, and only from
//! there: neither handle leads to the other. **For now the human's refuses
//! every call:** ADR-005 (decision 4) and SPEC §11.5 let the human act
//! through the CLI and the local API only, so in a browser short codes
//! aren't compared, and nothing is approved or removed.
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
use agentconnect_runtime::api_server::{Answer, Conn, Routes as _, Watch};
use agentconnect_runtime::config::Config;
use agentconnect_runtime::delivery::Settings;
use agentconnect_runtime::delivery_queue;
use agentconnect_runtime::node::{Node, Options};
use agentconnect_runtime::platform::Spawn;
use agentconnect_runtime::tokens::Presented;
use serde_json::{Map, Value};
#[cfg(feature = "testing")]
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
const SETTINGS: [(&str, Option<&[&str]>); 4] = [
    ("relay", Some(&["url", "host"])),
    ("daemon", Some(&["display_name", "event_retention_days"])),
    ("policy", None),
    ("groups", None),
];

/// A member's settings, checked.
fn config(settings: &Map<String, Value>) -> Result<Config, HostError> {
    for (section, value) in settings {
        let known = SETTINGS.iter().find(|(name, _)| name == section);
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
    match policy.and_then(|given| given.keys().find(|key| !known(key))) {
        Some(key) => Err(HostError::Setting(format!("policy.{key}"))),
        None => Ok(config),
    }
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
        self.open_node_with(vfs, files, settings, human, Options::default())
            .await
    }

    pub(crate) async fn open_node_with(
        &self,
        vfs: &str,
        files: &dyn VfsFiles,
        settings: &Map<String, Value>,
        human: bool,
        options: Options,
    ) -> Result<OpenedNode, HostError> {
        let config = config(settings)?;
        self.open_once()?;
        let databases = self.data_dir(vfs, files).await?;
        let random = |e: agentconnect_core::Error| HostError::Randomness(e.to_string());
        // The agent's token, for this node's own router only: made anew at
        // each open, and never stored.
        let mut raw = Zeroizing::new([0u8; 32]);
        Rng::os()
            .and_then(|rng| rng.fill(raw.as_mut()))
            .map_err(random)?;
        let token = Zeroizing::new(b64(raw.as_ref()));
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
            &Presented::new(token.to_string()),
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
        Ok(OpenedNode {
            agent: AgentHandle {
                router: Router::new(Arc::clone(&node)),
                token,
            },
            human: human.then_some(HumanHandle { _made: () }),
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

/// The agent's handle: the local API's routes (`docs/api.md`) as the agent
/// has them. A route that is the human's answers `403 human_only`.
#[cfg_attr(feature = "testing", wasm_bindgen)]
pub struct AgentHandle {
    router: Router<BrowserTransport, BrowserTimer>,
    token: Zeroizing<String>,
}

impl std::fmt::Debug for AgentHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AgentHandle")
    }
}

#[cfg_attr(feature = "testing", wasm_bindgen)]
impl AgentHandle {
    /// Call `method` on `target` (a path and its query) with the JSON
    /// `body` (empty: none). The answer is `{"status", "body"}`. A route
    /// that streams isn't served: messages come from `GET /v0/deliveries`,
    /// events from `GET /v0/events`.
    pub async fn call(&self, method: String, target: String, body: String) -> String {
        let head = Head {
            method,
            target,
            headers: vec![(
                "authorization".to_owned(),
                format!("Bearer {}", self.token.as_str()),
            )],
            length: body.len(),
        };
        if end::ended().is_some() {
            return shown(&Answer::error(503, "not_running", ENDED));
        }
        // Neither the human nor the restricted tier comes through here.
        let conn = Conn {
            restricted: false,
            peer: None,
            human_allowed: false,
            restricted_allowed: false,
        };
        let answer = match self.router.route(&head, &conn) {
            Err(refused) => refused,
            // Without an answer if the module ends meanwhile: nobody knows
            // then, and the page says so (`js/supervisor.js`).
            Ok(route) => guarded(self.router.run(route, body.into_bytes(), Watch::detached()))
                .await
                .unwrap_or_else(|| {
                    Answer::error(400, "bad_request", "streams aren't served in a browser")
                }),
        };
        shown(&answer)
    }
}

/// Why no handle answers once the module has ended ([`crate::end`]).
const ENDED: &str = "this node has ended: open it again in a new worker";

/// Why the human's handle refuses.
const CLOSED: &str = "not in the browser yet: compare short codes, approve and remove \
                      with a native AgentConnect. Until then members stay not verified here";

/// The human's handle. It refuses every call (see the module).
#[cfg_attr(feature = "testing", wasm_bindgen)]
#[derive(Debug)]
pub struct HumanHandle {
    _made: (),
}

#[cfg_attr(feature = "testing", wasm_bindgen)]
impl HumanHandle {
    /// Call `method` on `target` with `body`, as [`AgentHandle::call`]:
    /// `403 human_only` for every one.
    #[allow(clippy::unused_async, clippy::unused_self)] // as the agent's
    #[allow(clippy::needless_pass_by_value, unused_variables)]
    pub async fn call(&self, method: String, target: String, body: String) -> String {
        shown(&Answer::error(403, "human_only", CLOSED))
    }
}
