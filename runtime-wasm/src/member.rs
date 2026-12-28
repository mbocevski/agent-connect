//! What the shipped module gives JavaScript, all of it: a member to open,
//! its two handles, its tidy stop, and word of the module's end (ADR-011 §7).
//! `runtime-wasm/exports.json` lists the names, and the build fails for one
//! that isn't there. The worker keeps these to itself (`js/calls.js`): a page
//! names none of them, and no route.

use std::cell::Cell;
use std::sync::Arc;

use serde_json::{Map, Value};
use wasm_bindgen::prelude::*;

use crate::host::{BrowserHost, HostError};
use crate::keystore::BrowserKeyStore;
use crate::node::{AgentHandle, BrowserNode, HumanHandle, check_settings};
use crate::storage::{OPFS_VFS, OpfsStorage, backend};

/// How long a member's name may be.
const NAME_MAX: usize = 64;

thread_local! {
    static OPENED: Cell<bool> = const { Cell::new(false) };
}

/// An open member. Its files and its lock are let go when it is stopped, or
/// with its worker.
#[wasm_bindgen]
pub struct Opened {
    identity: String,
    node: Option<BrowserNode>,
    agent: Option<AgentHandle>,
    human: Option<HumanHandle>,
    files: Option<OpfsStorage>,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Opened")
    }
}

#[wasm_bindgen]
impl Opened {
    /// The member's public identity (`ac:v0:…`).
    #[must_use]
    #[wasm_bindgen(getter)]
    pub fn identity(&self) -> String {
        self.identity.clone()
    }

    /// The agent's handle: once.
    #[wasm_bindgen(js_name = takeAgent)]
    pub fn take_agent(&mut self) -> Option<AgentHandle> {
        self.agent.take()
    }

    /// The person's handle, if the member was opened with one: once.
    #[wasm_bindgen(js_name = takeHuman)]
    pub fn take_human(&mut self) -> Option<HumanHandle> {
        self.human.take()
    }

    /// Stop the node, then let its files and its lock go. Nothing happens the
    /// second time.
    ///
    /// # Errors
    ///
    /// The keystore's or the storage's, as an `Error` with its `why`; the
    /// node has stopped all the same.
    pub async fn stop(&mut self) -> Result<(), JsValue> {
        let stopped = match self.node.take() {
            Some(node) => node.stop().await,
            None => Ok(()),
        };
        let let_go = match self.files.take() {
            Some(files) => files.release().map_err(HostError::Storage),
            None => Ok(()),
        };
        Ok(stopped.and(let_go)?)
    }
}

/// Open the member `name` of this origin, or make it: its keys in IndexedDB,
/// its databases on OPFS. `settings` is JSON: `relay.url`,
/// `daemon.display_name` and `policy`. `human` asks for the person's handle,
/// which can't be had later. Once for each module, whatever becomes of it: a
/// new worker tries again.
///
/// # Errors
///
/// An `Error` whose `why` is a word of [`crate::end::Why`]. Outside a
/// dedicated worker, for a name or settings that are refused, and the second
/// time, nothing was stored.
#[wasm_bindgen(js_name = openMember)]
pub async fn open_member(name: String, settings: String, human: bool) -> Result<Opened, JsValue> {
    Ok(open(&name, &settings, human).await?)
}

async fn open(name: &str, settings: &str, human: bool) -> Result<Opened, HostError> {
    // The first of all: elsewhere the storage fails too, but only once the
    // keys were made.
    if !js_sys::global().has_type::<web_sys::DedicatedWorkerGlobalScope>() {
        return Err(HostError::NotAWorker);
    }
    let allowed = |c: u8| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-');
    if name.is_empty() || name.len() > NAME_MAX || !name.bytes().all(allowed) {
        return Err(HostError::Name);
    }
    let settings: Map<String, Value> = serde_json::from_str(settings)
        .map_err(|_| HostError::Config("the settings aren't a JSON object".into()))?;
    check_settings(&settings)?;
    if OPENED.replace(true) {
        return Err(HostError::Opened);
    }
    // The lock first: opening the keystore copies every secret, and what the
    // worker that still has the lock stores after that would be missing here.
    // At a first start that is the member's identity.
    let files = OpfsStorage::install(name).await?;
    let keys = BrowserKeyStore::open(&format!("agentconnect-{name}"))
        .await
        .map_err(|e| HostError::Storage(backend(e)))?;
    let opened = BrowserHost::new(Arc::new(keys))
        .open_node(OPFS_VFS, &files.files, &settings, human)
        .await?;
    Ok(Opened {
        identity: opened.node.identity(),
        node: Some(opened.node),
        agent: Some(opened.agent),
        human: opened.human,
        files: Some(files),
    })
}

/// Have `tell(why, place)` called once when this module ends
/// ([`crate::end::on_end`]).
#[wasm_bindgen(js_name = onEnd)]
pub fn on_end(tell: js_sys::Function) {
    crate::end::on_end(tell);
}
