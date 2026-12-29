//! What the shipped module gives JavaScript, all of it: a member to open,
//! its two handles, its tidy stop, and word of the module's end (ADR-011 §7).
//! `runtime-wasm/exports.json` lists the names, and the build fails for one
//! that isn't there. The worker keeps these to itself (`js/calls.js`): a page
//! names none of them, and no route.

use std::cell::Cell;
use std::sync::Arc;

use agentconnect_core::clock::Clock as _;
use agentconnect_runtime::identity::{DB_KEY, IDENTITY, IdentityError, load_identity};
use agentconnect_runtime::platform::{KeyStore as _, StorageError, Timer as _};
use agentconnect_runtime::vfs_data_dir::FIRST_START;
use serde_json::{Map, Value};
use wasm_bindgen::prelude::*;

use crate::browser::DateClock;
use crate::host::{BrowserHost, HostError};
use crate::keystore::{self, BrowserKeyStore};
use crate::node::{AgentHandle, BrowserNode, HumanHandle, check_settings};
use crate::storage::{HANDLE_RETRY, HANDLE_WAIT, OPFS_VFS, OpfsStorage, OwnerLock, backend};
use crate::transport::BrowserTimer;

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
/// which can't be had later. With `identity`, that member is opened or none, and
/// none is made. Once for each module, whatever becomes of it: a
/// new worker tries again.
///
/// # Errors
///
/// An `Error` whose `why` is a word of [`crate::end::Why`]. Outside a
/// dedicated worker, for a name or settings that are refused, and the second
/// time, nothing was stored; nor with `gone` and `another`, for an `identity`
/// that isn't stored.
#[wasm_bindgen(js_name = openMember)]
pub async fn open_member(
    name: String,
    settings: String,
    human: bool,
    identity: Option<String>,
) -> Result<Opened, JsValue> {
    Ok(open(&name, &settings, human, identity.as_deref()).await?)
}

/// Delete the member `name` of this origin for good: its keys, then its databases.
/// Nothing is made, no group is left, and nobody is told. With `identity`, no other
/// member than that one: if what is stored can't be read, nothing is deleted, unless
/// the person read just that and wants it all the same (`unread`). Also one that
/// doesn't open. Once for each module, which opens no member then.
///
/// # Errors
///
/// An `Error` whose `why` is a word of [`crate::end::Why`]. With `held` (another
/// worker or tab has the member), `another`, `damaged` (nobody can tell which member
/// is stored) and `settings` nothing was deleted. With any other, nobody knows how
/// much was: each later start says `lost`, or opens the member if nothing was, and
/// deleting it again finishes it.
#[wasm_bindgen(js_name = deleteMember)]
pub async fn delete_member(
    name: String,
    identity: Option<String>,
    unread: bool,
) -> Result<(), JsValue> {
    Ok(delete(&name, identity.as_deref(), unread).await?)
}

fn keystore_name(name: &str) -> String {
    format!("agentconnect-{name}")
}

/// Whether member `name`, whose lock is held, is `identity`, from its keystore
/// alone: another one's databases aren't opened, and nothing is made or changed.
///
/// # Errors
///
/// [`HostError::Gone`] if nothing is stored, or only a first start that never
/// finished, which gave nobody an identity. [`HostError::Another`]. Else
/// [`StorageError::Lost`] if a part is missing, or what the browser refuses.
async fn is_stored(name: &str, lock: &OwnerLock, identity: &str) -> Result<(), HostError> {
    let refused = |e| HostError::Storage(backend(e));
    let lost = |what: &str| HostError::Storage(StorageError::Lost(what.into()));
    let files = lock.has_files().await?;
    let Some(keys) = BrowserKeyStore::find(&keystore_name(name))
        .await
        .map_err(refused)?
    else {
        return Err(if files {
            lost("the keys are gone, but files remain")
        } else {
            HostError::Gone
        });
    };
    let has = |secret: &str| keys.get(secret).map(|s| s.is_some()).map_err(refused);
    if has(FIRST_START)? {
        return Err(HostError::Gone);
    }
    if !has(IDENTITY)? {
        return Err(lost("the identity is gone"));
    }
    // It is there, so none is made.
    let stored = load_identity(&keys, None)
        .map_err(|e| HostError::Node(agentconnect_runtime::node::NodeError::Identity(e)))?;
    if stored.id() != identity {
        return Err(HostError::Another);
    }
    if !files || !has(DB_KEY)? {
        return Err(lost("the databases or their key are gone"));
    }
    Ok(())
}

/// Whose keys are stored, or `None` if nobody's are. Nothing is made. A read can fail
/// for a moment only, so it is tried again for a while.
///
/// # Errors
///
/// [`StorageError::Corrupt`] if nobody can tell.
async fn stored_identity(store: &str) -> Result<Option<String>, StorageError> {
    let deadline = DateClock.now() + HANDLE_WAIT;
    loop {
        if let Ok(stored) = read_identity(store).await {
            return Ok(stored);
        }
        // The mark has taken the place of the keys, for good.
        if matches!(keystore::is_marked(store).await, Ok(true)) {
            return Ok(None);
        }
        if DateClock.now() >= deadline {
            return Err(StorageError::Corrupt("the member's keys".into()));
        }
        BrowserTimer
            .sleep_until(DateClock.now() + HANDLE_RETRY)
            .await;
    }
}

async fn read_identity(store: &str) -> Result<Option<String>, IdentityError> {
    let Some(keys) = BrowserKeyStore::find(store).await? else {
        return Ok(None);
    };
    let stored = match keys.get(IDENTITY) {
        Ok(Some(_)) => load_identity(&keys, None).map(|identity| Some(identity.id().to_owned())),
        Ok(None) => Ok(None),
        Err(e) => Err(e.into()),
    };
    keys.close();
    stored
}

async fn delete(name: &str, identity: Option<&str>, unread: bool) -> Result<(), HostError> {
    let refused = |e| HostError::Storage(backend(e));
    in_a_worker_as(name)?;
    if OPENED.replace(true) {
        return Err(HostError::Opened);
    }
    let lock = OwnerLock::take(name).await?;
    let store = keystore_name(name);
    // Another tab can have deleted the member and made a new one since the person
    // read whom this deletes. In doubt nothing is deleted.
    if let Some(asked) = identity {
        match stored_identity(&store).await {
            Ok(Some(stored)) if asked != stored => return Err(HostError::Another),
            Err(e) if !unread => return Err(e.into()),
            _ => {}
        }
    }
    // From the mark on no start opens this member or makes a new one, however much
    // of the files is gone. A keystore that takes no mark is damaged: it goes at
    // once, and a new one takes the mark. Until then the files without their keys
    // are lost state too.
    let files = lock.has_files().await?;
    if keystore::mark(&store, files).await.is_err() {
        keystore::delete(&store).await.map_err(refused)?;
        // Where no keystore can be opened at all, no member can be made either.
        let _ = keystore::mark(&store, files).await;
    }
    lock.remove_files().await?;
    keystore::delete(&store).await.map_err(refused)
}

/// Refuses what isn't a dedicated worker, and a name that no member can have.
fn in_a_worker_as(name: &str) -> Result<(), HostError> {
    // The first of all: elsewhere the storage fails too, but only once the
    // keys were made.
    if !js_sys::global().has_type::<web_sys::DedicatedWorkerGlobalScope>() {
        return Err(HostError::NotAWorker);
    }
    let allowed = |c: u8| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-');
    if name.is_empty() || name.len() > NAME_MAX || !name.bytes().all(allowed) {
        return Err(HostError::Name);
    }
    Ok(())
}

async fn open(
    name: &str,
    settings: &str,
    human: bool,
    identity: Option<&str>,
) -> Result<Opened, HostError> {
    in_a_worker_as(name)?;
    let settings: Map<String, Value> = serde_json::from_str(settings)
        .map_err(|_| HostError::Config("the settings aren't a JSON object".into()))?;
    check_settings(&settings)?;
    if OPENED.replace(true) {
        return Err(HostError::Opened);
    }
    // The lock first: opening the keystore copies every secret, and what the
    // worker that still has the lock stores after that would be missing here.
    // At a first start that is the member's identity.
    let lock = OwnerLock::take(name).await?;
    // Before the look at the parts, and before a file or a key is made.
    if keystore::is_marked(&keystore_name(name))
        .await
        .map_err(|e| HostError::Storage(backend(e)))?
    {
        let what = "a deletion of this member didn't finish";
        return Err(HostError::Storage(StorageError::Lost(what.into())));
    }
    if let Some(identity) = identity {
        is_stored(name, &lock, identity).await?;
    }
    let files = OpfsStorage::install_under(lock).await?;
    let keys = keystore_name(name);
    let keys = match identity {
        None => BrowserKeyStore::open(&keys).await.map(Some),
        // The lock doesn't keep the browser from deleting the site's data since
        // the look at it.
        Some(_) => BrowserKeyStore::find(&keys).await,
    }
    .map_err(|e| HostError::Storage(backend(e)))?
    .ok_or(HostError::Gone)?;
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
