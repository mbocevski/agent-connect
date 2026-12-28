//! What `tests/transport.mjs` drives in Node (the `testing` feature only,
//! never in the shipped module): the relay client over the browser
//! transport against the relay's own server, and the transport alone
//! against servers that misbehave.

use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::clock::Clock;
use agentconnect_core::encoding::b64;
use agentconnect_core::{Identity, Rng};
use agentconnect_runtime::backoff::Backoff;
use agentconnect_runtime::platform::{Connection, HttpRequest, Spawn, Timer, Transport};
use agentconnect_runtime::relay::{
    FRAME_QUEUE, FRAME_QUEUE_BYTES, RelayLink, RelayRest, frame_channel,
};
use serde_json::{Map, Value, json};
use wasm_bindgen::prelude::*;

use crate::browser::DateClock;
use crate::host::BrowserHost;
use crate::keystore::BrowserKeyStore;
use crate::transport::{BrowserSpawn, BrowserTimer, BrowserTransport};

mod crash;
mod node_crash;
mod restarted;

fn js(e: impl std::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

fn id16(rng: &Rng) -> Result<String, JsError> {
    let mut raw = [0u8; 16];
    rng.fill(&mut raw).map_err(js)?;
    Ok(b64(&raw))
}

/// Within `secs` on the browser's clock, or an error naming `what`.
async fn within<T>(secs: u64, what: &str, f: impl Future<Output = T>) -> Result<T, JsError> {
    let deadline = DateClock.now() + Duration::from_secs(secs);
    tokio::select! {
        out = f => Ok(out),
        () = BrowserTimer.sleep_until(deadline) => Err(JsError::new(&format!("timed out: {what}"))),
    }
}

/// The relay client over the browser transport against the relay at
/// `ws_url`, whose relay host is `host`: the link authenticates, drains an
/// empty mailbox, has a frame accepted and one refused; with `http_base`,
/// REST registers an invite and reads it back (from a browser page only if
/// the relay lists its origin, `AC_RELAY_WEB_ORIGINS`). Returns what it saw,
/// as JSON.
#[wasm_bindgen(js_name = relayRoundTrip)]
pub async fn relay_round_trip(
    ws_url: String,
    http_base: Option<String>,
    host: String,
) -> Result<String, JsError> {
    let clock: Arc<dyn Clock> = Arc::new(DateClock);
    let rng = Rng::os().map_err(js)?;
    let instance = Arc::new(
        Identity::generate(&rng)
            .map_err(js)?
            .create_instance(&rng, clock.as_ref())
            .map_err(js)?,
    );
    let transport = Arc::new(BrowserTransport);
    let timer = Arc::new(BrowserTimer);
    let (frames_tx, mut frames) = frame_channel(FRAME_QUEUE, FRAME_QUEUE_BYTES);
    let link = Arc::new(
        RelayLink::new(
            ws_url,
            host.clone(),
            Arc::clone(&instance),
            Arc::clone(&clock),
            Arc::clone(&timer),
            Arc::clone(&transport),
            Backoff::new(0.1, 1.0, 2.0, Rng::os().map_err(js)?).map_err(js)?,
            frames_tx,
        )
        .map_err(js)?,
    );
    let (done_tx, done) = tokio::sync::oneshot::channel();
    let runner = Arc::clone(&link);
    BrowserSpawn.spawn(Box::pin(async move {
        runner.run().await;
        let _ = done_tx.send(());
    }));
    within(20, "the link authenticates", link.wait_connected()).await?;
    let caught_up = within(20, "the drain", frames.recv())
        .await?
        .ok_or_else(|| JsError::new("no frame"))?;

    let group_id = id16(&rng)?;
    let msg_id = id16(&rng)?;
    let create = json!({"t": "group.create", "group_id": group_id, "epoch": 0, "msg_id": msg_id});
    let accepted = link.request(&create, &msg_id, || {}).await.map_err(js)?;
    let again = id16(&rng)?;
    let delete = json!({"t": "group.delete", "group_id": id16(&rng)?, "msg_id": again});
    let refused = link
        .request(&delete, &again, || {})
        .await
        .map_err(|e| e.code().to_owned());

    let mut seen = json!({
        "caught_up": caught_up.get("t"),
        "accepted": accepted.get("t"),
        "refused": refused.err(),
    });
    if let Some(base) = http_base {
        let rest = RelayRest::new(
            &base,
            host,
            Arc::clone(&instance),
            clock,
            timer,
            transport,
            0,
            None,
        )
        .map_err(js)?;
        seen["rest"] = rest_round_trip(&rest, &rng).await?;
    }
    link.stop();
    within(20, "the link stops", done).await?.map_err(js)?;
    Ok(seen.to_string())
}

/// REST over the browser transport: an invite registered, read back, and an
/// unknown one refused.
async fn rest_round_trip(
    rest: &RelayRest<BrowserTransport, BrowserTimer>,
    rng: &Rng,
) -> Result<Value, JsError> {
    let invite_id = id16(rng)?;
    let expires = DateClock
        .now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(js)?
        .as_secs()
        + 3600;
    let Value::Object(meta) = json!({
        "invite_id": invite_id,
        "group_name": "Ops",
        "inviter_name": "Alice",
        "purpose": "Coordinate deploys",
        "expires_at": expires,
        "max_uses": 2,
        "protocol": 0,
    }) else {
        unreachable!()
    };
    let created = rest.create_invite(meta).await.map_err(js)?;
    let read = rest.invite_meta(&invite_id).await.map_err(js)?;
    let missing = rest
        .invite_meta(&id16(rng)?)
        .await
        .map_err(|e| e.code().to_owned());
    Ok(json!({
        "invite_status": created.get("status"),
        "uses_left": read.get("uses_left"),
        "missing": missing.err(),
    }))
}

/// Connect to `url` with the browser transport, then read until the end:
/// the frames, how it ended, and whether a send after it fails.
#[wasm_bindgen(js_name = transportRead)]
pub async fn transport_read(url: String) -> Result<String, JsError> {
    let mut conn = match BrowserTransport.connect(&url).await {
        Ok(conn) => conn,
        Err(e) => return Ok(json!({"connect": e.to_string()}).to_string()),
    };
    let mut frames = Vec::new();
    let end = loop {
        match within(20, "a frame", conn.recv()).await? {
            Ok(Some(frame)) => frames.push(frame),
            Ok(None) => break json!("closed"),
            Err(e) => break json!({"error": e.to_string()}),
        }
    };
    let late = conn.send("late".into()).await.is_err();
    Ok(json!({"frames": frames, "end": end, "send_after_end_fails": late}).to_string())
}

/// Connect to `url`, send `frame`, and return the first frame back.
#[wasm_bindgen(js_name = transportEcho)]
pub async fn transport_echo(url: String, frame: String) -> Result<String, JsError> {
    let mut conn = BrowserTransport.connect(&url).await.map_err(js)?;
    conn.send(frame).await.map_err(js)?;
    let back = within(20, "the echo", conn.recv()).await?.map_err(js)?;
    Ok(back.unwrap_or_default())
}

/// Connect futures for `url` dropped before they were polled, then once
/// polled and dropped while opening: how many sockets stay registered after
/// each (none).
#[wasm_bindgen(js_name = transportDroppedConnects)]
pub async fn transport_dropped_connects(url: String) -> Result<String, JsError> {
    let before = crate::transport::registered();
    drop(BrowserTransport.connect(&url));
    let unpolled = crate::transport::registered() - before;
    {
        let mut opening = Box::pin(BrowserTransport.connect(&url));
        let waker = std::task::Waker::noop();
        let _ = opening
            .as_mut()
            .poll(&mut std::task::Context::from_waker(waker));
    }
    let polled = crate::transport::registered() - before;
    Ok(json!({"unpolled": unpolled, "polled": polled}).to_string())
}

/// One request with the browser transport: `{status, length, x_two}`, where
/// `x_two` is the response's `x-two` header as
/// [`HttpResponse::header`](agentconnect_runtime::platform::HttpResponse::header)
/// reads it, or `{error}`.
#[wasm_bindgen(js_name = transportRequest)]
pub async fn transport_request(
    method: String,
    url: String,
    headers: String,
) -> Result<String, JsError> {
    let headers: Map<String, Value> = serde_json::from_str(&headers).map_err(js)?;
    let request = HttpRequest {
        method,
        url,
        headers: headers
            .into_iter()
            .map(|(k, v)| (k, v.as_str().unwrap_or_default().to_owned()))
            .collect(),
        body: Vec::new(),
    };
    Ok(
        match within(20, "the response", BrowserTransport.request(request)).await? {
            Ok(response) => json!({
                "status": response.status,
                "length": response.body.len(),
                "x_two": response.header("x-two"),
            }),
            Err(e) => json!({"error": e.to_string()}),
        }
        .to_string(),
    )
}

// -- the node ---------------------------------------------------------------

/// A VFS without files, as a new member's is.
struct Empty;

impl agentconnect_core::VfsFiles for Empty {
    fn has_content(&self, _: &str) -> agentconnect_core::Result<bool> {
        Ok(false)
    }

    fn copy(&self, _: &str, _: &str) -> agentconnect_core::Result<()> {
        Ok(())
    }

    fn remove(&self, _: &str) -> agentconnect_core::Result<()> {
        Ok(())
    }
}

/// The two databases a member's node left on Node's memory VFS when it
/// stopped.
struct Kept;

impl agentconnect_core::VfsFiles for Kept {
    fn has_content(&self, name: &str) -> agentconnect_core::Result<bool> {
        Ok([crate::storage::DAEMON_DB, crate::storage::MLS_DB].contains(&name))
    }

    fn copy(&self, _: &str, _: &str) -> agentconnect_core::Result<()> {
        Err(agentconnect_core::Error::Storage("no copies here".into()))
    }

    fn remove(&self, _: &str) -> agentconnect_core::Result<()> {
        Err(agentconnect_core::Error::Storage(
            "nothing goes here".into(),
        ))
    }
}

/// The settings a test may give: the shipped module's, and what the harness
/// sets for its relay behind a proxy and to shorten a scenario's waits.
const HARNESS: crate::node::Settable = &[
    ("relay", Some(&["url", "host"])),
    ("daemon", Some(&["display_name", "event_retention_days"])),
    ("policy", None),
    ("groups", None),
];

/// A member of a test: its node, opened by a host of its own on Node's
/// memory VFS, and the handles that came with it, each to be taken once.
#[wasm_bindgen]
pub struct TestMember {
    host: BrowserHost,
    node: Option<crate::node::BrowserNode>,
    agent: Option<crate::node::AgentHandle>,
    human: Option<crate::node::HumanHandle>,
    /// A test's human, who does what no browser offers: creates the group,
    /// invites, approves and compares.
    test_human: Option<(
        agentconnect_runtime::api_server::router::Router<BrowserTransport, BrowserTimer>,
        String,
    )>,
}

#[wasm_bindgen]
impl TestMember {
    /// Open member `name` with `settings`, asking for the human's handle or
    /// not, and with a test's human or without. With a `seed`, its keys and
    /// what it draws come from that.
    pub async fn open(
        name: String,
        settings: String,
        human: bool,
        test_human: bool,
        seed: Option<u64>,
    ) -> Result<TestMember, JsValue> {
        let keys = BrowserKeyStore::open_in(&name, true).await.map_err(js)?;
        let vfs = crate::storage::MEMORY_VFS;
        let keys = Arc::new(keys);
        Self::open_with(keys, vfs, &Empty, &settings, human, test_human, seed).await
    }

    /// The stopped member, opened again with `settings` on the keys and the
    /// databases it left.
    pub async fn reopen(
        &self,
        settings: String,
        human: bool,
        test_human: bool,
        seed: Option<u64>,
    ) -> Result<TestMember, JsValue> {
        if self.node.is_some() {
            return Err(JsError::new("stop it first").into());
        }
        let keys = self.host.shared_keys();
        let vfs = crate::storage::MEMORY_VFS;
        Self::open_with(keys, vfs, &Kept, &settings, human, test_human, seed).await
    }

    #[wasm_bindgen(js_name = takeAgent)]
    pub fn take_agent(&mut self) -> Option<crate::node::AgentHandle> {
        self.agent.take()
    }

    #[wasm_bindgen(js_name = takeHuman)]
    pub fn take_human(&mut self) -> Option<crate::node::HumanHandle> {
        self.human.take()
    }

    /// Why the host doesn't open its node, asking for the human's handle, a
    /// second time.
    pub async fn again(&self) -> Result<String, JsError> {
        // Settings it would take: they are looked at first.
        let settings = r#"{"relay": {"url": "ws://127.0.0.1:1"}}"#;
        let settings: Map<String, Value> =
            serde_json::from_str(settings).map_err(|e| JsError::new(&e.to_string()))?;
        match self
            .host
            .open_node(crate::storage::MEMORY_VFS, &Empty, &settings, true)
            .await
        {
            Ok(_) => Err(JsError::new("opened twice")),
            Err(e) => Ok(e.to_string()),
        }
    }

    /// A call as the test's human.
    #[wasm_bindgen(js_name = asTestHuman)]
    pub async fn as_test_human(
        &self,
        method: String,
        target: String,
        body: String,
    ) -> Result<String, JsError> {
        use agentconnect_runtime::api_server::head::Head;
        use agentconnect_runtime::api_server::{Conn, Routes as _, Watch};

        let (router, token) = self
            .test_human
            .as_ref()
            .ok_or_else(|| JsError::new("opened without a test's human"))?;
        let head = Head {
            method,
            target,
            headers: vec![("authorization".into(), format!("Bearer {token}"))],
            length: body.len(),
        };
        let conn = Conn {
            restricted: false,
            peer: None,
            human_allowed: true,
            restricted_allowed: false,
        };
        let answer = match router.route(&head, &conn) {
            Err(refused) => refused,
            Ok(route) => router
                .run(route, body.into_bytes(), Watch::detached())
                .await
                .ok_or_else(|| JsError::new("a stream"))?,
        };
        Ok(format!(
            "{{\"status\": {}, \"body\": {}}}",
            answer.status,
            agentconnect_runtime::pyjson::dumps(&answer.payload)
        ))
    }

    /// A fingerprint of the node's view of a group (its epoch
    /// authenticator), in hex: equal on two nodes that share a view. Never a
    /// short code.
    #[wasm_bindgen(js_name = stateFingerprint)]
    pub fn state_fingerprint(&self, group_id: &str) -> Result<Option<String>, JsError> {
        use std::fmt::Write as _;

        let gid = agentconnect_core::encoding::b64_decode(group_id, "group_id").map_err(js)?;
        let node = self.node.as_ref().ok_or_else(|| JsError::new("stopped"))?;
        let databases = node
            .inner()
            .databases()
            .ok_or_else(|| JsError::new("stopped"))?;
        let client = databases
            .client()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let group = client.load_group(&gid).map_err(js)?;
        Ok(group.map(|g| {
            let mut hex = String::new();
            for byte in g.state_fingerprint_for_testing() {
                let _ = write!(hex, "{byte:02x}");
            }
            hex
        }))
    }

    /// One message to this member fails alone, as through a fault.
    #[wasm_bindgen(js_name = failAMessage)]
    pub fn fail_a_message(&self, group_id: &str) -> Result<String, JsError> {
        let node = self.node.as_ref().ok_or_else(|| JsError::new("stopped"))?;
        node.inner()
            .fail_a_message_for_testing(group_id)
            .map_err(|e| JsError::new(&e.reason))
    }

    /// The kinds of the events the node has recorded, the human's too.
    pub fn recorded(&self) -> Result<Vec<String>, JsError> {
        use agentconnect_runtime::platform::Storage as _;

        let node = self.node.as_ref().ok_or_else(|| JsError::new("stopped"))?;
        let databases = node
            .inner()
            .databases()
            .ok_or_else(|| JsError::new("stopped"))?;
        let rows = databases
            .store()
            .transaction(|tx| tx.query("SELECT DISTINCT type FROM events", &[]))
            .map_err(js)?;
        rows.iter()
            .map(|row| match &row[0] {
                agentconnect_runtime::platform::SqlValue::Text(kind) => Ok(kind.clone()),
                _ => Err(JsError::new("a kind that is no text")),
            })
            .collect()
    }

    pub async fn stop(&mut self) -> Result<(), JsError> {
        let node = self.node.take().ok_or_else(|| JsError::new("stopped"))?;
        node.stop().await.map_err(js)
    }
}

impl TestMember {
    /// As [`TestMember::open`], on these keys and files.
    async fn open_on(
        keys: BrowserKeyStore,
        vfs: &str,
        files: &dyn agentconnect_core::VfsFiles,
        settings: &str,
        human: bool,
        test_human: bool,
    ) -> Result<TestMember, JsValue> {
        let keys = Arc::new(keys);
        Self::open_with(keys, vfs, files, settings, human, test_human, None).await
    }

    async fn open_with(
        keys: Arc<BrowserKeyStore>,
        vfs: &str,
        files: &dyn agentconnect_core::VfsFiles,
        settings: &str,
        human: bool,
        test_human: bool,
        seed: Option<u64>,
    ) -> Result<TestMember, JsValue> {
        use agentconnect_runtime::api_server::router::Router;
        use agentconnect_runtime::identity::Seeded;
        use agentconnect_runtime::node::Options;
        use agentconnect_runtime::tokens::Presented;

        let host = BrowserHost::new(keys);
        let settings: Map<String, Value> = serde_json::from_str(settings).map_err(js)?;
        let token = test_human
            .then(|| Rng::os().map_err(js).and_then(|rng| id16(&rng)))
            .transpose()?;
        let options = Options {
            testing: seed.map(Seeded::new),
            testing_human: token.clone().map(Presented::new),
            ..Options::default()
        };
        let opened = host
            .open_node_with(vfs, files, (&settings, HARNESS), human, options)
            .await?;
        let test_human = token.map(|t| (Router::new(Arc::clone(opened.node.inner())), t));
        Ok(Self {
            host,
            node: Some(opened.node),
            agent: Some(opened.agent),
            human: opened.human,
            test_human,
        })
    }
}

/// The route table, `[{method, path, human}]`, and the events only the
/// human sees.
#[wasm_bindgen(js_name = nodeSurface)]
pub fn node_surface() -> String {
    let routes: Vec<Value> = agentconnect_runtime::api_server::routes::table()
        .iter()
        .map(|r| json!({"method": r.method, "path": r.path, "human": r.human}))
        .collect();
    json!({
        "routes": routes,
        "human_events": agentconnect_runtime::emit::HUMAN_EVENTS.as_slice(),
        "browser_events": agentconnect_runtime::emit::BROWSER_EVENTS.as_slice(),
    })
    .to_string()
}

// -- the browser keystore (phase 4b) ----------------------------------------

/// Make a member's keys in keystore `name`, flush, close and open it again:
/// whether the same keys come back.
#[wasm_bindgen(js_name = keystoreRoundTrip)]
pub async fn keystore_round_trip(name: String, in_memory: bool) -> Result<String, JsError> {
    use agentconnect_runtime::identity::{DB_KEY, load_db_key, load_identity, load_instance};
    use agentconnect_runtime::platform::KeyStore as _;

    let keys = BrowserKeyStore::open_in(&name, in_memory)
        .await
        .map_err(js)?;
    let identity = load_identity(&keys, None).map_err(js)?;
    let instance = load_instance(&keys, &identity, None, &DateClock).map_err(js)?;
    let db_key = load_db_key(&keys, &[]).map_err(js)?;
    let unflushed = keys.has_unflushed_writes();
    keys.flush().await.map_err(js)?;
    keys.close();
    let again = BrowserKeyStore::open_in(&name, in_memory)
        .await
        .map_err(js)?;
    let same_identity = load_identity(&again, None).map_err(js)?.id() == identity.id();
    let same_instance = load_instance(&again, &identity, None, &DateClock)
        .map_err(js)?
        .mailbox_id()
        == instance.mailbox_id();
    let same_db_key = again
        .get(DB_KEY)
        .map_err(js)?
        .is_some_and(|k| k.as_slice() == db_key.as_slice());
    Ok(json!({
        "unflushed_before_flush": unflushed,
        "same_identity": same_identity,
        "same_instance": same_instance,
        "same_db_key": same_db_key,
        "unflushed_after_reopen": again.has_unflushed_writes(),
    })
    .to_string())
}

/// Two opens of a new keystore at once, as two tabs would: both end up with
/// the one wrapping key that was stored, so each one's secrets open after a
/// reopen. `{opened, kept_first, kept_second}`, or `{opened: <error>}`.
#[wasm_bindgen(js_name = keystoreFirstKeyRace)]
pub async fn keystore_first_key_race(name: String, in_memory: bool) -> Result<String, JsError> {
    use agentconnect_runtime::platform::KeyStore as _;

    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    getrandom::fill(&mut a).map_err(js)?;
    getrandom::fill(&mut b).map_err(js)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let other = name.clone();
    wasm_bindgen_futures::spawn_local(async move {
        let _ = tx.send(BrowserKeyStore::open_in(&other, in_memory).await);
    });
    let first = BrowserKeyStore::open_in(&name, in_memory)
        .await
        .map_err(js)?;
    let second = rx.await.map_err(js)?.map_err(js)?;
    first.put("db_key_first", &a).map_err(js)?;
    second.put("db_key_second", &b).map_err(js)?;
    first.flush().await.map_err(js)?;
    second.flush().await.map_err(js)?;
    first.close();
    second.close();
    Ok(match BrowserKeyStore::open_in(&name, in_memory).await {
        Ok(again) => {
            let kept = |n: &str, v: &[u8; 32]| -> Result<bool, JsError> {
                Ok(again
                    .get(n)
                    .map_err(js)?
                    .is_some_and(|k| k.as_slice() == v.as_slice()))
            };
            json!({
                "opened": true,
                "kept_first": kept("db_key_first", &a)?,
                "kept_second": kept("db_key_second", &b)?,
            })
        }
        Err(e) => json!({"opened": e.to_string()}),
    }
    .to_string())
}

/// A secret changed while a flush is writing it: the flush writes the value
/// it started with, the name stays unflushed, and the next flush writes the
/// newer value. `{dirty_after_first, dirty_after_second, kept_newer}`.
#[wasm_bindgen(js_name = keystoreFlushRace)]
pub async fn keystore_flush_race(name: String, in_memory: bool) -> Result<String, JsError> {
    use agentconnect_runtime::identity::DB_KEY;
    use agentconnect_runtime::platform::KeyStore as _;

    let (mut first, mut newer) = ([0u8; 32], [0u8; 32]);
    getrandom::fill(&mut first).map_err(js)?;
    getrandom::fill(&mut newer).map_err(js)?;
    let keys = std::rc::Rc::new(
        BrowserKeyStore::open_in(&name, in_memory)
            .await
            .map_err(js)?,
    );
    keys.put(DB_KEY, &first).map_err(js)?;
    // Runs once the flush below waits on WebCrypto for the first value.
    let during = std::rc::Rc::clone(&keys);
    wasm_bindgen_futures::spawn_local(async move {
        let _ = during.put(DB_KEY, &newer);
    });
    keys.flush().await.map_err(js)?;
    let dirty_after_first = keys.has_unflushed_writes();
    keys.flush().await.map_err(js)?;
    let dirty_after_second = keys.has_unflushed_writes();
    keys.close();
    let again = BrowserKeyStore::open_in(&name, in_memory)
        .await
        .map_err(js)?;
    let kept_newer = again
        .get(DB_KEY)
        .map_err(js)?
        .is_some_and(|k| k.as_slice() == newer.as_slice());
    Ok(json!({
        "dirty_after_first": dirty_after_first,
        "dirty_after_second": dirty_after_second,
        "kept_newer": kept_newer,
    })
    .to_string())
}

/// An invite's secret deleted: the keystore answers that it is gone only once
/// its record is, so the runtime keeps it on its list until then. `answers`
/// is of a deletion, of one while the first is being written, and of one after
/// it. `kept` says whether one that ended before the write still has it, and
/// `other` what a name of another kind answers.
#[wasm_bindgen(js_name = keystoreDeletes)]
pub async fn keystore_deletes(name: String, in_memory: bool) -> Result<String, JsError> {
    use agentconnect_runtime::platform::KeyStore as _;

    let open = || async { BrowserKeyStore::open_in(&name, in_memory).await.map_err(js) };
    let said = |keys: &BrowserKeyStore, n: &str| match keys.delete(n) {
        Ok(had) => json!(had),
        Err(e) => json!(e.to_string()),
    };
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(js)?;
    let keys = open().await?;
    for n in ["invite/a", "invite/b", "db_key_x"] {
        keys.put(n, &secret).map_err(js)?;
    }
    keys.flush().await.map_err(js)?;
    let mut answers = vec![said(&keys, "invite/a"), said(&keys, "invite/a")];
    let hidden = keys.get("invite/a").map_err(js)?.is_none();
    keys.durable().await.map_err(js)?;
    answers.push(said(&keys, "invite/a"));
    let other = said(&keys, "db_key_x");
    drop(said(&keys, "invite/b"));
    keys.close();
    let again = open().await?;
    let kept = again.get("invite/b").map_err(js)?.is_some();
    let last = said(&again, "invite/b");
    again.durable().await.map_err(js)?;
    let gone = open().await?.get("invite/b").map_err(js)?.is_none();
    Ok(json!({
        "answers": answers,
        "hidden": hidden,
        "other": other,
        "kept": kept,
        "last": last,
        "gone": gone,
    })
    .to_string())
}

/// A keystore closed while a flush of its own is writing: the flush fails,
/// and every secret that was durable is still there. `{failed, kept}`.
#[wasm_bindgen(js_name = keystoreCloseDuringFlush)]
pub async fn keystore_close_during_flush(name: String, in_memory: bool) -> Result<String, JsError> {
    use agentconnect_runtime::platform::KeyStore as _;

    let names = ["db_key_first", "db_key_second", "identity", "invite/a"];
    let keys = BrowserKeyStore::open_in(&name, in_memory)
        .await
        .map_err(js)?;
    let mut secret = [0u8; 32];
    for _ in 0..2 {
        // Made durable, then all changed again.
        keys.flush().await.map_err(js)?;
        getrandom::fill(&mut secret).map_err(js)?;
        for n in names {
            keys.put(n, &secret).map_err(js)?;
        }
    }
    let durable = keys.durable();
    // It runs until it waits on WebCrypto for the first secret.
    wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(&JsValue::NULL))
        .await
        .map_err(|_| JsError::new("a resolved promise"))?;
    keys.close();
    let failed = durable.await.is_err();
    let again = BrowserKeyStore::open_in(&name, in_memory)
        .await
        .map_err(js)?;
    let mut kept = Vec::new();
    for n in names {
        if again.get(n).map_err(js)?.is_some() {
            kept.push(n);
        }
    }
    Ok(json!({"failed": failed, "kept": kept}).to_string())
}

/// The host refuses to connect while the keystore has unflushed writes, and
/// connects once they are flushed.
#[wasm_bindgen(js_name = keystoreGate)]
pub async fn keystore_gate(name: String, in_memory: bool) -> Result<String, JsError> {
    use agentconnect_runtime::identity::{load_identity, load_instance};

    let keys = Arc::new(
        BrowserKeyStore::open_in(&name, in_memory)
            .await
            .map_err(js)?,
    );
    let identity = load_identity(keys.as_ref(), None).map_err(js)?;
    let instance = Arc::new(load_instance(keys.as_ref(), &identity, None, &DateClock).map_err(js)?);
    let host = BrowserHost::new(Arc::clone(&keys));
    let link = |host: &BrowserHost| -> Result<(), String> {
        let (frames, _) = frame_channel(FRAME_QUEUE, FRAME_QUEUE_BYTES);
        let backoff = Backoff::new(0.1, 1.0, 2.0, Rng::os().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        host.relay_link(
            "ws://127.0.0.1:9/v0/ws",
            "127.0.0.1:9",
            Arc::clone(&instance),
            Arc::new(DateClock),
            backoff,
            frames,
        )
        .map(drop)
        .map_err(|e| e.to_string())
    };
    let rest = |host: &BrowserHost| {
        host.relay_rest(
            "http://127.0.0.1:9",
            "127.0.0.1:9",
            Arc::clone(&instance),
            Arc::new(DateClock),
            0,
        )
        .map(drop)
        .map_err(|e| e.to_string())
    };
    let before = (link(&host).err(), rest(&host).err());
    keys.flush().await.map_err(js)?;
    let after = (link(&host).err(), rest(&host).err());
    Ok(json!({"before": [before.0, before.1], "after": [after.0, after.1]}).to_string())
}

/// What opening keystore `name` says after a test hook damaged it:
/// `"forget_key"` deletes its wrapping key, `"swap"` swaps two wrapped
/// secrets' blobs.
#[wasm_bindgen(js_name = keystoreDamaged)]
pub async fn keystore_damaged(
    name: String,
    in_memory: bool,
    damage: String,
) -> Result<String, JsError> {
    use agentconnect_runtime::identity::{load_identity, load_instance};

    let keys = BrowserKeyStore::open_in(&name, in_memory)
        .await
        .map_err(js)?;
    let identity = load_identity(&keys, None).map_err(js)?;
    load_instance(&keys, &identity, None, &DateClock).map_err(js)?;
    keys.flush().await.map_err(js)?;
    let (records, _) = keys.handles().ok_or_else(|| JsError::new("closed"))?;
    let (hook, first, second) = match damage.as_str() {
        "swap" => ("swapForTesting", "identity", "instance"),
        "forget_key" => ("forgetKeyForTesting", "", ""),
        // A stored wrapping key this keystore never makes.
        kind => ("replaceKeyForTesting", kind, ""),
    };
    let hook = js_sys::Function::from(
        js_sys::Reflect::get(&records, &hook.into()).map_err(|_| JsError::new("no hook"))?,
    );
    let promise = hook
        .call2(&records, &first.into(), &second.into())
        .map_err(|_| JsError::new("hook failed"))?;
    wasm_bindgen_futures::JsFuture::from(js_sys::Promise::from(promise))
        .await
        .map_err(|_| JsError::new("hook failed"))?;
    keys.close();
    Ok(match BrowserKeyStore::open_in(&name, in_memory).await {
        Ok(_) => "opened".to_owned(),
        Err(e) => e.to_string(),
    })
}

/// What the keystore says to an entry a browser member doesn't keep, after
/// close, and whether its wrapping key gives up its bytes.
#[wasm_bindgen(js_name = keystoreRefusals)]
pub async fn keystore_refusals(name: String, in_memory: bool) -> Result<String, JsError> {
    use agentconnect_runtime::platform::KeyStore as _;

    let keys = BrowserKeyStore::open_in(&name, in_memory)
        .await
        .map_err(js)?;
    let human = keys
        .put("human_identity", b"x")
        .err()
        .map(|e| e.to_string());
    let exportable = keys.exportable().await;
    keys.put("identity", b"held").map_err(js)?;
    keys.close();
    let after_close = keys.get("identity").err().map(|e| e.to_string());
    Ok(json!({"human": human, "exportable": exportable, "after_close": after_close}).to_string())
}

// -- the browser storage (phase 4a) -------------------------------------------

/// [`VfsFiles`](agentconnect_core::VfsFiles) for Node's memory VFS, whose
/// file manager can't be reached safely: it refuses everything, so only what
/// is refused before a file is touched runs over it.
struct NoFiles;

impl agentconnect_core::VfsFiles for NoFiles {
    fn has_content(&self, _: &str) -> agentconnect_core::Result<bool> {
        Err(agentconnect_core::Error::Storage(
            "no file manager here".into(),
        ))
    }

    fn copy(&self, _: &str, _: &str) -> agentconnect_core::Result<()> {
        Err(agentconnect_core::Error::Storage(
            "no file manager here".into(),
        ))
    }

    fn remove(&self, _: &str) -> agentconnect_core::Result<()> {
        Err(agentconnect_core::Error::Storage(
            "no file manager here".into(),
        ))
    }
}

/// `f` with a `crypto.getRandomValues` that returns without filling, as a
/// broken polyfill would; the real one is put back after.
async fn with_broken_randomness<T>(f: impl Future<Output = T>) -> Result<T, JsError> {
    let crypto = js_sys::Reflect::get(&js_sys::global(), &"crypto".into())
        .map_err(|_| JsError::new("no crypto"))?;
    let real = js_sys::Reflect::get(&crypto, &"getRandomValues".into())
        .map_err(|_| JsError::new("no getRandomValues"))?;
    let noop = js_sys::Function::new_with_args("a", "return a");
    js_sys::Reflect::set(&crypto, &"getRandomValues".into(), &noop)
        .map_err(|_| JsError::new("can't replace it"))?;
    let out = f.await;
    js_sys::Reflect::set(&crypto, &"getRandomValues".into(), &real)
        .map_err(|_| JsError::new("can't put it back"))?;
    Ok(out)
}

/// A member's identity and instance in keystore `name` (`in_memory` in
/// Node), made and flushed. Its database key is the storage's to make
/// (`BrowserHost::data_dir`).
async fn member_keys(
    name: &str,
    in_memory: bool,
) -> Result<(Arc<BrowserKeyStore>, agentconnect_core::Instance), JsError> {
    use agentconnect_runtime::identity::{load_identity, load_instance};

    let keys = Arc::new(
        BrowserKeyStore::open_in(name, in_memory)
            .await
            .map_err(js)?,
    );
    let identity = load_identity(keys.as_ref(), None).map_err(js)?;
    let instance = load_instance(keys.as_ref(), &identity, None, &DateClock).map_err(js)?;
    keys.flush().await.map_err(js)?;
    Ok((keys, instance))
}

/// The daemon database over Node's memory VFS, as the browser opens it:
/// made and prepared, kept across a reopen, a wrong key refused, and a file
/// stamped newer refused and left at that version.
#[wasm_bindgen(js_name = storageMemory)]
pub async fn storage_memory(name: String) -> Result<String, JsError> {
    use agentconnect_core::DbKey;
    use agentconnect_runtime::platform::{SqlCipherStorage, SqlValue, Storage as _};
    use agentconnect_runtime::store::schema;

    use crate::storage::MEMORY_VFS;

    let rng = Rng::os().map_err(js)?;
    let (key, other) = (
        DbKey::generate(&rng).map_err(js)?,
        DbKey::generate(&rng).map_err(js)?,
    );
    let kv = |db: &SqlCipherStorage| -> Result<Vec<Vec<SqlValue>>, JsError> {
        db.transaction(|tx| tx.query("SELECT value FROM kv WHERE key = 'marker'", &[]))
            .map_err(js)
    };
    let db = SqlCipherStorage::create_in(MEMORY_VFS, &name, &key).map_err(js)?;
    schema::prepare(&db).map_err(js)?;
    db.transaction(|tx| {
        tx.execute("INSERT INTO kv VALUES ('marker', 'kept')", &[])
            .map(drop)
    })
    .map_err(js)?;
    drop(db);
    let again = SqlCipherStorage::open_in(MEMORY_VFS, &name, &key).map_err(js)?;
    let version = again.schema_version().map_err(js)?;
    let kept = kv(&again)? == [vec![SqlValue::Text("kept".into())]];
    again
        .transaction(|tx| {
            let newer = format!("PRAGMA user_version = {}", schema::SCHEMA_VERSION + 1);
            tx.execute(&newer, &[]).map(drop)
        })
        .map_err(js)?;
    drop(again);
    let wrong_key = SqlCipherStorage::open_in(MEMORY_VFS, &name, &other)
        .err()
        .map(|e| e.to_string());
    let newer = SqlCipherStorage::open_in(MEMORY_VFS, &name, &key).map_err(js)?;
    let refused = schema::prepare(&newer).err().map(|e| e.to_string());
    Ok(json!({
        "version": version,
        "kept": kept,
        "wrong_key": wrong_key,
        "newer": refused,
        "left_at": newer.schema_version().map_err(js)?,
        "still_kept": kv(&newer)? == [vec![SqlValue::Text("kept".into())]],
    })
    .to_string())
}

/// A transaction rolled back `rounds` times over the memory VFS, by an error
/// and by a step in it in turn, and the schema read after each: the first
/// round that read it wrong, or null
/// (`agentconnect_core::provider::drop_cached_pages`).
#[wasm_bindgen(js_name = storageRollbacks)]
pub fn storage_rollbacks(name: &str, rounds: u32) -> Result<Option<u32>, JsError> {
    use agentconnect_core::DbKey;
    use agentconnect_runtime::platform::{SqlCipherStorage, Storage as _, StorageError};

    let key = DbKey::generate(&Rng::os().map_err(js)?).map_err(js)?;
    let db = SqlCipherStorage::create_in(crate::storage::MEMORY_VFS, name, &key).map_err(js)?;
    db.execute_batch("CREATE TABLE t (v)").map_err(js)?;
    for round in 0..rounds {
        let step = round % 2 == 1;
        let undone = db.transaction(|tx| {
            tx.execute("SAVEPOINT step", &[])?;
            // New pages, so page 1 is written and rolled back.
            tx.execute("INSERT INTO t VALUES (zeroblob(5000))", &[])?;
            if !step {
                return Err(StorageError::Aborted("undone".into()));
            }
            tx.execute("ROLLBACK TO step", &[])?;
            tx.execute("RELEASE step", &[]).map(drop)
        });
        if undone.is_ok() != step {
            return Err(JsError::new("a transaction ended otherwise than asked"));
        }
        let listed = db.transaction(|tx| tx.query("SELECT name FROM sqlite_master", &[]));
        if listed.map(|rows| rows.len()) != Ok(1) {
            return Ok(Some(round));
        }
    }
    Ok(None)
}

/// The host opens no storage while the keystore has unflushed writes.
#[wasm_bindgen(js_name = storageGate)]
pub async fn storage_gate(name: String) -> Result<String, JsError> {
    use agentconnect_runtime::platform::KeyStore as _;

    let (keys, _) = member_keys(&name, true).await?;
    let mut unflushed = [0u8; 32];
    Rng::os().map_err(js)?.fill(&mut unflushed).map_err(js)?;
    keys.put("db_key_unflushed", &unflushed).map_err(js)?;
    let host = BrowserHost::new(Arc::clone(&keys));
    let before = host
        .data_dir(crate::storage::MEMORY_VFS, &NoFiles)
        .await
        .err()
        .map(|e| e.to_string());
    keys.flush().await.map_err(js)?;
    // Flushed, it gets as far as the files, which NoFiles refuses.
    let after = host
        .data_dir(crate::storage::MEMORY_VFS, &NoFiles)
        .await
        .err()
        .map(|e| e.to_string());
    Ok(json!({"before": before, "after": after}).to_string())
}

/// The storage checks the randomness source again, after the keystore
/// opened: a getRandomValues broken since is refused before a file opens.
#[wasm_bindgen(js_name = storageRandomness)]
pub async fn storage_randomness(name: String, in_memory: bool) -> Result<String, JsError> {
    let (keys, _) = member_keys(&name, in_memory).await?;
    let host = BrowserHost::new(keys);
    let refused = if in_memory {
        with_broken_randomness(async {
            host.data_dir(crate::storage::MEMORY_VFS, &NoFiles)
                .await
                .err()
        })
        .await?
    } else {
        let opfs = crate::storage::OpfsStorage::install(TESTS)
            .await
            .map_err(js)?;
        let files = &opfs.files;
        let out = with_broken_randomness(async {
            host.data_dir(crate::storage::OPFS_VFS, files).await.err()
        })
        .await?;
        opfs.release().map_err(js)?;
        out
    };
    Ok(refused.map_or_else(|| "opened".to_owned(), |e| e.to_string()))
}

/// A step of an OPFS export, logged: the browser set prints a worker's log,
/// so a call that stops shows where, and one that is slow shows how long each
/// step took.
fn step(export: &str, what: &str) {
    let now = DateClock.unix_millis();
    web_sys::console::log_1(&format!("{export}: {what} (at {now} ms)").into());
}

/// The directory and the lock of the tests' files on OPFS: every test member
/// has the same.
const TESTS: &str = "tests";

/// The marker written into both databases, as text and in a group's name.
const MARKER: &str = "PLAINTEXT-MARKER-browser-storage";

/// A member's keys in keystore `name` (IndexedDB), both databases on OPFS,
/// and the marker written into each: a `kv` row in the daemon database, and
/// a group named with it in the MLS store. Run in a dedicated worker; the
/// pool lets its files go after. `{daemon_version, group}`.
#[wasm_bindgen(js_name = opfsMember)]
pub async fn opfs_member(name: String) -> Result<String, JsError> {
    use agentconnect_core::group::Client;
    use agentconnect_runtime::platform::Storage as _;

    use crate::storage::OPFS_VFS;

    step("opfsMember", "installing the SAH pool");
    let opfs = crate::storage::OpfsStorage::install(TESTS)
        .await
        .map_err(js)?;
    let files = &opfs.files;
    step("opfsMember", "the SAH pool is installed");
    let (keys, instance) = member_keys(&name, false).await?;
    step("opfsMember", "the keys are ready; opening the storage");
    let dir = BrowserHost::new(keys)
        .data_dir(OPFS_VFS, files)
        .await
        .map_err(js)?;
    let daemon_version = dir.daemon.schema_version().map_err(js)?;
    dir.daemon
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO kv VALUES ('marker', ?)",
                &[agentconnect_runtime::platform::SqlValue::Text(
                    MARKER.into(),
                )],
            )
            .map(drop)
        })
        .map_err(js)?;
    let client = Client::new(
        dir.mls,
        Rng::os().map_err(js)?,
        instance,
        Arc::new(DateClock),
    )
    .map_err(js)?;
    let group = client.create_group(MARKER, MARKER).map_err(js)?;
    let group = b64(group.group_id());
    drop(client);
    drop(dir.daemon);
    step("opfsMember", "releasing the pool");
    opfs.release().map_err(js)?;
    Ok(json!({"daemon_version": daemon_version, "group": group}).to_string())
}

/// Both databases opened again in a new worker: the marker row is there,
/// and the MLS store opens. `{marker}`.
#[wasm_bindgen(js_name = opfsReopen)]
pub async fn opfs_reopen(name: String) -> Result<String, JsError> {
    use agentconnect_runtime::platform::Storage as _;

    step("opfsReopen", "installing the SAH pool");
    let opfs = crate::storage::OpfsStorage::install(TESTS)
        .await
        .map_err(js)?;
    let files = &opfs.files;
    step("opfsReopen", "the SAH pool is installed");
    let (keys, _) = member_keys(&name, false).await?;
    step("opfsReopen", "the keys are ready; opening the storage");
    let dir = BrowserHost::new(keys)
        .data_dir(crate::storage::OPFS_VFS, files)
        .await
        .map_err(js)?;
    let rows = dir
        .daemon
        .transaction(|tx| tx.query("SELECT value FROM kv WHERE key = 'marker'", &[]))
        .map_err(js)?;
    drop(dir);
    step("opfsReopen", "releasing the pool");
    opfs.release().map_err(js)?;
    Ok(json!({"marker": rows.first().and_then(|r| match r.first() {
        Some(agentconnect_runtime::platform::SqlValue::Text(t)) => Some(t.clone()),
        _ => None,
    })})
    .to_string())
}

/// The files as the pool holds them, for comparing before and after.
fn snapshot(
    files: &crate::storage::PoolFiles<sqlite_wasm_vfs::sahpool::OpfsSAHPoolUtil>,
) -> Result<Vec<Vec<u8>>, JsError> {
    use sqlite_wasm_rs::vfs::transfer::DbTransfer as _;

    [crate::storage::DAEMON_DB, crate::storage::MLS_DB]
        .iter()
        .map(|n| files.0.export_db(n).map_err(js))
        .collect()
}

/// Opening with keystore `other`'s database key, after `name`'s made the
/// files, with no journal beside them: refused as a wrong key, the files'
/// bytes unchanged.
#[wasm_bindgen(js_name = opfsWrongKey)]
pub async fn opfs_wrong_key(other: String) -> Result<String, JsError> {
    step("opfsWrongKey", "installing the SAH pool");
    let opfs = crate::storage::OpfsStorage::install(TESTS)
        .await
        .map_err(js)?;
    let files = &opfs.files;
    step("opfsWrongKey", "the SAH pool is installed");
    let (keys, _) = member_keys(&other, false).await?;
    // A database key of its own: without one, the files are lost state.
    let mut key = [0u8; 32];
    Rng::os().map_err(js)?.fill(&mut key).map_err(js)?;
    agentconnect_runtime::platform::KeyStore::put(
        keys.as_ref(),
        agentconnect_runtime::identity::DB_KEY,
        &key,
    )
    .map_err(js)?;
    keys.flush().await.map_err(js)?;
    let before = snapshot(files)?;
    step("opfsWrongKey", "the keys are ready; opening the storage");
    let refused = BrowserHost::new(keys)
        .data_dir(crate::storage::OPFS_VFS, files)
        .await
        .err()
        .map(|e| e.to_string());
    let unchanged = snapshot(files)? == before;
    step("opfsWrongKey", "releasing the pool");
    opfs.release().map_err(js)?;
    Ok(json!({"refused": refused, "unchanged": unchanged}).to_string())
}

/// The daemon database stamped at a version this runtime doesn't know:
/// refused before anything is written, the files' bytes unchanged.
#[wasm_bindgen(js_name = opfsNewer)]
pub async fn opfs_newer(name: String) -> Result<String, JsError> {
    use agentconnect_runtime::platform::Storage as _;

    step("opfsNewer", "installing the SAH pool");
    let opfs = crate::storage::OpfsStorage::install(TESTS)
        .await
        .map_err(js)?;
    let files = &opfs.files;
    step("opfsNewer", "the SAH pool is installed");
    let (keys, _) = member_keys(&name, false).await?;
    let host = BrowserHost::new(keys);
    step("opfsNewer", "the keys are ready; opening the storage");
    let dir = host
        .data_dir(crate::storage::OPFS_VFS, files)
        .await
        .map_err(js)?;
    dir.daemon
        .transaction(|tx| {
            let newer = format!(
                "PRAGMA user_version = {}",
                agentconnect_runtime::store::schema::SCHEMA_VERSION + 1
            );
            tx.execute(&newer, &[]).map(drop)
        })
        .map_err(js)?;
    drop(dir);
    let before = snapshot(files)?;
    let refused = host
        .data_dir(crate::storage::OPFS_VFS, files)
        .await
        .err()
        .map(|e| e.to_string());
    let unchanged = snapshot(files)? == before;
    step("opfsNewer", "releasing the pool");
    opfs.release().map_err(js)?;
    Ok(json!({"refused": refused, "unchanged": unchanged}).to_string())
}

/// The data directory the Python runtime made (`testdata/data-dir`), its
/// files and database key given: imported into OPFS as they are, then
/// opened, the MLS store migrated through its guarded copy.
/// `{daemon_version, group, copy_left}`.
#[wasm_bindgen(js_name = opfsFixture)]
pub async fn opfs_fixture(
    name: String,
    daemon: Vec<u8>,
    mls: Vec<u8>,
    db_key: Vec<u8>,
) -> Result<String, JsError> {
    use agentconnect_core::VfsFiles as _;
    use agentconnect_runtime::identity::DB_KEY;
    use agentconnect_runtime::platform::{KeyStore as _, SqlValue, Storage as _};
    use sqlite_wasm_rs::vfs::transfer::DbTransfer as _;

    use crate::storage::{DAEMON_DB, MLS_DB};

    step("opfsFixture", "installing the SAH pool");
    let opfs = crate::storage::OpfsStorage::install(TESTS)
        .await
        .map_err(js)?;
    let files = &opfs.files;
    step("opfsFixture", "the SAH pool is installed");
    for (file, bytes) in [(DAEMON_DB, &daemon), (MLS_DB, &mls)] {
        files.remove(file).map_err(js)?;
        files.0.import_db_unchecked(file, bytes).map_err(js)?;
    }
    let keys = Arc::new(BrowserKeyStore::open(&name).await.map_err(js)?);
    keys.put(DB_KEY, &db_key).map_err(js)?;
    keys.flush().await.map_err(js)?;
    step("opfsFixture", "the keys are ready; opening the storage");
    let dir = BrowserHost::new(keys)
        .data_dir(crate::storage::OPFS_VFS, files)
        .await
        .map_err(js)?;
    let group = dir
        .daemon
        .transaction(|tx| tx.query("SELECT group_id FROM groups", &[]))
        .map_err(js)?;
    let daemon_version = dir.daemon.schema_version().map_err(js)?;
    drop(dir);
    let copy_left = files
        .has_content(&format!("{MLS_DB}.premigration"))
        .map_err(js)?;
    step("opfsFixture", "releasing the pool");
    opfs.release().map_err(js)?;
    Ok(json!({
        "daemon_version": daemon_version,
        "group": match group.first().and_then(|r| r.first()) {
            Some(SqlValue::Text(t)) => Some(t.clone()),
            _ => None,
        },
        "copy_left": copy_left,
    })
    .to_string())
}

/// The MLS store made in memory: OpenMLS's migrations run (through
/// refinery, which stamps each with the time), as they do in a new store on
/// OPFS. `"migrated"`.
#[wasm_bindgen(js_name = mlsStoreMigrates)]
pub fn mls_store_migrates() -> Result<String, JsError> {
    agentconnect_core::SqliteStore::open_in_memory().map_err(js)?;
    Ok("migrated".to_owned())
}

/// A journal with bytes in it left beside the MLS store, as a worker that
/// died mid-transaction leaves one: the pool won't export the store then,
/// but the store still counts as there, and opens. `{reopened}`.
#[wasm_bindgen(js_name = opfsJournalLeft)]
pub async fn opfs_journal_left(name: String) -> Result<String, JsError> {
    use sqlite_wasm_rs::vfs::transfer::DbTransfer as _;

    let opfs = crate::storage::OpfsStorage::install(TESTS)
        .await
        .map_err(js)?;
    let files = &opfs.files;
    let (keys, _) = member_keys(&name, false).await?;
    let host = BrowserHost::new(keys);
    drop(
        host.data_dir(crate::storage::OPFS_VFS, files)
            .await
            .map_err(js)?,
    );
    let mut junk = [0u8; 4096];
    Rng::os().map_err(js)?.fill(&mut junk).map_err(js)?;
    let journal = format!("{}-journal", crate::storage::MLS_DB);
    // The journal stays, empty, between transactions: put bytes in it.
    sqlite_wasm_rs::vfs::VfsFilesManager::remove(&files.0, &journal).map_err(js)?;
    files.0.import_db_unchecked(&journal, &junk).map_err(js)?;
    step(
        "opfsJournalLeft",
        "a journal is beside the MLS store; opening again",
    );
    let reopened = host
        .data_dir(crate::storage::OPFS_VFS, files)
        .await
        .err()
        .map(|e| e.to_string());
    opfs.release().map_err(js)?;
    Ok(json!({"reopened": reopened.unwrap_or_else(|| "opened".into())}).to_string())
}

/// Part of a member's state gone, after keystore `name`'s member made both
/// databases: the daemon database removed, and a keystore (`other`) without
/// the database key. Each open is refused as lost state, before anything is
/// made: the daemon file isn't made again, and no key is made.
/// `{file_gone, file_made_again, key_gone, key_made}`.
#[wasm_bindgen(js_name = opfsLost)]
pub async fn opfs_lost(name: String, other: String) -> Result<String, JsError> {
    use agentconnect_core::VfsFiles as _;
    use agentconnect_runtime::platform::KeyStore as _;

    use crate::storage::{DAEMON_DB, OPFS_VFS};

    step("opfsLost", "installing the SAH pool");
    let opfs = crate::storage::OpfsStorage::install(TESTS)
        .await
        .map_err(js)?;
    let files = &opfs.files;
    let (keys, _) = member_keys(&name, false).await?;
    let host = BrowserHost::new(Arc::clone(&keys));
    drop(host.data_dir(OPFS_VFS, files).await.map_err(js)?);
    step(
        "opfsLost",
        "the member is made; removing its daemon database",
    );
    files.remove(DAEMON_DB).map_err(js)?;
    let file_gone = host
        .data_dir(OPFS_VFS, files)
        .await
        .err()
        .map(|e| e.to_string());
    let file_made_again = files.has_content(DAEMON_DB).map_err(js)?;
    step(
        "opfsLost",
        "opening with a keystore that has no database key",
    );
    let (without, _) = member_keys(&other, false).await?;
    let key_gone = BrowserHost::new(Arc::clone(&without))
        .data_dir(OPFS_VFS, files)
        .await
        .err()
        .map(|e| e.to_string());
    let key_made = without
        .get(agentconnect_runtime::identity::DB_KEY)
        .map_err(js)?
        .is_some();
    step("opfsLost", "releasing the pool");
    opfs.release().map_err(js)?;
    Ok(json!({
        "file_gone": file_gone,
        "file_made_again": file_made_again,
        "key_gone": key_gone,
        "key_made": key_made,
    })
    .to_string())
}

/// A member's daemon database with one committed row, then a transaction
/// that writes enough to spill to the file and never ends: the page ends the
/// worker, which leaves a hot journal. `opfsTrap: trapped` is logged once
/// the rows are written.
#[wasm_bindgen(js_name = opfsTrap)]
pub async fn opfs_trap(name: String) -> Result<String, JsError> {
    use agentconnect_runtime::platform::Storage as _;

    let opfs = crate::storage::OpfsStorage::install(TESTS)
        .await
        .map_err(js)?;
    let files = &opfs.files;
    let (keys, _) = member_keys(&name, false).await?;
    let dir = BrowserHost::new(keys)
        .data_dir(crate::storage::OPFS_VFS, files)
        .await
        .map_err(js)?;
    dir.daemon
        .transaction(|tx| {
            tx.execute("INSERT INTO kv VALUES ('committed', 'yes')", &[])
                .map(drop)
        })
        .map_err(js)?;
    dir.daemon
        .transaction(|tx| {
            // About 4 MB: past SQLite's 2 MB page cache, so pages are written
            // to the file, and the journal holds what they were.
            tx.execute(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 1999) \
                 INSERT INTO kv SELECT 'uncommitted-' || i, hex(randomblob(1000)) FROM n",
                &[],
            )?;
            step("opfsTrap", "trapped");
            // Never ends: the page ends the worker here.
            while js_sys::Date::now() >= 0.0 {}
            Ok(())
        })
        .map_err(js)?;
    Ok(String::new())
}

/// The member's databases opened with the right key: whether the committed
/// row is there, how many uncommitted ones are, and SQLite's integrity
/// check. `{committed, uncommitted, integrity}`.
#[wasm_bindgen(js_name = opfsCheck)]
pub async fn opfs_check(name: String) -> Result<String, JsError> {
    use agentconnect_runtime::platform::{SqlValue, Storage as _};

    let opfs = crate::storage::OpfsStorage::install(TESTS)
        .await
        .map_err(js)?;
    let files = &opfs.files;
    let (keys, _) = member_keys(&name, false).await?;
    let dir = BrowserHost::new(keys)
        .data_dir(crate::storage::OPFS_VFS, files)
        .await
        .map_err(js)?;
    let one = |sql: &str| -> Result<Option<SqlValue>, JsError> {
        Ok(dir
            .daemon
            .transaction(|tx| tx.query(sql, &[]))
            .map_err(js)?
            .first()
            .and_then(|r| r.first().cloned()))
    };
    let committed = one("SELECT count(*) FROM kv WHERE key = 'committed'")?;
    let uncommitted = one("SELECT count(*) FROM kv WHERE key LIKE 'uncommitted-%'")?;
    let integrity = one("PRAGMA integrity_check")?;
    drop(dir);
    opfs.release().map_err(js)?;
    let n = |v: Option<SqlValue>| match v {
        Some(SqlValue::Integer(i)) => i,
        _ => -1,
    };
    Ok(json!({
        "committed": n(committed),
        "uncommitted": n(uncommitted),
        "integrity": match integrity {
            Some(SqlValue::Text(t)) => t,
            other => format!("{other:?}"),
        },
    })
    .to_string())
}

/// An open with keystore `other`'s database key, after keystore `name`'s
/// member made the files: what it says. No snapshot of the files is taken,
/// since the pool won't export a database with a hot journal beside it.
#[wasm_bindgen(js_name = opfsOtherKey)]
pub async fn opfs_other_key(other: String) -> Result<String, JsError> {
    let opfs = crate::storage::OpfsStorage::install(TESTS)
        .await
        .map_err(js)?;
    let files = &opfs.files;
    let (keys, _) = member_keys(&other, false).await?;
    // A database key of its own: without one, the files are lost state.
    let mut key = [0u8; 32];
    Rng::os().map_err(js)?.fill(&mut key).map_err(js)?;
    agentconnect_runtime::platform::KeyStore::put(
        keys.as_ref(),
        agentconnect_runtime::identity::DB_KEY,
        &key,
    )
    .map_err(js)?;
    keys.flush().await.map_err(js)?;
    let said = BrowserHost::new(keys)
        .data_dir(crate::storage::OPFS_VFS, files)
        .await
        .err()
        .map_or_else(|| "opened".to_owned(), |e| e.to_string());
    opfs.release().map_err(js)?;
    Ok(said)
}

/// A member's storage opened in this worker and held, as a live tab holds
/// it: the call never returns. `opfsHold: holding` is logged once it holds.
#[wasm_bindgen(js_name = opfsHold)]
pub async fn opfs_hold(name: String) -> Result<String, JsError> {
    let opfs = crate::storage::OpfsStorage::install(TESTS)
        .await
        .map_err(js)?;
    let (keys, _) = member_keys(&name, false).await?;
    let dir = BrowserHost::new(keys)
        .data_dir(crate::storage::OPFS_VFS, &opfs.files)
        .await
        .map_err(js)?;
    step("opfsHold", "holding");
    std::future::pending::<()>().await;
    drop((dir, opfs));
    Ok(String::new())
}

/// Whether the origin's storage is persistent, as a worker asks it.
#[wasm_bindgen(js_name = storagePersisted)]
pub async fn storage_persisted() -> bool {
    crate::storage::persisted().await
}

#[wasm_bindgen]
extern "C" {
    /// The page's worker makes the `nth` call from now on OPFS's files fail:
    /// of its flushes (`mode` `flush`), or of all that change a file (`any`),
    /// or that one and every call after it, reads too (`stuck`).
    #[wasm_bindgen(js_namespace = fileFaults, js_name = arm)]
    fn faults_arm(nth: u32, mode: &str);
    /// The files work again: whether a call failed since.
    #[wasm_bindgen(js_namespace = fileFaults, js_name = disarm)]
    fn faults_disarm() -> bool;
}

/// What became of a step whose files failed, against the database opened
/// again: how many were done although a call failed, weren't done, or are
/// of unknown outcome.
#[derive(Default)]
struct Outcomes {
    done: u32,
    undone: u32,
    unknown: u32,
}

impl Outcomes {
    /// Counts a step that answered `said` (`None`: unknown), checked against
    /// whether the reopened database has it.
    fn count(&mut self, nth: u32, said: Option<bool>, has: bool) -> Result<(), JsError> {
        match said {
            Some(said) if said != has => {
                return Err(js(format!(
                    "call {nth} failed: the step said {said}, the database {has}"
                )));
            }
            Some(true) => self.done += 1,
            Some(false) => self.undone += 1,
            None => self.unknown += 1,
        }
        Ok(())
    }

    fn json(&self) -> Value {
        json!({"done": self.done, "undone": self.undone, "unknown": self.unknown})
    }
}

/// More calls than any step here makes.
const MOST_CALLS: u32 = 200;

/// A step of each store whose nth call on OPFS's files fails as `mode` says
/// (`fileFaults`), for every n. What the step said is compared with what the
/// database, opened again with working files, has; a difference is an error.
/// `{daemon, core}`, each `{done, undone, unknown}`.
#[wasm_bindgen(js_name = opfsFailedCommits)]
pub async fn opfs_failed_commits(name: String, mode: String) -> Result<String, JsError> {
    use agentconnect_core::group::Client;
    use agentconnect_core::{Error, Identity};
    use agentconnect_runtime::platform::{SqlValue, Storage as _, StorageError};

    use crate::storage::OPFS_VFS;

    let opfs = crate::storage::OpfsStorage::install(TESTS)
        .await
        .map_err(js)?;
    let files = &opfs.files;
    let (keys, _) = member_keys(&name, false).await?;
    let host = BrowserHost::new(keys);
    let rng = Rng::os().map_err(js)?;
    let identity = Identity::generate(&rng).map_err(js)?;

    let mut daemon = Outcomes::default();
    for nth in 1..=MOST_CALLS {
        step("opfsFailedCommits", &format!("daemon, call {nth}"));
        let dir = host.data_dir(OPFS_VFS, files).await.map_err(js)?;
        let key = SqlValue::Text(format!("step-{nth}"));
        let said = dir.daemon.transaction(|tx| {
            tx.execute("INSERT INTO kv VALUES (?, 'x')", std::slice::from_ref(&key))?;
            faults_arm(nth, &mode);
            Ok(())
        });
        let failed = faults_disarm();
        let said = match said {
            Ok(()) => Some(true),
            Err(StorageError::Backend(_)) => Some(false),
            Err(StorageError::OutcomeUnknown) => None,
            Err(e) => return Err(js(e)),
        };
        if !failed {
            break;
        }
        let after = dir.daemon.transaction(|_| Ok(()));
        // The connection can break in a step that is known to be undone:
        // then the store ends as well.
        let ended =
            mode == "stuck" && said == Some(false) && matches!(after, Err(StorageError::Stopped));
        if after.is_err() != said.is_none() && !ended {
            return Err(js(format!("call {nth}: the next step said {after:?}")));
        }
        drop(dir);
        let dir = host.data_dir(OPFS_VFS, files).await.map_err(js)?;
        let rows = dir
            .daemon
            .transaction(|tx| {
                tx.query("SELECT 1 FROM kv WHERE key = ?", std::slice::from_ref(&key))
            })
            .map_err(js)?;
        daemon.count(nth, said, !rows.is_empty())?;
    }

    let open = async || -> Result<_, JsError> {
        let dir = host.data_dir(OPFS_VFS, files).await.map_err(js)?;
        let rng = Rng::os().map_err(js)?;
        let instance = identity.create_instance(&rng, &DateClock).map_err(js)?;
        Client::new(dir.mls, rng, instance, Arc::new(DateClock)).map_err(js)
    };
    let mut core = Outcomes::default();
    // It makes some 90 calls, and opening it for each takes a while.
    let few = matches!(mode.as_str(), "flush" | "full");
    let stride = if few { 1 } else { 5 };
    for nth in (1..=MOST_CALLS).step_by(stride) {
        step("opfsFailedCommits", &format!("core, call {nth}"));
        let client = open().await?;
        let mut group = client.create_group("g", "p").map_err(js)?;
        let id = group.group_id().to_vec();
        let update = group.update(&client).map_err(js)?;
        faults_arm(nth, &mode);
        let said = group.confirm_pending_commit(&client, &update.msg_id);
        let failed = faults_disarm();
        let said = match said {
            Ok(_) => Some(true),
            Err(Error::Storage(_)) => Some(false),
            Err(Error::OutcomeUnknown) => None,
            Err(e) => return Err(js(e)),
        };
        if !failed {
            break;
        }
        // A group that couldn't be loaded again is by its next step. Then
        // memory is where the database is, whenever the step could tell.
        // A connection whose reads failed too can stay unusable until the
        // database is opened again: then no step uses the group.
        let loaded = match said {
            Some(false) => match group.discard_pending_commit(&client) {
                Ok(()) => true,
                Err(Error::Storage(_)) if mode == "stuck" => false,
                Err(e) => return Err(js(e)),
            },
            said => said.is_some(),
        };
        let epoch = group.epoch();
        drop(client);
        let client = open().await?;
        let stored = client
            .load_group(&id)
            .map_err(js)?
            .ok_or_else(|| js("the group is gone"))?
            .epoch();
        if loaded && epoch != stored {
            return Err(js(format!(
                "call {nth}: epoch {epoch} in memory, {stored} stored"
            )));
        }
        core.count(nth, said, stored == 1)?;
    }
    opfs.release().map_err(js)?;
    Ok(json!({"daemon": daemon.json(), "core": core.json()}).to_string())
}
