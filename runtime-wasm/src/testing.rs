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
use agentconnect_runtime::relay::{FRAME_QUEUE, RelayLink, RelayRest};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use wasm_bindgen::prelude::*;

use crate::browser::DateClock;
use crate::host::BrowserHost;
use crate::keystore::BrowserKeyStore;
use crate::transport::{BrowserSpawn, BrowserTimer, BrowserTransport};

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
/// REST registers an invite and reads it back (not yet in a browser page:
/// the relay answers no CORS preflight before phase 4g). Returns what it
/// saw, as JSON.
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
    let (frames_tx, mut frames) = mpsc::channel(FRAME_QUEUE);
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
        let (frames, _) = mpsc::channel(FRAME_QUEUE);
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
