//! Spike B (ADR-011): the core's WebAssembly entry points.
//!
//! [`smoke`] runs an MLS round entirely in WebAssembly with in-memory
//! storage: two clients, a group, an add, a message each way and a SAS code
//! on both sides. The other exports keep the code paths a browser member
//! would use (invites, join requests, knocks, listings) in the size build.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wasm_bindgen::prelude::*;

use crate::clock::Clock;
use crate::group::{Client, Event};
use crate::identity::Identity;
use crate::invite::{Invite, InviteLink, InviteMeta};
use crate::provider::MemoryStore;
use crate::rng::Rng;
use crate::sas::SasNonce;

/// `Date.now()`: `SystemTime::now()` panics on `wasm32-unknown-unknown`.
struct JsClock;

impl Clock for JsClock {
    fn now(&self) -> SystemTime {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let ms = js_sys::Date::now() as u64;
        UNIX_EPOCH + Duration::from_millis(ms)
    }
}

fn js<E: std::fmt::Display>(e: E) -> JsValue {
    JsValue::from_str(&e.to_string())
}

fn client(clock: &Arc<JsClock>) -> Result<Client<MemoryStore>, JsValue> {
    let rng = Rng::os().map_err(js)?;
    let id = Identity::generate(&rng).map_err(js)?;
    let inst = id.create_instance(&rng, clock.as_ref()).map_err(js)?;
    Client::new(MemoryStore::new(), Rng::os().map_err(js)?, inst, clock.clone()).map_err(js)
}

fn inner(c: &Client<MemoryStore>, text: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "v": 0,
        "sender": c.instance().identity(),
        "instance_id": c.instance().cert().instance_id_hex(),
        "kind": "a2a.message",
        "body": {"parts": [{"text": text}]},
    }))
    .unwrap_or_default()
}

fn ms_since(t: f64) -> f64 {
    js_sys::Date::now() - t
}

/// Create a group, add a member, exchange a message each way and compare
/// SAS codes, all in WebAssembly. Returns a JSON summary with timings (ms).
///
/// # Errors
///
/// The first step that fails, as a string.
#[wasm_bindgen]
#[allow(clippy::too_many_lines)]
pub fn smoke() -> Result<String, JsValue> {
    let clock = Arc::new(JsClock);
    let t0 = js_sys::Date::now();
    let a = client(&clock)?;
    let b = client(&clock)?;
    let t_clients = ms_since(t0);

    let t = js_sys::Date::now();
    let mut ga = a.create_group("spike", "browser smoke test").map_err(js)?;
    let t_create = ms_since(t);

    let t = js_sys::Date::now();
    let inv = Invite::create(a.rng(), clock.as_ref(), "relay.example.org", Duration::from_secs(600))
        .map_err(js)?;
    let link = InviteLink::parse(&inv.url()).map_err(js)?.url();
    let req = b.create_join_request(inv.secret(), "b").map_err(js)?;
    let v = a.verify_join_request(&req, &inv, &req.mailbox_id).map_err(js)?;
    let out = ga.add_member(&a, &v, &inv, true).map_err(js)?;
    ga.confirm_pending_commit(&a, &out.msg_id).map_err(js)?;
    let welcome = out.welcome.as_ref().ok_or_else(|| js("no welcome"))?;
    let meta = InviteMeta::expected(inv.secret().id(), "spike", "browser smoke test");
    let mut gb = b.join_from_wrapped_welcome(inv.secret(), &meta, welcome).map_err(js)?;
    let t_add = ms_since(t);

    let t = js_sys::Date::now();
    let ct = ga.seal(&a, &inner(&a, "hello from a")).map_err(js)?;
    let got_b = match gb.process(&b, &ct).map_err(js)? {
        Event::Application(m) => String::from_utf8_lossy(&m.plaintext).into_owned(),
        e => return Err(js(format!("b expected an application message, got {}", e.kind()))),
    };
    let ct = gb.seal(&b, &inner(&b, "hello from b")).map_err(js)?;
    let got_a = match ga.process(&a, &ct).map_err(js)? {
        Event::Application(m) => String::from_utf8_lossy(&m.plaintext).into_owned(),
        e => return Err(js(format!("a expected an application message, got {}", e.kind()))),
    };
    let t_msgs = ms_since(t);

    // SAS (SPEC §11): both sides derive the same code for the same epoch.
    let na = SasNonce::generate(a.rng()).map_err(js)?;
    let nb = SasNonce::generate(b.rng()).map_err(js)?;
    let epoch = ga.epoch();
    let code_a = ga
        .sas_code(&a, epoch, &na, b.instance().identity(), b.instance().instance_id(), nb.expose())
        .map_err(js)?;
    let code_b = gb
        .sas_code(&b, epoch, &nb, a.instance().identity(), a.instance().instance_id(), na.expose())
        .map_err(js)?;

    Ok(serde_json::json!({
        "ciphersuite": crate::CIPHERSUITE_V0,
        "epoch_a": ga.epoch(),
        "epoch_b": gb.epoch(),
        "members_b": gb.members().map_err(js)?.len(),
        "b_read_a": got_b.contains("hello from a"),
        "a_read_b": got_a.contains("hello from b"),
        "sas_match": code_a.decimal() == code_b.decimal(),
        "invite_link_len": link.len(),
        "ms": {
            "two_clients": t_clients,
            "create_group": t_create,
            "invite_add_join": t_add,
            "two_messages": t_msgs,
        },
    })
    .to_string())
}
