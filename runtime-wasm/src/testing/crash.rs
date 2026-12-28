//! The crash test of the browser's storage (ADR-004, ADR-011 phase 4): a
//! member on OPFS receives a group's messages, from the Welcome on, and the
//! page ends its worker in the middle. A new worker is given the same frames
//! again and must end where a member that was never stopped is.
//!
//! A receive is what the runtime does with a frame, in its order: the core
//! processes it and keeps the result in its journal (`mls.sqlite3`), the
//! result goes into the inbox (`daemon.sqlite3`), and the journal's entry is
//! consumed. The node's own receive is tested in `node_crash.rs`.
//!
//! The worker stops at one of the core's failpoints, at one of
//! [`HANDOVER`]'s points around the inbox, or before a call on OPFS's files
//! (`js/crash.js`). What is in the files changes in those calls only, so a
//! worker ended at any other time leaves what one stopped before the next
//! call does.

use std::cell::{Cell, RefCell};

use agentconnect_core::failpoint::{Action, POINTS};
use agentconnect_core::group::{Client, Event};
use agentconnect_core::{
    Error, Group, Invite, InviteLink, InviteMeta, JoinRequest, MemoryStore, SqliteStore, Store,
};
use agentconnect_runtime::envelope::journal_key;
use agentconnect_runtime::platform::{SqlCipherStorage, SqlValue, Storage as _};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::{inbox, schema};
use serde::{Deserialize, Serialize};

use super::*;
use crate::storage::{MEMORY_VFS, OPFS_VFS, OpfsStorage};

/// The points around the inbox: before its transaction, in it once the row
/// is written, and after it, before the journal's entry is consumed.
const HANDOVER: [&str; 3] = ["handover.before", "handover.in_tx", "handover.after"];

#[wasm_bindgen(module = "/js/crash.js")]
extern "C" {
    #[wasm_bindgen(js_name = stopHere)]
    pub(super) fn stop_here(at: &str);
    #[wasm_bindgen(js_name = watchFiles)]
    pub(super) fn watch_files(at: u32, half: bool);
    #[wasm_bindgen(js_name = fileCalls)]
    pub(super) fn file_calls() -> u32;
}

/// One frame from the relay.
#[derive(Serialize, Deserialize)]
struct Frame {
    msg_id: String,
    /// The Welcome's, or an MLS message's.
    welcome: bool,
    bytes: Vec<u8>,
}

/// A group the member is invited to, and all it is sent there.
#[derive(Serialize, Deserialize)]
struct Case {
    group: Vec<u8>,
    invite: String,
    /// The mailbox every frame comes from.
    sender: String,
    /// The Welcome, a message, a commit, and a message in its epoch.
    frames: Vec<Frame>,
    /// Where a member that was never stopped is after them ([`state`]).
    expected: Value,
}

/// Where the worker stops.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Stop {
    /// The frame `point` counts for.
    frame: usize,
    /// One of the core's failpoints or of [`HANDOVER`].
    point: Option<String>,
    /// Before the nth call that changes a file.
    file_call: u32,
    /// That call's write is half done.
    half: bool,
}

/// The member's storage, open while its worker lives.
struct Member {
    client: Client<SqliteStore>,
    daemon: SqlCipherStorage,
    _files: OpfsStorage,
}

thread_local! {
    static MEMBER: RefCell<Option<Member>> = const { RefCell::new(None) };
    /// The point of [`HANDOVER`] to stop at.
    static ARMED: Cell<Option<&'static str>> = const { Cell::new(None) };
}

const GROUP: &str = "Crash test";
const PURPOSE: &str = "Nothing lost, nothing twice";

fn passes(point: &'static str) {
    if ARMED.get() == Some(point) {
        stop_here(point);
    }
}

/// Opens keystore `name`'s member, once per worker.
async fn open(name: &str) -> Result<(), JsError> {
    if MEMBER.with_borrow(Option::is_some) {
        return Ok(());
    }
    let files = OpfsStorage::install(TESTS).await.map_err(js)?;
    let (keys, instance) = member_keys(name, false).await?;
    let dir = BrowserHost::new(keys)
        .data_dir(OPFS_VFS, &files.files)
        .await
        .map_err(js)?;
    let client = Client::new(
        dir.mls,
        Rng::os().map_err(js)?,
        instance,
        Arc::new(DateClock),
    )
    .map_err(js)?;
    // A failpoint panics inside the core's transaction. The hook runs before
    // anything unwinds, so the worker stops with the transaction open.
    std::panic::set_hook(Box::new(|info| {
        let said = info.to_string();
        match said.split_once("failpoint ") {
            Some((_, point)) => stop_here(point),
            None => web_sys::console::error_1(&said.into()),
        }
    }));
    MEMBER.set(Some(Member {
        client,
        daemon: dir.daemon,
        _files: files,
    }));
    Ok(())
}

fn in_memory() -> Result<Client<MemoryStore>, JsError> {
    let rng = Rng::os().map_err(js)?;
    let identity = Identity::generate(&rng).map_err(js)?;
    let instance = identity.create_instance(&rng, &DateClock).map_err(js)?;
    Client::new(MemoryStore::new(), rng, instance, Arc::new(DateClock)).map_err(js)
}

/// An inner message (SPEC §7.2) from `peer`, saying `text`.
fn message(peer: &Client<MemoryStore>, text: &str) -> Vec<u8> {
    json!({
        "v": 0,
        "seq": 1,
        "sender": peer.instance().identity(),
        "instance_id": peer.instance().cert().instance_id_hex(),
        "to": ["*"],
        "hop": 0,
        "origin": "agent",
        "kind": "a2a.message",
        "body": {"text": text},
    })
    .to_string()
    .into_bytes()
}

/// `inviter` adds `joiner` to `group`: the invite's link, the commit and the
/// Welcome. The joiner has only asked to join.
fn add<S: Store>(
    inviter: &Client<MemoryStore>,
    group: &mut Group,
    joiner: &Client<S>,
) -> Result<(String, Vec<u8>, Vec<u8>), JsError> {
    let invite = Invite::create(
        inviter.rng(),
        inviter.clock(),
        "relay.example.org",
        Duration::from_secs(3600),
    )
    .map_err(js)?;
    let link = InviteLink::parse(&invite.url()).map_err(js)?;
    let request = joiner
        .create_join_request(link.secret(), "joiner")
        .and_then(|r| JoinRequest::from_json(&r.to_json()?))
        .map_err(js)?;
    let verified = inviter
        .verify_join_request(&request, &invite, &request.mailbox_id)
        .map_err(js)?;
    let out = group
        .add_member(inviter, &verified, &invite, true)
        .map_err(js)?;
    group
        .confirm_pending_commit(inviter, &out.msg_id)
        .map_err(js)?;
    let welcome = out.welcome.ok_or_else(|| js("an add without a Welcome"))?;
    Ok((invite.url().to_string(), out.commit, welcome))
}

/// How the frames of one [`receive`] were found.
#[derive(Default, Serialize)]
struct Found {
    /// Processed for the first time.
    new: u32,
    /// Processed before the worker was ended: the journal had the result.
    replayed: u32,
    /// Finished before.
    done: u32,
}

/// Receives `case`'s frames, stopping where `stop` says.
fn receive<S: Store>(
    client: &Client<S>,
    daemon: &SqlCipherStorage,
    case: &Case,
    stop: &Stop,
) -> Result<Found, JsError> {
    let link = InviteLink::parse(&case.invite).map_err(js)?;
    let expected = InviteMeta::expected(link.secret().id(), GROUP, PURPOSE);
    let group_id = b64(&case.group);
    let mut found = Found::default();
    for (i, frame) in case.frames.iter().enumerate() {
        if let Some(point) = stop.point.as_deref().filter(|_| i == stop.frame) {
            match HANDOVER.iter().find(|p| **p == point) {
                Some(point) => ARMED.set(Some(point)),
                None => client
                    .failpoints()
                    .arm(point, Action::Panic, 1)
                    .map_err(js)?,
            }
        }
        let key = journal_key(&case.sender, &frame.msg_id);
        let processed = if frame.welcome {
            client
                .join_journaled(link.secret(), &expected, &frame.bytes, &key, b"")
                .map(|j| (None, j.replayed))
        } else {
            let mut group = client
                .load_group(&case.group)
                .map_err(js)?
                .ok_or_else(|| js("the group is gone"))?;
            group
                .process_journaled(client, &key, &case.sender, b"", &frame.bytes)
                .map(|j| (Some(j.value), j.replayed))
        };
        let (event, replayed) = match processed {
            Err(Error::Duplicate) => {
                found.done += 1;
                continue;
            }
            processed => processed.map_err(js)?,
        };
        if replayed {
            found.replayed += 1;
        } else {
            found.new += 1;
        }
        let text = match event {
            Some(Event::Application(m)) => Some(String::from_utf8(m.plaintext).map_err(js)?),
            _ => None,
        };
        let state = if text.is_some() { "pending" } else { "done" };
        passes(HANDOVER[0]);
        daemon
            .transaction(|tx| {
                inbox::record(
                    tx,
                    &case.sender,
                    &frame.msg_id,
                    Some(&group_id),
                    state,
                    0,
                    text.map(Json::String).as_ref(),
                    None,
                )?;
                passes(HANDOVER[1]);
                Ok(())
            })
            .map_err(js)?;
        passes(HANDOVER[2]);
        let scope = (!frame.welcome).then_some(case.group.as_slice());
        if !client.journal_consume(scope, &key).map_err(js)? {
            return Err(js("the journal has no entry for a processed frame"));
        }
    }
    Ok(found)
}

/// Where a member is in `case`'s group: its epoch and members, the inbox in
/// order, what the journal still holds, and SQLite's check of the inbox's
/// database.
fn state<S: Store>(
    client: &Client<S>,
    daemon: &SqlCipherStorage,
    group: &[u8],
) -> Result<Value, JsError> {
    let loaded = client
        .load_group(group)
        .map_err(js)?
        .ok_or_else(|| js("the group is gone"))?;
    let members: Vec<String> = loaded
        .members()
        .map_err(js)?
        .into_iter()
        .map(|m| m.mailbox_id)
        .collect();
    let query = |sql: &str, args: &[SqlValue]| -> Result<Vec<Value>, JsError> {
        let rows = daemon.transaction(|tx| tx.query(sql, args)).map_err(js)?;
        rows.iter()
            .map(|row| match row.first() {
                Some(SqlValue::Text(t)) => Ok(json!(t)),
                other => Err(js(format!("not text: {other:?}"))),
            })
            .collect()
    };
    Ok(json!({
        "epoch": loaded.epoch(),
        "members": members,
        "inbox": query(
            "SELECT json_array(sender, msg_id, state, delivery) FROM inbox \
             WHERE group_id = ? ORDER BY seq",
            &[SqlValue::Text(b64(group))],
        )?,
        "unconsumed": client.journal_pending().map_err(js)?.len(),
        "integrity": query("PRAGMA integrity_check", &[])?,
    }))
}

fn case(n: u32, member: &Client<SqliteStore>) -> Result<Case, JsError> {
    let (peer, control) = (in_memory()?, in_memory()?);
    let mut group = peer.create_group(GROUP, PURPOSE).map_err(js)?;
    let id = group.group_id().to_vec();
    let mut frames = Vec::new();
    let mut frame = |welcome, bytes| {
        frames.push(Frame {
            msg_id: format!("{n}-{}", frames.len()),
            welcome,
            bytes,
        });
    };

    let (control_invite, _, control_welcome) = add(&peer, &mut group, &control)?;
    let (invite, added, welcome) = add(&peer, &mut group, member)?;
    frame(true, welcome);
    frame(
        false,
        group
            .seal(&peer, &message(&peer, &format!("{n}: before the commit")))
            .map_err(js)?,
    );
    let update = group.update(&peer).map_err(js)?;
    group
        .confirm_pending_commit(&peer, &update.msg_id)
        .map_err(js)?;
    frame(false, update.commit);
    frame(
        false,
        group
            .seal(&peer, &message(&peer, &format!("{n}: after the commit")))
            .map_err(js)?,
    );

    // The control member: its own Welcome, the commit that added the member,
    // then the same frames, with nothing stopped.
    let daemon = SqlCipherStorage::create_in(
        MEMORY_VFS,
        &format!("control-{n}"),
        &agentconnect_core::DbKey::generate(control.rng()).map_err(js)?,
    )
    .map_err(js)?;
    schema::prepare(&daemon).map_err(js)?;
    let mut controls = Case {
        group: id.clone(),
        invite: control_invite,
        sender: peer.instance().mailbox_id(),
        frames: vec![Frame {
            msg_id: format!("{n}-0"),
            welcome: true,
            bytes: control_welcome,
        }],
        expected: Value::Null,
    };
    receive(&control, &daemon, &controls, &Stop::default())?;
    control
        .load_group(&id)
        .map_err(js)?
        .ok_or_else(|| js("the control member has no group"))?
        .process(&control, &added)
        .map_err(js)?;
    controls.frames = frames;
    let welcome = controls.frames.remove(0);
    receive(&control, &daemon, &controls, &Stop::default())?;
    controls.frames.insert(0, welcome);
    Ok(Case {
        invite,
        expected: state(&control, &daemon, &id)?,
        ..controls
    })
}

/// `cases` groups that keystore `name`'s member is invited to and hasn't
/// joined, each with its frames and where they lead.
#[wasm_bindgen(js_name = crashPrepare)]
pub async fn crash_prepare(name: String, cases: u32) -> Result<String, JsError> {
    open(&name).await?;
    MEMBER.with_borrow(|member| {
        let member = member.as_ref().ok_or_else(|| js("not open"))?;
        let cases = (0..cases)
            .map(|n| case(n, &member.client))
            .collect::<Result<Vec<_>, _>>()?;
        serde_json::to_string(&cases).map_err(js)
    })
}

/// Receives `case`'s frames, all of them, however far an earlier worker got.
/// `stop` ([`Stop`]) says where the worker stops for good; one that never
/// gets there says so. `{found, file_calls, state}`.
#[wasm_bindgen(js_name = crashReceive)]
pub async fn crash_receive(name: String, case: String, stop: String) -> Result<String, JsError> {
    let case: Case = serde_json::from_str(&case).map_err(js)?;
    let stop: Stop = serde_json::from_str(&stop).map_err(js)?;
    open(&name).await?;
    MEMBER.with_borrow(|member| {
        let member = member.as_ref().ok_or_else(|| js("not open"))?;
        watch_files(stop.file_call, stop.half);
        let found = receive(&member.client, &member.daemon, &case, &stop)?;
        let calls = file_calls();
        step("crash", "stopped nowhere");
        Ok(json!({
            "found": found,
            "file_calls": calls,
            "state": state(&member.client, &member.daemon, &case.group)?,
        })
        .to_string())
    })
}

/// The points a receive passes: `{core, handover}`.
#[wasm_bindgen(js_name = crashPoints)]
#[must_use]
pub fn crash_points() -> String {
    json!({"core": POINTS, "handover": HANDOVER}).to_string()
}
