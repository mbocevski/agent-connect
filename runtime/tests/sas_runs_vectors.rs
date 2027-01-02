//! Contract vector `testdata/runtime-sas-runs.json`: the Rust SAS runs do what
//! the Python `SasService` does (`agentconnect.runtime.sas`, SPEC §11.3), step
//! by step through seeded scenarios: the human's requests and their answers,
//! the peers' commitments, reveals and cancels, and the outbox's answers.
//! Every call to the core is the same, with the same arguments, in the same
//! order (the core's answers are replayed from the recording), and so are the
//! random ids drawn, the messages queued and the events told (their JSON text
//! byte for byte), and the rows of the SAS tables after each step. Two things
//! differ in places: when the timer's pass is due again ([`FORGET_DUE`]), and
//! the cancel that a run sends when the peer's cancel ends it
//! ([`CANCELS_ITS_OWN`]).

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::Duration;

use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use agentconnect_core::sas::SasNonce;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, Tx};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::sas::run::{self, Code, Error, Host, RunError, Runs};
use agentconnect_runtime::store::outbox::{self, Reveal, Unsealed};
use agentconnect_runtime::store::{MemberRow, Store};
use agentconnect_runtime::tokens::{Human, HumanDigest};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Where the runtime differs: the Python's timer leaves out when an ended run
/// is to be forgotten, 1800 s after it started, so it can sleep past that
/// time. The scenario and step of each pass that answers this time instead of
/// the recorded one (none, or later), and when the run started, in seconds
/// after the scenarios' start.
const FORGET_DUE: [(usize, usize, i64); 20] = [
    (2, 2, 0),
    (4, 10, 0),
    (4, 15, 0),
    (4, 22, 0),
    (4, 27, 0),
    (6, 18, 0),
    (6, 27, 600),
    (7, 16, 0),
    (7, 17, 0),
    (8, 14, 0),
    (11, 29, 0),
    (11, 34, 0),
    (12, 34, 0),
    (13, 19, 0),
    (13, 21, 0),
    (18, 9, 0),
    (19, 9, 0),
    (22, 6, 600),
    (44, 5, 0),
    (50, 21, 0),
];

/// Where the runtime differs: a run that ends before its reveal is sealed
/// cancels its own commitment too (SPEC §11.3), where the Python only ended
/// it. The scenario and step of each such end, and its reason: the peer's
/// cancel, its next commitment, and the human's cancel once the reveal is
/// queued, which is then never sent.
const CANCELS_ITS_OWN: [(usize, usize, &str); 4] = [
    (29, 2, "peer_restarted"),
    (33, 3, "cancelled"),
    (37, 19, "peer_cancelled"),
    (46, 12, "cancelled"),
];

/// Where the runtime differs: a held commitment's age is checked when a run
/// would pair with it, where the Python left that to the timer, which makes no
/// pass in this story. The scenario and step of each start that finds one more
/// than 600 s old: it waits, where the Python paired.
const HELD_TOO_LONG: [(usize, usize); 1] = [(3, 32)];

/// Where the runtime differs: a held commitment outlives a restart, which made
/// the Python forget it (`sas_end_to_end.rs` tests that). The scenario and step
/// of each restart whose story goes on without one: the replay forgets it there.
const FORGETS_THE_HELD: [(usize, usize); 1] = [(10, 20)];

/// Where the runtime differs: a reveal of the instance whose commitment is held
/// drops that commitment, which is spent, where the Python kept it. The
/// scenario and step of each pass that is then not due for the commitment's
/// end, and when it is due instead, in seconds after the scenarios' start.
const REVEALED_SINCE: [(usize, usize, i64); 1] = [(11, 23, 1800)];

/// The same, seen at the instance's next commitment: none of it is held, so
/// the human is asked again, where the Python replaced the one it kept.
const ASKED_AGAIN: [(usize, usize); 1] = [(11, 24)];

/// The calls step `i` of scenario `n` makes: as recorded, but for
/// [`HELD_TOO_LONG`], where nothing tells of a pairing, and for
/// [`CANCELS_ITS_OWN`], where the run's cancel comes first.
fn called(n: usize, i: usize, scenario: &Value) -> Vec<Value> {
    let steps = scenario["steps"].as_array().unwrap();
    let mut recorded = steps[i]["calls"].as_array().unwrap().clone();
    if HELD_TOO_LONG.contains(&(n, i)) {
        let all = recorded.len();
        recorded.retain(|c| c[2] != "sas_paired");
        assert_eq!(recorded.len(), all - 1, "scenario {n} step {i}: paired");
    }
    if ASKED_AGAIN.contains(&(n, i)) {
        assert_eq!(recorded, [json!(["wake"])], "scenario {n} step {i}");
        // As the story's first commitment of the instance asked.
        let asked = steps[..i]
            .iter()
            .flat_map(|st| st["calls"].as_array().unwrap())
            .rfind(|c| c[2] == "sas_requested")
            .expect("the first request");
        recorded.insert(0, asked.clone());
    }
    let Some((.., reason)) = CANCELS_ITS_OWN
        .iter()
        .find(|(s, at, _)| (*s, *at) == (n, i))
    else {
        return recorded;
    };
    assert!(
        recorded
            .iter()
            .all(|c| !["enqueue", "id", "core"].iter().any(|k| c[0] == *k)),
        "scenario {n} step {i}: nothing sent"
    );
    let told: Value = serde_json::from_str(recorded[0][3].as_str().unwrap()).unwrap();
    assert_eq!(told["reason"], *reason, "scenario {n} step {i}");
    // What the run committed to, as it was queued.
    let commit = steps[..i]
        .iter()
        .flat_map(|st| st["calls"].as_array().unwrap())
        .filter(|c| c[0] == "enqueue")
        .map(|c| serde_json::from_str::<Value>(c[3].as_str().unwrap()).unwrap())
        .find(|p| p["sas"]["run"] == told["run"] && p["sas"]["kind"] == "control.sas_commit")
        .expect("the run's commitment");
    let (commitment, epoch) = (
        &commit["inner"]["body"]["commitment"],
        &commit["sas"]["epoch"],
    );
    let (run, peer, id) = (&told["run"], &told["peer"], "the-cancels-id");
    let payload = format!(
        r#"{{"inner": {{"kind": "control.sas_cancel", "body": {{"commitment": {commitment}, "epoch": {epoch}}}, "to": [{peer}], "origin": "human", "hop": 0}}, "msg_id": "{id}", "sas": {{"run": {run}, "kind": "control.sas_cancel", "epoch": {epoch}}}}}"#
    );
    let mut calls = vec![
        json!(["id", id]),
        json!(["enqueue", "app", scenario["start"]["group_id"], payload]),
    ];
    calls.extend(recorded);
    calls
}

/// When the scenarios start, and how long after its start a run is forgotten.
const START: i64 = 1_735_689_600;
const FORGOTTEN_AFTER: i64 = 1800;

/// What step `i` of scenario `n` answers: as recorded, but for [`FORGET_DUE`],
/// [`HELD_TOO_LONG`] and [`REVEALED_SINCE`].
fn answered(n: usize, i: usize, recorded: &Value) -> Value {
    if HELD_TOO_LONG.contains(&(n, i)) {
        let mut view = recorded.clone();
        let run = view["ok"].as_object_mut().unwrap();
        assert_eq!(run["state"], "exchanging", "scenario {n} step {i}");
        run.insert("state".into(), "waiting".into());
        run.remove("peer_instance").expect("the paired instance");
        return view;
    }
    if let Some((.., due)) = REVEALED_SINCE.iter().find(|(s, at, _)| (*s, *at) == (n, i)) {
        let due = START + due;
        assert!(recorded.as_i64().is_some_and(|at| at < due));
        return due.into();
    }
    let Some((.., started)) = FORGET_DUE.iter().find(|(s, at, _)| (*s, *at) == (n, i)) else {
        return recorded.clone();
    };
    let due = START + started + FORGOTTEN_AFTER;
    assert!(
        recorded.as_i64().is_none_or(|at| at > due),
        "scenario {n} step {i}: recorded as due at {recorded}, before {due}"
    );
    due.into()
}

const TABLES: [(&str, &str); 3] = [
    ("sas_answered", "group_id, epoch, commitment"),
    ("sas_sent", "group_id, commitment"),
    ("sas_warnings", "group_id, peer"),
];

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn open() -> (tempfile::TempDir, Store<SqlCipherStorage>) {
    let dir = tempfile::tempdir().unwrap();
    for name in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(testdata("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let data = DataDir::open(dir.path(), &keys).unwrap();
    (dir, Store::new(data.daemon))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex32(s: &str) -> [u8; 32] {
    let v: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

fn cell(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(n) => json!(n),
        SqlValue::Text(s) => json!(s),
        SqlValue::Blob(b) => json!({ "hex": hex(b) }),
        other => panic!("a column the SAS tables don't hold: {other:?}"),
    }
}

fn tables(tx: &dyn Tx) -> Value {
    let mut out = serde_json::Map::new();
    for (table, order) in TABLES {
        let rows = tx
            .query(&format!("SELECT * FROM {table} ORDER BY {order}"), &[])
            .unwrap();
        let rows: Vec<Value> = rows
            .iter()
            .map(|r| Value::Array(r.iter().map(cell).collect()))
            .collect();
        out.insert(table.into(), Value::Array(rows));
    }
    Value::Object(out)
}

/// The stand-in engine: the world as recorded, the core's answers and the
/// random ids replayed in order, every effect written to `calls`.
struct StandIn<'a> {
    tx: &'a mut dyn Tx,
    start: &'a Value,
    world: &'a Value,
    /// The step's recorded core calls and ids, still to come.
    script: VecDeque<Value>,
    calls: Vec<Value>,
    at: String,
    /// Another group, active too (the replay's stories have one group).
    other: Option<&'a str>,
}

impl StandIn<'_> {
    fn group(&self) -> &str {
        self.start["group_id"].as_str().unwrap()
    }

    fn ours(&self, group_id: &str) {
        assert_eq!(group_id, self.group(), "{}: another group", self.at);
    }

    /// The next recorded core call, which must be `name` with `args`.
    fn core(&mut self, name: &str, args: &Value) -> Value {
        let next = self
            .script
            .pop_front()
            .unwrap_or_else(|| panic!("{}: a core call ({name}) the Python didn't make", self.at));
        assert_eq!(
            next[0], "core",
            "{}: {name} where the Python drew an id",
            self.at
        );
        assert_eq!(next[1], name, "{}: core call", self.at);
        assert_eq!(&next[2], args, "{}: {name}'s arguments", self.at);
        self.calls.push(next.clone());
        next[3].clone()
    }

    /// The next recorded core call, `name` with `args`, answered with a
    /// failure that may pass: `Err` if the Python's was.
    fn core_or_transient(&mut self, name: &str, args: &Value) -> Result<Value, Error> {
        let got = self.core(name, args);
        if got == "transient" {
            return Err(Error::Transient("storage busy".into()));
        }
        Ok(got)
    }
}

impl Host for StandIn<'_> {
    fn tx(&mut self) -> &mut dyn Tx {
        self.tx
    }

    fn now(&self) -> i64 {
        self.world["now"].as_i64().unwrap()
    }

    fn running(&self) -> Duration {
        Duration::ZERO // no recorded case goes by it
    }

    fn me(&self) -> &str {
        self.start["me"].as_str().unwrap()
    }

    fn instance(&self) -> &str {
        self.start["instance"].as_str().unwrap()
    }

    fn random_id(&mut self) -> Result<String, Error> {
        let next = self
            .script
            .pop_front()
            .unwrap_or_else(|| panic!("{}: an id the Python didn't draw", self.at));
        assert_eq!(
            next[0], "id",
            "{}: an id where the Python called the core",
            self.at
        );
        self.calls.push(next.clone());
        Ok(next[1].as_str().unwrap().to_owned())
    }

    fn group_status(&mut self, group_id: &str) -> Result<Option<String>, Error> {
        if self.other == Some(group_id) {
            return Ok(Some("active".into()));
        }
        if group_id != self.group() {
            return Ok(None);
        }
        Ok(self.world["status"].as_str().map(str::to_owned))
    }

    fn members(&mut self, group_id: &str) -> Result<Vec<MemberRow>, Error> {
        if group_id != self.group() {
            return Ok(Vec::new());
        }
        let mut out: Vec<MemberRow> = self.world["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| MemberRow {
                identity: m["identity"].as_str().unwrap().into(),
                display_name: m["display_name"].as_str().map(str::to_owned),
                role: "member".into(),
                verified: false,
                instances: m["instances"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| json!({ "instance_id": i }))
                    .collect(),
                verified_epoch: None,
            })
            .collect();
        out.sort_by(|a, b| a.identity.cmp(&b.identity));
        Ok(out)
    }

    /// The world's epoch; a read the Python recorded as failing (the only
    /// epoch reads recorded) fails the same.
    fn core_epoch(&mut self, group_id: &str) -> Result<u64, Error> {
        self.ours(group_id);
        let failing = self
            .script
            .front()
            .is_some_and(|next| next[0] == "core" && next[1] == "epoch");
        if failing {
            self.core_or_transient("epoch", &json!([group_id]))?;
        }
        Ok(self.world["epoch"].as_u64().unwrap())
    }

    fn has_pending_commit(&mut self, group_id: &str) -> Result<bool, Error> {
        self.ours(group_id);
        Ok(self.world["pending_commit"].as_bool().unwrap())
    }

    fn has_pending_proposals(&mut self, group_id: &str) -> Result<bool, Error> {
        self.ours(group_id);
        Ok(self.world["pending_proposals"].as_bool().unwrap())
    }

    fn sas_nonce(&mut self) -> Result<SasNonce, Error> {
        let got = self.core_or_transient("sas_nonce", &json!([]))?;
        Ok(SasNonce::from_bytes(unhex32(got.as_str().unwrap())))
    }

    fn sas_commitment(
        &mut self,
        group_id: &str,
        peer: &str,
        nonce: &SasNonce,
    ) -> Result<[u8; 32], Error> {
        let got = self.core_or_transient(
            "sas_commitment",
            &json!([group_id, peer, hex(nonce.expose())]),
        )?;
        Ok(unhex32(got.as_str().unwrap()))
    }

    fn sas_code(
        &mut self,
        group_id: &str,
        epoch: u64,
        nonce: &SasNonce,
        peer: &str,
        peer_instance: u64,
        peer_nonce: &[u8; 32],
    ) -> Result<Code, Error> {
        let args = json!([
            group_id,
            epoch,
            hex(nonce.expose()),
            peer,
            peer_instance,
            hex(peer_nonce)
        ]);
        let got = self.core_or_transient("sas_code", &args)?;
        if got.is_null() {
            return Err(Error::Core("refused".into()));
        }
        Ok(Code {
            decimal: got["decimal"].as_str().unwrap().into(),
            emoji_indices: serde_json::from_value(got["emoji_indices"].clone()).unwrap(),
        })
    }

    fn expected_commitment(
        &mut self,
        group_id: &str,
        epoch: u64,
        sender: &str,
        sender_instance: u64,
        peer: &str,
        nonce: &[u8; 32],
    ) -> Result<[u8; 32], Error> {
        let args = json!([group_id, epoch, sender, sender_instance, peer, hex(nonce)]);
        let got = self.core("expected", &args);
        Ok(unhex32(got.as_str().unwrap()))
    }

    /// Recorded as the Python runtime's call, which named no instance.
    fn confirm_instance(
        &mut self,
        group_id: &str,
        identity: &str,
        _instance: &str,
        epoch: u64,
        _name: Option<&str>,
    ) -> Result<bool, Error> {
        self.calls
            .push(json!(["set_verified", group_id, identity, true, epoch]));
        Ok(self.world["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["identity"] == identity))
    }

    fn enqueue(
        &mut self,
        group_id: &str,
        kind: &str,
        body: Json,
        to: Vec<String>,
        msg_id: String,
        meta: Json,
    ) -> Result<(), Error> {
        // The Python stand-in's `inner`: kind, body, to, then its keywords.
        let inner = Json::Object(vec![
            ("kind".into(), Json::String(kind.into())),
            ("body".into(), body),
            (
                "to".into(),
                Json::Array(to.into_iter().map(Json::String).collect()),
            ),
            ("origin".into(), Json::String("human".into())),
            ("hop".into(), Json::Number(0.into())),
        ]);
        let payload = Json::Object(vec![
            ("inner".into(), inner),
            ("msg_id".into(), Json::String(msg_id)),
            ("sas".into(), meta),
        ]);
        self.calls
            .push(json!(["enqueue", "app", group_id, pyjson::dumps(&payload)]));
        let now = self.now();
        outbox::enqueue(self.tx, "app", Some(group_id), &payload, now)?;
        Ok(())
    }

    fn tell(&mut self, group_id: &str, kind: &str, data: Json) {
        self.calls
            .push(json!(["tell", group_id, kind, pyjson::dumps(&data)]));
    }

    fn wake(&mut self) {
        self.calls.push(json!(["wake"]));
    }

    fn withdraw(&mut self, run: &str) -> Result<Reveal, Error> {
        Ok(outbox::withdraw_sas(self.tx, run)?)
    }

    fn drop_queued_sas(&mut self) -> Result<Vec<Unsealed>, Error> {
        self.calls.push(json!(["drop_queued_sas"]));
        let unsealed = outbox::unsealed_reveals(self.tx)?;
        outbox::drop_queued_sas(self.tx)?;
        Ok(unsealed)
    }
}

/// The row of a story's ceremony message goes on as the outbox worker takes it:
/// sealed, sent or failed.
fn outbox_goes_on(h: &mut StandIn<'_>, op: &str, meta: &Value) {
    let change = match op {
        "on_sealed" => "payload = json_set(payload, '$.env', json('{}'))",
        "on_sent" => "state = 'done', payload = '{}'",
        "on_send_failed" => "state = 'failed', payload = '{}'",
        _ => return,
    };
    let of = |k: &str| SqlValue::Text(meta[k].as_str().unwrap_or_default().to_owned());
    h.tx.execute(
        &format!(
            "UPDATE outbox SET {change} WHERE state = 'queued' \
             AND json_extract(payload, '$.sas.run') = ? \
             AND json_extract(payload, '$.sas.kind') = ?"
        ),
        &[of("run"), of("kind")],
    )
    .unwrap();
}

fn member<'j>(of: &'j mut Json, key: &str) -> &'j mut Json {
    let Json::Object(members) = of else { panic!() };
    &mut members.iter_mut().find(|(k, _)| k == key).unwrap().1
}

/// `calls` as the Python made them: its commitments didn't say what they
/// answer. Each says so here: a commitment exactly when its run pairs with one
/// in the same step, which is held then.
fn unsaid(calls: Vec<Value>, at: &str) -> Vec<Value> {
    let pairs = calls.iter().any(|c| c[2] == "sas_paired");
    let strip = |mut c: Value| {
        if c[0] != "enqueue" {
            return c;
        }
        let mut payload = pyjson::loads(c[3].as_str().unwrap().as_bytes(), 64).unwrap();
        if Value::from(&payload)["sas"]["kind"] != "control.sas_commit" {
            return c;
        }
        let body = member(member(&mut payload, "inner"), "body");
        let Json::Object(body) = body else { panic!() };
        assert_eq!(body[0].0, "answers", "{at}");
        let answers = body.remove(0).1;
        assert_eq!(matches!(answers, Json::String(_)), pairs, "{at}");
        c[3] = pyjson::dumps(&payload).into();
        c
    };
    calls.into_iter().map(strip).collect()
}

/// `result` and `calls` as the Python gave them: a stop named the members
/// whose commits ended the comparisons in its text alone. Here a stopped
/// run's view and the notice of the stop have them as identities too, and
/// nothing else does.
fn unnamed(mut result: Value, calls: Vec<Value>, at: &str) -> (Value, Vec<Value>) {
    if let Some(ok) = result.get_mut("ok").and_then(Value::as_object_mut) {
        let named = ok.remove("committers").is_some_and(|c| c.is_array());
        let stopped = ok.get("stopped") == Some(&json!(true));
        assert_eq!(named, stopped, "{at}: {ok:?}");
    }
    let strip = |mut c: Value| {
        if c[0] == "tell" && c[2] == "sas_stopped" {
            let mut data = pyjson::loads(c[3].as_str().unwrap().as_bytes(), 64).unwrap();
            assert!(matches!(member(&mut data, "committers"), Json::Array(_)));
            let Json::Object(members) = &mut data else {
                panic!("{at}")
            };
            members.retain(|(k, _)| k != "committers");
            c[3] = pyjson::dumps(&data).into();
        }
        c
    };
    (result, calls.into_iter().map(strip).collect())
}

fn answer<T>(got: Result<T, RunError>, ok: impl FnOnce(T) -> Value) -> Result<Value, Error> {
    match got {
        Ok(v) => Ok(json!({ "ok": ok(v) })),
        Err(RunError::Refused(e)) => Ok(json!({ "error": [e.code, e.message] })),
        // The route's `internal`: the human asks again.
        Err(RunError::Failed(Error::Transient(_))) => Ok(json!({ "transient": true })),
        Err(RunError::Failed(e)) => Err(e),
    }
}

fn step(
    human: &Human<'_>,
    h: &mut StandIn<'_>,
    runs: &mut Runs,
    op: &str,
    args: &Value,
) -> Result<Value, Error> {
    let g = h.group().to_owned();
    let g = g.as_str();
    let s = |name: &str| args[name].as_str().map(str::to_owned);
    let view = |j: Json| Value::from(&j);
    Ok(match op {
        "start" => {
            let (peer, instance) = (s("peer").unwrap(), s("instance"));
            let ack = args["acknowledge"].as_bool().unwrap();
            answer(
                run::start(human, h, runs, g, &peer, instance.as_deref(), ack),
                view,
            )?
        }
        "view" => answer(run::view(human, h, runs, g, &s("run").unwrap()), view)?,
        "confirm" => answer(
            run::confirm(human, h, runs, g, &s("run").unwrap(), &s("peer").unwrap()),
            |_| Value::Null,
        )?,
        "labels" => {
            let t = &args["theirs"];
            let theirs = (t[0].as_str().unwrap(), t[1].as_str().unwrap());
            answer(
                run::labels(human, h, runs, g, &s("run").unwrap(), theirs),
                view,
            )?
        }
        "peer_started" => answer(
            run::peer_started(human, h, runs, g, &s("run").unwrap()),
            view,
        )?,
        "cancel" => answer(run::cancel(human, h, runs, g, &s("run").unwrap()), view)?,
        "mismatch" => {
            run::mismatch(human, h, runs, g, s("run").as_deref())?;
            json!({ "ok": null })
        }
        "on_message" => {
            let sender = &args["event"]["sender"];
            match run::on_message(
                h,
                runs,
                g,
                sender["identity"].as_str().unwrap(),
                sender["instance_id_hex"].as_str().unwrap(),
                args["event"]["epoch"].as_u64().unwrap(),
                args["inner"].as_object().unwrap(),
            ) {
                // Tried again later, nothing of a run changed.
                Err(Error::Transient(_)) => json!({ "transient": true }),
                done => {
                    done?;
                    Value::Null
                }
            }
        }
        "on_sent" => {
            run::on_sent(h, runs, &args["meta"])?;
            Value::Null
        }
        "on_sealed" => {
            let meta = Some(&args["meta"]).filter(|m| !m.is_null());
            run::on_sealed(h, runs, meta)?;
            Value::Null
        }
        "on_send_failed" => {
            run::on_send_failed(h, runs, &args["meta"], &s("code").unwrap())?;
            Value::Null
        }
        "stale" => run::stale(runs, &args["meta"], args["epoch"].as_u64().unwrap()).into(),
        "tick" => Value::Null,
        "on_epoch_changed" => {
            run::on_epoch_changed(h, runs, g, s("committer").as_deref())?;
            Value::Null
        }
        "step" => run::step(h, runs)?.into(),
        "defer" => run::defer(h, runs, g).into(),
        "recover" => {
            // The daemon starts again: runs don't survive it.
            *runs = Runs::new();
            run::recover(h)?;
            Value::Null
        }
        other => panic!("unknown op {other}"),
    })
}

/// Replay `scenario`'s steps before `until` (all of them if `None`), each
/// checked against the Python's answer, calls and tables. Answers the runs
/// and the last world.
fn replay<'v>(
    human: &Human<'_>,
    store: &Store<SqlCipherStorage>,
    n: usize,
    scenario: &'v Value,
    until: Option<usize>,
    rolled_back_from: Option<usize>,
) -> (Runs, &'v Value, Option<usize>) {
    let start = &scenario["start"];
    let mut world = &Value::Null;
    let mut expected = scenario["tables"].clone();
    let mut runs = Runs::new();
    let steps = scenario["steps"].as_array().unwrap();
    for (i, st) in steps.iter().enumerate().take(until.unwrap_or(steps.len())) {
        if let Some(w) = st.get("world") {
            world = w;
        }
        if let Some(t) = st.get("tables") {
            expected = t.clone();
        }
        let op = st["op"].as_str().unwrap();
        let at = format!("scenario {n} step {i} ({op} {})", st["args"]);
        let expected_calls = called(n, i, scenario);
        let script: VecDeque<Value> = expected_calls
            .iter()
            .filter(|c| c[0] == "core" || c[0] == "id")
            .cloned()
            .collect();
        if rolled_back_from.is_some_and(|from| i >= from) {
            // The step in a transaction that rolls back, and the runs put
            // back to where it began: the step that follows must be as if
            // it never ran.
            let mark = runs.mark();
            let script = script.clone();
            let _ = store.transaction(|tx| {
                let mut host = StandIn {
                    tx,
                    start,
                    world,
                    script,
                    calls: Vec::new(),
                    at: format!("{at} (rolled back)"),
                    other: None,
                };
                outbox_goes_on(&mut host, op, &st["args"]["meta"]);
                let _ = step(human, &mut host, &mut runs, op, &st["args"]);
                Err::<(), _>(agentconnect_runtime::platform::StorageError::Backend(
                    "rolled back".into(),
                ))
            });
            let failed = runs.back_to(mark);
            if !failed.is_empty() {
                // The step rolled back had spent a run's nonce: the run is
                // ended, failed, and the Python's story, which goes on with
                // it, stops here.
                store
                    .transaction(|tx| {
                        let mut host = StandIn {
                            tx,
                            start,
                            world,
                            script: VecDeque::new(),
                            calls: Vec::new(),
                            at: format!("{at} (failed)"),
                            other: None,
                        };
                        let g = start["group_id"].as_str().unwrap();
                        for id in &failed {
                            let view = run::view(human, &mut host, &runs, g, id)
                                .unwrap_or_else(|e| panic!("{at}: {e}"));
                            let view = Value::from(&view);
                            assert_eq!(view["state"], "aborted", "{at}: {view}");
                            assert_eq!(view["reason"], "failed", "{at}: {view}");
                            assert_eq!(view["warning"], false, "{at}: {view}");
                        }
                        Ok(())
                    })
                    .unwrap();
                return (runs, world, Some(i));
            }
        }
        let (result, calls, rows) = store
            .transaction(|tx| {
                let mut host = StandIn {
                    tx,
                    start,
                    world,
                    script,
                    calls: Vec::new(),
                    at: at.clone(),
                    other: None,
                };
                outbox_goes_on(&mut host, op, &st["args"]["meta"]);
                let result = step(human, &mut host, &mut runs, op, &st["args"])
                    .unwrap_or_else(|e| panic!("{at}: {e}"));
                assert!(
                    host.script.is_empty(),
                    "{at}: the Python made more core calls"
                );
                let calls = std::mem::take(&mut host.calls);
                if FORGETS_THE_HELD.contains(&(n, i)) {
                    assert_eq!(op, "recover", "{at}");
                    let gone = host.tx.execute("DELETE FROM sas_held", &[])?;
                    assert!(gone.changes > 0, "{at}: nothing was held");
                }
                Ok((result, calls, tables(host.tx)))
            })
            .unwrap();
        let (result, calls) = unnamed(result, calls, &at);
        assert_eq!(result, answered(n, i, &st["result"]), "{at}: result");
        assert_eq!(unsaid(calls, &at), expected_calls, "{at}: calls");
        assert_eq!(rows, expected, "{at}: tables");
    }
    (runs, world, None)
}

fn runs_vectors() -> Value {
    serde_json::from_str(&std::fs::read_to_string(testdata("runtime-sas-runs.json")).unwrap())
        .unwrap()
}

fn human_token() -> String {
    b64(&Rng::for_test("sas-runs/human").array::<32>().unwrap())
}

#[test]
fn the_runs_do_what_the_python_does_step_by_step() {
    let v = runs_vectors();
    let scenarios = v["scenarios"].as_array().unwrap();
    assert!(scenarios.len() > 10);
    let token = human_token();
    let human = HumanDigest::for_tests(&token).admit(&token).unwrap();
    for (n, scenario) in scenarios.iter().enumerate() {
        let (_dir, store) = open();
        assert_eq!(replay(&human, &store, n, scenario, None, None).2, None);
    }
}

/// A step whose transaction rolls back, the runs put back to where it began
/// ([`Runs::back_to`]), leaves nothing behind: each step then does just
/// what the Python's did.
#[test]
fn a_rolled_back_step_leaves_the_runs_as_they_were() {
    let v = runs_vectors();
    let scenarios = v["scenarios"].as_array().unwrap();
    let token = human_token();
    let human = HumanDigest::for_tests(&token).admit(&token).unwrap();
    // The stories on four threads (the suite runs other tests alongside):
    // a step that fails a run means a fresh replay of its story.
    let indexed: Vec<_> = scenarios.iter().enumerate().collect();
    let failed: usize = std::thread::scope(|scope| {
        let human = &human;
        let threads: Vec<_> = indexed
            .chunks(indexed.len().div_ceil(4))
            .map(|chunk| {
                scope.spawn(move || {
                    let mut failed = 0;
                    for &(n, scenario) in chunk {
                        // From the start, each step rolled back first; a
                        // step that fails a run stops that replay, and a
                        // fresh one goes on from the next.
                        let mut from = 0;
                        loop {
                            let (_dir, store) = open();
                            match replay(human, &store, n, scenario, None, Some(from)).2 {
                                None => break,
                                Some(stopped) => {
                                    failed += 1;
                                    from = stopped + 1;
                                }
                            }
                        }
                    }
                    failed
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    // Some steps do spend a nonce (a reveal, an abort).
    assert!(failed > 0);
}

/// A tombstone is found only in its own group: a labels report in another
/// active group, with the same run id, is `not_found` and counts no
/// warning there (nor with the forgotten run's peer). Its own group's, the
/// control, is acted on.
#[test]
fn a_tombstone_is_not_found_from_another_group() {
    let v = runs_vectors();
    let scenarios = v["scenarios"].as_array().unwrap();
    let token = human_token();
    let human = HumanDigest::for_tests(&token).admit(&token).unwrap();
    // The tombstone story: the one that reports an id never known.
    let (n, scenario) = scenarios
        .iter()
        .enumerate()
        .find(|(_, sc)| {
            sc["steps"]
                .as_array()
                .unwrap()
                .iter()
                .any(|st| st["op"] == "labels" && st["args"]["run"] == "never-known")
        })
        .expect("the tombstone story");
    let steps = scenario["steps"].as_array().unwrap();
    // Its first labels report is the tombstone's, acted on.
    let first = steps.iter().position(|st| st["op"] == "labels").unwrap();
    assert_eq!(
        steps[first]["result"],
        json!({"ok": {"outcome": "mismatch"}})
    );
    let run_id = steps[first]["args"]["run"].as_str().unwrap();
    let (_dir, store) = open();
    let (mut runs, world, _) = replay(&human, &store, n, scenario, Some(first), None);
    let other = "another-group";
    let probe = |runs: &mut Runs, group: &str| {
        store
            .transaction(|tx| {
                let mut host = StandIn {
                    tx,
                    start: &scenario["start"],
                    world,
                    script: VecDeque::new(),
                    calls: Vec::new(),
                    at: format!("labels in {group}"),
                    other: Some(other),
                };
                let got = run::labels(&human, &mut host, runs, group, run_id, ("a", "b"));
                let got = answer(got, |j: Json| Value::from(&j)).unwrap();
                Ok((got, tables(host.tx)))
            })
            .unwrap()
    };
    let before = store.transaction(|tx| Ok(tables(tx))).unwrap();
    let (got, after) = probe(&mut runs, other);
    assert_eq!(got["error"][0], "not_found", "{got}");
    assert_eq!(after, before, "nothing counted from another group");
    let own = scenario["start"]["group_id"].as_str().unwrap();
    let (got, after) = probe(&mut runs, own);
    assert_eq!(got, steps[first]["result"]);
    assert_ne!(after, before, "the control counts its warning");
}
