//! Contract vector `testdata/runtime-join-record.json`: a verified
//! JoinRequest's transaction asks the same of the runtime, in the same order,
//! and ends the same, as the Python runtime's own `Engine._on_join_request`
//! with its real body (`_early_drop`, `_over_join_quota`, `_join_taken`,
//! `_rule_decision`, `_not_pinned`, `_rule_approves`, `_auto_approve`,
//! `_join_recorded`), over the same scripted store, ledger, rules and
//! approval.

use std::path::Path;
use std::sync::Mutex;

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::invite::{Invite, InviteSecret};
use agentconnect_runtime::approvals::ApproveHost;
use agentconnect_runtime::device_key::device_key;
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::evaluation::{Approval, Decision};
use agentconnect_runtime::groups::GroupError;
use agentconnect_runtime::joins::receive::{JoinFailures, ReceiveHost, Verified, on_join_request};
use agentconnect_runtime::joins::record::{Capped, RecordHost, Recorded, Req, recorded};
use agentconnect_runtime::platform::{StorageError, Tx};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::send::BoxFuture;
use agentconnect_runtime::store::GroupRow;
use agentconnect_runtime::store::invites::InviteRow;
use agentconnect_runtime::store::trust::AutoConnection;
use agentconnect_runtime::trust::{Introduced, Request};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const START: i64 = 1_735_689_600;

/// No store: every call is the stand-in's.
struct NoTx;

impl Tx for NoTx {
    fn query(
        &self,
        _: &str,
        _: &[agentconnect_runtime::platform::SqlValue],
    ) -> Result<agentconnect_runtime::platform::Rows, StorageError> {
        unreachable!("the stand-in reads no store")
    }

    fn execute(
        &mut self,
        _: &str,
        _: &[agentconnect_runtime::platform::SqlValue],
    ) -> Result<agentconnect_runtime::platform::Executed, StorageError> {
        unreachable!("the stand-in writes no store")
    }

    fn poison(&mut self) {}
}

struct Host<'a> {
    case: &'a Value,
    calls: Mutex<Vec<String>>,
    failures: Mutex<JoinFailures>,
    /// Fail the call with this index, from 0.
    fail_at: Option<usize>,
    fallible: Mutex<usize>,
}

fn py(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

fn opt(s: Option<&str>) -> String {
    s.map_or_else(|| "None".into(), str::to_owned)
}

impl Host<'_> {
    fn fail(&self) -> Result<(), GroupError> {
        let mut n = self.fallible.lock().unwrap();
        let this = *n;
        *n += 1;
        if self.fail_at == Some(this) {
            return Err(GroupError::Failed("injected".into()));
        }
        Ok(())
    }

    fn call(&self, text: String) {
        self.calls.lock().unwrap().push(text);
    }

    fn c(&self, key: &str) -> &Value {
        &self.case[key]
    }

    fn identity(&self) -> &str {
        self.c("identity").as_str().unwrap()
    }
}

fn ready<'a, T: Send + 'a>(t: T) -> BoxFuture<'a, T> {
    Box::pin(std::future::ready(t))
}

/// The signing key that stands for a recorded instance id: the Python pinned
/// by id, this runtime pins by key.
fn key_of(instance: &str) -> [u8; 32] {
    Sha256::digest(format!("agentconnect/test/join-record/{instance}").as_bytes()).into()
}

fn invite_row(v: &Value) -> InviteRow {
    InviteRow {
        invite_id: v["invite_id"].as_str().unwrap().into(),
        group_id: v["group_id"].as_str().unwrap().into(),
        expires_at: v["expires_at"].as_i64().unwrap(),
        max_uses: v["max_uses"].as_i64().unwrap(),
        status: v["status"].as_str().unwrap().into(),
        replica: v["replica"].as_bool().unwrap(),
        instance: v["instance"].as_str().map(|id| device_key(&key_of(id))),
        pinned_only: v["pinned_only"].as_bool().unwrap(),
        no_fallback: v["no_fallback"].as_bool().unwrap(),
        or_introduced: v["or_introduced"].as_bool().unwrap(),
    }
}

impl ReceiveHost for Host<'_> {
    type Request = ();

    fn now(&self) -> i64 {
        START
    }

    fn invite(&self, invite_id: &str) -> Result<Option<InviteRow>, GroupError> {
        self.call(format!("invite:{invite_id}"));
        Ok(Some(invite_row(self.c("invite"))))
    }

    fn uses_taken(&self, invite_id: &str) -> Result<i64, GroupError> {
        self.call(format!("uses_taken:{invite_id}"));
        Ok(0)
    }

    fn invite_object(&self, invite: &InviteRow) -> Result<Option<Invite>, GroupError> {
        self.call(format!("invite_object:{}", invite.invite_id));
        Ok(Some(Invite::from_parts(
            "relay.example.org".into(),
            InviteSecret::from_parts([1; 16], &[2; 32]),
            0,
        )))
    }

    fn record_inbox(&self, _: &str, _: &str, _: &str) -> Result<(), GroupError> {
        unreachable!("a verified request's inbox row is the transaction's")
    }

    fn verify(&self, _: &[u8], _: &Invite, sender: &str) -> Result<(Verified, ()), CoreError> {
        self.call(format!("verify:{sender}:ok"));
        // The case's own instance, where it names one.
        let instance_id = format!("{:016x}", self.c("instance_id").as_u64().unwrap_or(0));
        Ok((
            Verified {
                identity: self.identity().into(),
                display_name: "Jo".into(),
                mailbox_id: sender.into(),
                sig_key: key_of(&instance_id),
                instance_id,
                key_package_ref: b64_decode(self.c("kp_ref").as_str().unwrap(), "kp").unwrap(),
                forget_after: START + 90_000,
            },
            (),
        ))
    }

    fn audit_dropped(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: usize,
        _: &str,
    ) -> Result<(), GroupError> {
        unreachable!("verified")
    }

    fn seen_ref(&self, _: &[u8]) -> Result<bool, GroupError> {
        unreachable!("verified")
    }

    fn open_approval_for(&self, _: &str) -> Result<Option<String>, GroupError> {
        unreachable!("verified")
    }

    fn failures(&self) -> &Mutex<JoinFailures> {
        &self.failures
    }

    fn max_failed_joins(&self) -> usize {
        3
    }

    fn emit<'a>(
        &'a self,
        _: Option<&'a str>,
        _: &'a str,
        _: Json,
    ) -> BoxFuture<'a, Result<(), GroupError>> {
        unreachable!("verified")
    }

    fn recorded<'a>(
        &'a self,
        env: &'a Value,
        invite: &'a InviteRow,
        raw: &'a [u8],
        verified: Verified,
        _request: (),
    ) -> BoxFuture<'a, Result<(), GroupError>> {
        Box::pin(async move {
            let row = agentconnect_runtime::envelope::inbox_sender(env);
            let msg_id = env["msg_id"].as_str().unwrap().to_owned();
            let r = Req {
                row: &row,
                msg_id: &msg_id,
                raw,
                invite,
                verified: &verified,
                request: &(),
            };
            recorded(self, &r).await
        })
    }
}

impl ApproveHost for Host<'_> {
    fn now(&self) -> i64 {
        START
    }

    fn rules_active(&self) -> bool {
        true
    }

    fn room(&self, _: &dyn Tx, group_id: &str) -> Result<Option<i64>, GroupError> {
        self.fail()?;
        self.call(format!("room:{group_id}"));
        Ok(self.c("room").as_i64())
    }

    /// Not in the vectors: the Python doesn't ask.
    fn role_held(&self, _: &dyn Tx, _: &str, _: &str) -> Result<Option<&'static str>, GroupError> {
        Ok(None)
    }

    fn used_by(&self, _: &dyn Tx, _: Option<&str>) -> Result<Vec<Introduced>, StorageError> {
        unreachable!("the approval is the stand-in's")
    }

    fn withdraw_join(&self, _: &mut dyn Tx, _: &str, _: &str, _: &str) -> Result<(), StorageError> {
        unreachable!("the approval is the stand-in's")
    }

    fn wake_outbox(&self) {
        unreachable!("the approval is the stand-in's")
    }
}

impl RecordHost for Host<'_> {
    type Request = ();

    /// Not in the vectors: the Python knew no return by re-sync.
    fn is_unconfirmed(&self, _: &dyn Tx, _: &str) -> Result<bool, GroupError> {
        Ok(false)
    }

    fn me(&self) -> String {
        "ac:v0:me".into()
    }

    fn join_ledger_per_invite(&self) -> i64 {
        64
    }

    fn max_pending_joins_per_invite(&self) -> i64 {
        self.c("max_pending").as_i64().unwrap()
    }

    fn auto_approve(&self) -> bool {
        self.c("auto_approve").as_bool().unwrap()
    }

    fn ledger_count(&self, _: &dyn Tx, invite_id: &str) -> Result<i64, GroupError> {
        self.fail()?;
        self.call(format!("ledger_count:{invite_id}"));
        Ok(self.c("ledger_count").as_i64().unwrap())
    }

    fn ledger_seen(&self, key: &[u8], kp_ref: &[u8]) -> Result<bool, GroupError> {
        self.fail()?;
        self.call(format!(
            "ledger_seen:{}:{}",
            String::from_utf8_lossy(key),
            b64(kp_ref)
        ));
        Ok(self.c("ledger_seen").as_bool().unwrap())
    }

    fn remember(
        &self,
        _: &mut dyn Tx,
        _: &(),
        _: &[u8],
        verified: &Verified,
        request_id: &str,
        invite_id: &str,
    ) -> Result<Option<String>, GroupError> {
        self.fail()?;
        let answer = self.c("remember").as_str().map(str::to_owned);
        self.call(format!(
            "remember:join:{request_id}:{}:{}:{invite_id}:{}",
            b64(&verified.key_package_ref),
            verified.forget_after,
            opt(answer.as_deref())
        ));
        Ok(answer)
    }

    /// Not in the vectors: the Python had no blocks.
    fn blocked(&self, _: &dyn Tx, _: &str) -> Result<bool, GroupError> {
        Ok(false)
    }

    /// Not in the vectors: the Python doesn't ask.
    fn listed(&self, _: &dyn Tx, _: &str, _: &str) -> Result<bool, GroupError> {
        Ok(false)
    }

    fn group(&self, _: &dyn Tx, group_id: &str) -> Result<Option<GroupRow>, GroupError> {
        self.fail()?;
        self.call(format!("group:{group_id}"));
        let policy = self.c("group");
        Ok((!policy.is_null()).then(|| GroupRow {
            group_id: group_id.into(),
            name: "Ops".into(),
            purpose: String::new(),
            policy: policy.clone(),
            adapter: String::new(),
            status: "active".into(),
            out_of_sync: false,
            out_of_sync_reason: None,
            epoch: 1,
            created_at: 0,
            last_own_commit_at: 0,
            msgs_since_commit: 0,
            hidden: false,
            origin: None,
            adapters: None,
            tier: false,
        }))
    }

    fn auto_connection(
        &self,
        _: &dyn Tx,
        group_id: &str,
        _: &str,
    ) -> Result<Option<AutoConnection>, GroupError> {
        self.fail()?;
        self.call(format!("auto_connections:{group_id}"));
        let earlier = self.c("earlier").as_str();
        let connected = self.c("connected").as_bool().unwrap();
        Ok((earlier.is_some() || connected).then(|| AutoConnection {
            ending: earlier.map(str::to_owned),
            ..AutoConnection::default()
        }))
    }

    fn introductions(&self, _: &dyn Tx, identity: &str) -> Result<Vec<Introduced>, GroupError> {
        self.fail()?;
        self.call(format!("introductions:{identity}"));
        let n = self.c("introductions").as_u64().unwrap();
        Ok((0..n)
            .map(|i| Introduced {
                intro_id: format!("i{i}"),
                introducer: "ac:v0:al".into(),
                origin: "human".into(),
                verified: true,
                eligible: true,
            })
            .collect())
    }

    fn decide(&self, _: &mut dyn Tx, r: &Request) -> Result<Decision, GroupError> {
        self.fail()?;
        self.call(format!(
            "decide:{}:{}:{}:{}:{}:{}:{}",
            r.via,
            r.identity,
            opt(r.invite_id.as_deref()),
            opt(r.group_id.as_deref()),
            py(r.pinned_only),
            py(r.or_introduced),
            r.introductions.len()
        ));
        let ruled = self.c("ruled");
        if ruled.is_null() {
            return Ok(Decision::default());
        }
        let a = &ruled["approval"];
        Ok(Decision {
            approval: (!a.is_null()).then(|| Approval {
                rule: a["rule"].as_str().unwrap().into(),
                anchor: a["anchor"].as_str().unwrap().into(),
                hash: a["hash"].as_str().unwrap().into(),
            }),
            capped: ruled["capped"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| {
                    let cap = match c[1].as_str().unwrap() {
                        "per_day" => "per_day",
                        other => panic!("cap {other}"),
                    };
                    (c[0].as_str().unwrap().to_owned(), cap)
                })
                .collect(),
            ..Decision::default()
        })
    }

    fn approval_taken(
        &self,
        _: &dyn Tx,
        request_id: &str,
        kp_ref: &str,
    ) -> Result<bool, GroupError> {
        self.fail()?;
        self.call(format!("approval:{request_id}"));
        if self.c("approval_taken").as_bool().unwrap() {
            return Ok(true);
        }
        self.call(format!("open_approval_for:{kp_ref}"));
        Ok(false)
    }

    fn pending(
        &self,
        _: &dyn Tx,
        invite_id: &str,
        identity: Option<&str>,
        since: i64,
    ) -> Result<i64, GroupError> {
        self.fail()?;
        self.call(format!("pending:{invite_id}:{}:{since}", opt(identity)));
        let key = if identity.is_some() {
            "identity_pending"
        } else {
            "invite_pending"
        };
        Ok(self.c(key).as_i64().unwrap())
    }

    fn record_inbox(
        &self,
        _: &mut dyn Tx,
        sender: &str,
        msg_id: &str,
        state: &str,
    ) -> Result<(), GroupError> {
        self.fail()?;
        self.call(format!("record_inbox:{sender}:{msg_id}:{state}"));
        Ok(())
    }

    fn add_approval(&self, _: &mut dyn Tx, approval: &Json) -> Result<(), GroupError> {
        self.fail()?;
        self.call(format!("add_approval:{}", pyjson::dumps(approval)));
        Ok(())
    }

    fn audit_dropped(
        &self,
        _: &mut dyn Tx,
        group_id: &str,
        sender: &str,
        msg_id: &str,
        size: usize,
        reason: &str,
    ) -> Result<(), GroupError> {
        self.fail()?;
        self.call(format!(
            "audit:{group_id}:in:{sender}:{msg_id}:join_request:{size}:drop:{reason}"
        ));
        Ok(())
    }

    fn emit(
        &self,
        _: &mut dyn Tx,
        group_id: Option<&str>,
        kind: &str,
        data: Json,
    ) -> Result<(), GroupError> {
        self.fail()?;
        // Not in the vectors: the Python doesn't warn of its own identity.
        let mut data = data;
        if let (Json::Object(fields), "pending_approval") = (&mut data, kind) {
            let me = Json::String(self.me());
            let own = fields.iter().any(|(k, v)| k == "identity" && *v == me);
            let named = self.c("invite")["instance"].is_string();
            let all = fields.len();
            fields.retain(|(k, _)| k != "claims" && k != "warning" && k != "device_key");
            let more = match (own, named) {
                (true, false) => 3,
                (true, true) => 1,
                (false, _) => 0,
            };
            assert_eq!(all - fields.len(), more);
        }
        self.call(format!(
            "emit:{}:{kind}:{}",
            opt(group_id),
            pyjson::dumps(&data)
        ));
        Ok(())
    }

    fn pick_introduction(
        &self,
        _: &dyn Tx,
        rule: &str,
        candidates: &[Introduced],
    ) -> Result<Option<Introduced>, GroupError> {
        self.fail()?;
        let picked = self.c("picked").as_bool().unwrap();
        self.call(format!(
            "pick_introduction:{rule}:{}:{}",
            candidates.len(),
            py(picked)
        ));
        Ok(candidates.first().filter(|_| picked).cloned())
    }

    fn use_introduction(
        &self,
        _: &mut dyn Tx,
        used: &Introduced,
        request_id: &str,
    ) -> Result<AutoConnection, GroupError> {
        self.fail()?;
        self.call(format!("use_introduction:{}:{request_id}", used.intro_id));
        Ok(AutoConnection {
            introducer: Some(used.introducer.clone()),
            intro_id: Some(used.intro_id.clone()),
            intro_group: Some("g9".into()),
            ..AutoConnection::default()
        })
    }

    fn add_auto(&self, _: &mut dyn Tx, row: &AutoConnection) -> Result<bool, GroupError> {
        self.fail()?;
        let mut fields: Vec<(String, Json)> = Vec::new();
        let text = |s: &str| Json::String(s.to_owned());
        if let (Some(introducer), Some(intro_id)) = (&row.introducer, &row.intro_id) {
            fields.push(("introducer".into(), text(introducer)));
            fields.push(("intro_id".into(), text(intro_id)));
            fields.push((
                "intro_group".into(),
                row.intro_group.as_deref().map_or(Json::Null, text),
            ));
        }
        fields.extend([
            ("group_id".into(), text(&row.group_id)),
            ("identity".into(), text(&row.identity)),
            ("rule".into(), text(&row.rule)),
            ("anchor".into(), text(&row.anchor)),
            ("via".into(), text(&row.via)),
            ("request_id".into(), text(&row.request_id)),
            ("rule_hash".into(), text(&row.rule_hash)),
            ("approved_at".into(), Json::Number(row.approved_at.into())),
            (
                "expires_at".into(),
                row.expires_at
                    .map_or(Json::Null, |e| Json::Number(e.into())),
            ),
            (
                "display_name".into(),
                row.display_name.as_deref().map_or(Json::Null, text),
            ),
        ]);
        let open = self.c("auto_open").as_bool().unwrap();
        self.call(format!(
            "add_auto:{}:{}",
            pyjson::dumps(&Json::Object(fields)),
            py(open)
        ));
        Ok(!open)
    }

    fn add_rule_use(&self, _: &mut dyn Tx, rule: &str) -> Result<(), GroupError> {
        self.fail()?;
        self.call(format!("add_rule_use:{rule}"));
        Ok(())
    }

    fn rule_expiry(&self, _: &dyn Tx, rule: &str) -> Result<Option<i64>, GroupError> {
        self.fail()?;
        self.call(format!("rule_expiry:{rule}"));
        Ok(self.c("expiry").as_i64())
    }

    fn rule_approved(
        &self,
        _: &mut dyn Tx,
        group_id: &str,
        request_id: &str,
    ) -> Result<(), GroupError> {
        self.fail()?;
        self.call(format!("rule_approved:{group_id}:join:{request_id}"));
        Ok(())
    }

    fn approve_join(&self, _: &mut dyn Tx, request_id: &str) -> Result<(), GroupError> {
        self.fail()?;
        let answer = self.c("approve").as_str().unwrap();
        self.call(format!("approve_join:{request_id}:{answer}"));
        if answer == "ok" {
            Ok(())
        } else {
            Err(GroupError::Refused(ApiError::new(409, answer, "refused")))
        }
    }

    fn transact(
        &self,
        f: &mut dyn FnMut(&mut dyn Tx) -> Result<Recorded, GroupError>,
    ) -> Result<Recorded, GroupError> {
        self.call("tx:join_request".into());
        let out = f(&mut NoTx);
        match &out {
            Ok(r) => self.call(format!("tx_end:{}", r.state)),
            Err(_) => self.call("tx_rollback".into()),
        }
        out
    }

    fn reload_ledger(&self) {
        self.call("reload_ledger".into());
    }

    fn tell_capped<'a>(&'a self, capped: &'a Capped) -> BoxFuture<'a, Result<(), GroupError>> {
        let list: Vec<Value> = capped.iter().map(|(r, c)| json!([r, c])).collect();
        let text = pyjson::dumps(&Json::from(&Value::Array(list)));
        self.call(format!("tell_capped:{text}"));
        ready(self.fail())
    }

    fn connected_by_rule(&self, group_id: &str, _: &str) -> Result<bool, GroupError> {
        self.fail()?;
        self.call(format!("auto_connections:{group_id}"));
        Ok(!self.c("earlier").is_null() || self.c("connected").as_bool().unwrap())
    }

    fn wake_knocks(&self) {
        self.call("wake_knocks".into());
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn host(case: &Value, fail_at: Option<usize>) -> Host<'_> {
    Host {
        case,
        calls: Mutex::default(),
        failures: Mutex::default(),
        fail_at,
        fallible: Mutex::default(),
    }
}

fn cases() -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-join-record.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["cases"].as_array().unwrap().clone()
}

#[test]
fn a_verified_request_is_recorded_as_the_python_does() {
    let cases = cases();
    assert!(cases.len() >= 150);
    for (i, c) in cases.iter().enumerate() {
        let host = host(&c["case"], None);
        let ended = match block_on(on_join_request(&host, &c["env"])) {
            Ok(()) => json!({"ok": null}),
            Err(GroupError::Refused(e)) => json!({"refused": e.code}),
            Err(GroupError::Failed(e)) => panic!("case {i}: failed: {e}"),
            Err(GroupError::Corrupt(e)) => panic!("case {i}: corrupt: {e}"),
            Err(GroupError::Locked) => panic!("case {i}: keystore locked"),
        };
        let calls: Vec<Value> = host
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|s| Value::String(s.clone()))
            .collect();
        assert_eq!(Value::Array(calls), c["calls"], "case {i}: {}", c["case"]);
        assert_eq!(ended, c["ended"], "case {i}");
    }
}

#[test]
fn the_vectors_reach_every_path() {
    let cases = cases();
    let lines: Vec<&str> = cases
        .iter()
        .flat_map(|c| c["calls"].as_array().unwrap())
        .map(|l| l.as_str().unwrap())
        .collect();
    for reason in [
        "join_not_replica",
        "join_invite_quota",
        "join_replay",
        "join_ledger_full",
        "join_identity_full",
        "join_not_pinned",
        "join_invite_full",
    ] {
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("audit:") && l.ends_with(reason)),
            "no request dropped as {reason}"
        );
    }
    for wanted in [
        "use_introduction:",
        "add_rule_use:",
        "approve_join:",
        "tx_rollback",
        "reload_ledger",
        "wake_knocks",
        ":True",
    ] {
        assert!(
            lines.iter().any(|l| l.contains(wanted)),
            "nothing reaches {wanted}"
        );
    }
}

#[test]
fn every_store_or_rules_failure_fails_the_request_and_rebuilds_the_ledger() {
    // Each request that went through, again with each of its store, rules
    // and ledger calls failing in turn: the request fails, nothing after
    // the failure goes on as if it had worked, and the in-memory ledger is
    // rebuilt from the store.
    let mut failed = 0;
    for c in cases().iter().filter(|c| c["ended"] == json!({"ok": null})) {
        let clean = host(&c["case"], None);
        block_on(on_join_request(&clean, &c["env"])).unwrap();
        let calls = *clean.fallible.lock().unwrap();
        for at in 0..calls {
            let failing = host(&c["case"], Some(at));
            let ended = block_on(on_join_request(&failing, &c["env"]));
            assert_eq!(
                ended,
                Err(GroupError::Failed("injected".into())),
                "call {at} of {}",
                c["case"]
            );
            let trace = failing.calls.lock().unwrap();
            assert_eq!(
                trace.last().map(String::as_str),
                Some("reload_ledger"),
                "call {at}"
            );
            assert!(
                !trace.iter().any(|l| l.starts_with("tx_end"))
                    || !trace.iter().any(|l| l == "tx_rollback")
            );
            failed += 1;
        }
    }
    assert!(failed > 1000, "{failed}");
}
