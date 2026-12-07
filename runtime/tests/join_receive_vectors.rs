//! Contract vector `testdata/runtime-join-receive.json`: receiving a
//! sequence of JoinRequests for one invite asks the same of the runtime, in
//! the same order, as the Python runtime's own `Engine._on_join_request`,
//! with its `_verify_join`, `_is_resent_copy`, `_count_join_failure`,
//! `_tell_join_flood` and `_invite_closed`, over the same scripted store,
//! core answers and clock: the failed requests counted carry from one
//! request to the next. The Python side is `daemon/tests/test_join_vectors.py`.

use std::path::Path;
use std::sync::Mutex;

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::b64_decode;
use agentconnect_core::invite::{Invite, InviteSecret};
use agentconnect_runtime::groups::GroupError;
use agentconnect_runtime::joins::receive::{JoinFailures, ReceiveHost, Verified, on_join_request};
use agentconnect_runtime::pyjson::{self, Json};
use agentconnect_runtime::send::BoxFuture;
use agentconnect_runtime::store::invites::InviteRow;
use serde_json::Value;

/// The core's refusals the Python stand-in raises, by name: the generator's
/// `REFUSALS`, whose message and kind each must be the core's own.
fn refusal(name: &str) -> CoreError {
    match name {
        "bad_mac" => CoreError::BadMac,
        "bad_sig" => CoreError::BadJoinSignature,
        "sender" => CoreError::CredentialMismatch("sender is not the request's mailbox_id"),
        "expired" => CoreError::InviteExpired,
        "mismatch" => CoreError::InviteMismatch,
        "key_package" => CoreError::InvalidKeyPackage("lifetime"),
        other => panic!("unknown refusal {other}"),
    }
}

struct Host<'a> {
    case: &'a Value,
    step: Mutex<Value>,
    now: Mutex<i64>,
    answers: Mutex<Vec<String>>,
    calls: Mutex<Vec<String>>,
    failures: Mutex<JoinFailures>,
    /// Fail the store, keystore or event call with this index, from 0.
    fail_at: Mutex<Option<usize>>,
    fallible: Mutex<usize>,
}

impl Host<'_> {
    /// One call that may fail: the injected failure at `fail_at`.
    fn fail(&self) -> Result<(), GroupError> {
        let mut n = self.fallible.lock().unwrap();
        let this = *n;
        *n += 1;
        if *self.fail_at.lock().unwrap() == Some(this) {
            return Err(GroupError::Failed("injected".into()));
        }
        Ok(())
    }

    fn call(&self, text: String) {
        self.calls.lock().unwrap().push(text);
    }

    fn step(&self, key: &str) -> Value {
        self.step.lock().unwrap()[key].clone()
    }
}

fn ready<'a, T: Send + 'a>(t: T) -> BoxFuture<'a, T> {
    Box::pin(std::future::ready(t))
}

impl ReceiveHost for Host<'_> {
    type Request = ();

    fn now(&self) -> i64 {
        *self.now.lock().unwrap()
    }

    fn invite(&self, invite_id: &str) -> Result<Option<InviteRow>, GroupError> {
        self.fail()?;
        self.call(format!("invite:{invite_id}"));
        let row = &self.case["invite"];
        if row.is_null() || row["invite_id"] != invite_id {
            return Ok(None);
        }
        Ok(Some(InviteRow {
            invite_id: invite_id.into(),
            group_id: row["group_id"].as_str().unwrap().into(),
            expires_at: row["expires_at"].as_i64().unwrap(),
            max_uses: row["max_uses"].as_i64().unwrap(),
            status: row["status"].as_str().unwrap().into(),
            replica: false,
            instance: None,
            pinned_only: false,
            no_fallback: false,
            or_introduced: false,
        }))
    }

    fn uses_taken(&self, invite_id: &str) -> Result<i64, GroupError> {
        self.fail()?;
        self.call(format!("uses_taken:{invite_id}"));
        Ok(self.case["uses_taken"].as_i64().unwrap())
    }

    fn invite_object(&self, invite: &InviteRow) -> Result<Option<Invite>, GroupError> {
        self.fail()?;
        self.call(format!("invite_object:{}", invite.invite_id));
        Ok(self.case["secret"].as_bool().unwrap().then(|| {
            Invite::from_parts(
                "relay.example.org".into(),
                InviteSecret::from_parts([1; 16], &[2; 32]),
                0,
            )
        }))
    }

    fn record_inbox(&self, sender: &str, msg_id: &str, state: &str) -> Result<(), GroupError> {
        self.fail()?;
        self.call(format!("record_inbox:{sender}:{msg_id}:{state}"));
        Ok(())
    }

    fn verify(
        &self,
        _raw: &[u8],
        _invite: &Invite,
        sender: &str,
    ) -> Result<(Verified, ()), CoreError> {
        let answer = {
            let mut answers = self.answers.lock().unwrap();
            if answers.is_empty() {
                "ok".to_owned()
            } else {
                answers.remove(0)
            }
        };
        self.call(format!("verify:{sender}:{answer}"));
        if answer != "ok" {
            return Err(refusal(&answer));
        }
        Ok((
            Verified {
                identity: "ac:v0:jo".into(),
                display_name: "Jo".into(),
                mailbox_id: sender.into(),
                instance_id: "0000000000000000".into(),
                key_package_ref: b64_decode(self.step("kp_ref").as_str().unwrap(), "kp_ref")
                    .unwrap(),
                forget_after: 1_735_689_600,
            },
            (),
        ))
    }

    fn audit_dropped(
        &self,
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

    fn seen_ref(&self, key_package_ref: &[u8]) -> Result<bool, GroupError> {
        self.fail()?;
        self.call(format!(
            "seen_ref:{}",
            agentconnect_core::encoding::b64(key_package_ref)
        ));
        Ok(self.step("seen_ref").as_bool().unwrap())
    }

    fn open_approval_for(&self, kp_ref: &str) -> Result<Option<String>, GroupError> {
        self.fail()?;
        self.call(format!("open_approval_for:{kp_ref}"));
        Ok(self
            .step("open_approval")
            .as_bool()
            .unwrap()
            .then(|| "r1".to_owned()))
    }

    fn failures(&self) -> &Mutex<JoinFailures> {
        &self.failures
    }

    fn max_failed_joins(&self) -> usize {
        usize::try_from(self.case["limit"].as_u64().unwrap()).unwrap()
    }

    fn emit<'a>(
        &'a self,
        group_id: Option<&'a str>,
        kind: &'a str,
        data: Json,
    ) -> BoxFuture<'a, Result<(), GroupError>> {
        let group = group_id.unwrap_or("None");
        self.call(format!("emit:{group}:{kind}:{}", pyjson::dumps(&data)));
        ready(self.fail())
    }

    fn recorded<'a>(
        &'a self,
        _env: &'a Value,
        invite: &'a InviteRow,
        _raw: &'a [u8],
        verified: Verified,
        _request: (),
    ) -> BoxFuture<'a, Result<(), GroupError>> {
        self.call("apply:join_request".into());
        self.call(format!(
            "join_recorded:{}:{}",
            invite.group_id, verified.identity
        ));
        ready(Ok(()))
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn host(case: &Value) -> Host<'_> {
    Host {
        case,
        step: Mutex::new(Value::Null),
        now: Mutex::new(0),
        answers: Mutex::default(),
        calls: Mutex::default(),
        failures: Mutex::default(),
        fail_at: Mutex::default(),
        fallible: Mutex::default(),
    }
}

/// One request of a case's sequence, on `host`.
fn run(host: &Host<'_>, step: &Value) -> Result<(), GroupError> {
    *host.step.lock().unwrap() = step.clone();
    *host.now.lock().unwrap() = step["now"].as_i64().unwrap();
    *host.answers.lock().unwrap() = step["verify"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap().to_owned())
        .collect();
    *host.fallible.lock().unwrap() = 0;
    block_on(on_join_request(host, &step["env"]))
}

fn cases() -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-join-receive.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["cases"].as_array().unwrap().clone()
}

#[test]
fn join_requests_are_received_as_the_python_does() {
    let cases = cases();
    assert!(cases.len() >= 100);
    for (i, c) in cases.iter().enumerate() {
        let case = &c["case"];
        let host = host(case);
        let steps = case["steps"].as_array().unwrap();
        for (n, step) in steps.iter().enumerate() {
            host.calls.lock().unwrap().clear();
            run(&host, step).unwrap();
            let calls: Vec<Value> = host
                .calls
                .lock()
                .unwrap()
                .iter()
                .map(|s| Value::String(s.clone()))
                .collect();
            assert_eq!(
                Value::Array(calls),
                c["calls"][n],
                "case {i}, request {n}: {step}"
            );
        }
    }
}

#[test]
fn the_core_refuses_as_the_generator_says() {
    // The generator's `REFUSALS`: each message and kind is the core's own.
    for (name, message, kind) in [
        (
            "bad_mac",
            "join request MAC verification failed",
            "authentication",
        ),
        (
            "bad_sig",
            "join request signature verification failed",
            "authentication",
        ),
        (
            "sender",
            "credential mismatch: sender is not the request's mailbox_id",
            "credential_mismatch",
        ),
        ("expired", "invite expired", "expired"),
        ("mismatch", "invite mismatch", "other"),
        ("key_package", "invalid key package: lifetime", "malformed"),
    ] {
        let e = refusal(name);
        assert_eq!((e.to_string().as_str(), e.kind().as_str()), (message, kind));
    }
}

#[test]
fn the_vectors_reach_every_path() {
    let cases = cases();
    let lines: Vec<&str> = cases
        .iter()
        .flat_map(|c| c["calls"].as_array().unwrap())
        .flat_map(|calls| calls.as_array().unwrap())
        .map(|l| l.as_str().unwrap())
        .collect();
    for wanted in [
        "apply:join_request",
        "audit:",
        "seen_ref:",
        "open_approval_for:",
        "\"reason\": \"join_failures\"",
        "\"reason\": \"join_forged\"",
        "\"reason\": \"join_resent\"",
    ] {
        assert!(
            lines.iter().any(|l| l.contains(wanted)),
            "no request reaches {wanted}"
        );
    }
}

#[test]
fn every_store_keystore_or_event_failure_fails_the_request() {
    // Each request of each case, again with each of its store, keystore
    // and event calls failing in turn: the request fails, never goes on as
    // if the call had worked.
    let mut failed = 0;
    for c in cases() {
        let case = &c["case"];
        for (n, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let clean = host(case);
            for earlier in &case["steps"].as_array().unwrap()[..n] {
                run(&clean, earlier).unwrap();
            }
            run(&clean, step).unwrap();
            let calls = *clean.fallible.lock().unwrap();
            for at in 0..calls {
                // The requests before it as in the clean run, so the
                // failures they counted are there too.
                let failing = host(case);
                for earlier in &case["steps"].as_array().unwrap()[..n] {
                    run(&failing, earlier).unwrap();
                }
                *failing.fail_at.lock().unwrap() = Some(at);
                assert!(
                    run(&failing, step).is_err(),
                    "call {at} of request {n} of {case}"
                );
                failed += 1;
            }
        }
    }
    assert!(failed > 1000);
}

#[test]
fn a_failures_count_poisoned_by_a_panic_fails_the_request() {
    // A request the core refuses with a wrong MAC, which is counted.
    let cases = cases();
    let (case, step) = cases
        .iter()
        .find_map(|c| {
            let steps = c["case"]["steps"].as_array().unwrap();
            c["calls"]
                .as_array()
                .unwrap()
                .iter()
                .position(|calls| calls.to_string().contains(":bad_mac\""))
                .map(|n| (&c["case"], &steps[n]))
        })
        .unwrap();
    let host = host(case);
    std::thread::scope(|s| {
        let _ = s
            .spawn(|| {
                let _guard = host.failures.lock().unwrap();
                panic!("a panic while counting");
            })
            .join();
    });
    assert_eq!(
        run(&host, step),
        Err(GroupError::Failed(
            "the join failures' lock is poisoned".into()
        ))
    );
}
