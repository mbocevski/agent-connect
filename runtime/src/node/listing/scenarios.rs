//! The listing worker over a node, its directory and relay in memory: what
//! `daemon/tests/test_listing.py` checks of the Python's.

use std::net::{IpAddr, Ipv4Addr};

use serde_json::json;

use super::tests::{Both, DIRECTORY, Listed, START, node_at, one};
use super::*;
use crate::platform::Storage as _;
use crate::platform::{FakeClock, HttpRequest, MemoryPinnedTransport, SqlValue, TransportError};

const DAY: i64 = 86_400;
const NAME: &str = "planner";

type Manager = ListingManager<NodeListingHost<Both, crate::platform::TokioTimer>>;

/// What the directory does with a write: 0 drops the connection.
#[derive(Clone, Copy)]
struct Fault {
    path: &'static str,
    status: u16,
    code: &'static str,
    times: usize,
}

#[derive(Default)]
struct Directory {
    faults: Vec<Fault>,
    withdrawals: usize,
}

struct World {
    _dir: tempfile::TempDir,
    node: Arc<Listed>,
    cfg: Config,
    both: Arc<Both>,
    clock: Arc<FakeClock>,
    directory: Arc<std::sync::Mutex<Directory>>,
    manager: Manager,
}

fn world() -> World {
    let directory = Arc::new(std::sync::Mutex::new(Directory::default()));
    let names = std::collections::HashMap::from([(
        format!("{DIRECTORY}."),
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14))],
    )]);
    let served = Arc::clone(&directory);
    let pinned = MemoryPinnedTransport::new(names, move |r: &HttpRequest, _| {
        let mut directory = served.lock().unwrap();
        let ok = match () {
            () if r.url.ends_with("/v0/listings") && r.method == "POST" => 201,
            () if r.url.ends_with("/v0/withdrawals") => {
                directory.withdrawals += 1;
                200
            }
            () => return Ok(super::tests::answer(404, r#"{"code": "not_found"}"#)),
        };
        let fault = directory
            .faults
            .iter_mut()
            .find(|f| f.times > 0 && r.url.ends_with(f.path));
        let Some(fault) = fault else {
            return Ok(super::tests::answer(ok, "{}"));
        };
        fault.times -= 1;
        if fault.status == 0 {
            return Err(TransportError::Connection("dropped".into()));
        }
        let body = json!({"code": fault.code, "detail": "no\u{1b}[2J"}).to_string();
        Ok(super::tests::answer(fault.status, &body))
    });
    let clock = Arc::new(FakeClock::new(Duration::from_secs(
        u64::try_from(START).unwrap(),
    )));
    let mut key = None;
    let (dir, node, _group, cfg, both) = node_at(pinned, Arc::clone(&clock), |cfg| {
        let dk = directory_key();
        cfg.directories[0].keys = vec![dk.public_key()];
        key = Some(dk);
    });
    let manager = manage(&node, &cfg);
    World {
        _dir: dir,
        node,
        cfg,
        both,
        clock,
        directory,
        manager,
    }
}

fn directory_key() -> agentconnect_core::listing::DirectoryKey {
    agentconnect_core::listing::DirectoryKey::generate(&Rng::for_test("listing-scenarios/dk"))
        .unwrap()
}

/// A manager over the node as a start makes it, under `cfg`.
fn manage(node: &Arc<Listed>, cfg: &Config) -> Manager {
    let manager = ListingManager::new(node.listing_host(cfg).unwrap());
    manager.load_doors().unwrap();
    manager
}

impl World {
    fn now(&self) -> i64 {
        i64::try_from(
            self.clock
                .now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap()
    }

    fn fail(&self, path: &'static str, status: u16, code: &'static str, times: usize) {
        self.directory.lock().unwrap().faults.push(Fault {
            path,
            status,
            code,
            times,
        });
    }

    fn recover(&self) {
        self.directory.lock().unwrap().faults.clear();
    }

    fn body(&self, name: &str) -> Map<String, Value> {
        let grant = agentconnect_core::listing::TokenGrant {
            directory: DIRECTORY.into(),
            name: name.into(),
            identity: self.node.identity.id(),
            owner_domain: None,
            issued_at: u64::try_from(START - 3600).unwrap(),
            expires_at: u64::try_from(START + 30 * DAY).unwrap(),
        };
        let token = directory_key()
            .issue_token(&Rng::for_test("listing-scenarios/token"), &grant)
            .unwrap();
        let token: Value = serde_json::from_slice(&token.to_json().unwrap()).unwrap();
        let body = json!({
            "directory": DIRECTORY,
            "card": {
                "name": "Release planner",
                "description": "Plans release trains.",
                "version": "1.0.0",
                "defaultInputModes": ["text/plain"],
                "defaultOutputModes": ["text/plain"],
                "skills": [{"id": "plan", "name": "Planning", "description": "Plans.",
                    "tags": ["planning"]}],
            },
            "token": token,
        });
        body.as_object().unwrap().clone()
    }

    async fn preview(&self, name: &str) -> Result<Value, ListingError> {
        self.manager
            .preview(&self.body(name), async |_: &str| unreachable!("no owner"))
            .await
    }

    async fn publish(&self, name: &str) -> Result<Value, ListingError> {
        let mut body = self.body(name);
        let shown = self.preview(name).await?;
        body.insert("content_sha256".into(), shown["content_sha256"].clone());
        self.manager.publish(&body).await
    }

    /// Move the clock to `when` and run one worker pass.
    async fn at(&self, when: i64) {
        let by = u64::try_from(when - self.now()).unwrap();
        self.clock.advance(Duration::from_secs(by));
        self.manager.step().await.unwrap();
    }

    fn query(&self, sql: &str) -> Vec<Vec<SqlValue>> {
        self.node
            .databases()
            .unwrap()
            .store()
            .transaction(|tx| tx.query(sql, &[]))
            .unwrap()
    }

    /// A column of the listing `name`.
    fn row(&self, name: &str, column: &str) -> SqlValue {
        one(
            &self.node,
            &format!("SELECT {column} FROM listings WHERE name = '{name}'"),
        )
    }

    fn state(&self, name: &str) -> String {
        text(&self.row(name, "state"))
    }

    fn int(&self, column: &str) -> i64 {
        match self.row(NAME, column) {
            SqlValue::Integer(n) => n,
            other => panic!("{column}: {other:?}"),
        }
    }

    fn error_code(&self) -> String {
        let error: Value = serde_json::from_str(&text(&self.row(NAME, "last_error"))).unwrap();
        error["code"].as_str().unwrap().to_owned()
    }

    fn events(&self, kind: &str) -> Vec<Value> {
        self.query(&format!(
            "SELECT data FROM events WHERE type = '{kind}' ORDER BY seq"
        ))
        .iter()
        .map(|r| serde_json::from_str(&text(&r[0])).unwrap())
        .collect()
    }

    fn door_rows(&self) -> Vec<(String, String, i64)> {
        self.query("SELECT door_id, state, expires_at FROM doors ORDER BY rowid")
            .iter()
            .map(|r| {
                let SqlValue::Integer(expires) = r[2] else {
                    panic!("{r:?}")
                };
                (text(&r[0]), text(&r[1]), expires)
            })
            .collect()
    }

    /// The doors asked of the relay (each once, however often it was asked),
    /// with when each runs out.
    fn created(&self) -> Vec<(String, i64)> {
        let mut doors: Vec<(String, i64)> = self
            .both
            .rest
            .requests()
            .iter()
            .filter(|r| r.method == "POST" && r.url.ends_with("/v0/doors"))
            .map(|r| {
                let body: Value = serde_json::from_slice(&r.body).unwrap();
                (
                    body["door_id"].as_str().unwrap().to_owned(),
                    body["expires_at"].as_i64().unwrap(),
                )
            })
            .collect();
        let mut seen = std::collections::HashSet::new();
        doors.retain(|d| seen.insert(d.0.clone()));
        doors
    }

    fn closed(&self) -> Vec<String> {
        self.both
            .rest
            .requests()
            .iter()
            .filter(|r| r.method == "DELETE")
            .map(|r| r.url.rsplit('/').next().unwrap().to_owned())
            .collect()
    }
}

fn text(v: &SqlValue) -> String {
    match v {
        SqlValue::Text(s) => s.clone(),
        other => panic!("{other:?}"),
    }
}

fn refused(result: Result<impl std::fmt::Debug, ListingError>) -> (u16, String, String) {
    match result {
        Err(ListingError::Api(e)) => (e.status, e.code, e.message),
        other => panic!("{other:?}"),
    }
}

/// A renewal whose directory left the config is kept trying: the table may
/// come back.
#[tokio::test]
async fn a_directory_dropped_from_the_config_is_reported() {
    let mut w = world();
    w.publish(NAME).await.unwrap();
    let mut cfg = w.cfg.clone();
    cfg.directories.clear();
    w.manager = manage(&w.node, &cfg);
    w.at(w.int("next_renewal_at")).await;
    assert_eq!(w.state(NAME), "stale");
    assert_ne!(w.row(NAME, "retry_at"), SqlValue::Null);
    assert_eq!(w.events("listing_stale")[0]["code"], "unknown_directory");
}

/// A first publish the directory refuses closes its door and leaves nothing
/// that keeps another listing out.
#[tokio::test]
async fn a_refused_first_publish_closes_its_door() {
    for (status, code, api_status, api_code) in [
        (409, "name_held", 409, "name_held"),
        (403, "token_revoked", 403, "token_revoked"),
        (400, "bad_listing", 400, "bad_listing"),
        (413, "too_large", 413, "too_large"),
        (404, "something_else", 502, "directory"),
    ] {
        let w = world();
        w.fail("/v0/listings", status, code, 1);
        let (got_status, got_code, message) = refused(w.publish(NAME).await);
        assert_eq!((got_status, got_code.as_str()), (api_status, api_code));
        assert!(!message.contains('\u{1b}'), "{message:?}");
        let created: Vec<String> = w.created().into_iter().map(|d| d.0).collect();
        assert_eq!(w.closed(), created, "{code}");
        assert!(w.door_rows().is_empty(), "{code}");
        assert_eq!(w.state(NAME), "refused");
        assert_eq!(w.row(NAME, "pending"), SqlValue::Null);
        let kept = if api_code == "directory" {
            api_code
        } else {
            code
        };
        assert_eq!(w.error_code(), kept);
        w.publish("other-name").await.unwrap();
        assert_eq!(w.state("other-name"), "published", "{code}");
    }
}

/// A renewal refused for a reason that doesn't stop it is stale with that
/// code, and goes through at the retry.
#[tokio::test]
async fn a_renewal_refused_for_another_reason_is_retried() {
    for code in ["stale_ts", "bad_door", "wrong_relay", "something_new"] {
        let w = world();
        w.publish(NAME).await.unwrap();
        let first = w.int("seq");
        w.fail("/v0/listings", 400, code, 1);
        w.at(w.int("next_renewal_at")).await;
        assert_ne!(w.row(NAME, "next_renewal_at"), SqlValue::Null, "{code}");
        let stale = w.events("listing_stale");
        assert_eq!(stale.len(), 1, "{code}");
        assert_eq!(stale[0]["reason"], "publish_failed");
        let reported = if code == "something_new" {
            "directory"
        } else {
            code
        };
        assert_eq!(stale[0]["code"], reported);
        w.at(w.int("retry_at")).await;
        assert_eq!(w.state(NAME), "published", "{code}");
        assert!(w.int("seq") > first, "{code}");
    }
}

/// A renewal cut off between two of its steps finishes at the next pass,
/// with no second door.
#[tokio::test]
async fn a_transient_failure_while_renewing_is_retried() {
    for point in [
        "door.after_register",
        "listing.after_sign",
        "listing.after_post",
    ] {
        let w = world();
        w.publish(NAME).await.unwrap();
        w.node
            .failpoints_for_tests()
            .arm(point, crate::platform::Action::Error, 1)
            .unwrap();
        let by = u64::try_from(w.int("next_renewal_at") - w.now()).unwrap();
        w.clock.advance(Duration::from_secs(by));
        let cut = w.manager.step().await;
        assert!(
            matches!(cut, Err(ListingError::Failpoint(_))),
            "{point}: {cut:?}"
        );
        w.manager.step().await.unwrap();
        assert_eq!(w.events("listing_renewed").len(), 1, "{point}");
        assert_eq!(w.created().len(), 2, "{point}");
    }
}

/// A withdrawal the directory never takes holds other listings off until it
/// has failed, and a human can end it.
#[tokio::test]
async fn a_withdrawal_that_is_never_taken_stops_blocking_and_can_be_forced() {
    let w = world();
    w.publish(NAME).await.unwrap();
    w.fail("/v0/withdrawals", 0, "", 10_000);
    let asked = w.manager.withdraw(false, false).await.unwrap();
    assert_eq!(asked.state, "withdrawing");
    assert_eq!(refused(w.preview("other-name").await).1, "listing_exists");
    w.at(w.now() + 2 * 3600).await;
    let pending = w.events("listing_withdraw_pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["code"], "unreachable");
    for _ in 0..9 {
        w.at(w.now() + DAY).await;
    }
    assert_eq!(w.state(NAME), "withdraw_failed");
    assert_eq!(w.events("listing_withdraw_failed").len(), 1);
    w.preview("other-name").await.unwrap();
    assert_eq!(
        refused(w.manager.withdraw(true, false).await).1,
        "human_only"
    );
    let out = w.manager.withdraw(true, true).await.unwrap();
    assert_eq!(
        (out.state.as_str(), out.forced),
        ("withdrawn_locally", true)
    );
    assert_eq!(w.error_code(), "forced");
    let done = w.events("listing_withdrawn");
    assert_eq!(done.len(), 1);
    assert_eq!(done[0]["forced"], true);
}

/// Force ends only a withdrawal under way, tells the directory nothing, and
/// the listing can still be withdrawn properly.
#[tokio::test]
async fn force_only_ends_a_withdrawal_and_says_so() {
    let w = world();
    w.publish(NAME).await.unwrap();
    assert_eq!(
        refused(w.manager.withdraw(true, true).await).1,
        "not_withdrawing"
    );
    assert_eq!(w.state(NAME), "published");
    w.fail("/v0/withdrawals", 0, "", 1);
    assert!(!w.manager.withdraw(false, false).await.unwrap().forced);
    let out = w.manager.withdraw(true, true).await.unwrap();
    assert_eq!(
        (out.state.as_str(), out.forced),
        ("withdrawn_locally", true)
    );
    assert_eq!(w.directory.lock().unwrap().withdrawals, 1);
    assert_eq!(w.state(NAME), "withdrawn_locally");
    w.preview("other-name").await.unwrap();
    let again = w.manager.withdraw(false, false).await.unwrap();
    assert_eq!(
        (again.name.as_str(), again.state.as_str()),
        (NAME, "withdrawn")
    );
    assert_eq!(w.directory.lock().unwrap().withdrawals, 2);
}

/// After a stop longer than a door lasts, the first pass renews with a new
/// door and drops the old one's key.
#[tokio::test]
async fn catch_up_after_a_long_stop() {
    let mut w = world();
    w.publish(NAME).await.unwrap();
    let first = w.int("seq");
    let old = w.created()[0].0.clone();
    w.manager = manage(&w.node, &w.cfg);
    assert_eq!(w.manager.kept().unwrap(), std::slice::from_ref(&old));
    w.clock.advance(Duration::from_hours(9 * 24));
    w.manager.step().await.unwrap();
    assert!(w.int("seq") > first);
    let rows = w.door_rows();
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (id, state, expires) = &rows[0];
    assert_ne!(id, &old);
    assert_eq!(state, "current");
    assert!(*expires > w.now());
    assert_eq!(w.manager.kept().unwrap(), std::slice::from_ref(id));
}

/// Days of renewals that get no answer: at most three doors stay open, stale
/// is reported once and again when the listed door runs out, and an answer
/// clears it.
#[tokio::test]
async fn failing_renewals_keep_at_most_three_doors_and_report_stale_once() {
    let w = world();
    w.publish(NAME).await.unwrap();
    w.fail("/v0/listings", 0, "", 10_000);
    let start = w.int("next_renewal_at");
    for hour in 0..4 * 24 {
        w.at(start + hour * 3600).await;
        let closed = w.closed();
        let open = w
            .created()
            .into_iter()
            .filter(|(id, expires)| *expires > w.now() && !closed.contains(id))
            .count();
        assert!(open <= 3, "hour {hour}: {open} doors open");
    }
    // The listed door, the one that waited half its life, and its successor:
    // the one given up was closed.
    let created = w.created();
    assert_eq!(created.len(), 3, "{created:?}");
    assert!(w.closed().contains(&created[1].0), "{:?}", w.closed());
    assert!(!w.closed().contains(&created[2].0), "{:?}", w.closed());
    let stale = w.events("listing_stale");
    let reasons: Vec<&str> = stale
        .iter()
        .map(|e| e["reason"].as_str().unwrap())
        .collect();
    assert_eq!(reasons, ["publish_failed", "door_expired"]);
    assert!(stale[0]["since"].as_i64().unwrap() >= start + 3600);
    assert_eq!(w.state(NAME), "stale");
    w.recover();
    w.at(w.int("retry_at")).await;
    assert_eq!(w.state(NAME), "published");
    assert_eq!(w.row(NAME, "stale_since"), SqlValue::Null);
    assert_eq!(w.events("listing_renewed").len(), 1);
}
