//! Contract vector `testdata/runtime-knock-lookups.json`: the knocker's
//! lookups in the Rust runtime (`knocks::Lookups`) answer what the Python
//! runtime's `KnockService` answers, case by case on the same copy of the
//! data-directory fixture, with the directory and the owner-file fetch
//! scripted: a listing reference, a listing inspected (each check a served
//! listing can fail, the rollback guard, the owner file's verdicts over time)
//! and a directory searched. Each step compares the answer or the error, the
//! calls made, and the listing as seen after.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::listing::{DirectoryKey, ListingProvider, SignedListing, TokenGrant};
use agentconnect_core::{Identity, Rng};
use agentconnect_runtime::config::DirectoryConfig;
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::directory::DirectoryError;
use agentconnect_runtime::knocks::{
    self, KnockerHost, LookupError, Lookups, check_claim, knock_request_id, relay_code,
};
use agentconnect_runtime::ownerfile::OwnerFetch;
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue};
use agentconnect_runtime::store::Store;
use agentconnect_runtime::store::knocks as table;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn vectors() -> Value {
    let text = std::fs::read_to_string(testdata("runtime-knock-lookups.json")).unwrap();
    serde_json::from_str(&text).unwrap()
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

fn bytes_of(v: &Value) -> Vec<u8> {
    b64_decode(v.as_str().unwrap(), "bytes").unwrap()
}

fn directories(context: &Value) -> Vec<DirectoryConfig> {
    context["directories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| DirectoryConfig {
            host: d["host"].as_str().unwrap().to_owned(),
            keys: d["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| bytes_of(k).try_into().unwrap())
                .collect(),
            url: String::new(),
        })
        .collect()
}

fn error(answer: &Value) -> Option<DirectoryError> {
    let a = answer.as_array()?;
    let status = u16::try_from(a[1].as_u64().unwrap()).unwrap();
    Some(DirectoryError::new(
        a[0].as_str().unwrap(),
        status,
        a[2].as_str().unwrap(),
    ))
}

/// The engine around one case: the store, and the directory and the owner
/// fetch answering as the current step says.
struct Host {
    store: Store<SqlCipherStorage>,
    context: Value,
    directories: Vec<DirectoryConfig>,
    step: Mutex<Value>,
    calls: Mutex<Vec<Value>>,
}

impl Host {
    fn step(&self, key: &str) -> Value {
        self.step.lock().unwrap()[key].clone()
    }

    fn call(&self, call: Value) {
        self.calls.lock().unwrap().push(call);
    }
}

impl KnockerHost for Host {
    type Storage = SqlCipherStorage;

    fn store(&self) -> &Store<SqlCipherStorage> {
        &self.store
    }

    fn directory_marks_full(&self, directory: &str) {
        self.call(json!(["directory_marks_full", directory]));
    }

    fn now(&self) -> i64 {
        self.step("at")
            .as_i64()
            .unwrap_or_else(|| self.context["now"].as_i64().unwrap())
    }

    fn me(&self) -> String {
        self.step("me")
            .as_str()
            .unwrap_or_else(|| self.context["knocker"].as_str().unwrap())
            .to_owned()
    }

    fn relay_host(&self) -> &str {
        self.context["relay"].as_str().unwrap()
    }

    fn directories(&self) -> &[DirectoryConfig] {
        match self.step("pinned").as_str() {
            Some("one") => &self.directories[..1],
            Some("none") => &[],
            _ => &self.directories,
        }
    }

    fn domain_check(&self) -> bool {
        true
    }

    async fn fetch_listing(
        &self,
        directory: &DirectoryConfig,
        name: &str,
    ) -> Result<Vec<u8>, DirectoryError> {
        self.call(json!(["fetch_listing", directory.host, name]));
        let served = self.step("served");
        if let Some(e) = error(&served) {
            return Err(e);
        }
        Ok(bytes_of(
            &self.context["listings"][served.as_str().unwrap()],
        ))
    }

    async fn search(
        &self,
        directory: &DirectoryConfig,
        q: Option<&str>,
        skill: Option<&str>,
    ) -> Result<Map<String, Value>, DirectoryError> {
        self.call(json!(["search", directory.host, q, skill]));
        let answer = self.step("answer");
        match error(&answer) {
            Some(e) => Err(e),
            None => Ok(answer.as_object().unwrap().clone()),
        }
    }

    async fn fetch_owner(&self, domain: &str) -> OwnerFetch {
        self.call(json!(["fetch_owner", domain]));
        let owner = self.step("owner");
        let name = owner.as_str();
        if let Some(file) = name.and_then(|n| self.context["owner_files"].get(n)) {
            return OwnerFetch {
                data: Some(bytes_of(file)),
                failure: None,
            };
        }
        let failure = match name {
            Some("timeout") => "timeout",
            _ => "unreachable",
        };
        OwnerFetch {
            data: None,
            failure: Some(failure),
        }
    }
}

fn seen_json(row: Option<table::SeenRow>) -> Value {
    row.map_or(Value::Null, |r| {
        json!({
            "directory": r.directory,
            "name": r.name,
            "hw_issued_at": r.hw_issued_at,
            "hw_identity": r.hw_identity,
            "last": r.last.map(|b| json!({"blob": b64(&b)})),
            "last_vouched_at": r.last_vouched_at,
            "last_negative_at": r.last_negative_at,
            "last_negative": r.last_negative,
            "latest_at": r.latest_at,
            "latest": r.latest,
            "seen_at": r.seen_at,
        })
    })
}

#[tokio::test]
async fn the_knockers_lookups_answer_as_the_pythons_do() {
    let v = vectors();
    let context = &v["context"];
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let (_dir, store) = open();
        let lookups = Lookups::new(Host {
            store,
            context: context.clone(),
            directories: directories(context),
            step: Mutex::new(Value::Null),
            calls: Mutex::new(Vec::new()),
        });
        assert_eq!(format!("{lookups:?}"), "Lookups { .. }");
        for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            *lookups.host().step.lock().unwrap() = step.clone();
            lookups.host().calls.lock().unwrap().clear();
            let reference = step["ref"].as_str().unwrap_or_default();
            let got: Result<Value, LookupError> = match step["op"].as_str().unwrap() {
                "inspect" => {
                    lookups
                        .inspect(reference, step["domain_check"].as_bool(), None)
                        .await
                }
                "search" => {
                    lookups
                        .search(
                            step["directory"].as_str(),
                            step["q"].as_str(),
                            step["skill"].as_str(),
                        )
                        .await
                }
                "fill" => {
                    // Listings of another directory, inspected (none pinned).
                    let at = step["at"].as_i64().unwrap();
                    for i in 0..step["count"].as_u64().unwrap() {
                        let row = table::SeenRow {
                            directory: step["directory"].as_str().unwrap().into(),
                            name: format!("filler-{i}"),
                            seen_at: at,
                            ..table::SeenRow::default()
                        };
                        lookups
                            .host()
                            .store
                            .transaction(|tx| {
                                table::put_seen(tx, &row, at - knocks::SEEN_RETENTION_SECS, at)
                            })
                            .unwrap();
                    }
                    Ok(Value::Null)
                }
                _ => lookups
                    .reference(reference)
                    .map(|(entry, name)| json!([entry.host, name])),
            };
            match got {
                Ok(result) => assert_eq!(result, step["result"], "{name} step {i}"),
                Err(LookupError::Api(e)) => assert_eq!(
                    json!({"status": e.status, "code": e.code, "message": e.message}),
                    step["error"],
                    "{name} step {i}"
                ),
                Err(e) => panic!("{name} step {i}: {e}"),
            }
            let calls = lookups.host().calls.lock().unwrap().clone();
            assert_eq!(Value::Array(calls), step["calls"], "{name} step {i}: calls");
            let seen = lookups
                .host()
                .store
                .transaction(|tx| table::seen(tx, "directory.example.org", "planner"))
                .unwrap();
            assert_eq!(seen_json(seen), step["seen"], "{name} step {i}: seen");
            if let Some(directory) = step["filled"].as_str() {
                let filler = lookups
                    .host()
                    .store
                    .transaction(|tx| table::seen(tx, directory, "filler-0"))
                    .unwrap();
                assert_eq!(json!(filler.is_some()), step["filler_kept"], "{name}");
            }
        }
    }
}

/// A directory whose live rollback marks fill the limit has a new listing
/// refused through the lookups: a 409, the host told (the human gets its
/// event), nothing recorded and nothing removed, while a listing it already
/// recorded still goes through. (The limit is 3 here, not 4096.)
#[tokio::test]
async fn a_new_listing_from_a_directory_at_its_mark_limit_is_refused() {
    let v = vectors();
    let context = &v["context"];
    let case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "inspect_plain")
        .unwrap();
    let step = &case["steps"][0];
    assert_eq!(step["op"], "inspect");
    let (_dir, store) = open();
    let lookups = Lookups::new(Host {
        store,
        context: context.clone(),
        directories: directories(context),
        step: Mutex::new(step.clone()),
        calls: Mutex::new(Vec::new()),
    })
    .with_live_mark_limit(3);
    let now = lookups.host().now();
    let fill = |i: usize| table::SeenRow {
        directory: "directory.example.org".into(),
        name: format!("other-{i}"),
        hw_issued_at: Some(now - 60),
        seen_at: now,
        ..table::SeenRow::default()
    };
    for i in 0..3 {
        assert!(
            lookups
                .host()
                .store
                .transaction(|tx| table::put_seen_limited(tx, &fill(i), 0, now, 3))
                .unwrap()
        );
    }
    let reference = step["ref"].as_str().unwrap();
    let Err(LookupError::Api(e)) = lookups
        .inspect(reference, step["domain_check"].as_bool(), None)
        .await
    else {
        panic!("a listing past the limit was recorded");
    };
    assert_eq!((e.status, e.code.as_str()), (409, "directory_marks_full"));
    let calls = lookups.host().calls.lock().unwrap().clone();
    assert_eq!(
        calls.last(),
        Some(&json!(["directory_marks_full", "directory.example.org"]))
    );
    let store = &lookups.host().store;
    assert!(
        store
            .transaction(|tx| table::seen(tx, "directory.example.org", "planner"))
            .unwrap()
            .is_none()
    );
    for i in 0..3 {
        let name = format!("other-{i}");
        assert!(
            store
                .transaction(|tx| table::seen(tx, "directory.example.org", &name))
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn the_helpers_answer_as_the_pythons_do() {
    let v = vectors();
    let context = &v["context"];
    for pair in context["request_ids"].as_array().unwrap() {
        assert_eq!(json!(knock_request_id(&bytes_of(&pair[0]))), pair[1]);
    }
    for (code, want) in context["relay_codes"].as_object().unwrap() {
        assert_eq!(json!(relay_code(code)), *want, "{code}");
    }
    for (domain, want) in context["claims"].as_object().unwrap() {
        let got = check_claim(domain).err().map(|e| e.message);
        assert_eq!(json!(got), *want, "{domain}");
    }
    assert_eq!(knocks::claim(None, &Value::Null), Map::new());
    let claimed = knocks::claim(Some("example.com"), &json!("verified"));
    assert_eq!(
        Value::Object(claimed),
        json!({"owner_domain": "example.com", "owner_domain_check": "verified"})
    );
}

/// Lookups over a store of their own, with `step` as the current one.
fn lookups_over(
    context: Value,
    directories: Vec<DirectoryConfig>,
    step: Value,
) -> (tempfile::TempDir, Lookups<Host>) {
    let (dir, store) = open();
    let lookups = Lookups::new(Host {
        store,
        context,
        directories,
        step: Mutex::new(step),
        calls: Mutex::new(Vec::new()),
    });
    (dir, lookups)
}

/// The same over the recorded context, with `step` as the current one.
fn lookups_at(step: Value) -> (tempfile::TempDir, Lookups<Host>) {
    let context = vectors()["context"].clone();
    let directories = directories(&context);
    lookups_over(context, directories, step)
}

/// A listing `who` signs for the name "planner", newer by `step`: it names
/// `domain`, with an organization of that name, under a token of `directory`.
fn claiming(directory: &DirectoryKey, who: &Identity, domain: &str, step: u64) -> Value {
    let owned = bytes_of(&vectors()["context"]["listings"]["owned"]);
    let base = SignedListing::from_bytes(&owned).unwrap();
    let mut card = base.card().clone();
    let was = &base.token().grant;
    let grant = TokenGrant {
        directory: card.params.directory.clone(),
        name: card.params.name.clone(),
        identity: who.id(),
        owner_domain: None,
        issued_at: was.issued_at + step,
        expires_at: was.expires_at,
    };
    card.params.identity = who.id();
    card.params.owner_domain = Some(domain.into());
    card.params.seq += step;
    card.params.token = directory
        .issue_token(&Rng::for_test("owner-claims-token"), &grant)
        .unwrap();
    card.provider = Some(ListingProvider {
        organization: format!("The {domain} team"),
        url: format!("https://{domain}/team"),
    });
    json!(b64(card.sign(who).unwrap().bytes()))
}

/// What a check found is about one key at one domain. A listing that names
/// another domain, or passes to another key, starts unverified: a fetch that
/// fails then never shows it as verified or stale, nor its organization,
/// whether or not it was looked at without a check first. An unchanged claim
/// keeps its checks (SPEC 13.2.4).
#[tokio::test]
async fn a_vouch_counts_only_for_the_domain_and_key_it_was_for() {
    let reference = "directory.example.org/a/planner";
    let rng = Rng::for_test("owner-claims");
    let (first, other) = (
        Identity::generate(&rng).unwrap(),
        Identity::generate(&rng).unwrap(),
    );
    let key = DirectoryKey::generate(&rng).unwrap();
    let file = json!({"v": 0, "identities": [{"identity": first.id()}]}).to_string();
    let cases = [
        ("another domain", &first, "example.com", false),
        ("another key", &other, "example.net", false),
        ("the same claim", &first, "example.net", true),
    ];
    for (case, who, domain, kept) in cases {
        for looked_at_first in [false, true] {
            let at = format!("{case}, looked at first: {looked_at_first}");
            let mut context = vectors()["context"].clone();
            context["listings"] = json!({
                "before": claiming(&key, &first, "example.net", 1),
                "after": claiming(&key, who, domain, 2),
            });
            context["owner_files"] = json!({"vouches": b64(file.as_bytes())});
            let mut directories = directories(&context);
            directories[0].keys = vec![key.public_key()];
            let step = json!({"served": "before", "owner": "vouches"});
            let (_dir, lookups) = lookups_over(context, directories, step);
            let now = lookups.host().now();
            let shown = lookups.inspect(reference, Some(true), None).await.unwrap();
            assert_eq!(shown["owner"]["state"], "verified", "{at}");
            assert_eq!(
                shown["listing"]["organization"], "The example.net team",
                "{at}"
            );
            for (hours, state) in [(1, "verified"), (30, "stale")] {
                let step = json!({"served": "after", "owner": "timeout", "at": now + hours * 3600});
                *lookups.host().step.lock().unwrap() = step;
                if looked_at_first {
                    let shown = lookups.inspect(reference, Some(false), None).await.unwrap();
                    assert_eq!(shown["owner"]["state"], "unchecked", "{at}");
                    assert_eq!(shown["listing"]["organization"], Value::Null, "{at}");
                }
                let shown = lookups.inspect(reference, Some(true), None).await.unwrap();
                let owner = &shown["owner"];
                assert_eq!(owner["fetch"], "timeout", "{at}");
                let want = if kept { state } else { "failed" };
                assert_eq!(owner["state"], want, "{at}, {hours} h on");
                let named = kept && state == "verified";
                assert_eq!(
                    shown["listing"]["organization"].is_string(),
                    named,
                    "{at}, {hours} h on"
                );
            }
        }
    }
}

/// The domain check is agreed to for the version that was shown. One that
/// names an owner domain only since then is refused before the domain is
/// contacted, and leaves its rollback mark; asked for by its own hash, it is
/// checked.
#[tokio::test]
async fn a_listing_changed_since_it_was_shown_gets_no_domain_contacted() {
    let reference = "directory.example.org/a/planner";
    let (_dir, lookups) = lookups_at(json!({"served": "plain"}));
    let shown = lookups.inspect(reference, Some(false), None).await.unwrap();
    let old = shown["listing"]["sha256"].as_str().unwrap().to_owned();
    // Unchanged, the version shown is checked as asked.
    lookups
        .inspect(reference, Some(true), Some(&old))
        .await
        .unwrap();

    *lookups.host().step.lock().unwrap() = json!({"served": "owned", "owner": "vouches"});
    lookups.host().calls.lock().unwrap().clear();
    let Err(LookupError::Api(e)) = lookups.inspect(reference, Some(true), Some(&old)).await else {
        panic!("a changed listing was checked");
    };
    assert_eq!((e.status, e.code.as_str()), (409, "listing_changed"));
    let fetched = json!(["fetch_listing", "directory.example.org", "planner"]);
    assert_eq!(*lookups.host().calls.lock().unwrap(), [fetched]);
    let mark = lookups
        .host()
        .store
        .transaction(|tx| table::seen(tx, "directory.example.org", "planner"))
        .unwrap()
        .unwrap();
    let last = agentconnect_core::listing::SignedListing::from_bytes(&mark.last.unwrap()).unwrap();
    assert!(
        last.params().owner_domain.is_some(),
        "the new version's mark"
    );
    assert_eq!(mark.latest, None, "no check was recorded");

    let shown = lookups.inspect(reference, Some(false), None).await.unwrap();
    let new = shown["listing"]["sha256"].as_str().unwrap();
    let checked = lookups
        .inspect(reference, Some(true), Some(new))
        .await
        .unwrap();
    assert_eq!(checked["owner"]["domain"], shown["owner"]["domain"]);
    let calls = lookups.host().calls.lock().unwrap().clone();
    let asked: Vec<&Value> = calls.iter().filter(|c| c[0] == "fetch_owner").collect();
    assert_eq!(asked, [&json!(["fetch_owner", shown["owner"]["domain"]])]);
}

/// What a knock and a peer kept from before the update is replaced once the
/// domain answers a check of the same claim, whatever it says. A fetch that
/// fails, a look without a check, and a check of another domain or key leave
/// it, and a state that was stored later isn't touched.
#[tokio::test]
async fn a_check_of_the_same_claim_replaces_what_was_kept_from_before_the_update() {
    const OLD: &str = "unchecked_since_update";
    let reference = "directory.example.org/a/planner";
    let rng = Rng::for_test("stored-owner-states");
    let (first, other) = (
        Identity::generate(&rng).unwrap(),
        Identity::generate(&rng).unwrap(),
    );
    let key = DirectoryKey::generate(&rng).unwrap();
    let vouches = json!({"v": 0, "identities": [{"identity": first.id()}]}).to_string();
    let empty = json!({"v": 0, "identities": []}).to_string();
    let cases = [
        (
            "vouches",
            &first,
            "example.net",
            "vouches",
            true,
            "verified",
        ),
        (
            "does not vouch",
            &first,
            "example.net",
            "empty",
            true,
            "failed",
        ),
        ("no answer", &first, "example.net", "timeout", true, OLD),
        ("no check", &first, "example.net", "vouches", false, OLD),
        (
            "another domain",
            &first,
            "example.com",
            "vouches",
            true,
            OLD,
        ),
        ("another key", &other, "example.net", "empty", true, OLD),
    ];
    for (case, who, domain, answer, check, want) in cases {
        let mut context = vectors()["context"].clone();
        context["listings"] = json!({"now": claiming(&key, who, domain, 1)});
        context["owner_files"] =
            json!({"vouches": b64(vouches.as_bytes()), "empty": b64(empty.as_bytes())});
        let mut directories = directories(&context);
        directories[0].keys = vec![key.public_key()];
        let step = json!({"served": "now", "owner": answer});
        let (_dir, lookups) = lookups_over(context, directories, step);
        let store = &lookups.host().store;
        for (row, state) in [("old", OLD), ("later", "stale")] {
            store
                .transaction(|tx| {
                    let params = [row, &first.id(), state].map(|v| SqlValue::Text(v.into()));
                    tx.execute(
                        "INSERT INTO knocks (knock_id, directory, name, identity, door_id, \
                         listing, listing_sha256, owner_domain, owner_state, display_name, \
                         msg_id, ts, gives_up_at, created_at, status) VALUES (?1, \
                         'directory.example.org', 'planner', ?2, 'o', X'', 'h', 'example.net', \
                         ?3, 'n', 'm', 1, 2, 1, 'joined')",
                        &params,
                    )?;
                    tx.execute(
                        "INSERT INTO listed_peers VALUES (?1, ?2, 'directory.example.org', \
                         'planner', 'example.net', ?3, 'h', 1)",
                        &params,
                    )
                })
                .unwrap();
        }
        lookups.inspect(reference, Some(check), None).await.unwrap();
        for (table, id) in [("knocks", "knock_id"), ("listed_peers", "group_id")] {
            let sql = format!(
                "SELECT owner_state FROM {table} WHERE {id} IN ('old', 'later') ORDER BY {id} DESC"
            );
            let kept = store.transaction(|tx| tx.query(&sql, &[])).unwrap();
            let states = [want, "stale"].map(|s| vec![SqlValue::Text(s.into())]);
            assert_eq!(kept, states, "{case}: {table}");
        }
    }
}
