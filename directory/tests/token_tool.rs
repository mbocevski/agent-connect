//! The operator's token tool, as the program it is, with a directory that
//! pins its key: what it signs is what the directory takes. Its key is made
//! by the program in each test and thrown away with it.

#![cfg(unix)]

mod common;

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agentconnect_core::clock::FakeClock;
use agentconnect_core::encoding::{b64, b64_decode_array};
use agentconnect_core::listing::{
    DirectoryKey, ListingToken, SignedListing, TokenGrant, TokenRevocation, Withdrawal,
};
use agentconnect_directory::verify::{CoreVerifier, OwnerVerdict, Rejection, TokenKey, Verifier};
use axum::http::StatusCode;
use common::{Agent, Built, HOST, Harness, RELAY, identity, rng};
use serde_json::json;

const TOOL: &str = env!("CARGO_BIN_EXE_agentconnect-directory-token");

struct Desk {
    dir: tempfile::TempDir,
    directory: Harness,
}

impl Desk {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        let made = Command::new(TOOL)
            .args(["key", "create"])
            .arg(&key)
            .output();
        let public = String::from_utf8(made.unwrap().stdout).unwrap();
        let public = public.trim().to_owned();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let directory =
            Harness::pinned(HOST, RELAY, std::slice::from_ref(&public), Some(now), |d| d);
        let desk = Self { dir, directory };
        desk.ok(
            &[
                "record",
                "create",
                "--record",
                "record",
                "--directory",
                HOST,
                "--public-key",
                &public,
            ],
            "",
        );
        desk
    }

    /// Runs the program in this desk's directory.
    fn run(&self, args: &[&str], typed: &str) -> Output {
        let mut child = Command::new(TOOL)
            .args(args)
            .current_dir(self.dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It may have refused, and gone, before it read this.
        let _ = child.stdin.take().unwrap().write_all(typed.as_bytes());
        child.wait_with_output().unwrap()
    }

    #[track_caller]
    fn ok(&self, args: &[&str], typed: &str) -> String {
        let done = self.run(args, typed);
        let told = String::from_utf8(done.stderr).unwrap();
        assert!(done.status.success(), "{args:?}: {told}");
        String::from_utf8(done.stdout).unwrap()
    }

    #[track_caller]
    fn refused(&self, args: &[&str], typed: &str) -> String {
        let done = self.run(args, typed);
        assert_eq!(done.status.code(), Some(1), "{args:?}");
        assert!(done.stdout.is_empty());
        String::from_utf8(done.stderr).unwrap()
    }

    /// The files that weren't there before `run`.
    fn new_files(&self, run: impl FnOnce()) -> Vec<PathBuf> {
        let all = || {
            let entries = fs::read_dir(self.dir.path()).unwrap();
            entries.map(|e| e.unwrap().path()).collect::<Vec<_>>()
        };
        let before = all();
        run();
        let mut new = all();
        new.retain(|p| !before.contains(p));
        new.sort();
        new
    }

    /// A token for `name`, and the revocations that came with it.
    #[track_caller]
    fn issue(&self, name: &str, to: &Agent, typed: &str) -> (ListingToken, Vec<Vec<u8>>) {
        let to = to.id();
        let args = [
            "issue",
            "--key",
            "key",
            "--record",
            "record",
            "--name",
            name,
            "--identity",
            &to,
        ];
        let files = self.new_files(|| {
            self.ok(&args, typed);
        });
        let (token, revocations) = files.split_last().unwrap();
        let read = |p: &PathBuf| fs::read(p).unwrap();
        (
            ListingToken::from_json(&read(token)).unwrap(),
            revocations.iter().map(read).collect(),
        )
    }

    #[track_caller]
    fn revoke(&self, more: &[&str]) -> Vec<Vec<u8>> {
        let mut args = vec!["revoke", "--key", "key", "--reason", "reported as spam"];
        args.extend(more);
        let files = self.new_files(|| {
            self.ok(&args, "yes\n");
        });
        files.iter().map(|p| fs::read(p).unwrap()).collect()
    }

    fn listing(&self, name: &str, of: &Agent, token: &ListingToken, seq: u64) -> Built {
        let mut spec = self.directory.spec(name, of);
        (spec.token, spec.seq) = (Some(token.clone()), seq);
        self.directory.build(&spec)
    }

    async fn publish(
        &self,
        name: &str,
        of: &Agent,
        token: &ListingToken,
        seq: u64,
    ) -> (StatusCode, String) {
        let built = self.listing(name, of, token, seq);
        let said = self.directory.post("/v0/listings", built.bytes).await;
        let code = said.code().as_str().unwrap_or_default().to_owned();
        (said.status, code)
    }

    async fn send(&self, revocation: &[u8]) {
        let said = self
            .directory
            .post("/v0/revocations", revocation.to_vec())
            .await;
        assert_eq!(
            (said.status, &said.json()["changed"]),
            (StatusCode::OK, &json!(true))
        );
    }

    async fn page(&self, name: &str) -> StatusCode {
        self.directory.get(&format!("/a/{name}.json")).await.status
    }
}

const CREATED: (StatusCode, String) = (StatusCode::CREATED, String::new());

#[tokio::test]
async fn a_listing_is_published_with_its_token_and_gone_with_the_revocation() {
    let desk = Desk::new();
    let ann = identity();
    let (token, none) = desk.issue("bot", &ann, "yes\n");
    assert!(none.is_empty());
    assert_eq!(desk.publish("bot", &ann, &token, 1).await, CREATED);
    let revocations = desk.revoke(&["--record", "record", "--name", "bot"]);
    assert_eq!(revocations.len(), 1);
    assert_eq!(desk.page("bot").await, StatusCode::OK, "until it is sent");
    desk.send(&revocations[0]).await;
    assert_eq!(desk.page("bot").await, StatusCode::GONE);
}

/// The new listing first, then the revocation: the name is never empty.
#[tokio::test]
async fn a_name_goes_to_another_identity() {
    let desk = Desk::new();
    let (ann, bob) = (identity(), identity());
    let (old, _) = desk.issue("bot", &ann, "yes\n");
    assert_eq!(desk.publish("bot", &ann, &old, 1).await, CREATED);
    let (new, revocations) = desk.issue("bot", &bob, "bot\n");
    assert_eq!(revocations.len(), 1);
    let (status, _) = desk.publish("bot", &bob, &new, 1).await;
    assert!(status.is_success(), "{status}");
    desk.send(&revocations[0]).await;
    assert_eq!(desk.page("bot").await, StatusCode::OK, "bob's stays");
    let (status, code) = desk.publish("bot", &ann, &old, 2).await;
    assert_eq!(
        (status, &code[..]),
        (StatusCode::FORBIDDEN, "token_revoked")
    );
    let ann = ann.id();
    let args = [
        "issue",
        "--key",
        "key",
        "--record",
        "record",
        "--name",
        "bot",
        "--identity",
        &ann,
    ];
    let said = desk.refused(&args, "bot\n");
    assert!(said.contains("was replaced"), "{said}");
}

/// What one revocation does: it takes the listing down, and the directory
/// refuses the older tokens of the name anyway. A renewal that was issued
/// later and never used still publishes the name again, so a name is only
/// gone with all its tokens.
#[tokio::test]
async fn one_revocation_leaves_a_renewal_that_wasnt_used_yet() {
    for by_name in [false, true] {
        let desk = Desk::new();
        let ann = identity();
        let mut tokens = Vec::new();
        for _ in 0..3 {
            tokens.push(desk.issue("bot", &ann, "yes\n").0);
        }
        let [older, used, renewal] = &tokens[..] else {
            panic!("{tokens:?}");
        };
        assert_eq!(desk.publish("bot", &ann, used, 1).await, CREATED);
        let id = b64(&used.token_id);
        let revocations = if by_name {
            desk.revoke(&["--record", "record", "--name", "bot"])
        } else {
            desk.revoke(&["--token-id", &id])
        };
        assert_eq!(revocations.len(), if by_name { 3 } else { 1 });
        for r in &revocations {
            desk.send(r).await;
        }
        assert_eq!(desk.page("bot").await, StatusCode::GONE);
        let refused = |code: &str| (StatusCode::FORBIDDEN, code.to_owned());
        let (status, _) = desk.publish("bot", &ann, older, 5).await;
        assert!(status.is_client_error(), "{status}");
        assert_eq!(
            desk.publish("bot", &ann, used, 5).await,
            refused("token_revoked")
        );
        let last = desk.publish("bot", &ann, renewal, 5).await;
        if by_name {
            assert_eq!(last, refused("token_revoked"));
        } else {
            assert_eq!(last, CREATED);
        }
    }
}

/// Tokens from before the record: their listings, as the directory serves
/// them, are taken into it, if this operator signed them.
#[tokio::test]
async fn listings_are_taken_into_a_record_made_later() {
    let desk = Desk::new();
    let (ann, bob) = (identity(), identity());
    let (token, _) = desk.issue("bot", &ann, "yes\n");
    assert_eq!(desk.publish("bot", &ann, &token, 1).await, CREATED);
    let served = desk.directory.get("/a/bot.json").await.body;
    fs::write(desk.dir.path().join("bot.json"), served).unwrap();
    let public = desk.ok(&["key", "show", "key"], "");
    let args = [
        "record",
        "create",
        "--record",
        "later",
        "--directory",
        HOST,
        "--public-key",
        public.trim(),
    ];
    desk.ok(&args, "");
    // Another operator's listing, in the same call: nothing is taken.
    let stranger = desk.directory.build(&desk.directory.spec("theirs", &bob));
    fs::write(desk.dir.path().join("theirs.json"), stranger.bytes).unwrap();
    let said = desk.refused(
        &[
            "record",
            "import",
            "--record",
            "later",
            "bot.json",
            "theirs.json",
        ],
        "",
    );
    assert!(
        said.contains("theirs.json: its token is signed with a key that isn't in the record"),
        "{said}"
    );
    let import = ["record", "import", "--record", "later", "bot.json"];
    assert_eq!(desk.ok(&import, ""), "1 recorded, 0 known already\n");
    assert_eq!(desk.ok(&import, ""), "0 recorded, 1 known already\n");
    // The record knows now whose name it is.
    let bob = bob.id();
    let args = [
        "issue",
        "--key",
        "key",
        "--record",
        "later",
        "--name",
        "bot",
        "--identity",
        &bob,
    ];
    let said = desk.refused(&args, "yes\n");
    assert!(said.contains(&ann.id()), "{said}");
    assert!(!said.contains("doesn't say whose this name is"), "{said}");
}

/// A leaked key, as the guide has it: while the directory lists it, its holder
/// takes down what a new key signed and takes names over. Once it doesn't, they
/// do neither.
#[tokio::test]
async fn a_leaked_key_does_nothing_once_the_directory_drops_it() {
    let desk = Desk::new();
    let (ann, thief) = (identity(), identity());
    let old = desk.ok(&["key", "show", "key"], "").trim().to_owned();
    let new = desk.ok(&["key", "create", "new"], "").trim().to_owned();
    // The thief's own record, with the leaked key.
    let args = [
        "record",
        "create",
        "--record",
        "stolen",
        "--directory",
        HOST,
        "--public-key",
        &old,
    ];
    desk.ok(&args, "");
    desk.ok(
        &[
            "record",
            "add-key",
            "--record",
            "record",
            "--public-key",
            &new,
        ],
        "",
    );
    let issue = |key: &str, record: &str, to: &Agent| {
        let to = to.id();
        let args = [
            "issue",
            "--key",
            key,
            "--record",
            record,
            "--name",
            "bot",
            "--identity",
            &to,
        ];
        let files = desk.new_files(|| {
            desk.ok(&args, "yes\n");
        });
        ListingToken::from_json(&fs::read(&files[0]).unwrap()).unwrap()
    };
    let revoke = |token: &ListingToken| {
        let id = b64(&token.token_id);
        desk.revoke(&["--token-id", &id]).remove(0)
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for dropped in [false, true] {
        let keys = if dropped {
            vec![new.clone()]
        } else {
            vec![old.clone(), new.clone()]
        };
        let directory = Harness::pinned(HOST, RELAY, &keys, Some(now + 300), |d| d);
        let publish = async |of: &Agent, token: &ListingToken| {
            let mut spec = directory.spec("bot", of);
            spec.token = Some(token.clone());
            let built = directory.build(&spec);
            directory.post("/v0/listings", built.bytes).await.status
        };
        let token = issue("new", "record", &ann);
        // Their second is newer than anything issued in the same second.
        issue("key", "stolen", &thief);
        let theirs = issue("key", "stolen", &thief);
        assert_eq!(publish(&ann, &token).await, StatusCode::CREATED);
        let revoked = directory.post("/v0/revocations", revoke(&token)).await;
        let there = directory.get("/a/bot.json").await.status;
        let taken = publish(&thief, &theirs).await;
        if dropped {
            assert_eq!(revoked.status, StatusCode::FORBIDDEN);
            assert_eq!(there, StatusCode::OK);
            assert_eq!(taken, StatusCode::FORBIDDEN);
        } else {
            assert_eq!(revoked.status, StatusCode::OK);
            assert_eq!(there, StatusCode::GONE);
            assert!(taken.is_success(), "{taken}");
        }
    }
}

/// The keys of a directory that is restarted with others: what it stored stays.
struct Keys(RwLock<CoreVerifier>);

impl Keys {
    fn of(keys: &[String]) -> Self {
        Self(RwLock::new(CoreVerifier::new(HOST, keys).unwrap()))
    }
    fn now(&self) -> CoreVerifier {
        self.0.read().unwrap().clone()
    }
}

impl Verifier for Keys {
    fn listing(&self, bytes: &[u8]) -> Result<SignedListing, Rejection> {
        self.now().listing(bytes)
    }
    fn check_publish(&self, l: &SignedListing, now: u64) -> Result<(), Rejection> {
        self.now().check_publish(l, now)
    }
    fn check_token(&self, l: &SignedListing, now: u64) -> Result<(), Rejection> {
        self.now().check_token(l, now)
    }
    fn withdrawal(&self, bytes: &[u8], now: u64) -> Result<Withdrawal, Rejection> {
        self.now().withdrawal(bytes, now)
    }
    fn applies(&self, w: &Withdrawal, l: &SignedListing) -> bool {
        self.now().applies(w, l)
    }
    fn revocation(&self, bytes: &[u8]) -> Result<TokenRevocation, Rejection> {
        self.now().revocation(bytes)
    }
    fn owner_verdict(&self, file: &[u8], identity: &str, name: &str) -> OwnerVerdict {
        self.now().owner_verdict(file, identity, name)
    }
    fn token_keys(&self) -> Vec<TokenKey> {
        self.now().token_keys()
    }
}

/// What the thief of a key does with a copy of its file: a token with the
/// date they like.
fn forged(desk: &Desk, to: &Agent, issued_at: u64) -> ListingToken {
    let text = fs::read_to_string(desk.dir.path().join("key")).unwrap();
    let secret = b64_decode_array::<32>(text.lines().last().unwrap(), "key").unwrap();
    let grant = TokenGrant {
        directory: HOST.into(),
        name: "bot".into(),
        identity: to.id(),
        owner_domain: None,
        issued_at,
        expires_at: issued_at + 24 * 3600,
    };
    DirectoryKey::from_secret_bytes(&secret)
        .issue_token(&rng(), &grant)
        .unwrap()
}

fn seconds() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap().as_secs()
}

/// A leaked key, as the guide has it, at one directory that keeps what it
/// stored: the thief takes a name over with a token dated as far ahead as the
/// directory lets them, the operator removes that listing with the record, or
/// only drops the key, and the owner gets the name back after five minutes.
#[tokio::test]
async fn the_owner_gets_a_name_back_from_a_thief_of_the_key() {
    for removed in [true, false] {
        let desk = Desk::new();
        let (ann, thief) = (identity(), identity());
        desk.issue("bot", &ann, "yes\n");
        let old = desk.ok(&["key", "show", "key"], "").trim().to_owned();
        // The program has the machine's clock, so the directory's starts that
        // much behind: by the time the owner's token is made, five minutes
        // have passed there, or one if the record knows the thief's date.
        let (behind, wait) = if removed { (250, 60) } else { (301, 300) };
        let start = seconds() - behind;
        let clock = Arc::new(FakeClock::default());
        clock.set(UNIX_EPOCH + Duration::from_secs(start));
        let keys = Arc::new(Keys::of(&[old]));
        let directory = Harness::verified_by(HOST, RELAY, keys.clone(), clock, |d| d);
        let publish = async |of: &Agent, token: &ListingToken, seq: u64| {
            let mut spec = directory.spec("bot", of);
            (spec.token, spec.seq) = (Some(token.clone()), seq);
            let bytes = directory.build(&spec).bytes;
            let said = directory.post("/v0/listings", bytes.clone()).await;
            (said.status, bytes)
        };
        // Ann's first listing is from before, by the directory's clock.
        let first = forged(&desk, &ann, start);
        assert_eq!(publish(&ann, &first, 1).await.0, StatusCode::CREATED);
        let theirs = forged(&desk, &thief, start + 300);
        let (taken, listing) = publish(&thief, &theirs, 1).await;
        assert!(taken.is_success(), "{taken}");
        if removed {
            fs::write(desk.dir.path().join("bot.json"), listing).unwrap();
            let args = ["revoke", "--key", "key", "--reason", "stolen"];
            let more = ["--record", "record", "--listing", "bot.json"];
            let done = desk.run(&[&args[..], &more].concat(), "yes\n");
            let told = String::from_utf8(done.stderr).unwrap();
            assert!(done.status.success(), "{told}");
            for part in [
                "The record has this name for another identity, and that stays so",
                &ann.id(),
                "The record doesn't know this token",
                "your key has leaked",
            ] {
                assert!(told.contains(part), "{part}: {told}");
            }
        }
        let new = desk.ok(&["key", "create", "new"], "").trim().to_owned();
        *keys.0.write().unwrap() = Keys::of(std::slice::from_ref(&new)).now();
        assert_eq!(
            directory.get("/a/bot.json").await.status,
            StatusCode::GONE,
            "with the key"
        );
        let args = ["record", "add-key", "--record", "record"];
        desk.ok(&[&args[..], &["--public-key", &new]].concat(), "");
        let issue = |to: &Agent, typed: &str| {
            let args = ["issue", "--key", "new", "--record", "record"];
            let to = to.id();
            let more = ["--name", "bot", "--identity", &to];
            let args = [&args[..], &more].concat();
            let files = desk.new_files(|| {
                let done = desk.run(&args, typed);
                assert_eq!(done.status.success(), typed == "yes\n");
            });
            files
                .last()
                .map(|f| ListingToken::from_json(&fs::read(f).unwrap()).unwrap())
        };
        // The thief gets none without the name being typed.
        assert!(issue(&thief, "no\n").is_none());
        directory.advance(wait);
        let token = issue(&ann, "yes\n").unwrap();
        assert!(token.grant.issued_at > theirs.grant.issued_at);
        let (status, _) = publish(&ann, &token, 2).await;
        assert!(status.is_success(), "{status}");
        assert_eq!(
            directory.get("/a/bot.json").await.status,
            StatusCode::OK,
            "the owner's"
        );
        assert_eq!(publish(&thief, &theirs, 2).await.0, StatusCode::FORBIDDEN);
    }
}

/// A listing that is to be removed can carry any date: one that no directory
/// takes doesn't keep the name from its owner.
#[test]
fn a_date_that_no_directory_takes_doesnt_block_the_name() {
    let desk = Desk::new();
    let (ann, thief) = (identity(), identity());
    desk.issue("bot", &ann, "yes\n");
    let theirs = forged(&desk, &thief, seconds() + 10 * 24 * 3600);
    let built = desk.listing("bot", &thief, &theirs, 1);
    fs::write(desk.dir.path().join("bot.json"), &built.bytes).unwrap();
    desk.revoke(&["--record", "record", "--listing", "bot.json"]);
    let (token, revocations) = desk.issue("bot", &ann, "yes\n");
    assert!(token.grant.issued_at < theirs.grant.issued_at);
    assert!(revocations.is_empty());
}

/// Taking a listing into the record can give its name to another identity:
/// only if the operator says so, and it is all or nothing.
#[test]
fn importing_gives_a_name_away_only_if_the_operator_types_it() {
    let desk = Desk::new();
    let (ann, bob) = (identity(), identity());
    desk.issue("bot", &ann, "yes\n");
    let file = |name: &str, of: &Agent, ahead: u64| {
        let token = forged(&desk, of, seconds() + ahead);
        let built = desk.listing("bot", of, &token, 1);
        fs::write(desk.dir.path().join(name), &built.bytes).unwrap();
    };
    file("ann.json", &ann, 50);
    file("bob.json", &bob, 100);
    let import = [
        "record", "import", "--record", "record", "ann.json", "bob.json",
    ];
    let before = fs::read_to_string(desk.dir.path().join("record")).unwrap();
    for typed in ["", "yes\n"] {
        let said = desk.refused(&import, typed);
        assert!(said.contains(&ann.id()), "{said}");
        assert!(said.contains("your key has leaked"), "{said}");
        assert!(said.contains("nothing was recorded"), "{said}");
    }
    let kept = fs::read_to_string(desk.dir.path().join("record")).unwrap();
    assert_eq!(kept, before);
    assert_eq!(desk.ok(&import, "bot\n"), "2 recorded, 0 known already\n");
    assert_eq!(desk.ok(&import, ""), "0 recorded, 2 known already\n");
    // The one with the newer token has it now.
    desk.issue("bot", &bob, "yes\n");
    // In a record that has nothing about the name, two in one call ask too.
    let public = desk.ok(&["key", "show", "key"], "");
    let args = ["record", "create", "--record", "later", "--directory", HOST];
    desk.ok(&[&args[..], &["--public-key", public.trim()]].concat(), "");
    let import = [
        "record", "import", "--record", "later", "bob.json", "ann.json",
    ];
    let said = desk.refused(&import, "yes\n");
    assert!(said.contains(&bob.id()), "{said}");
    // A listing that was removed gives nobody the name, until it is imported.
    let args = ["--record", "later", "--listing", "bob.json"];
    desk.revoke(&args);
    let kept = || fs::read_to_string(desk.dir.path().join("later")).unwrap();
    assert!(kept().contains(r#""source":"removed""#));
    assert_eq!(desk.ok(&import, "bot\n"), "2 recorded, 0 known already\n");
}

/// A listing whose token the record doesn't have, and one that carries text
/// meant for the operator's terminal.
#[tokio::test]
async fn a_downloaded_listing_names_the_token_to_revoke() {
    let desk = Desk::new();
    let ann = identity();
    let (token, _) = desk.issue("bot", &ann, "yes\n");
    let built = desk.listing("bot", &ann, &token, 1);
    let said = desk
        .directory
        .post("/v0/listings", built.bytes.clone())
        .await;
    assert_eq!(said.status, StatusCode::CREATED);
    fs::write(desk.dir.path().join("bot.json"), &built.bytes).unwrap();
    let esc = '\u{1b}';
    let steer = String::from_utf8(built.bytes)
        .unwrap()
        .replace("\"bot\"", &format!("\"{esc}[2Jbot\""));
    fs::write(desk.dir.path().join("steer.json"), steer).unwrap();
    let revoke = [
        "revoke",
        "--key",
        "key",
        "--reason",
        "x",
        "--listing",
        "steer.json",
    ];
    let said = desk.refused(&revoke, "yes\n");
    assert!(said.contains("steer.json isn't a listing"), "{said}");
    assert!(!said.contains(esc), "{said:?}");
    // Another operator's key takes nobody's token back by a listing.
    desk.ok(&["key", "create", "other"], "");
    let revoke = [
        "revoke",
        "--key",
        "other",
        "--reason",
        "x",
        "--listing",
        "bot.json",
    ];
    let said = desk.refused(&revoke, "yes\n");
    assert!(said.contains("nothing was signed"), "{said}");
    let revocations = desk.revoke(&["--listing", "bot.json"]);
    desk.send(&revocations[0]).await;
    assert_eq!(desk.page("bot").await, StatusCode::GONE);
}

/// With the record too: it takes the listing's token in as revoked, and says
/// that the name has others.
#[test]
fn a_listing_is_revoked_into_a_record_that_doesnt_have_it() {
    let desk = Desk::new();
    let ann = identity();
    let (token, _) = desk.issue("bot", &ann, "yes\n");
    let built = desk.listing("bot", &ann, &token, 1);
    fs::write(desk.dir.path().join("bot.json"), built.bytes).unwrap();
    let public = desk.ok(&["key", "show", "key"], "");
    let make = |record: &str, key: &str| {
        let args = [
            "record",
            "create",
            "--record",
            record,
            "--directory",
            HOST,
            "--public-key",
            key,
        ];
        desk.ok(&args, "");
    };
    let args = |record| {
        let args = [
            "revoke", "--key", "key", "--reason", "x", "--record", record,
        ];
        [&args[..], &["--listing", "bot.json"]].concat()
    };
    make("later", public.trim());
    let identity = ann.id();
    let issue = [
        "issue",
        "--key",
        "key",
        "--record",
        "later",
        "--name",
        "bot",
        "--identity",
        &identity,
    ];
    desk.ok(&issue, "yes\n");
    let done = desk.run(&args("later"), "yes\n");
    let told = String::from_utf8(done.stderr).unwrap();
    assert!(done.status.success(), "{told}");
    assert!(
        told.contains("The record has other valid tokens of this name (1)"),
        "{told}"
    );
    let kept = fs::read_to_string(desk.dir.path().join("later")).unwrap();
    let id = b64(&token.token_id);
    assert_eq!(
        kept.matches(&id).count(),
        2,
        "taken in, and revoked: {kept}"
    );
    // Another operator's record doesn't know the key: nothing is signed.
    let other = desk.ok(&["key", "create", "other"], "");
    make("others", other.trim());
    let said = desk.refused(&args("others"), "yes\n");
    assert!(said.contains("nothing was signed"), "{said}");
}

#[test]
fn a_key_file_that_isnt_safe_is_refused() {
    let desk = Desk::new();
    let key = desk.dir.path().join("key");
    let show = ["key", "show", "key"];
    let public = desk.ok(&show, "");
    let secret = fs::read_to_string(&key).unwrap();
    let secret = secret.lines().last().unwrap();
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    for mode in [0o640, 0o604, 0o620, 0o602] {
        fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
        let said = desk.refused(&show, "");
        assert!(said.contains("chmod 600"), "{said}");
        assert!(!said.contains(secret));
    }
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&key, desk.dir.path().join("link")).unwrap();
    assert!(
        desk.refused(&["key", "show", "link"], "")
            .contains("is a link")
    );
    assert!(
        desk.refused(&["key", "create", "key"], "")
            .contains("already")
    );
    assert_eq!(desk.ok(&show, ""), public);
    assert!(!public.contains(secret));
    // A key that isn't the directory's.
    desk.ok(&["key", "create", "other"], "");
    let ann = identity().id();
    let args = [
        "issue",
        "--key",
        "other",
        "--record",
        "record",
        "--name",
        "bot",
        "--identity",
        &ann,
    ];
    let said = desk.refused(&args, "yes\n");
    assert!(said.contains("nothing was signed"), "{said}");
    // Neither an option nor the environment takes a key.
    let done = desk.run(&["issue", "--secret-key", secret], "");
    assert_eq!(done.status.code(), Some(2));
    let said = String::from_utf8(done.stderr).unwrap();
    assert!(
        said.starts_with("unknown option --secret-key\n\nusage:"),
        "{said}"
    );
    assert!(!said.contains(secret));
}
