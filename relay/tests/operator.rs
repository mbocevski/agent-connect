//! The operator's commands, each a process of its own beside a running
//! relay: blocks reach it and outlive it, nothing of them gets into its
//! output, and its listeners offer none of it.

mod common;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;

use common::{GUARD, HOST, auth_frame, fresh_id, mailbox_of, raw_connect, raw_recv, raw_send};
use common::{invite_body, signing_key};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_agentconnect-relay");

/// A relay process; stopped when the test ends, however it ends.
struct Relay {
    child: Child,
    lines: mpsc::Receiver<String>,
    log: String,
    addr: SocketAddr,
    metrics: SocketAddr,
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Relay {
    fn start(db: &Path) -> Self {
        let mut child = Command::new(BIN)
            .env("AC_RELAY_ADDR", "127.0.0.1:0")
            .env("AC_RELAY_METRICS_ADDR", "127.0.0.1:0")
            .env("AC_RELAY_HOST", HOST)
            .env("AC_RELAY_DB", db)
            .env("RUST_LOG", "trace")
            .env("NO_COLOR", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let unknown = SocketAddr::from(([0; 4], 0));
        let mut relay = Self {
            child,
            lines,
            log: String::new(),
            addr: unknown,
            metrics: unknown,
        };
        while relay.addr == unknown {
            let line = relay.lines.recv_timeout(GUARD).expect("no relay");
            let addr = || line.split("addr=").nth(1).unwrap().trim().parse().unwrap();
            if line.contains("metrics listening") {
                relay.metrics = addr();
            } else if line.contains("relay listening") {
                relay.addr = addr();
            }
            relay.log += &(line + "\n");
        }
        relay
    }

    /// Kill the relay: everything it has logged.
    fn end(mut self) -> String {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        while let Ok(line) = self.lines.recv_timeout(GUARD) {
            self.log += &(line + "\n");
        }
        std::mem::take(&mut self.log)
    }

    /// What mailbox `n` is told once it has shown its key, on a new
    /// connection: `ready`, or the code it is refused with.
    async fn told(&self, n: u8) -> (String, common::Ws) {
        let mut ws = raw_connect(self.addr).await;
        let challenge = raw_recv(&mut ws).await.unwrap();
        let nonce = challenge["nonce"].as_str().unwrap();
        raw_send(&mut ws, &auth_frame(&signing_key(n), nonce, HOST)).await;
        let told = raw_recv(&mut ws).await.unwrap();
        let of = |v: &Value| v.as_str().unwrap().to_owned();
        let said = if told["t"] == "error" {
            &told["code"]
        } else {
            &told["t"]
        };
        (of(said), ws)
    }

    /// Ask until mailbox `n` is told `want`: the relay looks once a second.
    async fn until_told(&self, n: u8, want: &str) {
        let asked = async {
            while self.told(n).await.0 != want {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(GUARD, asked).await.expect(want);
    }
}

/// An HTTP request on a connection of its own: the status and the body.
fn http(addr: SocketAddr, method: &str, path: &str) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(GUARD)).unwrap();
    write!(
        tcp,
        "{method} {path} HTTP/1.1\r\nhost: {HOST}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
    )
    .unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    (head[9..12].parse().unwrap(), body.to_owned())
}

/// Run a command: its exit code and what it wrote to stdout and stderr.
fn run(db: &Path, args: &[&str]) -> (i32, String, String) {
    run_with(db, args, &[])
}

fn run_with(db: &Path, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let child = Command::new(BIN)
        .args(args)
        .env("AC_RELAY_DB", db)
        .envs(env.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // One that took the arguments for none would serve forever: bounded.
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(child.wait_with_output()));
    let out = rx.recv_timeout(GUARD).expect("still running").unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (
        out.status.code().unwrap(),
        text(out.stdout),
        text(out.stderr),
    )
}

/// Run a command that has to work: its output.
fn done(db: &Path, args: &[&str]) -> String {
    let (code, out, err) = run(db, args);
    assert_eq!((code, err.as_str()), (0, ""), "{args:?}");
    out
}

/// A command beside a running relay takes effect there within seconds, also
/// on a connected client, and a restart changes nothing about it.
#[tokio::test]
async fn a_block_reaches_a_running_relay_and_outlives_it() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("relay.db");
    let relay = Relay::start(&db);
    let (told, mut connected) = relay.told(1).await;
    assert_eq!(told, "ready");
    let mailbox = mailbox_of(&signing_key(1));

    let said = done(&db, &["block", "mailbox", &mailbox, "--note", "floods"]);
    assert_eq!(said, format!("blocked mailbox {mailbox} for good\n"));
    // The end of its (empty) queue, then the end.
    assert_eq!(raw_recv(&mut connected).await.unwrap()["t"], "drained");
    assert!(raw_recv(&mut connected).await.is_none(), "closed");
    assert_eq!(relay.told(1).await.0, "rate_limited");
    assert_eq!(relay.told(2).await.0, "ready");

    // Killed, so that nothing is written at the end. From its first
    // connection on the next one knows the block.
    let log = relay.end();
    let relay = Relay::start(&db);
    assert_eq!(relay.told(1).await.0, "rate_limited");
    let listed = done(&db, &["blocks"]);
    assert_eq!(listed, format!("mailbox {mailbox} for good: floods\n"));

    let said = done(&db, &["unblock", "mailbox", &mailbox]);
    assert_eq!(said, format!("unblocked mailbox {mailbox}\n"));
    relay.until_told(1, "ready").await;
    assert_eq!(done(&db, &["blocks"]), "nothing is blocked\n");

    // What was blocked, and why, is in the commands' output alone.
    let log = log + &relay.end();
    assert!(log.contains("connected"), "{log}");
    assert!(!log.contains(&mailbox) && !log.contains("floods"), "{log}");
}

#[tokio::test]
async fn an_address_block_shows_in_numbers_only() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("relay.db");
    let relay = Relay::start(&db);
    let said = done(&db, &["block", "address", "127.0.0.1/24", "--for", "12h"]);
    assert_eq!(said, "blocked address 127.0.0.0/24 for 12 h\n");
    let refused = async {
        while http(relay.addr, "GET", "/healthz").0 != 429 {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(GUARD, refused).await.unwrap();
    // The operator's listener answers whoever reaches it.
    assert_eq!(http(relay.metrics, "GET", "/healthz").0, 200);
    let (_, metrics) = http(relay.metrics, "GET", "/metrics");
    let mine: Vec<&str> = metrics.lines().filter(|l| l.contains("block")).collect();
    assert!(
        mine.contains(&"agentconnect_relay_blocked_prefixes 1"),
        "{mine:?}"
    );
    assert!(
        mine.contains(&"agentconnect_relay_blocked_mailboxes 0"),
        "{mine:?}"
    );
    assert!(!metrics.contains("127.0.0"), "{metrics}");
    let log = relay.end();
    assert!(!log.contains("127.0.0.0") && !log.contains("/24"), "{log}");
}

/// Neither listener has a way to block, unblock or list.
#[tokio::test]
async fn the_listeners_offer_no_operator_command() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("relay.db");
    let relay = Relay::start(&db);
    for addr in [relay.addr, relay.metrics] {
        for path in ["/blocks", "/v0/blocks", "/block", "/v0/block", "/unblock"] {
            for method in ["GET", "POST", "PUT", "DELETE"] {
                assert_eq!(http(addr, method, path).0, 404, "{method} {path}");
            }
        }
    }
}

#[tokio::test]
async fn an_invite_and_a_door_are_closed_by_their_id() {
    use agentconnect_relay::Store as _;
    use agentconnect_relay::store::DoorRecord;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("relay.db");
    let h = common::Harness::with_store(
        agentconnect_relay::SqliteStore::open(db.to_str().unwrap())
            .await
            .unwrap(),
    )
    .await;
    let door = common::open_door(&h, 1).await;
    let invite = fresh_id();
    let key = signing_key(1);
    let body = invite_body(&mailbox_of(&key), &invite, h.now_secs() + 3600, 1).to_string();
    let request =
        common::signed_request(&key, "POST", "/v0/invites", body.as_bytes(), h.ts(), HOST);
    assert_eq!(common::call(&h, request).await.0.as_u16(), 201);

    let maker = mailbox_of(&key);
    let is_closed = |d: Option<DoorRecord>| d.unwrap().closed;
    assert!(!is_closed(h.store.get_door(&door).await.unwrap()));
    assert_eq!(
        done(&db, &["close-door", &door]),
        format!("closed door {door}, made by mailbox {maker}\n")
    );
    assert!(is_closed(h.store.get_door(&door).await.unwrap()));
    let said = done(&db, &["close-invite", &invite]);
    assert_eq!(
        said,
        format!("closed invite {invite}, made by mailbox {maker}\n")
    );
    assert!(h.store.get_invite(&invite).await.unwrap().unwrap().revoked);

    // An id the relay doesn't know is an error, as is one of the other kind.
    for (command, id) in [
        ("close-door", fresh_id()),
        ("close-door", invite),
        ("close-invite", door),
        ("close-invite", "x".into()),
    ] {
        let (code, out, err) = run(&db, &[command, &id]);
        assert_eq!((code, out.as_str()), (1, ""), "{command}");
        assert!(err.contains("the relay has no"), "{err}");
    }
}

#[test]
fn a_command_that_does_nothing_fails_and_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("none.db");
    let mailbox = mailbox_of(&signing_key(1));
    let (code, _, err) = run(&missing, &["block", "mailbox", &mailbox]);
    assert!(code == 1 && err.contains("no database"), "{err}");
    assert!(!missing.exists(), "not created by the command");

    let db = dir.path().join("relay.db");
    drop(Relay::start(&db));
    let proxy = [
        ("AC_RELAY_CLIENT_IP_HEADER", "x-forwarded-for"),
        ("AC_RELAY_TRUSTED_PROXIES", "10.1.2.0/24"),
    ];
    for (code, args, why) in [
        (1, &["unblock", "mailbox", &mailbox][..], "isn't blocked"),
        (1, &["block", "mailbox", "short"], "not a mailbox id"),
        (1, &["block", "address", "192.0.2.300"], "failed:"),
        (1, &["block", "address", "198.50.0.0/15"], "add --force"),
        (
            1,
            &["block", "address", "10.0.0.0/8", "--force"],
            "a trusted proxy",
        ),
        (1, &["block", "address", "10.1.2.3"], "a trusted proxy"),
        (2, &["block"], "usage:"),
        (2, &["blocks", "all"], "usage:"),
        (2, &["serve"], "usage:"),
    ] {
        let (got, out, err) = run_with(&db, args, &proxy);
        assert_eq!((got, out.as_str()), (code, ""), "{args:?}: {err}");
        assert!(err.contains(why), "{args:?}: {err}");
    }
    assert_eq!(done(&db, &["blocks"]), "nothing is blocked\n");
    let forced = done(&db, &["block", "address", "198.50.0.0/15", "--force"]);
    assert_eq!(forced, "blocked address 198.50.0.0/15 for good\n");
}

/// Without its blocks a relay would let in whom it is told to keep out, so it
/// doesn't start, and says why without naming anybody.
#[tokio::test]
async fn a_relay_that_cant_read_its_blocks_doesnt_start() {
    use sqlx::{ConnectOptions as _, Connection as _};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("relay.db");
    drop(Relay::start(&db));
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&db);
    let mut other = options.connect().await.unwrap();
    let sql = "INSERT INTO blocks VALUES ('address', 'nonsense', NULL, NULL, 0)";
    sqlx::raw_sql(sql).execute(&mut other).await.unwrap();
    other.close().await.unwrap();
    let env = [
        ("AC_RELAY_ADDR", "127.0.0.1:0"),
        ("AC_RELAY_HOST", HOST),
        ("AC_RELAY_METRICS_ADDR", "127.0.0.1:0"),
    ];
    let (code, out, err) = run_with(&db, &[], &env);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("a stored block can't be read"), "{err}");
    assert!(!err.contains("nonsense") && !out.contains("nonsense"));
}
