use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agentconnect_core::clock::FakeClock;
use agentconnect_core::encoding::b64;
use agentconnect_core::rng::Rng;
use zeroize::Zeroizing;

use super::*;
use crate::invites::InviteApiHost as _;
use crate::node::lock;
use crate::node::test_support::{node_over, open_at_keys};
use crate::platform::{KeyStore, ManualTimer, MemoryKeyStore, NativeTransport};
use crate::pyjson::Json;

type Timed = Node<NativeTransport, ManualTimer>;

/// A keystore that fails to change anything while it is `locked`, or can't
/// make it durable while `unwritten`, or keeps the secret and then says it
/// failed.
#[derive(Default)]
struct Failing {
    keys: MemoryKeyStore,
    locked: AtomicBool,
    unwritten: AtomicBool,
    kept_anyway: AtomicBool,
}

fn locked() -> KeyStoreError {
    KeyStoreError::Backend("locked".into())
}

impl KeyStore for Failing {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        self.keys.get(name)
    }
    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        self.keys.put(name, secret)?;
        if self.kept_anyway.load(Ordering::SeqCst) {
            return Err(locked());
        }
        Ok(())
    }
    fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool, KeyStoreError> {
        self.keys.put_new(name, secret)
    }
    fn delete(&self, name: &str) -> Result<bool, KeyStoreError> {
        if self.locked.load(Ordering::SeqCst) {
            return Err(locked());
        }
        if self.unwritten.load(Ordering::SeqCst) {
            return Err(KeyStoreError::Unwritten);
        }
        self.keys.delete(name)
    }
}

struct World {
    dir: tempfile::TempDir,
    clock: Arc<FakeClock>,
    timer: Arc<ManualTimer>,
    keys: Arc<Failing>,
    node: Arc<Timed>,
    /// The invite accepted, and its link.
    invite: String,
    url: String,
}

/// Let the timer's task run until it waits.
async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

impl World {
    fn new() -> Self {
        let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
        let timer = Arc::new(ManualTimer::new(Arc::clone(&clock)));
        let keys = Arc::new(Failing::default());
        let (dir, node, _group) = node_over(
            Arc::clone(&clock),
            Arc::clone(&timer),
            Arc::clone(&keys) as Arc<dyn KeyStore>,
            Arc::new(NativeTransport::new().unwrap()),
        );
        let rng = Rng::for_test("unstarted");
        let invite = b64(&rng.array::<16>().unwrap());
        let url = format!(
            "https://relay.example.org/i/{invite}#{}",
            b64(&rng.array::<32>().unwrap())
        );
        Self {
            dir,
            clock,
            timer,
            keys,
            node: Arc::new(node),
            invite,
            url,
        }
    }

    fn accept(&self) -> Result<(), GroupError> {
        self.node.invites_host().start_join(
            &self.invite,
            &self.url,
            &Json::Object(Vec::new()),
            "Bob",
        )
    }

    /// Cut the node off after the secret is kept and before the join is added.
    fn crash_between(&self) {
        *lock(&self.node.invites.hooks.between) = Some(Box::new(|| panic!("cut off")));
        assert!(catch_unwind(AssertUnwindSafe(|| self.accept())).is_err());
    }

    fn kept(&self) -> bool {
        self.keys
            .get(&format!("join/{}", self.invite))
            .unwrap()
            .is_some()
    }

    fn noted(&self) -> Vec<String> {
        let ids = self.node.tx(|tx| erase::noted_in(tx, KEY)).unwrap();
        ids.into_iter().collect()
    }

    fn status(&self) -> Option<String> {
        let status = self.node.tx(|tx| invites::join_status(tx, &self.invite));
        status.unwrap().map(|(status, _)| status)
    }

    fn run(&self) -> tokio::task::JoinHandle<()> {
        let node = Arc::clone(&self.node);
        tokio::spawn(async move { node.erase_timer().await })
    }

    /// The node stopped, and another started over its data directory and
    /// keystore.
    fn restarted(mut self) -> Self {
        drop(Arc::into_inner(self.node).expect("nothing else holds the node"));
        let node = open_at_keys(
            self.dir.path(),
            Arc::clone(&self.clock),
            Arc::clone(&self.timer),
            Arc::clone(&self.keys) as Arc<dyn KeyStore>,
            Arc::new(NativeTransport::new().unwrap()),
            |_| {},
        );
        self.node = Arc::new(node.unwrap());
        self
    }
}

/// A crash between keeping an accepted invite's secret and adding its join:
/// the next start deletes the secret. Regression: nothing ever did.
#[tokio::test]
async fn a_crash_before_the_join_leaves_no_secret_after_the_next_start() {
    let w = World::new();
    w.crash_between();
    let w = w.restarted();
    assert!(w.kept(), "the crash left it");
    assert_eq!(w.status(), None);
    let _timer = w.run();
    settle().await;
    assert!(!w.kept());
    assert_eq!(w.noted(), Vec::<String>::new());
    assert_eq!(w.timer.waiting(), 0, "nothing left to try");
}

/// The same with a keystore that fails at first: tried again after a pause.
#[tokio::test]
async fn a_keystore_that_fails_at_first_is_tried_again() {
    is_tried_again(|keys| &keys.locked).await;
}

/// The same with one that can't yet say that the secret is gone for good.
#[tokio::test]
async fn a_deletion_that_isnt_durable_is_tried_again() {
    is_tried_again(|keys| &keys.unwritten).await;
}

async fn is_tried_again(fails: fn(&Failing) -> &AtomicBool) {
    let w = World::new();
    w.crash_between();
    let w = w.restarted();
    fails(&w.keys).store(true, Ordering::SeqCst);
    let _timer = w.run();
    settle().await;
    assert!(w.kept());
    assert_eq!(w.noted(), [w.invite.as_str()]);
    fails(&w.keys).store(false, Ordering::SeqCst);
    settle().await;
    assert!(w.kept(), "not before the pause is over");
    w.timer.advance(Duration::from_secs(2));
    settle().await;
    assert!(!w.kept());
    assert_eq!(w.noted(), Vec::<String>::new());
}

/// A join that was added keeps its secret, over a restart too, and has no
/// note.
#[tokio::test]
async fn a_join_that_was_added_keeps_its_secret() {
    let w = World::new();
    w.accept().unwrap();
    assert_eq!(w.noted(), Vec::<String>::new());
    let w = w.restarted();
    let _timer = w.run();
    settle().await;
    assert!(w.kept());
    assert_eq!(w.status().as_deref(), Some("pending"));
}

/// An invite accepted again while its join is pending, and a crash in
/// between: the first join still needs the secret.
#[tokio::test]
async fn a_crash_while_accepting_again_leaves_the_pending_join_its_secret() {
    let w = World::new();
    w.accept().unwrap();
    w.crash_between();
    let w = w.restarted();
    assert_eq!(w.noted(), [w.invite.as_str()]);
    let _timer = w.run();
    settle().await;
    assert!(w.kept());
    assert_eq!(w.status().as_deref(), Some("pending"));
    assert_eq!(w.noted(), Vec::<String>::new());
}

/// An accept that fails with no crash leaves no secret either, and needs no
/// restart: the store fails to add the join, or the keystore says it failed
/// and kept the secret.
#[tokio::test]
async fn an_accept_that_fails_leaves_no_secret() {
    let w = World::new();
    let _timer = w.run();
    settle().await;
    let on_joins = |sql: &str| {
        w.node.tx(|tx| tx.execute(sql, &[]).map(drop)).unwrap();
    };
    on_joins(
        "CREATE TRIGGER full BEFORE INSERT ON joins \
         BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END",
    );
    w.accept().unwrap_err();
    assert!(w.kept());
    settle().await;
    assert!(!w.kept(), "the store failed");
    on_joins("DROP TRIGGER full");

    w.keys.kept_anyway.store(true, Ordering::SeqCst);
    w.accept().unwrap_err();
    assert!(w.kept());
    settle().await;
    assert!(!w.kept(), "the keystore failed");
    assert_eq!(w.noted(), Vec::<String>::new());
}

/// No secret is kept without a note: if the store can't take it, the accept
/// fails first.
#[tokio::test]
async fn without_a_note_no_secret_is_kept() {
    let w = World::new();
    w.node
        .tx(|tx| {
            tx.execute(
                "CREATE TRIGGER full BEFORE INSERT ON kv \
                 BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END",
                &[],
            )
            .map(drop)
        })
        .unwrap();
    w.accept().unwrap_err();
    assert!(!w.kept());
}
