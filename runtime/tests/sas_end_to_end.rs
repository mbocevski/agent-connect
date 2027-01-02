//! SAS runs end to end (SPEC §11): two instances in one real MLS group,
//! each driving the ported run ([`agentconnect_runtime::sas::run`]) over
//! the real core, exchange the ceremony messages and compare codes.
//!
//! - Both derive the same code, and it is the one the core gives directly
//!   for the nonces they revealed (`Group::sas_code`).
//! - Each side's labels mirror the other's.
//! - A nonce that isn't the committed one, a commitment changed on the
//!   way, and a reveal from an instance the run didn't pair with give no
//!   code; a forked view never pairs, and its code would differ.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use agentconnect_core::clock::{Clock as _, FakeClock};
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::group::{Client, Event, Group};
use agentconnect_core::rng::Rng;
use agentconnect_core::sas::{self as core_sas, SasNonce};
use agentconnect_core::{Identity, Invite, InviteMeta, MemoryStore};
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, SqlValue, StorageError, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::sas::run::{self, Code, Error, Host, RunError, Runs};
use agentconnect_runtime::sas::{
    BUDGET, BUDGET_WINDOW_SECS, ENDED_KEEP_SECS, MAX_EPOCH, SAS_PAIR, SAS_REVEAL,
    SIBLING_WINDOW_SECS, label,
};
use agentconnect_runtime::store::outbox::{Reveal, Unsealed};
use agentconnect_runtime::store::{self, MemberRow, Store};
use agentconnect_runtime::tokens::{Human, HumanDigest};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

type C = Client<MemoryStore>;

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

fn client(label: &str, clock: &Arc<FakeClock>) -> C {
    let rng = Rng::for_test(&format!("sas-e2e/{label}"));
    let id = Identity::generate(&rng).unwrap();
    let inst = id.create_instance(&rng, clock.as_ref()).unwrap();
    Client::new(
        MemoryStore::new(),
        Rng::for_test(&format!("sas-e2e/{label}/client")),
        inst,
        clock.clone(),
    )
    .unwrap()
}

/// `joiner` joins `group` through an invite of `inviter`.
fn join(inviter: &C, group: &mut Group, joiner: &C) -> (Group, Vec<u8>) {
    let inv = Invite::create(
        inviter.rng(),
        inviter.clock(),
        "relay.example.org",
        Duration::from_secs(60),
    )
    .unwrap();
    let req = joiner.create_join_request(inv.secret(), "j").unwrap();
    let v = inviter
        .verify_join_request(&req, &inv, &req.mailbox_id)
        .unwrap();
    let out = group.add_member(inviter, &v, &inv, true).unwrap();
    group.confirm_pending_commit(inviter, &out.msg_id).unwrap();
    let meta = InviteMeta::expected(inv.secret().id(), "g", "p");
    let g = joiner
        .join_from_wrapped_welcome(inv.secret(), &meta, out.welcome.as_ref().unwrap())
        .unwrap();
    (g, out.commit)
}

fn hex16(id: u64) -> String {
    format!("{id:016x}")
}

/// A message one side queued: what the other side receives.
#[derive(Clone, Debug)]
struct Queued {
    inner: Map<String, Value>,
    meta: Value,
}

/// One instance: its client, its view of the group, its runs and what it
/// queued and told.
struct Side {
    client: C,
    group: Group,
    runs: Runs,
    queued: Vec<Queued>,
    told: Vec<(String, Value)>,
    ids: Rng,
    /// The next call of this core operation fails with this error, once.
    fail: Option<(&'static str, Error)>,
    /// What a received message's step failed with.
    errors: Vec<Error>,
    /// Another instance of this identity, listed with its members: a
    /// replica the group's view here doesn't hold.
    replica: Option<(String, String)>,
    /// The group's epoch as this side reads it, in place of the core's.
    epoch: Option<u64>,
}

impl Side {
    fn new(client: C, group: Group, name: &str) -> Self {
        Self {
            client,
            group,
            runs: Runs::new(),
            queued: Vec::new(),
            told: Vec::new(),
            ids: Rng::for_test(&format!("sas-e2e/{name}/ids")),
            fail: None,
            errors: Vec::new(),
            replica: None,
            epoch: None,
        }
    }

    fn identity(&self) -> String {
        self.client.instance().identity().to_owned()
    }

    fn instance(&self) -> String {
        hex16(self.client.instance().instance_id())
    }

    fn group_id(&self) -> String {
        b64(self.group.group_id())
    }
}

struct RealHost<'a> {
    tx: &'a mut dyn Tx,
    side: &'a mut Side,
    me: String,
    instance: String,
}

impl RealHost<'_> {
    /// The failure set for `op`, taken: it fails once.
    fn fault(&mut self, op: &str) -> Result<(), Error> {
        match self.side.fail.take() {
            Some((at, e)) if at == op => Err(e),
            other => {
                self.side.fail = other;
                Ok(())
            }
        }
    }

    fn ours(&self, group_id: &str) -> Result<(), Error> {
        if group_id == self.side.group_id() {
            Ok(())
        } else {
            Err(Error::Core("no such group".into()))
        }
    }
}

fn core(e: &agentconnect_core::Error) -> Error {
    Error::Core(e.to_string())
}

impl Host for RealHost<'_> {
    fn tx(&mut self) -> &mut dyn Tx {
        self.tx
    }

    fn now(&self) -> i64 {
        i64::try_from(self.side.client.clock().unix_millis() / 1000).unwrap()
    }

    fn running(&self) -> Duration {
        Duration::ZERO // the clock that is set decides here
    }

    fn me(&self) -> &str {
        &self.me
    }

    fn instance(&self) -> &str {
        &self.instance
    }

    fn random_id(&mut self) -> Result<String, Error> {
        Ok(b64(&self.side.ids.array::<16>().unwrap()))
    }

    fn group_status(&mut self, group_id: &str) -> Result<Option<String>, Error> {
        Ok((group_id == self.side.group_id()).then(|| "active".to_owned()))
    }

    fn members(&mut self, group_id: &str) -> Result<Vec<MemberRow>, Error> {
        self.ours(group_id)?;
        let mut by: Vec<MemberRow> = Vec::new();
        for m in self.side.group.members().map_err(|e| core(&e))? {
            let inst = json!({ "instance_id": hex16(m.instance_id) });
            match by.iter_mut().find(|r| r.identity == m.identity) {
                Some(row) => row.instances.push(inst),
                None => by.push(MemberRow {
                    identity: m.identity.clone(),
                    display_name: None,
                    role: "member".into(),
                    verified: false,
                    instances: vec![inst],
                    verified_epoch: None,
                }),
            }
        }
        if let Some((identity, instance)) = &self.side.replica
            && let Some(row) = by.iter_mut().find(|r| &r.identity == identity)
        {
            row.instances.push(json!({ "instance_id": instance }));
        }
        by.sort_by(|a, b| a.identity.cmp(&b.identity));
        Ok(by)
    }

    fn core_epoch(&mut self, group_id: &str) -> Result<u64, Error> {
        self.fault("core_epoch")?;
        Ok(if group_id == self.side.group_id() {
            self.side.epoch.unwrap_or_else(|| self.side.group.epoch())
        } else {
            0
        })
    }

    fn has_pending_commit(&mut self, group_id: &str) -> Result<bool, Error> {
        self.fault("has_pending_commit")?;
        self.ours(group_id)?;
        Ok(self.side.group.has_pending_commit())
    }

    fn has_pending_proposals(&mut self, group_id: &str) -> Result<bool, Error> {
        self.ours(group_id)?;
        Ok(self.side.group.has_pending_proposals())
    }

    fn sas_nonce(&mut self) -> Result<SasNonce, Error> {
        self.fault("sas_nonce")?;
        SasNonce::generate(self.side.client.rng()).map_err(|e| core(&e))
    }

    fn sas_commitment(
        &mut self,
        group_id: &str,
        peer: &str,
        nonce: &SasNonce,
    ) -> Result<[u8; 32], Error> {
        self.fault("sas_commitment")?;
        self.ours(group_id)?;
        Ok(self
            .side
            .group
            .sas_commitment(&self.side.client, peer, nonce))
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
        self.fault("sas_code")?;
        self.ours(group_id)?;
        let sas = self
            .side
            .group
            .sas_code(
                &self.side.client,
                epoch,
                nonce,
                peer,
                peer_instance,
                peer_nonce,
            )
            .map_err(|e| core(&e))?;
        Ok(Code {
            decimal: sas.decimal(),
            emoji_indices: sas.emoji_indices().to_vec(),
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
        self.fault("expected_commitment")?;
        let gid = b64_decode(group_id, "group").map_err(|e| core(&e))?;
        Ok(core_sas::commitment(
            &gid,
            epoch,
            sender,
            sender_instance,
            peer,
            nonce,
        ))
    }

    fn confirm_instance(
        &mut self,
        _group_id: &str,
        _identity: &str,
        _instance: &str,
        _epoch: u64,
        _name: Option<&str>,
    ) -> Result<bool, Error> {
        Ok(true)
    }

    fn enqueue(
        &mut self,
        _group_id: &str,
        kind: &str,
        body: Json,
        to: Vec<String>,
        _msg_id: String,
        meta: Json,
    ) -> Result<(), Error> {
        // The inner as the engine builds it (`Engine.inner`): the human's
        // origin, hop 0.
        let inner = json!({
            "v": 0,
            "sender": self.me,
            "instance_id": self.instance,
            "to": to,
            "hop": 0,
            "origin": "human",
            "kind": kind,
            "body": Value::from(&body),
        });
        self.side.queued.push(Queued {
            inner: inner.as_object().unwrap().clone(),
            meta: Value::from(&meta),
        });
        Ok(())
    }

    fn tell(&mut self, _group_id: &str, kind: &str, data: Json) {
        self.side.told.push((kind.to_owned(), Value::from(&data)));
    }

    fn wake(&mut self) {}

    /// What a side queued isn't sealed yet: [`deliver`] takes it as it is.
    fn withdraw(&mut self, run: &str) -> Result<Reveal, Error> {
        let queued = &mut self.side.queued;
        let mut reveal = Reveal::Absent;
        queued.retain(|q| {
            let kind = q.meta["kind"].as_str().unwrap();
            let goes = q.meta["run"] == run && [SAS_REVEAL, SAS_PAIR].contains(&kind);
            if goes && kind == SAS_REVEAL {
                reveal = Reveal::Withdrawn;
            }
            !goes
        });
        Ok(reveal)
    }

    fn drop_queued_sas(&mut self) -> Result<Vec<Unsealed>, Error> {
        Ok(Vec::new())
    }
}

/// Run `f` as `side`, in a transaction of `store`.
fn act<R>(
    store: &Store<SqlCipherStorage>,
    side: &mut Side,
    f: impl FnOnce(&mut RealHost<'_>) -> R,
) -> R {
    let (me, instance) = (side.identity(), side.instance());
    store
        .transaction(|tx| {
            let mut host = RealHost {
                tx,
                side,
                me,
                instance,
            };
            Ok(f(&mut host))
        })
        .unwrap()
}

/// What can go wrong on the way from one side to the other.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tamper {
    None,
    /// The reveal's nonce isn't the committed one.
    Nonce,
    /// The commitment is changed on the way.
    Commitment,
    /// The reveal comes from an instance the run didn't pair with.
    Instance,
}

/// Seal and send every message `from` queued (the relay accepts them in
/// order), and hand them to `to`, changed as `tamper` says; each side keeps to
/// its own store.
fn deliver(
    (store_from, store_to): (&Store<SqlCipherStorage>, &Store<SqlCipherStorage>),
    from: &mut Side,
    to: &mut Side,
    tamper: Tamper,
) -> usize {
    let queued = std::mem::take(&mut from.queued);
    let (sender, instance) = (from.identity(), from.instance());
    for q in &queued {
        // The runs are the side's own; they are taken out for the call.
        let mut runs = std::mem::take(&mut from.runs);
        act(store_from, from, |h| {
            run::on_sealed(h, &mut runs, Some(&q.meta)).unwrap();
            run::on_sent(h, &mut runs, &q.meta).unwrap();
        });
        from.runs = runs;
        let mut inner = q.inner.clone();
        let kind = inner["kind"].as_str().unwrap().to_owned();
        let body = inner.get_mut("body").unwrap().as_object_mut().unwrap();
        let mut from_instance = instance.clone();
        match (tamper, kind.as_str()) {
            (Tamper::Nonce, "control.sas_reveal") => {
                body.insert(
                    "nonce".into(),
                    json!(b64(&Rng::for_test("sas-e2e/other-nonce")
                        .array::<32>()
                        .unwrap())),
                );
            }
            (Tamper::Commitment, "control.sas_commit") => {
                let mut c = b64_decode(body["commitment"].as_str().unwrap(), "c").unwrap();
                c[0] ^= 1;
                body.insert("commitment".into(), json!(b64(&c)));
            }
            (Tamper::Instance, "control.sas_reveal") => {
                from_instance = hex16(from.client.instance().instance_id() ^ 1);
                inner.insert("instance_id".into(), json!(from_instance));
            }
            _ => {}
        }
        // A message carries the epoch it was sealed in: the sender's.
        let epoch = from.group.epoch();
        let mut runs = std::mem::take(&mut to.runs);
        act(store_to, to, |h| {
            let group_id = h.side.group_id();
            // A step that fails is kept for the test, as the node would
            // keep the message for another try.
            if let Err(e) = run::on_message(
                h,
                &mut runs,
                &group_id,
                &sender,
                &from_instance,
                epoch,
                &inner,
            ) {
                h.side.errors.push(e);
            }
        });
        to.runs = runs;
    }
    queued.len()
}

fn start(
    store: &Store<SqlCipherStorage>,
    human: &Human<'_>,
    side: &mut Side,
    peer: &str,
) -> String {
    let mut runs = std::mem::take(&mut side.runs);
    let view = act(store, side, |h| {
        let group_id = h.side.group_id();
        run::start(human, h, &mut runs, &group_id, peer, None, false).unwrap()
    });
    side.runs = runs;
    Value::from(&view)["run"].as_str().unwrap().to_owned()
}

fn view(
    store: &Store<SqlCipherStorage>,
    human: &Human<'_>,
    side: &mut Side,
    run_id: &str,
) -> Value {
    let runs = std::mem::take(&mut side.runs);
    let got = act(store, side, |h| {
        let group_id = h.side.group_id();
        run::view(human, h, &runs, &group_id, run_id).unwrap()
    });
    side.runs = runs;
    Value::from(&got)
}

/// The nonce `side` revealed, from its reveal on the way.
fn revealed(side: &Side) -> Option<[u8; 32]> {
    side.queued
        .iter()
        .find(|q| q.inner["kind"] == "control.sas_reveal")
        .map(|q| {
            b64_decode(q.inner["body"]["nonce"].as_str().unwrap(), "n")
                .unwrap()
                .try_into()
                .unwrap()
        })
}

/// The human token and its digest: each test admits the human with them
/// (a `Human` lives no longer than the token presented).
fn human_token() -> (HumanDigest, String) {
    let token = b64(&Rng::for_test("sas-e2e/human").array::<32>().unwrap());
    (HumanDigest::for_tests(&token), token)
}

/// A and B in one group, at one epoch, with their stores.
fn pair_of_sides() -> (Side, Side, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::default());
    let (ca, cb) = (client("a", &clock), client("b", &clock));
    let mut ga = ca.create_group("g", "p").unwrap();
    let (gb, _) = join(&ca, &mut ga, &cb);
    (Side::new(ca, ga, "a"), Side::new(cb, gb, "b"), clock)
}

/// Both humans start, the messages go both ways until none is left;
/// returns both runs' views.
fn exchange(a_to_b: Tamper, b_to_a: Tamper) -> (Value, Value, Side, Side) {
    let (a, b, _clock) = pair_of_sides();
    exchange_between(a, b, a_to_b, b_to_a)
}

/// [`exchange`], between these two sides.
fn exchange_between(
    mut a: Side,
    mut b: Side,
    a_to_b: Tamper,
    b_to_a: Tamper,
) -> (Value, Value, Side, Side) {
    let (sa, sb) = (open(), open());
    let (store_a, store_b) = (&sa.1, &sb.1);
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (b_id, a_id) = (b.identity(), a.identity());
    let run_a = start(store_a, &human, &mut a, &b_id);
    let run_b = start(store_b, &human, &mut b, &a_id);
    let (mut nonce_a, mut nonce_b) = (None, None);
    for _ in 0..6 {
        nonce_a = nonce_a.or(revealed(&a));
        let moved = deliver((store_a, store_b), &mut a, &mut b, a_to_b);
        nonce_b = nonce_b.or(revealed(&b));
        let moved = moved + deliver((store_b, store_a), &mut b, &mut a, b_to_a);
        if moved == 0 {
            break;
        }
    }
    assert!(a.errors.is_empty() && b.errors.is_empty(), "no step failed");
    let (va, vb) = (
        view(store_a, &human, &mut a, &run_a),
        view(store_b, &human, &mut b, &run_b),
    );
    if a_to_b == Tamper::None && b_to_a == Tamper::None {
        // The code is the core's, for the nonces the two revealed.
        let (na, nb) = (nonce_a.unwrap(), nonce_b.unwrap());
        let direct = a
            .group
            .sas_code(
                &a.client,
                a.group.epoch(),
                &SasNonce::from_bytes(na),
                &b_id,
                b.client.instance().instance_id(),
                &nb,
            )
            .unwrap();
        assert_eq!(va["sas"]["decimal"], direct.decimal());
        assert_eq!(va["sas"]["emoji_indices"], json!(direct.emoji_indices()));
    }
    (va, vb, a, b)
}

#[test]
fn both_sides_derive_the_cores_code_and_mirrored_labels() {
    let (va, vb, a, b) = exchange(Tamper::None, Tamper::None);
    assert_eq!(va["state"], "done", "{va}");
    assert_eq!(vb["state"], "done", "{vb}");
    assert_eq!(va["sas"], vb["sas"]);
    assert_eq!(va["sas"]["decimal"].as_str().unwrap().len(), 14);
    assert_eq!(va["sas"]["emoji_indices"].as_array().unwrap().len(), 7);
    assert_eq!(va["labels"]["self"], label(&a.instance()));
    assert_eq!(va["labels"]["peer"], label(&b.instance()));
    assert_eq!(va["labels"]["self"], vb["labels"]["peer"]);
    assert_eq!(va["labels"]["peer"], vb["labels"]["self"]);
    assert!(a.told.iter().any(|(k, _)| k == "sas_code"));
    assert!(b.told.iter().any(|(k, _)| k == "sas_code"));
}

/// A reveal's seal heard again (its row sent once more from the stored
/// envelope after the first `on_sealed`) changes nothing: the run stays
/// done with its code, and nothing more is told.
#[test]
fn a_seal_heard_again_changes_nothing() {
    let (va, _, mut a, _) = exchange(Tamper::None, Tamper::None);
    assert_eq!(va["state"], "done", "{va}");
    let (_dir, store) = open();
    let run_id = va["run"].as_str().unwrap().to_owned();
    let meta = json!({"run": run_id, "kind": "control.sas_reveal", "epoch": a.group.epoch()});
    let told = a.told.len();
    let mut runs = std::mem::take(&mut a.runs);
    act(&store, &mut a, |h| {
        run::on_sealed(h, &mut runs, Some(&meta)).unwrap()
    });
    a.runs = runs;
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    assert_eq!(view(&store, &human, &mut a, &run_id), va);
    assert_eq!(a.told.len(), told, "nothing more told");
    assert!(a.errors.is_empty());
}

#[test]
fn a_nonce_that_isnt_the_committed_one_gives_no_code() {
    // A's reveal carries another nonce: B ends its run as a warning.
    let (_, vb, _, _) = exchange(Tamper::Nonce, Tamper::None);
    assert_eq!(vb["state"], "aborted", "{vb}");
    assert_eq!(vb["reason"], "bad_reveal");
    assert_eq!(vb["warning"], true);
    assert!(vb.get("sas").is_none());
    // And the other way round.
    let (va, _, _, _) = exchange(Tamper::None, Tamper::Nonce);
    assert_eq!(va["reason"], "bad_reveal", "{va}");
    assert!(va.get("sas").is_none());
}

#[test]
fn a_commitment_changed_on_the_way_gives_no_code() {
    // A's commitment reaches B changed. B names what it received, which A
    // never sent: neither reveals.
    let (va, vb, a, b) = exchange(Tamper::Commitment, Tamper::None);
    for (view, side) in [(va, a), (vb, b)] {
        assert_eq!(view["state"], "exchanging", "{view}");
        assert!(view.get("sas").is_none());
        assert!(!told(&side).contains(&"sas_code"));
    }
}

#[test]
fn a_reveal_from_another_instance_is_ignored() {
    // A's reveal claims another instance of A's identity than the one B
    // paired with: B ignores it (no warning) and has no code.
    let (_, vb, _, _) = exchange(Tamper::Instance, Tamper::None);
    assert_eq!(vb["state"], "exchanging", "{vb}");
    assert_eq!(vb["warning"], false);
    assert!(vb.get("sas").is_none());
}

#[test]
fn a_forked_view_never_pairs_and_its_code_would_differ() {
    // C commits an update only A processes: A and B now see different
    // epochs of the "same" group.
    let clock = Arc::new(FakeClock::default());
    let (ca, cb, cc) = (
        client("fa", &clock),
        client("fb", &clock),
        client("fc", &clock),
    );
    let mut ga = ca.create_group("g", "p").unwrap();
    let (mut gb, _) = join(&ca, &mut ga, &cb);
    let (mut gc, add_c) = join(&ca, &mut ga, &cc);
    assert!(matches!(gb.process(&cb, &add_c), Ok(Event::Commit(_))));
    let fork = gc.update(&cc).unwrap();
    gc.confirm_pending_commit(&cc, &fork.msg_id).unwrap();
    assert!(matches!(
        ga.process(&ca, &fork.commit),
        Ok(Event::Commit(_))
    ));
    assert_ne!(ga.epoch(), gb.epoch());

    let (mut a, mut b) = (Side::new(ca, ga, "fa"), Side::new(cb, gb, "fb"));
    let (sa, sb) = (open(), open());
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (b_id, a_id) = (b.identity(), a.identity());
    let run_a = start(&sa.1, &human, &mut a, &b_id);
    let run_b = start(&sb.1, &human, &mut b, &a_id);
    for _ in 0..4 {
        deliver((&sa.1, &sb.1), &mut a, &mut b, Tamper::None);
        deliver((&sb.1, &sa.1), &mut b, &mut a, Tamper::None);
    }
    let (va, vb) = (
        view(&sa.1, &human, &mut a, &run_a),
        view(&sb.1, &human, &mut b, &run_b),
    );
    assert!(va.get("peer_instance").is_none(), "{va}");
    assert!(vb.get("peer_instance").is_none(), "{vb}");

    // Had both derived one under their own view, the codes would differ.
    let rng = Rng::for_test("sas-e2e/fork-nonces");
    let (na, nb): ([u8; 32], [u8; 32]) = (rng.array().unwrap(), rng.array().unwrap());
    let at_a = a
        .group
        .sas_code(
            &a.client,
            a.group.epoch(),
            &SasNonce::from_bytes(na),
            &b_id,
            b.client.instance().instance_id(),
            &nb,
        )
        .unwrap();
    let at_b = b
        .group
        .sas_code(
            &b.client,
            b.group.epoch(),
            &SasNonce::from_bytes(nb),
            &a_id,
            a.client.instance().instance_id(),
            &na,
        )
        .unwrap();
    assert_ne!(at_a.decimal(), at_b.decimal());
}

fn disk() -> Error {
    Error::Storage(StorageError::Backend("disk".into()))
}

/// `to` handles one message from `from`, sealed in `from`'s epoch.
fn receive(
    store: &Store<SqlCipherStorage>,
    from: &Side,
    to: &mut Side,
    inner: &Map<String, Value>,
) {
    let (sender, instance, epoch) = (from.identity(), from.instance(), from.group.epoch());
    let mut runs = std::mem::take(&mut to.runs);
    act(store, to, |h| {
        let group_id = h.side.group_id();
        if let Err(e) = run::on_message(h, &mut runs, &group_id, &sender, &instance, epoch, inner) {
            h.side.errors.push(e);
        }
    });
    to.runs = runs;
}

/// The core refusing on the way to this instance's commitment (another
/// epoch, a member gone) ends the run as failed: the human starts again.
#[test]
fn a_core_refusal_before_the_commitment_ends_the_run_failed() {
    for op in ["has_pending_commit", "sas_nonce", "sas_commitment"] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        a.fail = Some((op, Error::Core("refused".into())));
        let run_id = start(&store, &human, &mut a, &b.identity());
        let got = view(&store, &human, &mut a, &run_id);
        assert_eq!(
            (&got["state"], &got["reason"]),
            (&json!("aborted"), &json!("failed")),
            "{op}: {got}"
        );
        assert!(a.queued.is_empty(), "{op}: nothing sent");
    }
}

/// The store failing on the way to the commitment stops the step with the
/// store's error, for the node to retry: the ceremony isn't ended for it.
#[test]
fn a_store_failure_before_the_commitment_is_the_steps_to_retry() {
    for op in ["has_pending_commit", "sas_nonce", "sas_commitment"] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        a.fail = Some((op, disk()));
        let peer = b.identity();
        let mut runs = std::mem::take(&mut a.runs);
        let got = act(&store, &mut a, |h| {
            let group_id = h.side.group_id();
            run::start(&human, h, &mut runs, &group_id, &peer, None, false)
        });
        assert!(
            matches!(got, Err(RunError::Failed(Error::Storage(_)))),
            "{op}: {got:?}"
        );
    }
}

/// The store failing while this side checks the peer's reveal or derives
/// the code fails that message's step, for another try: the run isn't
/// ended as if the epoch had changed or the reveal were bad.
#[test]
fn a_store_failure_checking_the_reveal_or_deriving_the_code_is_retried() {
    for op in ["expected_commitment", "sas_code"] {
        let (mut a, mut b, _clock) = pair_of_sides();
        let (sa, sb) = (open(), open());
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let (b_id, a_id) = (b.identity(), a.identity());
        let run_a = start(&sa.1, &human, &mut a, &b_id);
        start(&sb.1, &human, &mut b, &a_id);
        a.fail = Some((op, disk()));
        for _ in 0..6 {
            let moved = deliver((&sa.1, &sb.1), &mut a, &mut b, Tamper::None)
                + deliver((&sb.1, &sa.1), &mut b, &mut a, Tamper::None);
            if moved == 0 {
                break;
            }
        }
        assert!(
            matches!(a.errors.as_slice(), [Error::Storage(_)]),
            "{op}: {:?}",
            a.errors
        );
        assert!(a.fail.is_none(), "{op}: the failure was met");
        let got = view(&sa.1, &human, &mut a, &run_a);
        assert_ne!(got["state"], "aborted", "{op}: {got}");
        assert!(
            !a.told.iter().any(|(k, _)| k == "sas_code"),
            "{op}: no code shown"
        );
    }
}

fn busy() -> Error {
    Error::Transient("busy".into())
}

/// Run `f` on `side`'s runs, in a transaction of `store`.
fn on_runs<R>(
    store: &Store<SqlCipherStorage>,
    side: &mut Side,
    f: impl FnOnce(&mut RealHost<'_>, &mut Runs) -> R,
) -> R {
    let mut runs = std::mem::take(&mut side.runs);
    let got = act(store, side, |h| f(h, &mut runs));
    side.runs = runs;
    got
}

/// The kinds of the ceremony messages `side` queued, in order.
fn queued(side: &Side) -> Vec<&str> {
    side.queued
        .iter()
        .map(|q| q.inner["kind"].as_str().unwrap())
        .collect()
}

/// The human gives a run up while the core can't tell the epoch: the
/// cancel is sent all the same, since a peer left with the commitment would
/// wait for its reveal. If the store failed, nothing is sent and the run
/// stays under way for the human to give up again.
#[test]
fn a_cancel_is_sent_when_the_epoch_cant_be_read_now() {
    for (failure, passes) in [(busy(), true), (disk(), false)] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let run_id = start(&store, &human, &mut a, &b.identity());
        a.queued.clear();
        a.fail = Some(("core_epoch", failure));
        let group_id = a.group_id();
        let got = on_runs(&store, &mut a, |h, runs| {
            run::cancel(&human, h, runs, &group_id, &run_id)
        });
        assert!(a.fail.is_none(), "the failure was met");
        let state = view(&store, &human, &mut a, &run_id)["state"].clone();
        if passes {
            got.unwrap();
            assert_eq!(state, "aborted");
            assert_eq!(queued(&a), ["control.sas_cancel"]);
        } else {
            assert!(matches!(got, Err(RunError::Failed(Error::Storage(_)))));
            assert_eq!(state, "waiting");
            assert!(a.queued.is_empty());
        }
    }
}

/// A commit moved the epoch while the core couldn't tell it: the runs are
/// judged on the timer's first pass that can read it, and until then the
/// timer looks again each second and leaves them as they are. The committer
/// is still named then.
#[test]
fn an_epoch_that_cant_be_read_is_judged_once_it_can() {
    let (mut a, b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let run_id = start(&store, &human, &mut a, &b.identity());
    let c = client("c", &clock);
    join(&a.client, &mut a.group, &c);
    let (group_id, committer) = (a.group_id(), b.identity());

    a.fail = Some(("core_epoch", busy()));
    on_runs(&store, &mut a, |h, runs| {
        run::on_epoch_changed(h, runs, &group_id, Some(&committer)).unwrap();
    });
    assert_eq!(view(&store, &human, &mut a, &run_id)["state"], "waiting");

    a.fail = Some(("core_epoch", busy()));
    let (now, due) = on_runs(&store, &mut a, |h, runs| {
        (h.now(), run::step(h, runs).unwrap())
    });
    assert!(a.fail.is_none(), "the pass asked again");
    assert_eq!(due, Some(now + 1));
    assert_eq!(view(&store, &human, &mut a, &run_id)["state"], "waiting");

    on_runs(&store, &mut a, |h, runs| run::step(h, runs).unwrap());
    let got = view(&store, &human, &mut a, &run_id);
    assert_eq!(
        (&got["state"], &got["reason"], &got["committer"]),
        (
            &json!("aborted"),
            &json!("epoch_changed"),
            &json!(committer)
        ),
        "{got}"
    );
}

/// An ended run is forgotten 1800 s after it started, by a pass that the
/// timer is due for then, with nothing else to bring one about: not a second
/// before, and not left until something else wakes it.
#[test]
fn an_ended_run_is_due_to_be_forgotten() {
    let (mut a, b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let group_id = a.group_id();
    let started = on_runs(&store, &mut a, |h, _| h.now());
    let run_id = start(&store, &human, &mut a, &b.identity());
    clock.advance(Duration::from_secs(5));
    on_runs(&store, &mut a, |h, runs| {
        run::cancel(&human, h, runs, &group_id, &run_id).unwrap();
    });
    let step = |a: &mut Side| on_runs(&store, a, |h, runs| run::step(h, runs).unwrap());
    assert_eq!(step(&mut a), Some(started + 1800));
    clock.advance(Duration::from_secs(1794));
    assert_eq!(step(&mut a), Some(started + 1800), "1799 s after its start");
    assert_eq!(view(&store, &human, &mut a, &run_id)["state"], "aborted");
    clock.advance(Duration::from_secs(1));
    assert_eq!(step(&mut a), None, "forgotten, and nothing is left to do");
    let got = on_runs(&store, &mut a, |h, runs| {
        run::view(&human, h, runs, &group_id, &run_id)
    });
    assert!(matches!(got, Err(RunError::Refused(_))), "{got:?}");
}

/// A completed run with nothing else happening: the timer's own passes, each
/// when the one before said, make the code go 1800 s after the start. What
/// is left of the run still lets the human report labels that differ.
#[test]
fn a_completed_runs_code_goes_when_its_time_is_up() {
    let (a, b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (done, _, mut a, _) = exchange_between(a, b, Tamper::None, Tamper::None);
    assert_eq!(done["state"], "done", "{done}");
    let (group_id, run_id) = (a.group_id(), done["run"].as_str().unwrap());
    let started = on_runs(&store, &mut a, |h, _| h.now());
    let mut passes = Vec::new();
    loop {
        let (now, due) = on_runs(&store, &mut a, |h, runs| {
            (h.now(), run::step(h, runs).unwrap())
        });
        passes.push(now - started);
        if now - started >= 1800 {
            break;
        }
        assert!(
            view(&store, &human, &mut a, run_id)["sas"]["decimal"].is_string(),
            "the code is shown {} s after the start",
            now - started
        );
        let wait = due.expect("the timer is due again") - now;
        clock.advance(Duration::from_secs(u64::try_from(wait).unwrap()));
    }
    assert_eq!(passes.last(), Some(&1800), "{passes:?}");
    let got = on_runs(&store, &mut a, |h, runs| {
        run::view(&human, h, runs, &group_id, run_id)
    });
    assert!(matches!(got, Err(RunError::Refused(_))), "{got:?}");
    let reported = on_runs(&store, &mut a, |h, runs| {
        run::labels(&human, h, runs, &group_id, run_id, ("00000000", "ffffffff")).unwrap()
    });
    assert_eq!(Value::from(&reported)["outcome"], "mismatch");
}

/// The store failing as the epoch is read after a commit is the commit's
/// step to try again, and no run is ended for it.
#[test]
fn a_store_failure_reading_the_new_epoch_is_the_steps_to_retry() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let run_id = start(&store, &human, &mut a, &b.identity());
    a.fail = Some(("core_epoch", disk()));
    let group_id = a.group_id();
    let got = on_runs(&store, &mut a, |h, runs| {
        run::on_epoch_changed(h, runs, &group_id, None)
    });
    assert!(matches!(got, Err(Error::Storage(_))), "{got:?}");
    assert_eq!(view(&store, &human, &mut a, &run_id)["state"], "waiting");
}

/// After a restart, a commitment sent before it is cancelled even while
/// the core can't tell the epoch, so its peer doesn't pair with it. If the
/// store failed, the start does.
#[test]
fn a_restart_cancels_what_was_sent_when_the_epoch_cant_be_read_now() {
    for (failure, passes) in [(busy(), true), (disk(), false)] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        start(&store, &human, &mut a, &b.identity());
        let sent = a.queued[0].inner["body"]["commitment"].clone();
        a.queued.clear();
        a.runs = Runs::new();
        a.fail = Some(("core_epoch", failure));
        let got = act(&store, &mut a, |h| run::recover(h));
        assert!(a.fail.is_none(), "the failure was met");
        if passes {
            got.unwrap();
            assert_eq!(queued(&a), ["control.sas_cancel"]);
            assert_eq!(a.queued[0].inner["body"]["commitment"], sent);
        } else {
            assert!(matches!(got, Err(Error::Storage(_))), "{got:?}");
            assert!(a.queued.is_empty());
        }
    }
}

/// Comparisons with a member are stopped after too many warnings: the
/// refusal names who committed only when a commit ended one of them.
#[test]
fn a_stop_names_committers_only_if_there_were_any() {
    for named in [false, true] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let (group_id, peer) = (a.group_id(), b.identity());
        let committers: Vec<String> = named.then(|| peer.clone()).into_iter().collect();
        let got = on_runs(&store, &mut a, |h, runs| {
            agentconnect_runtime::store::sas::set_warnings(
                h.tx(),
                &group_id,
                &peer,
                agentconnect_runtime::sas::WARNING_STOP,
                &committers,
            )
            .unwrap();
            run::start(&human, h, runs, &group_id, &peer, None, false)
        });
        let Err(RunError::Refused(refusal)) = got else {
            panic!("{got:?}");
        };
        assert_eq!(refusal.code, "sas_stopped");
        assert_eq!(
            refusal.message.contains("ended by commits from"),
            named,
            "{}",
            refusal.message
        );
    }
}

/// The second comparison that ends with a warning names the members whose
/// commits ended the two, as identities: in the run's view and in the
/// notice, each once and in order, and none for a warning with another
/// cause. The first warning names nobody this way yet.
#[test]
fn a_stop_gives_the_committers_as_identities() {
    // Whose commits ended earlier comparisons, whether a commit ends this
    // one, and how many are named.
    for (earlier, by_a_commit, named) in [
        (None, true, None),
        (Some(vec![]), false, Some(0)),
        (Some(vec![]), true, Some(1)),
        (Some(vec![0]), false, Some(1)),
        (Some(vec![0]), true, Some(2)),
        (Some(vec![1]), true, Some(1)),
        (Some(vec![1, 0, 1]), true, Some(2)),
    ] {
        let (mut a, mut b, clock) = pair_of_sides();
        let (sa, sb) = (open(), open());
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let (group_id, peer, me) = (a.group_id(), b.identity(), a.identity());
        let (c, d) = (client("c", &clock), client("d", &clock));
        let members = [&c, &d].map(|m| m.instance().identity().to_owned());
        if let Some(earlier) = &earlier {
            let committers: Vec<String> = earlier.iter().map(|i| members[*i].clone()).collect();
            act(&sa.1, &mut a, |h| {
                agentconnect_runtime::store::sas::set_warnings(
                    h.tx(),
                    &group_id,
                    &peer,
                    1,
                    &committers,
                )
                .unwrap();
            });
        }
        let run_id = start(&sa.1, &human, &mut a, &peer);
        start(&sb.1, &human, &mut b, &me);
        // B's reveal is held back, or isn't the one it committed to.
        deliver((&sa.1, &sb.1), &mut a, &mut b, Tamper::None);
        if by_a_commit {
            b.queued.retain(|q| q.inner["kind"] != "control.sas_reveal");
        }
        deliver((&sb.1, &sa.1), &mut b, &mut a, Tamper::Nonce);
        if by_a_commit {
            assert!(revealed(&a).is_some());
            let before = view(&sa.1, &human, &mut a, &run_id);
            assert_eq!(before.get("committers"), None, "{before}");
        }
        deliver((&sa.1, &sb.1), &mut a, &mut b, Tamper::None);
        if by_a_commit {
            join(&a.client, &mut a.group, &c);
            on_runs(&sa.1, &mut a, |h, runs| {
                run::on_epoch_changed(h, runs, &group_id, Some(&members[1])).unwrap();
            });
        } else {
            deliver((&sb.1, &sa.1), &mut b, &mut a, Tamper::Nonce);
        }
        assert!(a.errors.is_empty());
        let got = view(&sa.1, &human, &mut a, &run_id);
        assert_eq!(got["warning"], true, "{got}");
        let notice = a.told.iter().find(|(kind, _)| kind == "sas_stopped");
        assert_eq!(got["stopped"], named.is_some(), "{got}");
        let Some(named) = named else {
            assert_eq!(got.get("committers"), None, "{got}");
            assert!(notice.is_none());
            continue;
        };
        let mut expected: Vec<&String> = earlier.iter().flatten().map(|i| &members[*i]).collect();
        expected.extend(by_a_commit.then_some(&members[1]));
        expected.sort_unstable();
        expected.dedup();
        assert_eq!(expected.len(), named);
        assert_eq!(got["committers"], json!(expected), "{got}");
        assert_eq!(notice.expect("a notice").1["committers"], json!(expected));
    }
}

/// The human reporting a mismatch while the comparison is still under way
/// ends the run as a mismatch.
#[test]
fn the_humans_mismatch_ends_a_run_under_way() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let run_id = start(&store, &human, &mut a, &b.identity());
    let mut runs = std::mem::take(&mut a.runs);
    act(&store, &mut a, |h| {
        let group_id = h.side.group_id();
        run::mismatch(&human, h, &mut runs, &group_id, Some(&run_id)).unwrap();
    });
    a.runs = runs;
    let got = view(&store, &human, &mut a, &run_id);
    assert_eq!(
        (&got["state"], &got["reason"]),
        (&json!("aborted"), &json!("mismatch")),
        "{got}"
    );
}

/// A commitment addressed to another member is none of this member's
/// business: nothing held, told or sent.
#[test]
fn a_commitment_addressed_to_another_member_is_ignored() {
    let (mut a, mut b, clock) = pair_of_sides();
    let (sa, sb) = (open(), open());
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    start(&sa.1, &human, &mut a, &b.identity());
    let mut commit = a
        .queued
        .iter()
        .find(|q| q.inner["kind"] == "control.sas_commit")
        .unwrap()
        .inner
        .clone();
    let third = client("c", &clock).instance().identity().to_owned();
    commit.insert("to".into(), json!([third]));
    commit["body"]
        .as_object_mut()
        .unwrap()
        .insert("peer".into(), json!(third));
    receive(&sb.1, &a, &mut b, &commit);
    assert!(b.errors.is_empty(), "{:?}", b.errors);
    assert!(
        b.told.is_empty() && b.queued.is_empty(),
        "nothing told or sent"
    );
}

/// The paired instance's commitment arriving again changes nothing: the
/// run stays paired with it and sends nothing more.
#[test]
fn the_paired_commitment_arriving_again_is_ignored() {
    let (mut a, mut b, _clock) = pair_of_sides();
    let (sa, sb) = (open(), open());
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (b_id, a_id) = (b.identity(), a.identity());
    start(&sa.1, &human, &mut a, &b_id);
    let run_b = start(&sb.1, &human, &mut b, &a_id);
    let commit = a
        .queued
        .iter()
        .find(|q| q.inner["kind"] == "control.sas_commit")
        .unwrap()
        .inner
        .clone();
    deliver((&sa.1, &sb.1), &mut a, &mut b, Tamper::None);
    let before = (
        view(&sb.1, &human, &mut b, &run_b),
        b.queued.len(),
        b.told.len(),
    );
    receive(&sb.1, &a, &mut b, &commit);
    assert!(b.errors.is_empty(), "{:?}", b.errors);
    let after = (
        view(&sb.1, &human, &mut b, &run_b),
        b.queued.len(),
        b.told.len(),
    );
    assert_eq!(before, after);
}

/// The labels another member's screen showed, when they differ from this
/// side's because the peer compared from another of its instances: the
/// comparison answers `replicas`, naming that instance, not a mismatch.
#[test]
fn labels_mirrored_by_a_replica_of_the_peer_are_its_replica() {
    let (va, _, mut a, b) = exchange(Tamper::None, Tamper::None);
    assert_eq!(va["state"], "done", "{va}");
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    // Another instance of B's: a label is an id's first eight hex digits,
    // so it differs in its first byte.
    let replica = hex16(b.client.instance().instance_id() ^ (0xff << 56));
    a.replica = Some((b.identity(), replica.clone()));
    let run_id = va["run"].as_str().unwrap().to_owned();
    let theirs = (label(&replica), label(&a.instance()));
    let mut runs = std::mem::take(&mut a.runs);
    let got = act(&store, &mut a, |h| {
        let group_id = h.side.group_id();
        run::labels(
            &human,
            h,
            &mut runs,
            &group_id,
            &run_id,
            (&theirs.0, &theirs.1),
        )
        .unwrap()
    });
    let got = Value::from(&got);
    assert_eq!(got["outcome"], "replicas", "{got}");
    assert_eq!(got["instance"], replica.as_str());
    // Labels that are no replica's: a mismatch.
    let other = label(&hex16(b.client.instance().instance_id() ^ (0x0f << 56)));
    let got = act(&store, &mut a, |h| {
        let group_id = h.side.group_id();
        run::labels(
            &human,
            h,
            &mut runs,
            &group_id,
            &run_id,
            (&other, &theirs.1),
        )
        .unwrap()
    });
    assert_eq!(Value::from(&got)["outcome"], "mismatch");
}

/// The human cancelling a run whose epoch has ended sends no cancel: the
/// epoch's end dropped the commitment everywhere already. In its epoch, a
/// cancel is sent. Either way nothing is left on record as sent, so a
/// restart cancels nothing a second time.
#[test]
fn a_cancel_after_the_epoch_moved_on_sends_nothing() {
    for moved in [false, true] {
        let (mut a, b, clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let run_id = start(&store, &human, &mut a, &b.identity());
        a.queued.clear();
        let sent = || store.transaction(|tx| store::sas::sent(tx)).unwrap().len();
        assert_eq!(sent(), 1, "the commitment is on record");
        if moved {
            let c = client("c", &clock);
            let inviter = &a.client;
            join(inviter, &mut a.group, &c);
        }
        let mut runs = std::mem::take(&mut a.runs);
        let got = act(&store, &mut a, |h| {
            let group_id = h.side.group_id();
            run::cancel(&human, h, &mut runs, &group_id, &run_id).unwrap()
        });
        a.runs = runs;
        let got = Value::from(&got);
        assert_eq!(
            (&got["state"], &got["reason"]),
            (&json!("aborted"), &json!("cancelled")),
            "{got}"
        );
        let cancels = a
            .queued
            .iter()
            .filter(|q| q.inner["kind"] == "control.sas_cancel")
            .count();
        assert_eq!(cancels, usize::from(!moved), "epoch moved: {moved}");
        assert_eq!(sent(), 0, "epoch moved: {moved}");
    }
}

/// A ceremony message of `from` to the member `to`, as another client could
/// send it: a commitment or its cancel.
fn ceremony(from: &Side, kind: &str, to: &str, commitment: &[u8; 32]) -> Map<String, Value> {
    let mut body = json!({"epoch": from.group.epoch(), "commitment": b64(commitment)});
    if kind == "control.sas_commit" {
        body["peer"] = json!(to);
    }
    let inner = json!({
        "kind": kind,
        "sender": from.identity(),
        "instance_id": from.instance(),
        "origin": "human",
        "hop": 0,
        "to": [to],
        "body": body,
    });
    inner.as_object().unwrap().clone()
}

/// A reveal answering another commitment than the run's own, such as the
/// one of an earlier run in the same epoch, is none of this run's: it goes
/// on waiting, without a warning.
#[test]
fn a_reveal_answering_an_earlier_run_is_ignored() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let run_a = start(&store, &human, &mut a, &b.identity());
    let before = (
        view(&store, &human, &mut a, &run_a),
        a.queued.len(),
        a.told.len(),
    );
    let rng = Rng::for_test("sas-e2e/earlier-run");
    let (earlier, nonce) = (rng.array::<32>().unwrap(), rng.array::<32>().unwrap());
    let reveal = json!({
        "kind": "control.sas_reveal",
        "sender": b.identity(),
        "instance_id": b.instance(),
        "origin": "human",
        "hop": 0,
        "to": [a.identity()],
        "body": {"epoch": b.group.epoch(), "answers": b64(&earlier), "nonce": b64(&nonce)},
    });
    receive(&store, &b, &mut a, reveal.as_object().unwrap());
    assert!(a.errors.is_empty(), "{:?}", a.errors);
    let after = (
        view(&store, &human, &mut a, &run_a),
        a.queued.len(),
        a.told.len(),
    );
    assert_eq!(before, after);
}

/// Only what is addressed to this member counts toward a sender's budget:
/// commitments for others, however many, don't keep one for this member
/// out.
#[test]
fn commitments_for_others_dont_use_up_the_budget() {
    let (a, mut b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let third = client("c", &clock).instance().identity().to_owned();
    let rng = Rng::for_test("sas-e2e/budget");
    let commit = |to: &str| {
        let commitment = rng.array::<32>().unwrap();
        ceremony(&a, "control.sas_commit", to, &commitment)
    };
    for _ in 0..2 * BUDGET {
        receive(&store, &a, &mut b, &commit(&third));
    }
    assert!(b.told.is_empty());
    let me = b.identity();
    receive(&store, &a, &mut b, &commit(&me));
    assert!(b.errors.is_empty(), "{:?}", b.errors);
    let told: Vec<_> = b.told.iter().map(|(kind, _)| kind.as_str()).collect();
    assert_eq!(told, ["sas_requested"]);
}

/// The budget is the sending member's own: another member that sends under
/// the peer's instance id, however much, doesn't use up the peer's, whose
/// run still pairs and gives the code.
#[test]
fn a_flood_under_the_peers_instance_id_leaves_the_peers_budget() {
    let (mut a, mut b, clock) = pair_of_sides();
    let m = client("m", &clock);
    let (_, commit) = join(&a.client, &mut a.group, &m);
    b.group.process(&b.client, &commit).unwrap();
    let (sa, sb) = (open(), open());
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (a_id, b_id, m_id) = (a.identity(), b.identity(), m.instance().identity());
    let rng = Rng::for_test("sas-e2e/flood");
    let mut runs = std::mem::take(&mut a.runs);
    for _ in 0..2 * BUDGET {
        let mut flood = ceremony(&b, "control.sas_commit", &a_id, &rng.array().unwrap());
        flood.insert("sender".into(), json!(m_id));
        let (instance, epoch) = (b.instance(), b.group.epoch());
        act(&sa.1, &mut a, |h| {
            let group_id = h.side.group_id();
            run::on_message(h, &mut runs, &group_id, m_id, &instance, epoch, &flood).unwrap();
        });
    }
    a.runs = runs;
    let asked: Vec<_> = a
        .told
        .iter()
        .map(|(kind, d)| (kind.as_str(), &d["peer"]))
        .collect();
    assert_eq!(
        asked,
        [("sas_requested", &json!(m_id))],
        "one prompt, for the flooder"
    );
    let run_a = start(&sa.1, &human, &mut a, &b_id);
    let run_b = start(&sb.1, &human, &mut b, &a_id);
    while deliver((&sa.1, &sb.1), &mut a, &mut b, Tamper::None)
        + deliver((&sb.1, &sa.1), &mut b, &mut a, Tamper::None)
        > 0
    {}
    let va = view(&sa.1, &human, &mut a, &run_a);
    let vb = view(&sb.1, &human, &mut b, &run_b);
    assert_eq!(
        (&va["state"], &vb["state"]),
        (&json!("done"), &json!("done"))
    );
    assert_eq!(va["sas"], vb["sas"]);
}

/// A commitment names its peer twice, in the body and as the addressee; one
/// that names two different members is malformed, and holds nothing.
#[test]
fn a_commitment_addressed_past_its_peer_is_ignored() {
    let (a, mut b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let third = client("c", &clock).instance().identity().to_owned();
    let me = b.identity();
    let nonce = Rng::for_test("sas-e2e/past-its-peer")
        .array::<32>()
        .unwrap();
    let mut commit = ceremony(&a, "control.sas_commit", &me, &nonce);
    commit.insert("to".into(), json!([third]));
    receive(&store, &a, &mut b, &commit);
    assert!(b.errors.is_empty(), "{:?}", b.errors);
    assert!(b.told.is_empty(), "nothing held, nobody asked");
}

/// A cancel addressed to another member doesn't drop the commitment held
/// here.
#[test]
fn a_cancel_addressed_to_another_member_is_ignored() {
    let (a, mut b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let third = client("c", &clock).instance().identity().to_owned();
    let me = b.identity();
    let commitment = Rng::for_test("sas-e2e/cancel-elsewhere")
        .array::<32>()
        .unwrap();
    let commit = ceremony(&a, "control.sas_commit", &me, &commitment);
    receive(&store, &a, &mut b, &commit);
    let cancel = ceremony(&a, "control.sas_cancel", &third, &commitment);
    receive(&store, &a, &mut b, &cancel);
    // Still held: the same commitment again is no new request.
    receive(&store, &a, &mut b, &commit);
    assert!(b.errors.is_empty(), "{:?}", b.errors);
    let asked = |b: &Side| b.told.iter().filter(|(k, _)| k == "sas_requested").count();
    assert_eq!(asked(&b), 1);
    // One addressed here drops it: then it is one.
    let cancel = ceremony(&a, "control.sas_cancel", &me, &commitment);
    receive(&store, &a, &mut b, &cancel);
    receive(&store, &a, &mut b, &commit);
    assert_eq!(asked(&b), 2);
}

/// `to` hears `inner` from `sender`'s `instance`, sealed in `to`'s epoch.
fn hear(
    store: &Store<SqlCipherStorage>,
    to: &mut Side,
    (sender, instance): (&str, &str),
    inner: &Map<String, Value>,
) {
    let epoch = to.group.epoch();
    let mut runs = std::mem::take(&mut to.runs);
    act(store, to, |h| {
        let group_id = h.side.group_id();
        run::on_message(h, &mut runs, &group_id, sender, instance, epoch, inner).unwrap();
    });
    to.runs = runs;
}

/// `inner` as another instance of its sender would send it.
fn from_instance(mut inner: Map<String, Value>, instance: &str) -> Map<String, Value> {
    inner.insert("instance_id".into(), json!(instance));
    inner
}

/// The id of another instance of `side`'s identity.
fn replica_of(side: &Side) -> String {
    hex16(side.client.instance().instance_id() ^ 1)
}

/// A's run, which paired with B's commitment and hasn't revealed: the relay
/// hasn't accepted A's own commitment yet. With B's commitment.
fn paired_unrevealed(
    store: &Store<SqlCipherStorage>,
    human: &Human<'_>,
    a: &mut Side,
    b: &Side,
) -> (String, [u8; 32]) {
    let run_a = start(store, human, a, &b.identity());
    let theirs = Rng::for_test("sas-e2e/theirs").array::<32>().unwrap();
    let commit = ceremony(b, "control.sas_commit", &a.identity(), &theirs);
    hear(store, a, (&b.identity(), &b.instance()), &commit);
    assert_eq!(view(store, human, a, &run_a)["state"], "exchanging");
    (run_a, theirs)
}

/// The kinds of what `side` told its human, in order.
fn told(side: &Side) -> Vec<&str> {
    side.told.iter().map(|(kind, _)| kind.as_str()).collect()
}

/// A run paired with one instance of the peer stays paired with it: a
/// commitment of another instance is neither paired nor held, and asks the
/// human nothing. One of the paired instance ends the run.
#[test]
fn a_paired_run_ignores_the_peers_other_instances() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (run_a, _) = paired_unrevealed(&store, &human, &mut a, &b);
    let (b_id, replica) = (b.identity(), replica_of(&b));
    let other = Rng::for_test("sas-e2e/other").array::<32>().unwrap();
    let commit = ceremony(&b, "control.sas_commit", &a.identity(), &other);
    let before = (view(&store, &human, &mut a, &run_a), a.told.len());
    let theirs = from_instance(commit.clone(), &replica);
    hear(&store, &mut a, (&b_id, &replica), &theirs);
    assert_eq!(before, (view(&store, &human, &mut a, &run_a), a.told.len()));
    hear(&store, &mut a, (&b_id, &b.instance()), &commit);
    let after = view(&store, &human, &mut a, &run_a);
    assert_eq!(after["reason"], "peer_restarted", "{after}");
}

/// A cancel ends a paired run only when it names the paired commitment and
/// comes from the instance that made it.
#[test]
fn a_cancel_ends_only_the_pairing_it_names() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (run_a, theirs) = paired_unrevealed(&store, &human, &mut a, &b);
    let (a_id, b_id, replica) = (a.identity(), b.identity(), replica_of(&b));
    let other = Rng::for_test("sas-e2e/other").array::<32>().unwrap();
    let another = ceremony(&b, "control.sas_cancel", &a_id, &other);
    hear(&store, &mut a, (&b_id, &b.instance()), &another);
    let cancel = ceremony(&b, "control.sas_cancel", &a_id, &theirs);
    let from_replica = from_instance(cancel.clone(), &replica);
    hear(&store, &mut a, (&b_id, &replica), &from_replica);
    let still = view(&store, &human, &mut a, &run_a);
    assert_eq!(still["state"], "exchanging", "{still}");
    assert_eq!(queued(&a), ["control.sas_commit"], "nothing given up");
    hear(&store, &mut a, (&b_id, &b.instance()), &cancel);
    let ended = view(&store, &human, &mut a, &run_a);
    assert_eq!(ended["reason"], "peer_cancelled", "{ended}");
}

/// A cancel drops a held commitment only when it names it and comes from
/// the instance that made it: until then a run started here pairs with it.
#[test]
fn a_cancel_drops_only_the_held_commitment_it_names() {
    let rng = Rng::for_test("sas-e2e/held");
    let (held, other) = (rng.array::<32>().unwrap(), rng.array::<32>().unwrap());
    for (what, named, by_replica, state) in [
        ("another commitment", other, false, "exchanging"),
        ("from another instance", held, true, "exchanging"),
        ("the one held", held, false, "waiting"),
    ] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let (a_id, b_id) = (a.identity(), b.identity());
        let commit = ceremony(&b, "control.sas_commit", &a_id, &held);
        hear(&store, &mut a, (&b_id, &b.instance()), &commit);
        let from = if by_replica {
            replica_of(&b)
        } else {
            b.instance()
        };
        let cancel = from_instance(ceremony(&b, "control.sas_cancel", &a_id, &named), &from);
        hear(&store, &mut a, (&b_id, &from), &cancel);
        let run_a = start(&store, &human, &mut a, &b_id);
        let view = view(&store, &human, &mut a, &run_a);
        assert_eq!(view["state"], state, "{what}: {view}");
    }
}

/// A cancel of the peer that ends a run gives up this run's own commitment
/// too, so the peer doesn't hold it for a run that is gone. Once the reveal
/// is queued it doesn't, because the peer may learn the nonce.
#[test]
fn a_run_the_peers_cancel_ends_cancels_its_own_commitment() {
    for reveal_queued in [false, true] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let (run_a, theirs) = paired_unrevealed(&store, &human, &mut a, &b);
        let commit = a.queued.remove(0);
        assert_eq!(commit.inner["kind"], "control.sas_commit");
        if reveal_queued {
            on_runs(&store, &mut a, |h, runs| {
                run::on_sealed(h, runs, Some(&commit.meta)).unwrap();
                run::on_sent(h, runs, &commit.meta).unwrap();
            });
            assert_eq!(queued(&a), ["control.sas_reveal"]);
            a.queued.clear();
        }
        let (a_id, b_id) = (a.identity(), b.identity());
        let cancel = ceremony(&b, "control.sas_cancel", &a_id, &theirs);
        // A second copy finds no run to end, and sends nothing more.
        for _ in 0..2 {
            hear(&store, &mut a, (&b_id, &b.instance()), &cancel);
        }
        let view = view(&store, &human, &mut a, &run_a);
        assert_eq!(
            (&view["state"], &view["reason"], &view["warning"]),
            (&json!("aborted"), &json!("peer_cancelled"), &json!(false)),
            "reveal queued: {reveal_queued}"
        );
        if reveal_queued {
            assert!(a.queued.is_empty(), "{:?}", queued(&a));
        } else {
            assert_eq!(queued(&a), ["control.sas_cancel"]);
            let sent = &a.queued[0].inner;
            assert_eq!(sent["to"], json!([b_id]));
            assert_eq!(
                sent["body"],
                json!({"commitment": commit.inner["body"]["commitment"], "epoch": a.group.epoch()})
            );
        }
        let on_record = store.transaction(|tx| store::sas::sent(tx)).unwrap();
        assert!(on_record.is_empty(), "a restart cancels nothing again");
    }
}

/// The transaction that queued the reveal took effect, but its commit reported
/// an error, so the runs went back to before it. The store still knows that
/// the reveal may go out: the peer's cancel ends the run, and the run doesn't
/// cancel its own commitment.
#[test]
fn a_run_whose_reveal_only_the_store_knows_cancels_nothing() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (run_a, theirs) = paired_unrevealed(&store, &human, &mut a, &b);
    let commit = a.queued.remove(0);
    on_runs(&store, &mut a, |h, runs| {
        run::on_sealed(h, runs, Some(&commit.meta)).unwrap();
    });
    let mark = a.runs.mark();
    on_runs(&store, &mut a, |h, runs| {
        run::on_sent(h, runs, &commit.meta).unwrap();
    });
    assert_eq!(queued(&a), ["control.sas_reveal"]);
    assert!(a.runs.back_to(mark).is_empty(), "the run goes on");
    a.queued.clear();
    let cancel = ceremony(&b, "control.sas_cancel", &a.identity(), &theirs);
    hear(&store, &mut a, (&b.identity(), &b.instance()), &cancel);
    let view = view(&store, &human, &mut a, &run_a);
    assert_eq!(view["reason"], "peer_cancelled", "{view}");
    assert!(a.queued.is_empty(), "{:?}", queued(&a));
}

/// A's run, waiting, its commitment accepted by the relay and no longer in
/// what it queued: a peer's commitment is answered with the reveal at once.
fn waiting_accepted(
    store: &Store<SqlCipherStorage>,
    human: &Human<'_>,
    a: &mut Side,
    b: &Side,
) -> String {
    let run_a = start(store, human, a, &b.identity());
    let commit = a.queued.remove(0);
    assert_eq!(commit.inner["kind"], "control.sas_commit");
    on_runs(store, a, |h, runs| {
        run::on_sealed(h, runs, Some(&commit.meta)).unwrap();
        run::on_sent(h, runs, &commit.meta).unwrap();
    });
    run_a
}

/// The run gave its nonce away at most once: it ended without a code, and
/// what it queued holds the one reveal, with a warning, if that was sealed. One
/// that wasn't is withdrawn.
fn ended_after_one_reveal(a: &Side, view: &Value, sealed: bool) {
    let reveals = ["control.sas_reveal"];
    assert_eq!(queued(a), reveals[..sealed.into()], "sealed: {sealed}");
    assert_eq!(
        (&view["state"], &view["reason"], &view["warning"]),
        (&json!("aborted"), &json!("failed"), &json!(sealed)),
        "{view}"
    );
    assert!(view.get("sas").is_none_or(Value::is_null), "{view}");
}

/// The transaction that paired the run and queued its reveal took effect, but
/// its commit reported an error, so the runs went back to before it. The peer
/// may know the nonce by now: a commitment it sends next isn't answered with
/// the same nonce, which would give it a second try at the code.
#[test]
fn a_nonce_whose_reveal_only_the_store_knows_is_not_revealed_again() {
    for sealed in [false, true] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let run_a = waiting_accepted(&store, &human, &mut a, &b);
        let rng = Rng::for_test("sas-e2e/two-commitments");
        let (a_id, b_id, b_instance) = (a.identity(), b.identity(), b.instance());
        let commit = |c: &[u8; 32]| ceremony(&b, "control.sas_commit", &a_id, c);
        let (first, second) = (rng.array::<32>().unwrap(), rng.array::<32>().unwrap());
        let mark = a.runs.mark();
        hear(&store, &mut a, (&b_id, &b_instance), &commit(&first));
        assert_eq!(queued(&a), ["control.sas_reveal"]);
        assert!(a.runs.back_to(mark).is_empty(), "the run goes on");
        if sealed {
            let meta = a.queued[0].meta.clone();
            on_runs(&store, &mut a, |h, runs| {
                run::on_sealed(h, runs, Some(&meta)).unwrap();
            });
        }
        hear(&store, &mut a, (&b_id, &b_instance), &commit(&second));
        let view = view(&store, &human, &mut a, &run_a);
        ended_after_one_reveal(&a, &view, sealed);
    }
}

/// The same when the relay's `accepted` queued the reveal: heard again, it
/// queues no second one.
#[test]
fn an_accepted_whose_reveal_only_the_store_knows_queues_no_second_one() {
    for sealed in [false, true] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let (run_a, _) = paired_unrevealed(&store, &human, &mut a, &b);
        let commit = a.queued.remove(0);
        let accepted = |a: &mut Side| {
            on_runs(&store, a, |h, runs| {
                run::on_sent(h, runs, &commit.meta).unwrap();
            });
        };
        let mark = a.runs.mark();
        accepted(&mut a);
        assert_eq!(queued(&a), ["control.sas_reveal"]);
        assert!(a.runs.back_to(mark).is_empty(), "the run goes on");
        if sealed {
            let meta = a.queued[0].meta.clone();
            on_runs(&store, &mut a, |h, runs| {
                run::on_sealed(h, runs, Some(&meta)).unwrap();
            });
        }
        accepted(&mut a);
        let view = view(&store, &human, &mut a, &run_a);
        ended_after_one_reveal(&a, &view, sealed);
    }
}

/// A step that really rolled back revealed nothing: the run pairs and reveals
/// when the commitment is handled again.
#[test]
fn a_run_whose_reveal_was_rolled_back_reveals_on_the_next_try() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let run_a = waiting_accepted(&store, &human, &mut a, &b);
    let theirs = Rng::for_test("sas-e2e/theirs").array::<32>().unwrap();
    let (a_id, b_id, b_instance) = (a.identity(), b.identity(), b.instance());
    let commit = ceremony(&b, "control.sas_commit", &a_id, &theirs);
    let (group_id, epoch) = (a.group_id(), a.group.epoch());
    let mark = a.runs.mark();
    let mut runs = std::mem::take(&mut a.runs);
    let rolled_back = store.transaction(|tx| {
        let mut host = RealHost {
            tx,
            me: a_id.clone(),
            instance: a.instance(),
            side: &mut a,
        };
        run::on_message(
            &mut host,
            &mut runs,
            &group_id,
            &b_id,
            &b_instance,
            epoch,
            &commit,
        )
        .unwrap();
        Err::<(), _>(StorageError::Backend("disk".into()))
    });
    assert!(rolled_back.is_err());
    a.runs = runs;
    assert_eq!(queued(&a), ["control.sas_reveal"]);
    a.queued.clear(); // its outbox row rolled back too
    assert!(a.runs.back_to(mark).is_empty(), "the run goes on");
    hear(&store, &mut a, (&b_id, &b_instance), &commit);
    assert_eq!(queued(&a), ["control.sas_reveal"]);
    assert_eq!(view(&store, &human, &mut a, &run_a)["state"], "exchanging");
}

/// Cancels use the sender's budget as commitments do: once it is spent, a
/// cancel isn't looked at, and neither is a commitment.
#[test]
fn cancels_use_up_the_senders_budget() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    // One of the budget is the paired commitment.
    let (run_a, theirs) = paired_unrevealed(&store, &human, &mut a, &b);
    let (a_id, b_id) = (a.identity(), b.identity());
    let rng = Rng::for_test("sas-e2e/cancels");
    for _ in 1..BUDGET {
        let other = rng.array::<32>().unwrap();
        let cancel = ceremony(&b, "control.sas_cancel", &a_id, &other);
        hear(&store, &mut a, (&b_id, &b.instance()), &cancel);
    }
    let cancel = ceremony(&b, "control.sas_cancel", &a_id, &theirs);
    hear(&store, &mut a, (&b_id, &b.instance()), &cancel);
    let commit = ceremony(&b, "control.sas_commit", &a_id, &rng.array().unwrap());
    hear(&store, &mut a, (&b_id, &b.instance()), &commit);
    let view = view(&store, &human, &mut a, &run_a);
    assert_eq!(view["state"], "exchanging", "{view}");
}

/// A reveal addressed to another member isn't this run's, whatever it
/// answers: the run neither ends nor warns. Addressed here, one that
/// comes before the peer's commitment ends the run with a warning.
#[test]
fn a_reveal_addressed_to_another_member_is_ignored() {
    let (mut a, b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let run_a = start(&store, &human, &mut a, &b.identity());
    let commitment = a.queued[0].inner["body"]["commitment"].clone();
    let nonce = Rng::for_test("sas-e2e/early").array::<32>().unwrap();
    let third = client("c", &clock).instance().identity().to_owned();
    let reveal = |to: &str| {
        let mut inner = ceremony(&b, "control.sas_reveal", to, &nonce);
        inner["body"] =
            json!({"epoch": b.group.epoch(), "answers": commitment, "nonce": b64(&nonce)});
        inner
    };
    let (a_id, b_id) = (a.identity(), b.identity());
    hear(&store, &mut a, (&b_id, &b.instance()), &reveal(&third));
    let still = view(&store, &human, &mut a, &run_a);
    assert_eq!((&still["state"], a.told.len()), (&json!("waiting"), 0));
    hear(&store, &mut a, (&b_id, &b.instance()), &reveal(&a_id));
    let ended = view(&store, &human, &mut a, &run_a);
    assert_eq!(
        (&ended["reason"], &ended["warning"]),
        (&json!("out_of_order"), &json!(true))
    );
}

/// The sender a message names inside must be the one that sent it, and the
/// instance too: another one names nobody, and nothing is held.
#[test]
fn a_message_naming_another_sender_inside_is_ignored() {
    let (mut a, b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let theirs = Rng::for_test("sas-e2e/theirs").array::<32>().unwrap();
    let commit = ceremony(&b, "control.sas_commit", &a.identity(), &theirs);
    let third = client("c", &clock).instance().identity().to_owned();
    let (b_id, b_instance) = (b.identity(), b.instance());
    hear(&store, &mut a, (&b_id, &replica_of(&b)), &commit);
    hear(&store, &mut a, (&third, &b_instance), &commit);
    assert!(told(&a).is_empty(), "{:?}", a.told);
    hear(&store, &mut a, (&b_id, &b_instance), &commit);
    assert_eq!(told(&a), ["sas_requested"]);
}

/// The human starts a comparison with `peer`, which may be refused: with
/// the refusal's code then.
fn try_start(
    store: &Store<SqlCipherStorage>,
    human: &Human<'_>,
    side: &mut Side,
    peer: &str,
) -> Result<(), String> {
    let mut runs = std::mem::take(&mut side.runs);
    let got = act(store, side, |h| {
        let group_id = h.side.group_id();
        run::start(human, h, &mut runs, &group_id, peer, None, false)
    });
    side.runs = runs;
    match got {
        Ok(_) => Ok(()),
        Err(RunError::Refused(e)) => Err(e.code),
        Err(e) => panic!("{e}"),
    }
}

/// The peer's nonce arriving first gives no code yet: the code comes once
/// this side's own reveal is sealed.
#[test]
fn no_code_before_this_sides_own_reveal_is_sealed() {
    let (mut a, mut b, _clock) = pair_of_sides();
    let (sa, sb) = (open(), open());
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (b_id, a_id) = (b.identity(), a.identity());
    let run_a = start(&sa.1, &human, &mut a, &b_id);
    let run_b = start(&sb.1, &human, &mut b, &a_id);
    deliver((&sa.1, &sb.1), &mut a, &mut b, Tamper::None);
    deliver((&sb.1, &sa.1), &mut b, &mut a, Tamper::None);
    // Each has named the other's commitment. A's reveal waits, and B's
    // arrives.
    assert_eq!(queued(&a), [SAS_PAIR, SAS_REVEAL]);
    let waits = a.queued.pop().unwrap();
    deliver((&sa.1, &sb.1), &mut a, &mut b, Tamper::None);
    assert_eq!(queued(&b), [SAS_REVEAL]);
    deliver((&sb.1, &sa.1), &mut b, &mut a, Tamper::None);
    let early = view(&sa.1, &human, &mut a, &run_a);
    assert_eq!(early["state"], "exchanging", "{early}");
    assert!(early.get("sas").is_none(), "{early}");
    a.queued.push(waits);
    deliver((&sa.1, &sb.1), &mut a, &mut b, Tamper::None);
    let (va, vb) = (
        view(&sa.1, &human, &mut a, &run_a),
        view(&sb.1, &human, &mut b, &run_b),
    );
    assert_eq!(va["state"], "done", "{va}");
    assert_eq!(va["sas"], vb["sas"]);
}

/// A code can still be confirmed after a comparison with somebody else
/// started; a new one with the same member closes it.
#[test]
fn a_comparison_with_another_member_leaves_the_code_answerable() {
    let (mut a, mut b, clock) = pair_of_sides();
    let m = client("m", &clock);
    let (_, commit) = join(&a.client, &mut a.group, &m);
    b.group.process(&b.client, &commit).unwrap();
    let (sa, sb) = (open(), open());
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (b_id, a_id) = (b.identity(), a.identity());
    let run_a = start(&sa.1, &human, &mut a, &b_id);
    start(&sb.1, &human, &mut b, &a_id);
    while deliver((&sa.1, &sb.1), &mut a, &mut b, Tamper::None)
        + deliver((&sb.1, &sa.1), &mut b, &mut a, Tamper::None)
        > 0
    {}
    let mut answerable = |peer: &str| {
        start(&sa.1, &human, &mut a, peer);
        let view = view(&sa.1, &human, &mut a, &run_a);
        assert_eq!(view["state"], "done", "{view}");
        view["answerable"].clone()
    };
    assert_eq!(answerable(m.instance().identity()), true);
    assert_eq!(answerable(&b_id), false);
}

/// Another instance of this identity comparing with the peer keeps this one
/// from starting for the window, and no longer.
#[test]
fn another_instances_comparison_holds_this_one_for_the_window() {
    let (mut a, b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (a_id, b_id, replica) = (a.identity(), b.identity(), replica_of(&a));
    let theirs = Rng::for_test("sas-e2e/sibling").array::<32>().unwrap();
    let commit = from_instance(ceremony(&a, "control.sas_commit", &b_id, &theirs), &replica);
    hear(&store, &mut a, (&a_id, &replica), &commit);
    let conflict = Err("conflict".to_owned());
    assert_eq!(try_start(&store, &human, &mut a, &b_id), conflict);
    clock.advance(Duration::from_secs(SIBLING_WINDOW_SECS.unsigned_abs() - 1));
    assert_eq!(try_start(&store, &human, &mut a, &b_id), conflict);
    clock.advance(Duration::from_secs(1));
    assert_eq!(try_start(&store, &human, &mut a, &b_id), Ok(()));
}

/// The clock was an hour ahead and is put right: a run under way times out after
/// its 10 minutes from then, and puts a key update off no longer either.
#[test]
fn a_clock_put_back_lets_a_run_time_out() {
    let (mut a, b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let group_id = a.group_id();
    let right = clock.now();
    clock.advance(Duration::from_hours(1));
    let run_id = start(&store, &human, &mut a, &b.identity());
    let defers = |a: &mut Side| on_runs(&store, a, |h, runs| run::defer(h, runs, &group_id));
    assert!(defers(&mut a));
    clock.set(right);
    let step = |a: &mut Side| on_runs(&store, a, |h, runs| run::step(h, runs).unwrap());
    let now = on_runs(&store, &mut a, |h, _| h.now());
    assert_eq!(step(&mut a), Some(now + 60), "the unpaired notice");
    clock.advance(Duration::from_secs(599));
    step(&mut a);
    assert!(defers(&mut a));
    assert_eq!(view(&store, &human, &mut a, &run_id)["state"], "waiting");
    clock.advance(Duration::from_secs(1));
    assert!(!defers(&mut a));
    step(&mut a);
    assert_eq!(view(&store, &human, &mut a, &run_id)["reason"], "timed_out");
}

/// So does the time in which a code can be answered with "same", and what is
/// left of an ended run goes after its 7 days.
#[test]
fn a_clock_put_back_leaves_a_code_no_longer_to_answer() {
    let (a, b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let right = clock.now();
    clock.advance(Duration::from_hours(1));
    let (done, _, mut a, b) = exchange_between(a, b, Tamper::None, Tamper::None);
    let (group_id, b_id) = (a.group_id(), b.identity());
    let run_id = done["run"].as_str().unwrap();
    clock.set(right);
    let step = |a: &mut Side| on_runs(&store, a, |h, runs| run::step(h, runs).unwrap());
    step(&mut a);
    clock.advance(Duration::from_secs(600));
    assert_eq!(view(&store, &human, &mut a, run_id)["answerable"], true);
    clock.advance(Duration::from_secs(1));
    assert_eq!(view(&store, &human, &mut a, run_id)["answerable"], false);
    let got = on_runs(&store, &mut a, |h, runs| {
        run::confirm(&human, h, runs, &group_id, run_id, &b_id)
    });
    assert!(matches!(got, Err(RunError::Refused(_))), "{got:?}");
    // Forgotten with the clock ahead once more.
    clock.advance(Duration::from_hours(2));
    let now = on_runs(&store, &mut a, |h, _| h.now());
    assert_eq!(step(&mut a), Some(now + ENDED_KEEP_SECS));
    clock.set(right);
    let now = on_runs(&store, &mut a, |h, _| h.now());
    assert_eq!(step(&mut a), Some(now + ENDED_KEEP_SECS));
}

/// The clock is put back `before` seconds after a code came on the screen, and
/// nothing but the steps that are due looks at it. They notice within a minute,
/// and a code whose time is over stays so.
#[test]
fn a_clock_put_back_under_a_shown_code_is_noticed_within_a_minute() {
    for (before, back) in [(0, 0), (0, 3600), (661, 3600), (1_181, 16_339)] {
        for (after, in_time) in [(1, true), (599, true), (661, false), (2_300, false)] {
            let accepted = in_time && before == 0;
            let (a, b, clock) = pair_of_sides();
            let (_dir, store) = open();
            let (digest, token) = human_token();
            let human = digest.admit(&token).unwrap();
            clock.advance(Duration::from_hours(5));
            let (done, _, mut a, b) = exchange_between(a, b, Tamper::None, Tamper::None);
            let (group_id, b_id) = (a.group_id(), b.identity());
            let run_id = done["run"].as_str().unwrap();
            let step = |a: &mut Side| {
                let now = on_runs(&store, a, |h, _| h.now());
                let due = on_runs(&store, a, |h, runs| run::step_in_time(h, runs).unwrap());
                (due.unwrap() - now).unsigned_abs()
            };
            let mut wait = step(&mut a);
            let mut pass = |a: &mut Side, mut left: u64| {
                while wait <= left {
                    clock.advance(Duration::from_secs(wait));
                    left -= wait;
                    wait = step(a);
                }
                clock.advance(Duration::from_secs(left));
                wait -= left;
            };
            pass(&mut a, before);
            let back = Duration::from_secs(back);
            clock.set(clock.now().checked_sub(back).unwrap());
            pass(&mut a, after);
            let got = on_runs(&store, &mut a, |h, runs| {
                run::confirm(&human, h, runs, &group_id, run_id, &b_id)
            });
            assert_eq!(
                got.is_ok(),
                accepted,
                "{back:?} back at {before} s, {after} s: {got:?}"
            );
        }
    }
}

/// And another instance's comparison holds this one for its window from then.
#[test]
fn a_clock_put_back_lets_another_instances_comparison_end() {
    let (mut a, b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (a_id, b_id, replica) = (a.identity(), b.identity(), replica_of(&a));
    let right = clock.now();
    clock.advance(Duration::from_hours(1));
    let theirs = Rng::for_test("sas-e2e/sibling-ahead")
        .array::<32>()
        .unwrap();
    let commit = from_instance(ceremony(&a, "control.sas_commit", &b_id, &theirs), &replica);
    hear(&store, &mut a, (&a_id, &replica), &commit);
    clock.set(right);
    let conflict = Err("conflict".to_owned());
    assert_eq!(try_start(&store, &human, &mut a, &b_id), conflict);
    clock.advance(Duration::from_secs(SIBLING_WINDOW_SECS.unsigned_abs() - 1));
    assert_eq!(try_start(&store, &human, &mut a, &b_id), conflict);
    clock.advance(Duration::from_secs(1));
    assert_eq!(try_start(&store, &human, &mut a, &b_id), Ok(()));
}

/// The last epoch a run's messages can name is still compared in; the one
/// after it is refused.
#[test]
fn a_run_starts_up_to_the_last_epoch_a_message_can_name() {
    for (epoch, want) in [
        (MAX_EPOCH, Ok(())),
        (MAX_EPOCH + 1, Err("bad_request".to_owned())),
    ] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        a.epoch = Some(epoch);
        let got = try_start(&store, &human, &mut a, &b.identity());
        assert_eq!(got, want, "{epoch}");
    }
}

/// `side`'s daemon restarts: its runs and what it had queued are gone, and
/// what it recovers from is `store`.
fn restarted(store: &Store<SqlCipherStorage>, side: &mut Side) {
    side.runs = Runs::new();
    side.queued.clear();
    act(store, side, |h| run::recover(h)).unwrap();
}

/// The commitments `store` holds, oldest first.
fn stored(store: &Store<SqlCipherStorage>) -> Vec<SqlValue> {
    let rows = store
        .transaction(|tx| tx.query("SELECT commitment FROM sas_held ORDER BY at, rowid", &[]))
        .unwrap();
    rows.into_iter().flatten().collect()
}

/// One pass of the SAS timer, as a node makes one at its start and when one
/// is due.
fn step(store: &Store<SqlCipherStorage>, side: &mut Side) -> Option<i64> {
    on_runs(store, side, |h, runs| run::step(h, runs).unwrap())
}

/// The peer's human started first, then this daemon restarted: the run that
/// is started now pairs with the commitment from before the restart. Without
/// it, the peer's honest reveal would be taken for one sent out of order.
#[test]
fn a_held_commitment_is_paired_after_a_restart() {
    let (mut a, mut b, _clock) = pair_of_sides();
    let (sa, sb) = (open(), open());
    let (store_a, store_b) = (&sa.1, &sb.1);
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (a_id, b_id) = (a.identity(), b.identity());
    let run_b = start(store_b, &human, &mut b, &a_id);
    deliver((store_b, store_a), &mut b, &mut a, Tamper::None);
    assert_eq!(told(&a), ["sas_requested"]);
    for _ in 0..2 {
        restarted(store_a, &mut a);
        step(store_a, &mut a);
    }
    let run_a = start(store_a, &human, &mut a, &b_id);
    for _ in 0..3 {
        deliver((store_a, store_b), &mut a, &mut b, Tamper::None);
        deliver((store_b, store_a), &mut b, &mut a, Tamper::None);
    }
    let seen = [
        view(store_a, &human, &mut a, &run_a),
        view(store_b, &human, &mut b, &run_b),
    ];
    for v in &seen {
        assert_eq!(
            (&v["state"], &v["warnings"]),
            (&json!("done"), &json!(0)),
            "{v}"
        );
    }
    assert_eq!(seen[0]["sas"], seen[1]["sas"]);
    assert_eq!(stored(store_a), [], "it was answered");
}

/// A restart between the pairing and the reveal: the commitment wasn't
/// answered, so the next run pairs with it, whether it was held before the
/// run or reached it while it waited. Once the reveal is queued it is gone.
#[test]
fn a_commitment_a_restart_left_unanswered_is_paired_again() {
    for held_first in [true, false] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let (a_id, b_id, b_instance) = (a.identity(), b.identity(), b.instance());
        let theirs = Rng::for_test("sas-e2e/theirs").array::<32>().unwrap();
        let commit = ceremony(&b, "control.sas_commit", &a_id, &theirs);
        if held_first {
            hear(&store, &mut a, (&b_id, &b_instance), &commit);
        }
        let run_a = start(&store, &human, &mut a, &b_id);
        if !held_first {
            hear(&store, &mut a, (&b_id, &b_instance), &commit);
        }
        assert_eq!(view(&store, &human, &mut a, &run_a)["state"], "exchanging");
        restarted(&store, &mut a);
        assert_eq!(queued(&a), ["control.sas_cancel"], "its own is given up");
        a.queued.clear();
        let again = start(&store, &human, &mut a, &b_id);
        let paired = view(&store, &human, &mut a, &again);
        assert_eq!(
            (&paired["state"], &paired["peer_instance"]),
            (&json!("exchanging"), &json!(b_instance)),
            "held first: {held_first}: {paired}"
        );
        assert_eq!(stored(&store), [SqlValue::Blob(theirs.to_vec())]);
        let meta = a.queued.remove(0).meta;
        on_runs(&store, &mut a, |h, runs| {
            run::on_sent(h, runs, &meta).unwrap();
        });
        assert_eq!(queued(&a), ["control.sas_reveal"]);
        assert_eq!(stored(&store), [], "answered in the same transaction");
    }
}

/// A commitment that is over before the restart isn't paired after it: the
/// run waits, as if it had never come.
#[test]
fn a_commitment_that_is_over_is_not_paired_after_a_restart() {
    type Ends = fn(&Store<SqlCipherStorage>, &Human<'_>, &mut Side, &Side, &[u8; 32]);
    let answered: Ends = |store, human, a, b, _| {
        start(store, human, a, &b.identity());
        let meta = a.queued.remove(0).meta;
        on_runs(store, a, |h, runs| run::on_sent(h, runs, &meta).unwrap());
        assert_eq!(queued(a), ["control.sas_reveal"]);
    };
    let given_up: Ends = |store, human, a, b, _| {
        let run_id = start(store, human, a, &b.identity());
        let group_id = a.group_id();
        on_runs(store, a, |h, runs| {
            run::cancel(human, h, runs, &group_id, &run_id).unwrap();
        });
    };
    let mismatch: Ends = |store, human, a, b, _| {
        let run_id = start(store, human, a, &b.identity());
        let group_id = a.group_id();
        on_runs(store, a, |h, runs| {
            run::mismatch(human, h, runs, &group_id, Some(&run_id)).unwrap();
        });
    };
    let cancelled: Ends = |store, _, a, b, theirs| {
        let cancel = ceremony(b, "control.sas_cancel", &a.identity(), theirs);
        hear(store, a, (&b.identity(), &b.instance()), &cancel);
    };
    let epoch: Ends = |store, _, a, _, _| {
        a.epoch = Some(a.group.epoch() + 1);
        let group_id = a.group_id();
        on_runs(store, a, |h, runs| {
            run::on_epoch_changed(h, runs, &group_id, None).unwrap();
        });
        a.epoch = None;
    };
    let forgotten: Ends = |store, _, a, _, _| {
        let group_id = a.group_id();
        store
            .transaction(|tx| store::membership::delete_data(tx, &group_id))
            .unwrap();
    };
    for (what, ends) in [
        ("answered", answered),
        ("the human gave the run up", given_up),
        ("the human reported a mismatch", mismatch),
        ("the peer cancelled it", cancelled),
        ("the epoch changed", epoch),
        ("the group's rows were deleted", forgotten),
    ] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let theirs = Rng::for_test("sas-e2e/theirs").array::<32>().unwrap();
        let commit = ceremony(&b, "control.sas_commit", &a.identity(), &theirs);
        hear(&store, &mut a, (&b.identity(), &b.instance()), &commit);
        assert_eq!(stored(&store).len(), 1, "{what}");
        ends(&store, &human, &mut a, &b, &theirs);
        assert_eq!(stored(&store), [], "{what}");
        restarted(&store, &mut a);
        a.queued.clear();
        let run_a = start(&store, &human, &mut a, &b.identity());
        let view = view(&store, &human, &mut a, &run_a);
        assert_eq!(view["state"], "waiting", "{what}: {view}");
    }
}

/// An instance's newer commitment takes the place of its older one, also
/// after a restart, and asks the human no second time. One that comes while a
/// run waits for another instance isn't held, but the older one is over.
#[test]
fn a_newer_commitment_replaces_the_one_held() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let rng = Rng::for_test("sas-e2e/newer");
    let (a_id, b_id, b_instance) = (a.identity(), b.identity(), b.instance());
    let next = |a: &mut Side| {
        let c = rng.array::<32>().unwrap();
        let commit = ceremony(&b, "control.sas_commit", &a_id, &c);
        hear(&store, a, (&b_id, &b_instance), &commit);
        SqlValue::Blob(c.to_vec())
    };
    next(&mut a);
    restarted(&store, &mut a);
    let newer = next(&mut a);
    assert_eq!(stored(&store), [newer]);
    assert_eq!(told(&a), ["sas_requested"]);
    // The human compares with the peer's other instance.
    let replica = replica_of(&b);
    a.replica = Some((b_id.clone(), replica.clone()));
    let group_id = a.group_id();
    on_runs(&store, &mut a, |h, runs| {
        run::start(&human, h, runs, &group_id, &b_id, Some(&replica), false).unwrap();
    });
    assert_eq!(stored(&store).len(), 1, "that run doesn't pair with it");
    next(&mut a);
    assert_eq!(stored(&store), []);
}

/// A held commitment is used for 600 s by this daemon's clock, across a
/// restart too, and the timer is due when they are over.
#[test]
fn a_held_commitment_lasts_600_s_across_a_restart() {
    for (after, state) in [(599, "exchanging"), (600, "waiting")] {
        let (mut a, b, clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let theirs = Rng::for_test("sas-e2e/theirs").array::<32>().unwrap();
        let commit = ceremony(&b, "control.sas_commit", &a.identity(), &theirs);
        hear(&store, &mut a, (&b.identity(), &b.instance()), &commit);
        let received = on_runs(&store, &mut a, |h, _| h.now());
        assert_eq!(step(&store, &mut a), Some(received + 600));
        restarted(&store, &mut a);
        clock.advance(Duration::from_secs(after));
        // Checked when it is used, whether or not the timer came first.
        let run_a = start(&store, &human, &mut a, &b.identity());
        let view = view(&store, &human, &mut a, &run_a);
        assert_eq!(view["state"], state, "after {after} s: {view}");
        assert_eq!(stored(&store).len(), usize::from(after < 600));
    }
    // With no run to use it, the timer's pass drops it.
    let (mut a, b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let theirs = Rng::for_test("sas-e2e/theirs").array::<32>().unwrap();
    let commit = ceremony(&b, "control.sas_commit", &a.identity(), &theirs);
    hear(&store, &mut a, (&b.identity(), &b.instance()), &commit);
    restarted(&store, &mut a);
    clock.advance(Duration::from_secs(600));
    assert_eq!(step(&store, &mut a), None, "nothing is left to do");
    assert_eq!(stored(&store), []);
}

/// The clock was set while the daemon was down. Set back, by a second as a
/// time sync does or by a day, the commitment is still held, and counts
/// 600 s from when that is noticed. Set forward past its time, it is dropped.
#[test]
fn a_clock_that_was_set_neither_drops_a_held_commitment_early_nor_keeps_it_for_good() {
    for back in [1, 3600, 86_400] {
        let (mut a, b, clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        clock.advance(Duration::from_hours(48));
        let theirs = Rng::for_test("sas-e2e/theirs").array::<32>().unwrap();
        let commit = ceremony(&b, "control.sas_commit", &a.identity(), &theirs);
        hear(&store, &mut a, (&b.identity(), &b.instance()), &commit);
        restarted(&store, &mut a);
        clock.set(clock.now() - Duration::from_secs(back));
        let now = on_runs(&store, &mut a, |h, _| h.now());
        assert_eq!(step(&store, &mut a), Some(now + 600), "set back {back} s");
        let run_a = start(&store, &human, &mut a, &b.identity());
        let paired = view(&store, &human, &mut a, &run_a);
        assert_eq!(paired["state"], "exchanging", "set back {back} s: {paired}");
        restarted(&store, &mut a);
        // Looking again doesn't start the 600 s again.
        clock.advance(Duration::from_secs(599));
        assert_eq!(step(&store, &mut a), Some(now + 600), "set back {back} s");
        assert_eq!(stored(&store).len(), 1, "set back {back} s");
        clock.advance(Duration::from_secs(1));
        step(&store, &mut a);
        assert_eq!(stored(&store), [], "set back {back} s");
    }
    let (mut a, b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let theirs = Rng::for_test("sas-e2e/theirs").array::<32>().unwrap();
    let commit = ceremony(&b, "control.sas_commit", &a.identity(), &theirs);
    hear(&store, &mut a, (&b.identity(), &b.instance()), &commit);
    restarted(&store, &mut a);
    clock.set(clock.now() + Duration::from_hours(1));
    step(&store, &mut a);
    assert_eq!(stored(&store), []);
}

/// The commitment is held by the transaction that handles its message: a
/// crash before it takes effect leaves nothing, and the message, handled
/// again, is held once.
#[test]
fn a_commitment_is_held_with_its_messages_transaction() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let theirs = Rng::for_test("sas-e2e/theirs").array::<32>().unwrap();
    let (a_id, b_id, b_instance) = (a.identity(), b.identity(), b.instance());
    let commit = ceremony(&b, "control.sas_commit", &a_id, &theirs);
    let (group_id, epoch) = (a.group_id(), a.group.epoch());
    let mut runs = Runs::new();
    let crashed = store.transaction(|tx| {
        let mut host = RealHost {
            tx,
            me: a_id.clone(),
            instance: a.instance(),
            side: &mut a,
        };
        let h = &mut host;
        run::on_message(h, &mut runs, &group_id, &b_id, &b_instance, epoch, &commit).unwrap();
        Err::<(), _>(StorageError::Backend("disk".into()))
    });
    assert!(crashed.is_err());
    assert_eq!(stored(&store), []);
    restarted(&store, &mut a);
    for _ in 0..2 {
        hear(&store, &mut a, (&b_id, &b_instance), &commit);
        restarted(&store, &mut a);
    }
    assert_eq!(stored(&store), [SqlValue::Blob(theirs.to_vec())]);
}

/// A group has at most 49 other instances, so at most 49 commitments are held
/// for it. One more is refused, and asks the human nothing; an instance that
/// has one held can still replace it.
#[test]
fn a_group_holds_at_most_49_commitments() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (a_id, b_id) = (a.identity(), b.identity());
    let rng = Rng::for_test("sas-e2e/many");
    let send = |a: &mut Side, instance: u64| {
        let c = rng.array::<32>().unwrap();
        let commit = ceremony(&b, "control.sas_commit", &a_id, &c);
        let from = hex16(instance);
        let commit = from_instance(commit, &from);
        hear(&store, a, (&b_id, &from), &commit);
        SqlValue::Blob(c.to_vec())
    };
    for instance in 0..49 {
        send(&mut a, instance);
    }
    let refused = send(&mut a, 49);
    let held = stored(&store);
    assert_eq!((held.len(), told(&a).len()), (49, 49));
    assert!(!held.contains(&refused));
    let newer = send(&mut a, 7);
    let held = stored(&store);
    assert_eq!((held.len(), told(&a).len()), (49, 49));
    assert!(held.contains(&newer));
}

/// A reveal whose commitment never came is out of order, before a restart
/// and after one: nothing is held that would excuse it.
#[test]
fn a_reveal_without_its_commitment_still_warns_after_a_restart() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    restarted(&store, &mut a);
    let (a_id, b_id) = (a.identity(), b.identity());
    let run_a = start(&store, &human, &mut a, &b_id);
    let nonce = Rng::for_test("sas-e2e/theirs").array::<32>().unwrap();
    let mut reveal = ceremony(&b, "control.sas_reveal", &a_id, &nonce);
    reveal.insert(
        "body".into(),
        json!({
            "epoch": b.group.epoch(),
            "nonce": b64(&nonce),
            "answers": a.queued[0].inner["body"]["commitment"],
        }),
    );
    hear(&store, &mut a, (&b_id, &b.instance()), &reveal);
    let view = view(&store, &human, &mut a, &run_a);
    assert_eq!(
        (&view["reason"], &view["warning"]),
        (&json!("out_of_order"), &json!(true)),
        "{view}"
    );
}

/// The peer revealed: its commitment is spent, whichever of this side's
/// commitments the reveal answers. After a restart the next run waits for a
/// new one instead of pairing with it, which could only end in a warning.
#[test]
fn a_commitment_whose_reveal_came_is_not_paired_after_a_restart() {
    for before_the_restart in [true, false] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let (run_a, theirs) = paired_unrevealed(&store, &human, &mut a, &b);
        let (a_id, b_id, b_instance) = (a.identity(), b.identity(), b.instance());
        assert_eq!(stored(&store), [SqlValue::Blob(theirs.to_vec())]);
        let mut reveal = ceremony(&b, "control.sas_reveal", &a_id, &theirs);
        reveal.insert(
            "body".into(),
            json!({
                "epoch": b.group.epoch(),
                "nonce": b64(&Rng::for_test("sas-e2e/nonce").array::<32>().unwrap()),
                "answers": a.queued[0].inner["body"]["commitment"],
            }),
        );
        if before_the_restart {
            hear(&store, &mut a, (&b_id, &b_instance), &reveal);
            assert_eq!(view(&store, &human, &mut a, &run_a)["warning"], true);
        }
        restarted(&store, &mut a);
        if !before_the_restart {
            hear(&store, &mut a, (&b_id, &b_instance), &reveal);
        }
        assert_eq!(stored(&store), []);
        let again = start(&store, &human, &mut a, &b_id);
        let view = view(&store, &human, &mut a, &again);
        assert_eq!(view["state"], "waiting", "{view}");
    }
}

/// Only a reveal of the very instance that sent the held commitment, to this
/// side and in this epoch, drops it. One of another instance or of another
/// member, one for somebody else, one of another epoch and one that is no
/// reveal at all leave it held: the next run pairs with it.
#[test]
fn a_reveal_that_isnt_its_senders_leaves_a_commitment_held() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let rng = Rng::for_test("sas-e2e/not-its-senders");
    let (theirs, nonce) = (rng.array::<32>().unwrap(), rng.array::<32>().unwrap());
    let (a_id, b_id, b_instance) = (a.identity(), b.identity(), b.instance());
    let replica = replica_of(&b);
    let commit = ceremony(&b, "control.sas_commit", &a_id, &theirs);
    hear(&store, &mut a, (&b_id, &b_instance), &commit);
    let mut reveal = ceremony(&b, "control.sas_reveal", &a_id, &theirs);
    let body = |epoch: u64| json!({"epoch": epoch, "nonce": b64(&nonce), "answers": b64(&theirs)});
    let epoch = b.group.epoch();
    reveal.insert("body".into(), body(epoch));
    let with = |key: &str, value: Value| {
        let mut inner = reveal.clone();
        inner.insert(key.into(), value);
        inner
    };
    let held = [SqlValue::Blob(theirs.to_vec())];
    let other = "ac:v0:another-member";
    for (what, from, inner) in [
        (
            "another instance of the member",
            (b_id.as_str(), replica.as_str()),
            from_instance(reveal.clone(), &replica),
        ),
        (
            "another member with that instance id",
            (other, b_instance.as_str()),
            with("sender", json!(other)),
        ),
        (
            "naming the instance inside only",
            (b_id.as_str(), replica.as_str()),
            reveal.clone(),
        ),
        (
            "to another member",
            (b_id.as_str(), b_instance.as_str()),
            with("to", json!([other])),
        ),
        (
            "of another epoch",
            (b_id.as_str(), b_instance.as_str()),
            with("body", body(epoch + 1)),
        ),
        (
            "without a nonce",
            (b_id.as_str(), b_instance.as_str()),
            with("body", json!({"epoch": epoch, "answers": b64(&theirs)})),
        ),
    ] {
        hear(&store, &mut a, from, &inner);
        assert_eq!(stored(&store), held, "{what}");
    }
    let run_a = start(&store, &human, &mut a, &b_id);
    let paired = view(&store, &human, &mut a, &run_a);
    assert_eq!(paired["state"], "exchanging", "{paired}");
}

/// A reveal that drops a held commitment excuses nothing: the run that starts
/// next is unpaired, and a reveal for it without a new commitment is out of
/// order, with a warning.
#[test]
fn a_reveal_that_dropped_a_commitment_still_leaves_the_next_one_out_of_order() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let rng = Rng::for_test("sas-e2e/early");
    let (theirs, nonce) = (rng.array::<32>().unwrap(), rng.array::<32>().unwrap());
    let (a_id, b_id, b_instance) = (a.identity(), b.identity(), b.instance());
    let commit = ceremony(&b, "control.sas_commit", &a_id, &theirs);
    hear(&store, &mut a, (&b_id, &b_instance), &commit);
    let reveal = |answers: Value| {
        let mut inner = ceremony(&b, "control.sas_reveal", &a_id, &theirs);
        let body = json!({"epoch": b.group.epoch(), "nonce": b64(&nonce), "answers": answers});
        inner.insert("body".into(), body);
        inner
    };
    let early = reveal(json!(b64(&nonce)));
    hear(&store, &mut a, (&b_id, &b_instance), &early);
    assert_eq!(stored(&store), []);
    let run_a = start(&store, &human, &mut a, &b_id);
    let own = a.queued[0].inner["body"]["commitment"].clone();
    hear(&store, &mut a, (&b_id, &b_instance), &reveal(own));
    let view = view(&store, &human, &mut a, &run_a);
    assert_eq!(
        (&view["reason"], &view["warning"]),
        (&json!("out_of_order"), &json!(true)),
        "{view}"
    );
    assert_eq!(queued(&a), ["control.sas_commit"], "nothing revealed");
}

/// A reveal that drops a held commitment uses up the sender's budget as a
/// cancel does, so alternating the two asks the human no more often. Once the
/// budget is spent, the commitment stays held. A reveal that a run then uses
/// counts once.
#[test]
fn a_reveal_that_drops_a_commitment_uses_up_the_senders_budget() {
    let asked = [
        ("control.sas_cancel", BUDGET / 2),
        ("control.sas_reveal", BUDGET / 2),
    ];
    for (kind, prompts) in asked {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let rng = Rng::for_test("sas-e2e/reveal-budget");
        let (a_id, b_id, b_instance) = (a.identity(), b.identity(), b.instance());
        for _ in 0..2 * BUDGET {
            let c = rng.array::<32>().unwrap();
            let commit = ceremony(&b, "control.sas_commit", &a_id, &c);
            hear(&store, &mut a, (&b_id, &b_instance), &commit);
            let mut drops = ceremony(&b, kind, &a_id, &c);
            let body = drops["body"].as_object_mut().unwrap();
            body.insert("answers".into(), json!(b64(&c)));
            body.insert("nonce".into(), json!(b64(&c)));
            hear(&store, &mut a, (&b_id, &b_instance), &drops);
        }
        assert_eq!(told(&a).len(), prompts, "{kind}");
    }
    // The run's own reveal, with its commitment still held, counts once: the
    // commitment and it leave the budget for as many more prompts.
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (a_id, b_id, b_instance) = (a.identity(), b.identity(), b.instance());
    let (run_a, theirs) = paired_unrevealed(&store, &human, &mut a, &b);
    let mut reveal = ceremony(&b, "control.sas_reveal", &a_id, &theirs);
    let own = a.queued[0].inner["body"]["commitment"].clone();
    let body = reveal["body"].as_object_mut().unwrap();
    body.insert("answers".into(), own);
    body.insert("nonce".into(), json!(b64(&theirs)));
    hear(&store, &mut a, (&b_id, &b_instance), &reveal);
    assert_eq!(view(&store, &human, &mut a, &run_a)["reason"], "bad_reveal");
    let rng = Rng::for_test("sas-e2e/after-the-reveal");
    let mut last = Vec::new();
    for _ in 0..BUDGET {
        let c = rng.array::<32>().unwrap();
        let commit = ceremony(&b, "control.sas_commit", &a_id, &c);
        hear(&store, &mut a, (&b_id, &b_instance), &commit);
        if stored(&store) == [SqlValue::Blob(c.to_vec())] {
            last.push(c);
        }
    }
    assert_eq!(last.len(), BUDGET - 2, "two were used");
}

/// A sender that used its budget while the clock was an hour ahead gets no new
/// one when that is put right, and has it again after the budget's window.
#[test]
fn a_clock_put_back_leaves_the_budget_spent_for_its_window() {
    let (mut a, b, clock) = pair_of_sides();
    let (_dir, store) = open();
    let (a_id, b_id, b_instance) = (a.identity(), b.identity(), b.instance());
    let rng = Rng::for_test("sas-e2e/clock-put-back");
    let taken = |a: &mut Side| {
        let c = rng.array::<32>().unwrap();
        let commit = ceremony(&b, "control.sas_commit", &a_id, &c);
        hear(&store, a, (&b_id, &b_instance), &commit);
        stored(&store) == [SqlValue::Blob(c.to_vec())]
    };
    let right = clock.now();
    clock.advance(Duration::from_hours(1));
    assert!((0..BUDGET).all(|_| taken(&mut a)));
    assert!(!taken(&mut a), "spent");
    clock.set(right);
    assert!(!taken(&mut a), "not reset");
    clock.advance(Duration::from_secs(BUDGET_WINDOW_SECS.unsigned_abs() - 1));
    assert!(!taken(&mut a));
    clock.advance(Duration::from_secs(1));
    assert!(taken(&mut a));
}

// -- which commitment a run answers -----------------------------------------------

/// `inner`, a commitment, saying which one it answers: what every client since
/// 0.2.1 says.
fn answering(mut inner: Map<String, Value>, answers: Value) -> Map<String, Value> {
    inner["body"]["answers"] = answers;
    inner
}

/// `from`'s naming of `answers`, which its `commitment` is paired with.
fn naming(from: &Side, to: &str, commitment: &[u8; 32], answers: &[u8; 32]) -> Map<String, Value> {
    let mut inner = ceremony(from, SAS_PAIR, to, commitment);
    inner["body"]["answers"] = json!(b64(answers));
    inner
}

/// The commitment `side` queued last.
fn committed(side: &Side) -> [u8; 32] {
    let q = side
        .queued
        .iter()
        .rfind(|q| q.inner["kind"] == "control.sas_commit")
        .unwrap();
    let text = q.inner["body"]["commitment"].as_str().unwrap();
    b64_decode(text, "c").unwrap().try_into().unwrap()
}

/// The relay takes everything `side` queued, in order; none of it arrives.
fn taken(store: &Store<SqlCipherStorage>, side: &mut Side) {
    for q in std::mem::take(&mut side.queued) {
        on_runs(store, side, |h, runs| {
            run::on_sealed(h, runs, Some(&q.meta)).unwrap();
            run::on_sent(h, runs, &q.meta).unwrap();
        });
    }
}

fn give_up(store: &Store<SqlCipherStorage>, human: &Human<'_>, side: &mut Side, run_id: &str) {
    let group_id = side.group_id();
    on_runs(store, side, |h, runs| {
        run::cancel(human, h, runs, &group_id, run_id).unwrap()
    });
}

/// How a side's comparisons with the other member went: the reasons they ended
/// for, and the warnings counted.
fn ends(side: &Side) -> (Vec<&str>, usize) {
    let ends = side.told.iter().filter(|(k, _)| k == "sas_aborted");
    let warnings = ends.clone().filter(|(_, d)| d["warning"] == true).count();
    (
        ends.map(|(_, d)| d["reason"].as_str().unwrap()).collect(),
        warnings,
    )
}

/// A's human starts, gives up and starts again while B's human starts: what
/// the two send crosses on the way. A's second run must not take B's
/// commitment, which answers the first, for its own: nobody reveals to a run
/// that is over, and nobody is warned. Started once more, the comparison gives
/// a code.
#[test]
fn a_cancel_that_crosses_the_peers_commitment_warns_nobody() {
    for b_hears_first in [true, false] {
        let (mut a, mut b, _clock) = pair_of_sides();
        let (sa, sb) = (open(), open());
        let (store_a, store_b) = (&sa.1, &sb.1);
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let (a_id, b_id) = (a.identity(), b.identity());
        let first = start(store_a, &human, &mut a, &b_id);
        if b_hears_first {
            // B's commitment answers A's first, and says so.
            deliver((store_a, store_b), &mut a, &mut b, Tamper::None);
        }
        start(store_b, &human, &mut b, &a_id);
        give_up(store_a, &human, &mut a, &first);
        start(store_a, &human, &mut a, &b_id);
        // A sends all it has to before it hears that B's run ended.
        while deliver((store_b, store_a), &mut b, &mut a, Tamper::None) > 0 {
            while deliver((store_a, store_b), &mut a, &mut b, Tamper::None) > 0 {}
        }
        assert_eq!(ends(&b), (vec!["peer_cancelled"], 0), "{b_hears_first}");
        assert_eq!(ends(&a).1, 0, "{b_hears_first}");
        assert!(!told(&a).contains(&"sas_code") && !told(&b).contains(&"sas_code"));
        // What is left of A's second run or of its commitment pairs now.
        let _ = try_start(store_b, &human, &mut b, &a_id);
        let _ = try_start(store_a, &human, &mut a, &b_id);
        while deliver((store_b, store_a), &mut b, &mut a, Tamper::None)
            + deliver((store_a, store_b), &mut a, &mut b, Tamper::None)
            > 0
        {}
        for side in [&a, &b] {
            assert!(told(side).contains(&"sas_code"), "{b_hears_first}");
            assert_eq!(ends(side).1, 0, "{b_hears_first}");
        }
    }
}

/// A commitment that answers one of this member's that is over, or none that
/// ever was, is ignored: no pairing, nothing held, and the human isn't asked.
#[test]
fn a_commitment_answering_another_than_the_runs_is_ignored() {
    let rng = Rng::for_test("sas-e2e/answers-another");
    let other = b64(&rng.array::<32>().unwrap());
    let values = [json!(other), json!(""), json!("not base64url!"), json!(7)];
    for (under_way, answers) in [true, false]
        .iter()
        .flat_map(|u| values.iter().map(move |v| (*u, v)))
    {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let run_a = under_way.then(|| start(&store, &human, &mut a, &b.identity()));
        let before = (a.queued.len(), a.told.len());
        let commit = ceremony(
            &b,
            "control.sas_commit",
            &a.identity(),
            &rng.array().unwrap(),
        );
        receive(&store, &b, &mut a, &answering(commit, answers.clone()));
        assert_eq!((a.queued.len(), a.told.len()), before, "{answers}");
        assert_eq!(stored(&store), [], "{answers}");
        if let Some(run_a) = run_a {
            assert_eq!(view(&store, &human, &mut a, &run_a)["state"], "waiting");
        }
        assert!(a.errors.is_empty());
    }
}

/// The reveal waits until the peer has named this run's commitment. Until
/// then a naming of another commitment, of another run of the peer, from
/// another instance, for another member or from another epoch does nothing,
/// and however many there are, they use up nothing of the peer's budget.
#[test]
fn the_reveal_waits_until_the_peer_names_this_runs_commitment() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (a_id, b_id, b_instance) = (a.identity(), b.identity(), b.instance());
    let rng = Rng::for_test("sas-e2e/naming");
    let (theirs, other) = (rng.array::<32>().unwrap(), rng.array::<32>().unwrap());
    let run_a = start(&store, &human, &mut a, &b_id);
    let ours = committed(&a);
    taken(&store, &mut a);
    let commit = ceremony(&b, "control.sas_commit", &a_id, &theirs);
    receive(&store, &b, &mut a, &answering(commit, Value::Null));
    let v = view(&store, &human, &mut a, &run_a);
    assert_eq!(
        (&v["state"], &v["unpaired"]),
        (&json!("exchanging"), &json!(false))
    );
    // It names theirs, which its own commitment couldn't, and reveals nothing.
    assert_eq!(queued(&a), [SAS_PAIR]);
    let body = a.queued.remove(0).inner["body"].clone();
    assert_eq!(
        body,
        json!({"answers": b64(&theirs), "commitment": b64(&ours), "epoch": a.group.epoch()})
    );
    let right = naming(&b, &a_id, &theirs, &ours);
    let mut earlier = right.clone();
    earlier["body"]["epoch"] = json!(b.group.epoch() + 1);
    let mut unread = right.clone();
    unread["body"]["answers"] = Value::Null;
    let replica = replica_of(&b);
    let told_before = a.told.len();
    for _ in 0..2 * BUDGET {
        for (inner, instance) in [
            (naming(&b, &a_id, &theirs, &other), &b_instance),
            (naming(&b, &a_id, &other, &ours), &b_instance),
            (from_instance(right.clone(), &replica), &replica),
            (naming(&b, &b_id, &theirs, &ours), &b_instance),
            (earlier.clone(), &b_instance),
            (unread.clone(), &b_instance),
        ] {
            hear(&store, &mut a, (&b_id, instance), &inner);
        }
    }
    let own = naming(&a, &a_id, &theirs, &ours);
    let own_replica = replica_of(&a);
    hear(
        &store,
        &mut a,
        (&a_id, &own_replica),
        &from_instance(own, &own_replica),
    );
    assert_eq!(queued(&a), Vec::<&str>::new());
    assert_eq!(a.told.len(), told_before);
    receive(&store, &b, &mut a, &right);
    assert_eq!(queued(&a), [SAS_REVEAL]);
    // Heard again it queues no second reveal.
    receive(&store, &b, &mut a, &right);
    assert_eq!(queued(&a), [SAS_REVEAL]);
    assert_eq!(a.queued[0].inner["body"]["answers"], b64(&theirs));
    // The peer's budget is left: its cancel still counts.
    receive(
        &store,
        &b,
        &mut a,
        &ceremony(&b, "control.sas_cancel", &a_id, &theirs),
    );
    assert_eq!(ends(&a), (vec!["peer_cancelled"], 0));
    assert!(a.errors.is_empty());
}

/// Named before the relay took this run's commitment, the reveal still waits
/// for that.
#[test]
fn a_named_run_still_waits_for_its_commitment_to_be_accepted() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let theirs = Rng::for_test("sas-e2e/early").array::<32>().unwrap();
    start(&store, &human, &mut a, &b.identity());
    let commit = ceremony(&b, "control.sas_commit", &a.identity(), &theirs);
    let ours = json!(b64(&committed(&a)));
    receive(&store, &b, &mut a, &answering(commit, ours));
    // It named ours itself: there is nothing to tell it, and nothing to hold.
    assert_eq!(queued(&a), ["control.sas_commit"]);
    assert_eq!(stored(&store), []);
    let meta = a.queued.remove(0).meta;
    on_runs(&store, &mut a, |h, runs| {
        run::on_sent(h, runs, &meta).unwrap()
    });
    assert_eq!(queued(&a), [SAS_REVEAL]);
}

/// The peer's reveal names this run's commitment, once it opens the paired
/// one. One that doesn't ends the run, and nothing is revealed to it.
#[test]
fn a_reveal_names_the_commitment_only_if_it_opens_the_peers() {
    for opens in [true, false] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let (a_id, b_id) = (a.identity(), b.identity());
        let nonce = Rng::for_test("sas-e2e/reveal-names").array::<32>().unwrap();
        let theirs = core_sas::commitment(
            a.group.group_id(),
            a.group.epoch(),
            &b_id,
            b.client.instance().instance_id(),
            &a_id,
            &nonce,
        );
        let run_a = start(&store, &human, &mut a, &b_id);
        let ours = committed(&a);
        taken(&store, &mut a);
        let commit = ceremony(&b, "control.sas_commit", &a_id, &theirs);
        receive(&store, &b, &mut a, &answering(commit, Value::Null));
        a.queued.clear();
        let mut reveal = ceremony(&b, SAS_REVEAL, &a_id, &theirs);
        let shown = if opens { nonce } else { theirs };
        reveal["body"] =
            json!({"answers": b64(&ours), "epoch": b.group.epoch(), "nonce": b64(&shown)});
        receive(&store, &b, &mut a, &reveal);
        if opens {
            assert_eq!(queued(&a), [SAS_REVEAL]);
            taken(&store, &mut a);
            assert_eq!(view(&store, &human, &mut a, &run_a)["state"], "done");
        } else {
            assert_eq!(queued(&a), Vec::<&str>::new());
            assert_eq!(ends(&a), (vec!["bad_reveal"], 1));
        }
    }
}

/// A peer that commits and never names this run's commitment gets no nonce,
/// and doesn't avoid what a peer that never commits causes: the notice after
/// 60 s, and the warning if its human says that it started.
#[test]
fn a_peer_that_never_names_the_commitment_counts_as_not_paired() {
    for says_started in [false, true] {
        let (mut a, b, clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let (group_id, a_id) = (a.group_id(), a.identity());
        let theirs = Rng::for_test("sas-e2e/never-names").array::<32>().unwrap();
        let run_a = start(&store, &human, &mut a, &b.identity());
        taken(&store, &mut a);
        let commit = ceremony(&b, "control.sas_commit", &a_id, &theirs);
        receive(&store, &b, &mut a, &answering(commit, Value::Null));
        clock.advance(Duration::from_secs(59));
        step(&store, &mut a);
        assert!(!told(&a).contains(&"sas_unpaired"));
        clock.advance(Duration::from_secs(1));
        step(&store, &mut a);
        assert!(told(&a).contains(&"sas_unpaired"));
        let v = view(&store, &human, &mut a, &run_a);
        assert_eq!(v["unpaired"], true, "{v}");
        assert!(v["unpaired_text"].is_string(), "{v}");
        if says_started {
            on_runs(&store, &mut a, |h, runs| {
                run::peer_started(&human, h, runs, &group_id, &run_a).unwrap()
            });
        }
        clock.advance(Duration::from_secs(540));
        step(&store, &mut a);
        assert_eq!(ends(&a), (vec!["timed_out"], says_started.into()));
        assert!(view(&store, &human, &mut a, &run_a)["unpaired_text"].is_string());
        assert_eq!(queued(&a), [SAS_PAIR, "control.sas_cancel"][1..]);
    }
}

/// A run that ends with its reveal queued and not sealed withdraws both: the
/// reveal is never sent, and the peer is told that the commitment is over,
/// whatever ended the run.
#[test]
fn a_run_that_ends_before_its_reveal_is_sealed_withdraws_its_commitment() {
    type Ends = fn(&Store<SqlCipherStorage>, &Human<'_>, &mut Side, &Side, &str, &FakeClock);
    let ways: [(&str, Ends); 4] = [
        ("cancelled", |store, human, a, _, run_a, _| {
            give_up(store, human, a, run_a);
        }),
        ("timed_out", |store, _, a, _, _, clock| {
            clock.advance(Duration::from_secs(600));
            step(store, a);
        }),
        ("peer_cancelled", |store, _, a, b, _, _| {
            let theirs = Rng::for_test("sas-e2e/withdraws").array().unwrap();
            let cancel = ceremony(b, "control.sas_cancel", &a.identity(), &theirs);
            receive(store, b, a, &cancel);
        }),
        ("peer_restarted", |store, _, a, b, _, _| {
            let next = Rng::for_test("sas-e2e/withdraws-next").array().unwrap();
            let commit = ceremony(b, "control.sas_commit", &a.identity(), &next);
            receive(store, b, a, &answering(commit, Value::Null));
        }),
    ];
    for (reason, end) in ways {
        for sealed in [false, true] {
            let (mut a, b, clock) = pair_of_sides();
            let (_dir, store) = open();
            let (digest, token) = human_token();
            let human = digest.admit(&token).unwrap();
            let theirs = Rng::for_test("sas-e2e/withdraws").array().unwrap();
            let run_a = start(&store, &human, &mut a, &b.identity());
            let ours = committed(&a);
            taken(&store, &mut a);
            let commit = ceremony(&b, "control.sas_commit", &a.identity(), &theirs);
            receive(&store, &b, &mut a, &answering(commit, json!(b64(&ours))));
            assert_eq!(queued(&a), [SAS_REVEAL], "{reason}");
            if sealed {
                taken(&store, &mut a);
            }
            end(&store, &human, &mut a, &b, &run_a, &clock);
            assert!(a.errors.is_empty(), "{reason}: {:?}", a.errors);
            if sealed {
                // The nonce is spent: nothing is withdrawn, and the peer's
                // cancel comes too late to count.
                assert_eq!(queued(&a), Vec::<&str>::new(), "{reason}");
                let ended = reason != "peer_cancelled";
                assert_eq!(ends(&a).0.len(), usize::from(ended), "{reason}");
                assert_eq!(ends(&a).1, usize::from(ended && reason != "cancelled"));
                continue;
            }
            assert_eq!(ends(&a), (vec![reason], 0), "{reason}");
            assert_eq!(queued(&a), ["control.sas_cancel"], "{reason}");
            assert_eq!(a.queued[0].inner["body"]["commitment"], b64(&ours));
        }
    }
}

/// The paired peer commits again, naming this run's commitment: the run ends,
/// and that commitment with it, so what names it isn't held for a next run.
#[test]
fn a_second_commitment_that_names_the_ended_run_is_not_held() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let rng = Rng::for_test("sas-e2e/second-names");
    start(&store, &human, &mut a, &b.identity());
    let ours = json!(b64(&committed(&a)));
    taken(&store, &mut a);
    let a_id = a.identity();
    for answers in [Value::Null, ours] {
        let commit = ceremony(&b, "control.sas_commit", &a_id, &rng.array().unwrap());
        receive(&store, &b, &mut a, &answering(commit, answers));
    }
    assert_eq!(ends(&a), (vec!["peer_restarted"], 0));
    assert_eq!(stored(&store), []);
    assert!(!told(&a).contains(&"sas_requested"));
}

/// Whether a held commitment's sender names what it answers is kept with it
/// over a restart: the next run says which commitment it answers and reveals
/// only once named, or at once to a peer that can't name (up to 0.2.1).
#[test]
fn a_held_commitment_keeps_whether_its_sender_names_over_a_restart() {
    for says in [true, false] {
        let (mut a, b, _clock) = pair_of_sides();
        let (_dir, store) = open();
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let theirs = Rng::for_test("sas-e2e/held-names").array::<32>().unwrap();
        let mut commit = ceremony(&b, "control.sas_commit", &a.identity(), &theirs);
        if says {
            commit = answering(commit, Value::Null);
        }
        receive(&store, &b, &mut a, &commit);
        assert_eq!(told(&a), ["sas_requested"]);
        let a_id = a.identity();
        restarted(&store, &mut a);
        start(&store, &human, &mut a, &b.identity());
        let ours = committed(&a);
        assert_eq!(a.queued[0].inner["body"]["answers"], b64(&theirs));
        taken(&store, &mut a);
        if says {
            assert_eq!(queued(&a), Vec::<&str>::new(), "not named yet");
            receive(&store, &b, &mut a, &naming(&b, &a_id, &theirs, &ours));
        }
        assert_eq!(queued(&a), [SAS_REVEAL], "{says}");
    }
}

/// A naming that arrives after a restart is for a run that is gone: neither
/// it, nor the next run, reveals to it.
#[test]
fn a_naming_that_arrives_after_a_restart_does_nothing() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let theirs = Rng::for_test("sas-e2e/late-naming").array::<32>().unwrap();
    start(&store, &human, &mut a, &b.identity());
    let ours = committed(&a);
    taken(&store, &mut a);
    let commit = ceremony(&b, "control.sas_commit", &a.identity(), &theirs);
    receive(&store, &b, &mut a, &answering(commit, Value::Null));
    restarted(&store, &mut a);
    assert_eq!(queued(&a), ["control.sas_cancel"]);
    a.queued.clear();
    let late = naming(&b, &a.identity(), &theirs, &ours);
    receive(&store, &b, &mut a, &late);
    assert_eq!(queued(&a), Vec::<&str>::new());
    start(&store, &human, &mut a, &b.identity());
    taken(&store, &mut a);
    receive(&store, &b, &mut a, &late);
    assert_eq!(queued(&a), Vec::<&str>::new());
    assert!(a.errors.is_empty());
}

/// Another instance of this identity compares with the peer, whatever its
/// commitment answers: a run here is refused.
#[test]
fn another_instances_commitment_counts_whatever_it_answers() {
    let (mut a, b, _clock) = pair_of_sides();
    let (_dir, store) = open();
    let (digest, token) = human_token();
    let human = digest.admit(&token).unwrap();
    let (a_id, b_id) = (a.identity(), b.identity());
    let rng = Rng::for_test("sas-e2e/sibling-answers");
    let replica = replica_of(&a);
    let commit = ceremony(&a, "control.sas_commit", &b_id, &rng.array().unwrap());
    let answers = json!(b64(&rng.array::<32>().unwrap()));
    let commit = from_instance(answering(commit, answers), &replica);
    hear(&store, &mut a, (&a_id, &replica), &commit);
    assert_eq!(
        try_start(&store, &human, &mut a, &b_id),
        Err("conflict".into())
    );
}

/// `side` as 0.2.1 sends and hears: its commitments don't say what they
/// answer, and it doesn't know a naming.
fn as_0_2_1(side: &mut Side) {
    side.queued.retain(|q| q.inner["kind"] != SAS_PAIR);
    for q in &mut side.queued {
        if q.inner["kind"] == "control.sas_commit" {
            q.inner["body"].as_object_mut().unwrap().remove("answers");
        }
    }
}

/// With a peer up to 0.2.1 a comparison goes as before, whoever starts first: this
/// side reveals without being named, and sends no naming.
#[test]
fn a_peer_that_cant_name_a_commitment_still_gets_a_code() {
    for a_first in [true, false] {
        let (mut a, mut b, _clock) = pair_of_sides();
        let (sa, sb) = (open(), open());
        let (store_a, store_b) = (&sa.1, &sb.1);
        let (digest, token) = human_token();
        let human = digest.admit(&token).unwrap();
        let (a_id, b_id) = (a.identity(), b.identity());
        if a_first {
            start(store_a, &human, &mut a, &b_id);
            as_0_2_1(&mut a); // what 0.2.1 reads of it
            deliver((store_a, store_b), &mut a, &mut b, Tamper::None);
            start(store_b, &human, &mut b, &a_id);
        } else {
            start(store_b, &human, &mut b, &a_id);
            as_0_2_1(&mut b);
            deliver((store_b, store_a), &mut b, &mut a, Tamper::None);
            start(store_a, &human, &mut a, &b_id);
        }
        loop {
            assert!(!queued(&a).contains(&SAS_PAIR));
            as_0_2_1(&mut a);
            as_0_2_1(&mut b);
            let moved = deliver((store_a, store_b), &mut a, &mut b, Tamper::None);
            as_0_2_1(&mut b);
            if moved + deliver((store_b, store_a), &mut b, &mut a, Tamper::None) == 0 {
                break;
            }
        }
        for side in [&a, &b] {
            assert!(told(side).contains(&"sas_code"), "{a_first}");
            assert_eq!(ends(side), (vec![], 0), "{a_first}");
        }
    }
}
