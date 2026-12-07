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

use agentconnect_core::clock::FakeClock;
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::group::{Client, Event, Group};
use agentconnect_core::rng::Rng;
use agentconnect_core::sas::{self as core_sas, SasNonce};
use agentconnect_core::{Identity, Invite, InviteMeta, MemoryStore};
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::platform::{KeyStore, MemoryKeyStore, SqlCipherStorage, Tx};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::sas::label;
use agentconnect_runtime::sas::run::{self, Code, Error, Host, Runs};
use agentconnect_runtime::store::{MemberRow, Store};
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

    fn me(&self) -> &str {
        &self.me
    }

    fn instance(&self) -> &str {
        &self.instance
    }

    fn random_id(&mut self) -> String {
        b64(&self.side.ids.array::<16>().unwrap())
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
        by.sort_by(|a, b| a.identity.cmp(&b.identity));
        Ok(by)
    }

    fn core_epoch(&mut self, group_id: &str) -> u64 {
        if group_id == self.side.group_id() {
            self.side.group.epoch()
        } else {
            0
        }
    }

    fn has_pending_commit(&mut self, group_id: &str) -> Result<bool, Error> {
        self.ours(group_id)?;
        Ok(self.side.group.has_pending_commit())
    }

    fn has_pending_proposals(&mut self, group_id: &str) -> Result<bool, Error> {
        self.ours(group_id)?;
        Ok(self.side.group.has_pending_proposals())
    }

    fn sas_nonce(&mut self) -> Result<SasNonce, Error> {
        SasNonce::generate(self.side.client.rng()).map_err(|e| core(&e))
    }

    fn sas_commitment(
        &mut self,
        group_id: &str,
        peer: &str,
        nonce: &SasNonce,
    ) -> Result<[u8; 32], Error> {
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

    fn set_verified(
        &mut self,
        _group_id: &str,
        _identity: &str,
        _epoch: Option<u64>,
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

    fn drop_queued_sas(&mut self) -> Result<(), Error> {
        Ok(())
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
/// order), and hand them to `to`, changed as `tamper` says.
fn deliver(
    store: &Store<SqlCipherStorage>,
    from: &mut Side,
    to: &mut Side,
    tamper: Tamper,
) -> usize {
    let queued = std::mem::take(&mut from.queued);
    let (sender, instance) = (from.identity(), from.instance());
    for q in &queued {
        // The runs are the side's own; they are taken out for the call.
        let mut runs = std::mem::take(&mut from.runs);
        act(store, from, |h| {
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
        act(store, to, |h| {
            let group_id = h.side.group_id();
            run::on_message(
                h,
                &mut runs,
                &group_id,
                &sender,
                &from_instance,
                epoch,
                &inner,
            )
            .unwrap();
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
    let (mut a, mut b, _clock) = pair_of_sides();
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
        nonce_b = nonce_b.or(revealed(&b));
        let moved =
            deliver(store_a, &mut a, &mut b, a_to_b) + deliver(store_b, &mut b, &mut a, b_to_a);
        if moved == 0 {
            break;
        }
    }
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
    // A's commitment reaches B changed: A's honest reveal doesn't match it.
    let (_, vb, _, _) = exchange(Tamper::Commitment, Tamper::None);
    assert_eq!(vb["state"], "aborted", "{vb}");
    assert_eq!(vb["reason"], "bad_reveal");
    assert!(vb.get("sas").is_none());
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
        deliver(&sa.1, &mut a, &mut b, Tamper::None);
        deliver(&sb.1, &mut b, &mut a, Tamper::None);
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
