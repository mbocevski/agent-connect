//! The node over a copy of the Python runtime's data directory, for the
//! node's own unit tests.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::data_dir::{DAEMON_DB, DB_KEY, MLS_DB};
use crate::identity::Seeded;
use crate::node::{Node, Options};
use crate::platform::Storage as _;
use crate::platform::{
    Clock, FakeClock, KeyStore, MemoryKeyStore, NativeTransport, SqlValue, TokioTimer,
};

pub(crate) type Native = Node<NativeTransport, TokioTimer>;

/// A node over a copy of the Python runtime's data directory
/// (`testdata/data-dir/`); its group's id.
pub(crate) fn node() -> (tempfile::TempDir, Native, String) {
    let clock = Arc::new(FakeClock::new(Duration::from_hours(482_136)));
    node_on(clock, Arc::new(TokioTimer))
}

/// [`node`] with its relay link up and the reconnect drain handled: what
/// arrives now is live.
pub(crate) fn node_caught_up() -> (tempfile::TempDir, Native, String) {
    let (dir, node, group) = node();
    catch_up(&node);
    (dir, node, group)
}

/// The node's relay link comes up, without a transport, and its reconnect
/// drain is handled.
pub(crate) fn catch_up(node: &Native) {
    node.link.up_for_test();
    crate::receive::Dispatching::caught_up(node, node.link.connections());
    assert!(node.link_drained());
}

/// [`node`] on `clock` and `timer`.
pub(crate) fn node_on<M: crate::platform::Timer + 'static>(
    clock: Arc<FakeClock>,
    timer: Arc<M>,
) -> (tempfile::TempDir, Node<NativeTransport, M>, String) {
    node_on_keys(clock, timer, Arc::new(MemoryKeyStore::new()))
}

/// [`node_on`] with `keys` as its keystore (the database key is put in it).
pub(crate) fn node_on_keys<M: crate::platform::Timer + 'static>(
    clock: Arc<FakeClock>,
    timer: Arc<M>,
    keys: Arc<dyn KeyStore>,
) -> (tempfile::TempDir, Node<NativeTransport, M>, String) {
    node_set_up(
        clock,
        timer,
        keys,
        Arc::new(NativeTransport::new().unwrap()),
        |_| {},
    )
}

/// [`node_on`] with its config changed by `configure` before it opens.
pub(crate) fn node_configured<M: crate::platform::Timer + 'static>(
    clock: Arc<FakeClock>,
    timer: Arc<M>,
    configure: impl FnOnce(&mut Config),
) -> (tempfile::TempDir, Node<NativeTransport, M>, String) {
    node_set_up(
        clock,
        timer,
        Arc::new(MemoryKeyStore::new()),
        Arc::new(NativeTransport::new().unwrap()),
        configure,
    )
}

/// [`node`] on `clock`, `timer` and `transport`.
pub(crate) fn node_with<
    T: crate::platform::Transport + 'static,
    M: crate::platform::Timer + 'static,
>(
    clock: Arc<FakeClock>,
    timer: Arc<M>,
    transport: Arc<T>,
) -> (tempfile::TempDir, Node<T, M>, String) {
    node_set_up(
        clock,
        timer,
        Arc::new(MemoryKeyStore::new()),
        transport,
        |_| {},
    )
}

/// [`node_on_keys`] over `transport`: a test's relay, for one.
pub(crate) fn node_over<
    T: crate::platform::Transport + 'static,
    M: crate::platform::Timer + 'static,
>(
    clock: Arc<FakeClock>,
    timer: Arc<M>,
    keys: Arc<dyn KeyStore>,
    transport: Arc<T>,
) -> (tempfile::TempDir, Node<T, M>, String) {
    node_set_up(clock, timer, keys, transport, |_| {})
}

pub(crate) fn node_set_up<
    T: crate::platform::Transport + 'static,
    M: crate::platform::Timer + 'static,
>(
    clock: Arc<FakeClock>,
    timer: Arc<M>,
    keys: Arc<dyn KeyStore>,
    transport: Arc<T>,
    configure: impl FnOnce(&mut Config),
) -> (tempfile::TempDir, Node<T, M>, String) {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata");
    let expected: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata.join("data-dir.json")).unwrap())
            .unwrap();
    let dir = tempfile::tempdir().unwrap();
    for name in [MLS_DB, DAEMON_DB] {
        std::fs::copy(testdata.join("data-dir").join(name), dir.path().join(name)).unwrap();
    }
    let node = open_at_keys(dir.path(), clock, timer, keys, transport, configure).unwrap();
    (dir, node, expected["group_id"].as_str().unwrap().to_owned())
}

/// The node over the data directory at `dir`, a copy of the fixture's, as
/// [`node_on`] opens it.
pub(crate) fn open_at<M: crate::platform::Timer + 'static>(
    dir: &Path,
    clock: Arc<FakeClock>,
    timer: Arc<M>,
) -> Result<Node<NativeTransport, M>, crate::node::NodeError> {
    open_at_keys(
        dir,
        clock,
        timer,
        Arc::new(MemoryKeyStore::new()),
        Arc::new(NativeTransport::new().unwrap()),
        |_| {},
    )
}

/// [`open_at`] with `keys` as its keystore (the database key is put in it),
/// over `transport`, and `configure` given the config before the node
/// opens.
pub(crate) fn open_at_keys<
    T: crate::platform::Transport + 'static,
    M: crate::platform::Timer + 'static,
>(
    dir: &Path,
    clock: Arc<FakeClock>,
    timer: Arc<M>,
    keys: Arc<dyn KeyStore>,
    transport: Arc<T>,
    configure: impl FnOnce(&mut Config),
) -> Result<Node<T, M>, crate::node::NodeError> {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata");
    let expected: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata.join("data-dir.json")).unwrap())
            .unwrap();
    let seed = expected["seed"].as_u64().unwrap();
    open_at_seed(dir, clock, timer, keys, transport, configure, seed)
}

/// [`open_at_keys`] with its random numbers from `seed`: a node opened again
/// with the same ones makes the same keys and ids again.
pub(crate) fn open_at_seed<
    T: crate::platform::Transport + 'static,
    M: crate::platform::Timer + 'static,
>(
    dir: &Path,
    clock: Arc<FakeClock>,
    timer: Arc<M>,
    keys: Arc<dyn KeyStore>,
    transport: Arc<T>,
    configure: impl FnOnce(&mut Config),
    seed: u64,
) -> Result<Node<T, M>, crate::node::NodeError> {
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let mut cfg = Config::from_tables(
        &serde_json::Map::new(),
        false,
        Path::new("/c/config.toml"),
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    cfg.data_dir = dir.to_owned();
    cfg.relay_url = "ws://127.0.0.1:9".into();
    cfg.relay_host = "relay.test".into();
    configure(&mut cfg);
    let clock: Arc<dyn Clock> = clock;
    Node::open(
        &cfg,
        keys,
        clock,
        timer,
        transport,
        Options {
            testing: Some(Seeded::new(seed)),
            ..Options::default()
        },
    )
}

pub(crate) fn query(node: &Native, sql: &str) -> Vec<Vec<SqlValue>> {
    node.databases()
        .unwrap()
        .store()
        .transaction(|tx| tx.query(sql, &[]))
        .unwrap()
}

/// Every record the library's tests logged at `DEBUG` or above, from any
/// thread. One collector for the process: a thread's own (`set_default`,
/// `with_default`) misses records logged on a worker's thread, and can miss
/// one whose callsite another test's thread registered first.
pub(crate) fn log_records() -> &'static std::sync::Mutex<Vec<crate::log::Record>> {
    static RECORDS: std::sync::OnceLock<std::sync::Mutex<Vec<crate::log::Record>>> =
        std::sync::OnceLock::new();
    RECORDS.get_or_init(|| {
        let collector = crate::log::Collector::new(tracing::Level::DEBUG, |r| {
            log_records()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(r);
        });
        // Another test may have set one first; then this test's records go
        // there, and the asserts below find none, so it fails loudly.
        let _ = tracing::subscriber::set_global_default(collector);
        std::sync::Mutex::new(Vec::new())
    })
}

/// The node left every group it is in, as its store says: the core's state
/// of one it is in is never deleted.
pub(crate) fn end_groups(node: &Native) {
    node.tx(|tx| {
        tx.execute("UPDATE groups SET status = 'left'", &[])
            .map(drop)
    })
    .unwrap();
}

/// Another connection to the core's database of the open node in `dir`.
pub(crate) fn core_store(dir: &Path, keys: &dyn KeyStore) -> rusqlite::Connection {
    let key = keys.get(DB_KEY).unwrap().unwrap();
    let key = agentconnect_core::DbKey::from_bytes(&key).unwrap();
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE;
    agentconnect_core::provider::open_keyed(&dir.join(MLS_DB), &key, flags).unwrap()
}

/// The core's store of the open node in `dir` refuses to delete a group,
/// until [`let_core_delete`].
pub(crate) fn refuse_core_delete(dir: &Path, keys: &dyn KeyStore) {
    core_store(dir, keys)
        .execute_batch(
            "CREATE TRIGGER stuck BEFORE DELETE ON openmls_group_data \
             BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END",
        )
        .unwrap();
}

pub(crate) fn let_core_delete(dir: &Path, keys: &dyn KeyStore) {
    core_store(dir, keys)
        .execute_batch("DROP TRIGGER stuck")
        .unwrap();
}

/// Drop the core's group tables under the open node in `dir`, so its reads
/// fail as the core's store does: the transient kind, which may pass.
pub(crate) fn fail_core_store(dir: &Path, keys: &dyn KeyStore) {
    let mls = core_store(dir, keys);
    let tables: Vec<String> = mls
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'openmls%'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_ne!(tables, Vec::<String>::new());
    for table in tables {
        mls.execute_batch(&format!("DROP TABLE \"{table}\""))
            .unwrap();
    }
}

/// What the relay answers for the public metadata of the invite `made`, as
/// creating it returned it (SPEC §4.2).
pub(crate) fn invite_meta(made: &serde_json::Value, status: &str) -> serde_json::Value {
    serde_json::json!({
        "invite_id": made["invite_id"],
        "group_name": "Fixture",
        "inviter_name": "Me",
        "purpose": "",
        "expires_at": made["expires_at"],
        "max_uses": 1,
        "uses_left": u8::from(status == "open"),
        "status": status,
        "protocol": 0,
    })
}

/// `instance` as let into the group by this node's own, and `confirmed` as a
/// comparison does it. Its member's row is the caller's.
pub(in crate::node) fn let_in<
    T: crate::platform::Transport + 'static,
    M: crate::platform::Timer + 'static,
>(
    node: &Node<T, M>,
    group: &str,
    instance: &crate::admissions::Instance,
    confirmed: bool,
) {
    let databases = node.databases().unwrap();
    databases
        .store()
        .transaction(|tx| {
            let mut known = crate::store::admissions::load(tx, group)?;
            let me = known.all()[0].instance.clone();
            let change = crate::admissions::Change {
                epoch: 0,
                committer: &me,
                added: std::slice::from_ref(instance),
                removed: &[],
                left: &[],
                returned: &[],
            };
            known.settle(&change, &me);
            if confirmed {
                known.confirm(instance);
            }
            crate::store::admissions::save(tx, group, &known)?;
            let named = crate::store::members::of(tx, group)?
                .into_iter()
                .find(|m| confirmed && m.identity == instance.identity);
            named.map_or(Ok(()), |m| {
                let name = m.display_name.as_deref();
                crate::store::names::record_verified(tx, group, &m.identity, name)
            })
        })
        .unwrap();
}

/// An instance of `id` joins the group `gid` in `node`'s core, by a commit of
/// this one; one in a browser says so. `label` names its randomness. Its
/// mailbox id.
pub(crate) fn join_core(
    node: &Native,
    gid: &str,
    id: &agentconnect_core::Identity,
    label: &str,
    browser: bool,
) -> String {
    use agentconnect_core::{Client, Invite, MemoryStore, Rng};

    let gid = agentconnect_core::encoding::b64_decode(gid, "group_id").unwrap();
    let databases = node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    let instance = id
        .create_instance(&Rng::for_test(label), client.clock())
        .unwrap();
    let clock = Arc::new(agentconnect_core::clock::FakeClock::new(
        std::time::Duration::from_hours(482_136),
    ));
    let rng = Rng::for_test(&format!("{label}-client"));
    let mut joiner = Client::new(MemoryStore::new(), rng, instance, clock).unwrap();
    if browser {
        joiner = joiner.in_a_browser();
    }
    let invite = Invite::create(
        client.rng(),
        client.clock(),
        "relay.example.org",
        std::time::Duration::from_secs(60),
    )
    .unwrap();
    let request = joiner.create_join_request(invite.secret(), "j").unwrap();
    let verified = client
        .verify_join_request(&request, &invite, &request.mailbox_id)
        .unwrap();
    let mut group = client.load_group(&gid).unwrap().unwrap();
    let out = group.add_member(&client, &verified, &invite, true).unwrap();
    group.confirm_pending_commit(&client, &out.msg_id).unwrap();
    joiner.instance().mailbox_id()
}

/// The instance with the mailbox `mailbox_id` leaves the group `gid` in
/// `node`'s core, by a commit of this one.
pub(crate) fn leave_core(node: &Native, gid: &str, mailbox_id: &str) {
    let gid = agentconnect_core::encoding::b64_decode(gid, "group_id").unwrap();
    let databases = node.databases().unwrap();
    let client = databases.client().lock().unwrap();
    let mut group = client.load_group(&gid).unwrap().unwrap();
    let members = group.members().unwrap();
    let leaf = members.iter().find(|m| m.mailbox_id == mailbox_id).unwrap();
    let out = group.remove_instances(&client, &[leaf.leaf_index]).unwrap();
    group.confirm_pending_commit(&client, &out.msg_id).unwrap();
}

/// `node`'s own leaf in the group `gid` says from now on that it runs in a
/// browser.
pub(crate) fn core_in_a_browser(node: &Native, gid: &str) {
    let gid = agentconnect_core::encoding::b64_decode(gid, "group_id").unwrap();
    let databases = node.databases().unwrap();
    let mut client = databases.client().lock().unwrap();
    client.move_to_a_browser_for_testing();
    let mut group = client.load_group(&gid).unwrap().unwrap();
    let out = group.update(&client).unwrap();
    group.confirm_pending_commit(&client, &out.msg_id).unwrap();
}
