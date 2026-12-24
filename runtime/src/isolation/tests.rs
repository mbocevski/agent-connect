use std::os::unix::fs::symlink;
use std::sync::Mutex;

use sha2::{Digest, Sha256};

use super::*;
use crate::log::{Collector, Record};

const RUNTIME: u32 = 1000;
const AGENT: u32 = 1001;
const HUMAN: u32 = 1003;
const TIER: u32 = 1004;
const UNKNOWN: u32 = 4242;

fn peer(uid: u32, pid: Option<i32>) -> PeerCred {
    PeerCred { uid, gid: uid, pid }
}

fn dirs(root: &Path, gid: u32, tier: Option<u32>) -> Dirs {
    Dirs {
        gid,
        data_dir: root.join("data"),
        agent_dir: root.join("agent"),
        restricted: tier.map(|g| (root.join("restricted"), g)),
    }
}

fn users() -> Users {
    Users {
        runtime: RUNTIME,
        agents: BTreeSet::from([AGENT]),
        humans: BTreeSet::from([HUMAN]),
        restricted: BTreeSet::from([TIER]),
    }
}

fn captured<T>(run: impl FnOnce() -> T) -> (T, Vec<Record>) {
    let records = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&records);
    let collector = Collector::new(tracing::Level::TRACE, move |r| sink.lock().unwrap().push(r));
    let out = tracing::subscriber::with_default(collector, run);
    let records = std::mem::take(&mut *records.lock().unwrap());
    (out, records)
}

fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn gid_of(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().gid()
}

fn me(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().uid()
}

/// A token's bytes, derived for the test, never written out.
fn derived(label: &str) -> Vec<u8> {
    Sha256::digest(format!("agentconnect/test/isolation/{label}")).to_vec()
}

/// A group this process can't give a file to: past every group it has.
fn foreign_gid(root: &Path) -> u32 {
    let mut most = gid_of(root);
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line
                .strip_prefix("Groups:")
                .or_else(|| line.strip_prefix("Gid:"))
            {
                most = rest
                    .split_whitespace()
                    .filter_map(|g| g.parse().ok())
                    .fold(most, u32::max);
            }
        }
    }
    most + 1000
}

fn is_root() -> bool {
    euid() == 0
}

// -- admit ---------------------------------------------------------------------------

#[test]
fn the_main_socket_admits_the_runtime_the_agents_and_the_humans_only() {
    let gate = PeerGate::new(users(), dirs(Path::new("/x"), 0, None));
    let admitted = |uid| gate.admit(Some(peer(uid, Some(7))), false);
    assert_eq!(
        admitted(RUNTIME),
        Some(Admitted {
            uid: Some(RUNTIME),
            human_allowed: true,
            restricted_allowed: false,
        })
    );
    assert_eq!(
        admitted(AGENT),
        Some(Admitted {
            uid: Some(AGENT),
            human_allowed: false,
            restricted_allowed: false,
        })
    );
    assert_eq!(
        admitted(HUMAN),
        Some(Admitted {
            uid: Some(HUMAN),
            human_allowed: true,
            restricted_allowed: false,
        })
    );
    assert_eq!(
        admitted(TIER),
        None,
        "the tier's users never on the main socket"
    );
    assert_eq!(admitted(UNKNOWN), None);
}

#[test]
fn the_restricted_socket_admits_the_tiers_users_only() {
    let gate = PeerGate::new(users(), dirs(Path::new("/x"), 0, Some(9)));
    assert_eq!(
        gate.admit(Some(peer(TIER, None)), true),
        Some(Admitted {
            uid: Some(TIER),
            human_allowed: false,
            restricted_allowed: true,
        })
    );
    for (case, uid) in [RUNTIME, AGENT, HUMAN, UNKNOWN].into_iter().enumerate() {
        assert_eq!(gate.admit(Some(peer(uid, None)), true), None, "case {case}");
    }
}

#[test]
fn a_peer_whose_credentials_cant_be_read_is_refused_on_either_socket() {
    let gate = PeerGate::new(users(), dirs(Path::new("/x"), 0, Some(9)));
    let (got, records) = captured(|| (gate.admit(None, false), gate.admit(None, true)));
    assert_eq!(got, (None, None));
    let events: Vec<_> = records.iter().map(|r| r.event.as_str()).collect();
    assert_eq!(events, ["api_peer_unknown", "api_peer_unknown"]);
    assert!(
        records
            .iter()
            .all(|r| r.level == tracing::Level::WARN && r.fields.is_empty())
    );
}

#[test]
fn a_refusal_logs_the_uid_the_pid_and_the_socket_only() {
    let gate = PeerGate::new(users(), dirs(Path::new("/x"), 0, None));
    let ((), records) = captured(|| {
        gate.admit(Some(peer(UNKNOWN, Some(77))), false);
        gate.admit(Some(peer(AGENT, None)), true);
        gate.admit(Some(peer(AGENT, Some(5))), false);
    });
    let logged: Vec<_> = records
        .iter()
        .map(|r| {
            (
                r.event.as_str(),
                serde_json::Value::Object(r.fields.iter().cloned().collect()),
            )
        })
        .collect();
    assert_eq!(
        logged,
        [
            (
                "api_peer_refused",
                serde_json::json!({"uid": UNKNOWN, "pid": 77, "restricted": false})
            ),
            // No pid where the platform reports none.
            (
                "api_peer_refused",
                serde_json::json!({"uid": AGENT, "restricted": true})
            ),
        ]
    );
}

#[test]
fn the_tier_is_served_only_with_its_users_and_its_directory() {
    let root = Path::new("/r");
    let with = PeerGate::new(users(), dirs(root, 0, Some(9)));
    assert!(with.serves_restricted());
    assert_eq!(
        with.restricted_socket(),
        Some(root.join("restricted").join(RESTRICTED_SOCKET))
    );
    let no_dir = PeerGate::new(users(), dirs(root, 0, None));
    assert!(!no_dir.serves_restricted());
    assert_eq!(no_dir.restricted_socket(), None);
    let no_users = PeerGate::new(
        Users {
            restricted: BTreeSet::new(),
            ..users()
        },
        dirs(root, 0, Some(9)),
    );
    assert!(!no_users.serves_restricted());
    assert_eq!(no_users.restricted_socket(), None);
    assert_eq!(no_users.runtime_uid(), RUNTIME);
    assert!(!no_users.config_locked());
}

// -- users and groups ----------------------------------------------------------------

/// Account files for a test, `name:password:id:…` lines: the first entry
/// of a name, as the files name service answers.
struct Files {
    passwd: PathBuf,
    group: PathBuf,
}

impl Files {
    fn at(passwd: &Path, group: &Path) -> Self {
        Self {
            passwd: passwd.to_owned(),
            group: group.to_owned(),
        }
    }

    fn none() -> Self {
        Self::at(Path::new("/nonexistent"), Path::new("/nonexistent"))
    }
}

fn id_in(file: &Path, name: &str) -> Option<u32> {
    if name.is_empty() {
        return None;
    }
    let text = std::fs::read(file).ok()?;
    text.split(|b| *b == b'\n').find_map(|line| {
        let mut fields = line.split(|b| *b == b':');
        if fields.next() != Some(name.as_bytes()) {
            return None;
        }
        let id = fields.nth(1)?;
        std::str::from_utf8(id).ok()?.parse().ok()
    })
}

impl Accounts for Files {
    fn uid(&self, name: &str) -> Option<u32> {
        id_in(&self.passwd, name)
    }

    fn gid(&self, name: &str) -> Option<u32> {
        id_in(&self.group, name)
    }
}

fn accounts(dir: &Path) -> Files {
    let passwd = dir.join("passwd");
    let group = dir.join("group");
    std::fs::write(
        &passwd,
        "# a comment\n\nroot:x:0:0::/root:/bin/sh\nbroken\nnoid:x\nbad:x:nan:0::/:/bin/sh\n\
         agentconnect:x:961:961::/:/usr/bin/nologin\nagentconnect:x:5:5::/:/bin/sh\n",
    )
    .unwrap();
    std::fs::write(&group, "root:x:0:\nagents:x:962:a,b\n").unwrap();
    Files::at(&passwd, &group)
}

#[test]
fn a_name_is_looked_up_and_a_number_is_taken_as_it_is() {
    let tmp = tempfile::tempdir().unwrap();
    let a = accounts(tmp.path());
    assert_eq!(resolve_uid(&a, "agentconnect"), Ok(961), "the first entry");
    assert_eq!(resolve_uid(&a, "root"), Ok(0));
    assert_eq!(resolve_uid(&a, "1234"), Ok(1234));
    assert_eq!(resolve_uid(&a, "007"), Ok(7));
    assert_eq!(resolve_gid(&a, "agents"), Ok(962));
    assert_eq!(resolve_gid(&a, "55"), Ok(55));
    for user in [
        "nobody-here",
        "",
        "noid",
        "bad",
        "broken",
        "x:0",
        "99999999999",
    ] {
        assert_eq!(
            resolve_uid(&a, user),
            Err(IsolationError(format!(
                "isolation: no such user {}",
                py_repr(user)
            )))
        );
    }
    assert_eq!(
        resolve_gid(&a, "it's"),
        Err(IsolationError(
            "isolation: no such group \"it's\"".to_owned()
        ))
    );
    let none = Files::at(&tmp.path().join("no"), &tmp.path().join("no"));
    assert!(resolve_uid(&none, "root").is_err());
    assert!(resolve_gid(&none, "root").is_err());
}

/// The entry whose field 2 (its id) is `id` in an account file: its name
/// and its field 3 (a user's primary group).
fn entry_of(file: &str, id: u32) -> Option<(String, Option<u32>)> {
    let text = std::fs::read_to_string(file).ok()?;
    text.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.len() > 3 && fields[2].parse() == Ok(id))
            .then(|| (fields[0].to_owned(), fields[3].parse().ok()))
    })
}

#[test]
fn the_system_accounts_resolve_through_the_name_services() {
    let system = SystemAccounts;
    assert_eq!(system.uid("root"), Some(0));
    assert_eq!(resolve_uid(&system, "root"), Ok(0));
    // The superuser's group is `root` on Linux, `wheel` on macOS and the BSDs.
    let group = system.gid("root").or_else(|| system.gid("wheel"));
    assert_eq!(group, Some(0));
    for unknown in ["agentconnect-no-such-user", "", "nul\0inside"] {
        assert_eq!(system.uid(unknown), None, "{unknown:?}");
        assert_eq!(system.gid(unknown), None, "{unknown:?}");
    }
    assert_eq!(
        resolve_gid(&system, "agentconnect-no-such-group"),
        Err(IsolationError(
            "isolation: no such group 'agentconnect-no-such-group'".to_owned()
        ))
    );
    // This process's user, by the name the account file gives it, where the
    // file has it (another name service may hold it instead).
    let me = euid();
    if let Some((name, primary)) = entry_of("/etc/passwd", me) {
        assert_eq!(system.uid(&name), Some(me), "{name}");
        let primary = primary.unwrap();
        if let Some((group, _)) = entry_of("/etc/group", primary) {
            assert_eq!(system.gid(&group), Some(primary), "{group}");
        }
    }
}

fn cfg(tables: &serde_json::Value) -> Config {
    Config::from_tables(
        tables.as_object().unwrap(),
        false,
        Path::new("/cfg/config.toml"),
        &crate::config::Environ::from([("HOME".to_owned(), "/home/x".to_owned())]),
    )
    .unwrap()
}

#[test]
fn receivers_and_the_facade_are_the_runtimes_own_user_outside_the_mode() {
    let a = Files::none();
    let off =
        cfg(&serde_json::json!({"isolation": {"agent_users": ["5"], "restricted_users": []}}));
    assert_eq!(receiver_uids(&off, 42, &a), Ok(BTreeSet::from([42])));
    assert_eq!(
        restricted_receiver_uids(&off, 42, &a),
        Ok(BTreeSet::from([42]))
    );
    assert_eq!(facade_uids(&off, 42, &a), Ok(BTreeSet::from([42])));
    let on = cfg(&serde_json::json!({"isolation": {
        "enabled": true, "agent_users": ["5", "6"], "restricted_users": ["7"],
    }}));
    assert_eq!(receiver_uids(&on, 42, &a), Ok(BTreeSet::from([5, 6])));
    assert_eq!(
        restricted_receiver_uids(&on, 42, &a),
        Ok(BTreeSet::from([7]))
    );
    assert_eq!(facade_uids(&on, 42, &a), Ok(BTreeSet::from([5, 6, 42])));
    let unknown = cfg(&serde_json::json!({"isolation": {
        "enabled": true, "agent_users": ["nobody-here"], "restricted_users": ["nobody-here"],
    }}));
    assert!(receiver_uids(&unknown, 42, &a).is_err());
    assert!(restricted_receiver_uids(&unknown, 42, &a).is_err());
    assert!(facade_uids(&unknown, 42, &a).is_err());
}

// -- the checks ----------------------------------------------------------------------

#[test]
fn an_error_reads_as_strerror() {
    assert_eq!(
        strerror(&io::Error::from_raw_os_error(libc::ENOENT)),
        "No such file or directory"
    );
    assert_eq!(strerror(&io::Error::other("plain")), "plain");
}

/// The temporary directory with no link on its path, as a refusal names it: on
/// macOS the default one is under `/var`, a link to `/private/var`.
fn real(tmp: &tempfile::TempDir) -> PathBuf {
    tmp.path().canonicalize().unwrap()
}

#[test]
fn the_walk_over_the_directories_above_only_looks() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &real(&tmp);
    symlink("gone", root.join("link")).unwrap();
    let below = root.join("link/data/db");
    assert_eq!(check_parents(&below, me(root), true), Ok(()));
    assert!(check_parents(&below, me(root), false).is_err());
    assert!(!root.join("gone").exists());
}

#[test]
fn a_directory_above_owned_by_another_user_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &real(&tmp);
    let other = me(root) + 1;
    // The first directory, from `/` down, that is neither root's nor the
    // other user's.
    let mut first = PathBuf::from("/");
    let mut owned = None;
    for part in root.components().skip(1) {
        first.push(part);
        let uid = std::fs::symlink_metadata(&first).unwrap().uid();
        if uid != 0 && uid != other {
            owned = Some(first.clone());
            break;
        }
    }
    let owned = owned.expect("the temporary directory is this user's");
    let at = root.join("x");
    assert_eq!(
        check_parents(&at, other, false),
        Err(IsolationError(format!(
            "{} must be owned by UID {other} or root, as every directory above {}",
            owned.display(),
            at.display()
        )))
    );
}

#[test]
fn a_relative_path_is_taken_from_the_current_directory() {
    let cwd = std::env::current_dir().unwrap();
    let uid = me(&cwd);
    let relative = check_parents(Path::new("isolation-relative/x"), uid, true);
    let absolute = check_parents(&cwd.join("isolation-relative/x"), uid, true);
    assert_eq!(
        relative.is_ok(),
        absolute.is_ok(),
        "{relative:?} {absolute:?}"
    );
    // Nothing above `/` but `/` itself, and `..` there stays there.
    assert_eq!(check_parents(Path::new("/"), uid, false), Ok(()));
    assert_eq!(check_parents(Path::new("/../.."), uid, false), Ok(()));
    assert_eq!(
        inside(Path::new("isolation-relative"), &cwd),
        Ok(true),
        "resolved from the current directory"
    );
}

/// Where [`a_child_whose_current_directory_is_gone`] makes, enters and
/// removes its current directory.
const GONE_CWD: &str = "AGENTCONNECT_TEST_ISOLATION_GONE_CWD";

/// A relative path whose current directory was removed can't be checked:
/// the start-up checks refuse it, naming the path and the error, rather
/// than take it as missing. The current directory is the whole process's,
/// so a child of this test binary removes its own.
#[test]
fn a_relative_path_with_no_current_directory_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "isolation::tests::a_child_whose_current_directory_is_gone",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(GONE_CWD, tmp.path().join("gone"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // It ran the checks, not only the filter.
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(!tmp.path().join("gone").exists());
}

/// Not a test of its own: the child
/// [`a_relative_path_with_no_current_directory_is_refused`] starts.
#[test]
fn a_child_whose_current_directory_is_gone() {
    let Some(dir) = std::env::var_os(GONE_CWD) else {
        return;
    };
    let dir = PathBuf::from(dir);
    std::fs::create_dir(&dir).unwrap();
    std::env::set_current_dir(&dir).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    assert!(std::env::current_dir().is_err(), "the directory is gone");
    let refused = |r: Result<()>, prefix: &str| {
        let IsolationError(msg) = r.unwrap_err();
        assert!(msg.starts_with(prefix), "{msg}");
        assert!(msg.len() > prefix.len(), "the error is named: {msg}");
    };
    // The data directory's own lstat finds nothing there, so the walk
    // above it is what refuses.
    refused(
        check_data_dir(Path::new("data"), euid()),
        "cannot check the directories above data: ",
    );
    refused(
        check_parents(Path::new("agent/x"), euid(), true),
        "cannot check the directories above agent/x: ",
    );
    let IsolationError(msg) = inside(Path::new("agent"), Path::new("/")).unwrap_err();
    assert!(msg.starts_with("cannot check agent: "), "{msg}");
    // An absolute path needs no current directory.
    assert_eq!(inside(Path::new("/a/b"), Path::new("/a")), Ok(true));
    assert_eq!(check_parents(Path::new("/"), euid(), false), Ok(()));
}

#[test]
fn links_past_the_limit_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &real(&tmp);
    std::fs::create_dir(root.join("d")).unwrap();
    // l0 → d, l1 → l0, …: following l{n} takes n + 1 links.
    symlink("d", root.join("l0")).unwrap();
    for n in 1..=MAX_LINKS {
        symlink(format!("l{}", n - 1), root.join(format!("l{n}"))).unwrap();
    }
    let uid = me(root);
    let last = MAX_LINKS - 1;
    assert_eq!(
        check_parents(&root.join(format!("l{last}/x")), uid, false),
        Ok(())
    );
    let over = root.join(format!("l{MAX_LINKS}/x"));
    assert_eq!(
        check_parents(&over, uid, false),
        Err(IsolationError(format!(
            "too many links above {}",
            over.display()
        )))
    );
}

#[test]
fn a_path_in_a_message_is_spelled_as_the_python_spells_it() {
    assert_eq!(shown(Path::new("/a//b/./c/")), "/a/b/c");
    let tmp = tempfile::tempdir().unwrap();
    let root = &real(&tmp);
    std::fs::create_dir(root.join("g")).unwrap();
    mode(&root.join("g"), 0o770);
    let spelled = format!("{}//g/./x/", root.display());
    assert_eq!(
        check_parents(Path::new(&spelled), me(root), false),
        Err(IsolationError(format!(
            "{}/g must be writable by its owner only (or sticky), as every directory above {}/g/x",
            root.display(),
            root.display()
        )))
    );
}

#[test]
fn the_agent_directory_made_for_a_group_this_user_cant_give_is_refused() {
    if is_root() {
        return; // root may give any group
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let agent = root.join("agent");
    let nogid = foreign_gid(root);
    assert_eq!(
        check_agent_dir(&agent, me(root), nogid),
        Err(IsolationError(format!(
            "cannot create {}: Operation not permitted; create it (see docs/isolation.md)",
            agent.display()
        )))
    );
}

// -- from_config ---------------------------------------------------------------------

fn tier_tables(root: &Path, gid: u32, tier_gid: u32) -> serde_json::Value {
    serde_json::json!({
        "daemon": {"data_dir": root.join("data").to_string_lossy()},
        "isolation": {
            "enabled": true,
            "agent_dir": root.join("agent").to_string_lossy(),
            "group": gid.to_string(),
            "agent_users": ["5"],
            "human_users": ["6"],
            "restricted_users": ["7"],
            "restricted_dir": root.join("restricted").to_string_lossy(),
            "restricted_group": tier_gid.to_string(),
        },
    })
}

/// Two groups this process may give a file to, if it has two.
fn two_groups(root: &Path) -> Option<(u32, u32)> {
    let own = gid_of(root);
    let groups = rustix::process::getgroups().unwrap();
    let other = groups.iter().map(|g| g.as_raw()).find(|g| *g != own)?;
    Some((own, other))
}

#[test]
fn a_checked_setup_with_a_tier_serves_it() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let Some((gid, tier_gid)) = two_groups(root) else {
        // The only test of a complete setup with a tier: CI must run it.
        assert!(
            std::env::var_os("CI").is_none_or(|ci| ci.is_empty()),
            "needs a second group of this user for the restricted directory"
        );
        return;
    };
    let cfg = cfg(&tier_tables(root, gid, tier_gid));
    let a = Files::none();
    let gate = PeerGate::from_config(&cfg, me(root), &a).unwrap().unwrap();
    assert_eq!(gate.runtime_uid(), me(root));
    assert!(!gate.config_locked(), "the file wasn't root's");
    assert_eq!(
        gate.restricted_socket(),
        Some(root.join("restricted").join(RESTRICTED_SOCKET))
    );
    for (dir, want) in [("agent", gid), ("restricted", tier_gid)] {
        let st = std::fs::symlink_metadata(root.join(dir)).unwrap();
        assert_eq!(
            (st.mode() & 0o7777, st.gid()),
            (AGENT_DIR_MODE, want),
            "{dir}"
        );
    }
    assert_eq!(
        gate.admit(Some(peer(7, None)), true).map(|a| a.uid),
        Some(Some(7))
    );
    assert_eq!(
        gate.admit(Some(peer(6, None)), false)
            .map(|a| a.human_allowed),
        Some(true)
    );
    assert_eq!(
        gate.admit(Some(peer(5, None)), false)
            .map(|a| a.human_allowed),
        Some(false)
    );
    let any = super::gate(&cfg, me(root), &a).unwrap();
    assert_eq!(any.restricted_socket(), gate.restricted_socket());
}

/// A node derives what counts from the checked gate alone: rules only with
/// a config file root owns, the tier only when it is set up, and neither
/// with the mode off.
#[test]
fn what_counts_on_a_node_is_what_the_gate_found() {
    use crate::node::api::Isolation;
    for (root_owned, tier) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut gate = PeerGate::new(users(), dirs(Path::new("/r"), 0, tier.then_some(9)));
        gate.config_locked = root_owned;
        assert_eq!(
            Isolation::found(Some(&gate)),
            Isolation {
                rules_active: root_owned,
                serves_restricted: tier,
            }
        );
    }
    assert_eq!(Isolation::found(None), Isolation::default());
}

#[test]
fn with_the_mode_off_the_gate_is_the_open_one() {
    let a = Files::none();
    let off = cfg(&serde_json::json!({}));
    assert!(PeerGate::from_config(&off, 0, &a).unwrap().is_none());
    let open = gate(&off, 0, &a).unwrap();
    assert_eq!(open.admit(None, false).map(|a| a.uid), Some(None));
    assert_eq!(open.admit(None, true), None);
    let refused = cfg(&serde_json::json!({"isolation": {"enabled": true, "group": "0"}}));
    assert_eq!(
        gate(&refused, 0, &a).err(),
        Some(IsolationError(
            "isolation: don't run the daemon as root; run it as its own user".to_owned()
        ))
    );
}

// -- publishing ----------------------------------------------------------------------

/// A data directory with `names` in it, each its own derived bytes, and an
/// empty agent directory.
fn published_layout(names: &[&str]) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::create_dir(root.join("data")).unwrap();
    std::fs::create_dir(root.join("agent")).unwrap();
    std::fs::create_dir(root.join("restricted")).unwrap();
    for name in names {
        std::fs::write(root.join("data").join(name), derived(name)).unwrap();
    }
    std::fs::write(root.join("s.sock"), b"").unwrap();
    mode(&root.join("s.sock"), 0o600);
    tmp
}

fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn publish_opens_the_socket_to_the_group_and_copies_the_agent_files_only() {
    let tmp = published_layout(&["api-token", "human-token", "restricted-token"]);
    let root = tmp.path();
    let gid = gid_of(root);
    let gate = PeerGate::new(users(), dirs(root, gid, Some(gid)));
    let socket = root.join("s.sock");
    let ((), records) = captured(|| gate.publish(&socket).unwrap());
    let st = std::fs::metadata(&socket).unwrap();
    assert_eq!((st.mode() & 0o7777, st.gid()), (SOCKET_MODE, gid));
    // No webhook secret to copy: skipped. Never the human's token.
    assert_eq!(listing(&root.join("agent")), ["api-token"]);
    let copy = root.join("agent/api-token");
    assert_eq!(std::fs::read(&copy).unwrap(), derived("api-token"));
    let st = std::fs::metadata(&copy).unwrap();
    assert_eq!((st.mode() & 0o7777, st.gid()), (AGENT_FILE_MODE, gid));
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].event, "agent_dir_published");
    // Again: replaced in place, nothing left beside it.
    std::fs::write(root.join("data/webhook-secret"), derived("webhook-secret")).unwrap();
    gate.publish(&socket).unwrap();
    assert_eq!(
        listing(&root.join("agent")),
        ["api-token", "webhook-secret"]
    );
    assert_eq!(
        std::fs::read(root.join("agent/webhook-secret")).unwrap(),
        derived("webhook-secret")
    );
}

#[test]
fn publish_restricted_copies_the_tiers_files_only() {
    let tmp = published_layout(&["api-token", "restricted-token", "restricted-webhook-secret"]);
    let root = tmp.path();
    let gid = gid_of(root);
    let gate = PeerGate::new(users(), dirs(root, gid, Some(gid)));
    let socket = root.join("s.sock");
    let ((), records) = captured(|| gate.publish_restricted(&socket).unwrap());
    assert_eq!(
        std::fs::metadata(&socket).unwrap().mode() & 0o7777,
        SOCKET_MODE
    );
    assert_eq!(
        listing(&root.join("restricted")),
        ["restricted-token", "restricted-webhook-secret"]
    );
    for name in RESTRICTED_FILES {
        let at = root.join("restricted").join(name);
        assert_eq!(std::fs::read(&at).unwrap(), derived(name));
        assert_eq!(
            std::fs::metadata(&at).unwrap().mode() & 0o7777,
            AGENT_FILE_MODE
        );
    }
    assert_eq!(listing(&root.join("agent")), Vec::<String>::new());
    assert_eq!(records[0].event, "restricted_dir_published");
    // No tier: nothing to open.
    let none = PeerGate::new(users(), dirs(root, gid, None));
    mode(&socket, 0o600);
    none.publish_restricted(&socket).unwrap();
    assert_eq!(std::fs::metadata(&socket).unwrap().mode() & 0o7777, 0o600);
}

/// A crash while a copy for the agent's user was written leaves it beside the
/// copy, under whatever process id: the next start removes it, and nothing
/// that isn't exactly such a file, nor what a symlink points to. Regression:
/// it stayed there for good.
#[test]
fn publish_removes_the_copies_a_crash_left_and_nothing_else() {
    let tmp = published_layout(&["api-token", "restricted-token"]);
    let root = tmp.path();
    let gid = gid_of(root);
    let gate = PeerGate::new(users(), dirs(root, gid, Some(gid)));
    for (dir, copied, other) in [
        ("agent", AGENT_FILES, "restricted-token"),
        ("restricted", RESTRICTED_FILES, "api-token"),
    ] {
        let dir = root.join(dir);
        let elsewhere = root.join("data").join(copied[0]);
        let [first, second] = copied;
        for name in [
            format!("{first}.12-0.tmp"),
            format!(".{first}.12-0"),
            format!(".{first}.12.tmp"),
            format!(".{first}.12-.tmp"),
            format!(".{first}.-0.tmp"),
            format!(".{first}.012-0.tmp"),
            format!(".{first}.12-00.tmp"),
            format!(".{first}.12-0-0.tmp"),
            format!(".{first}.4294967296-0.tmp"),
            format!(".{first}.a1b2c3d4.tmp"),
            format!(".{other}.12-0.tmp"),
            ".human-token.12-0.tmp".to_owned(),
            ".notes.12-0.tmp".to_owned(),
        ] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        symlink(&elsewhere, dir.join(format!(".{first}.12-1.tmp"))).unwrap();
        std::fs::create_dir(dir.join(format!(".{first}.12-2.tmp"))).unwrap();
        let mut kept = listing(&dir);
        kept.push(first.to_owned()); // the copy itself
        kept.sort();
        for name in [first, second] {
            std::fs::write(dir.join(format!(".{name}.12-3.tmp")), b"left").unwrap();
        }

        let socket = root.join("s.sock");
        if first == AGENT_FILES[0] {
            gate.publish(&socket).unwrap();
        } else {
            gate.publish_restricted(&socket).unwrap();
        }
        assert_eq!(listing(&dir), kept);
        assert_eq!(std::fs::read(&elsewhere).unwrap(), derived(first));
    }
}

/// A leftover that can't be removed doesn't stop the start, and what is logged
/// is the kind of the error only.
#[test]
fn a_directory_whose_leftovers_cant_be_listed_is_logged_and_published() {
    if is_root() {
        return; // root lists anything
    }
    let tmp = published_layout(&["api-token"]);
    let root = tmp.path();
    let gate = PeerGate::new(users(), dirs(root, gid_of(root), None));
    mode(&root.join("agent"), 0o300);
    let ((), records) = captured(|| gate.publish(&root.join("s.sock")).unwrap());
    mode(&root.join("agent"), 0o700);
    assert_eq!(listing(&root.join("agent")), ["api-token"]);
    assert_eq!(records[0].event, "agent_leftovers_not_removed");
    assert_eq!(
        records[0].fields,
        [("error".to_owned(), serde_json::json!("PermissionDenied"))]
    );
}

#[test]
fn a_missing_directory_to_copy_into_is_skipped_and_a_failed_copy_leaves_nothing() {
    let tmp = published_layout(&["api-token"]);
    let root = tmp.path();
    let gid = gid_of(root);
    let mut gone = dirs(root, gid, None);
    gone.agent_dir = root.join("gone");
    let gate = PeerGate::new(users(), gone);
    gate.publish(&root.join("s.sock")).unwrap();
    // A socket that isn't there fails the publish.
    let e = gate.publish(&root.join("no.sock")).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotFound);
    if is_root() {
        return; // root may give any group
    }
    let nogid = foreign_gid(root);
    let e = write_shared(&root.join("agent/api-token"), b"", nogid).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        listing(&root.join("agent")).is_empty(),
        "the temporary file is removed"
    );
    let refused = PeerGate::new(users(), dirs(root, nogid, Some(nogid)));
    assert!(refused.publish(&root.join("s.sock")).is_err());
    assert!(refused.publish_restricted(&root.join("s.sock")).is_err());
}

#[test]
fn a_copy_into_an_unwritable_directory_fails() {
    if is_root() {
        return; // root writes anywhere
    }
    let tmp = published_layout(&["api-token"]);
    let root = tmp.path();
    mode(&root.join("agent"), 0o500);
    let gate = PeerGate::new(users(), dirs(root, gid_of(root), None));
    let e = gate.publish(&root.join("s.sock")).unwrap_err();
    mode(&root.join("agent"), 0o700);
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
}

/// Paths through a symlink loop are left unresolved, as Python 3.13's
/// `Path.resolve()` leaves them (3.12's raises instead, so the shared
/// vector can't record them): neither path is inside the other.
#[test]
fn paths_through_a_symlink_loop_are_inside_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    symlink("b", root.join("a")).unwrap();
    symlink("a", root.join("b")).unwrap();
    assert!(!inside(&root.join("a/x"), &root.join("b/x")).unwrap());
    assert!(!inside(&root.join("a/x"), &root.join("c")).unwrap());
}
