//! Contract vector `testdata/runtime-isolation.json`: the separate-OS-user
//! mode's gate admits the peers, passes and refuses the layouts and the
//! configs, with the same messages, as `agentconnect.isolation` does. The
//! Python side is `daemon/tests/test_runtime_vectors.py`.
//!
//! Each layout is built in a fresh temporary directory, the root; the
//! messages name it `<root>` and the ids by role, as the file does.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use agentconnect_runtime::api_server::gate::{Gate, OpenGate, PeerCred};
use agentconnect_runtime::config::Config;
use agentconnect_runtime::isolation::{
    self, Dirs, IsolationError, PeerGate, SystemAccounts, Users, check_agent_dir, check_data_dir,
    check_parents, check_private, inside,
};
use agentconnect_runtime::log::{Collector, Record};
use serde_json::{Value, json};

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/runtime-isolation.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn uids(v: &Value) -> BTreeSet<u32> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|u| u32::try_from(u.as_u64().unwrap()).unwrap())
        .collect()
}

fn u32_of(v: &Value) -> u32 {
    u32::try_from(v.as_u64().unwrap()).unwrap()
}

/// What `run` logged, as the Python's recorder holds it.
fn logged<T>(run: impl FnOnce() -> T) -> (T, Vec<Value>) {
    let records = Arc::new(Mutex::new(Vec::<Record>::new()));
    let kept = Arc::clone(&records);
    let collector = Collector::new(tracing::Level::TRACE, move |r| kept.lock().unwrap().push(r));
    let out = tracing::subscriber::with_default(collector, run);
    let events = records
        .lock()
        .unwrap()
        .iter()
        .map(|r| {
            let fields: serde_json::Map<String, Value> = r.fields.iter().cloned().collect();
            json!({
                "level": agentconnect_runtime::log::level_name(r.level),
                "event": r.event,
                "fields": fields,
            })
        })
        .collect();
    (out, events)
}

#[test]
fn admit_decides_as_the_python() {
    let v = vectors();
    let sets = v["uid_sets"].as_array().unwrap();
    let pid_base = i32::try_from(v["pid_base"].as_i64().unwrap()).unwrap();
    let cases = v["admit"].as_array().unwrap();
    assert!(cases.len() > 50);
    for case in cases {
        let s = &sets[usize::try_from(case["sets"].as_u64().unwrap()).unwrap()];
        let gate: Arc<dyn Gate> = if case["enabled"].as_bool().unwrap() {
            Arc::new(PeerGate::new(
                Users {
                    runtime: u32_of(&s["runtime"]),
                    agents: uids(&s["agents"]),
                    humans: uids(&s["humans"]),
                    restricted: uids(&s["restricted"]),
                },
                Dirs {
                    gid: 0,
                    data_dir: PathBuf::from("/nonexistent/data"),
                    agent_dir: PathBuf::from("/nonexistent/agent"),
                    restricted: None,
                },
            ))
        } else {
            Arc::new(OpenGate)
        };
        let peer = case["peer"].as_u64().map(|uid| {
            let uid = u32::try_from(uid).unwrap();
            PeerCred {
                uid,
                gid: uid,
                pid: Some(pid_base + i32::try_from(uid).unwrap()),
            }
        });
        let restricted = case["restricted"].as_bool().unwrap();
        let (got, events) = logged(|| gate.admit(peer, restricted));
        assert_eq!(&Value::from(events), &case["log"], "{case}");
        match got {
            None => assert_eq!(case["admitted"], json!(false), "{case}"),
            Some(a) => {
                assert_eq!(case["admitted"], json!(true), "{case}");
                assert_eq!(json!(a.uid), case["peer_uid"], "{case}");
                assert_eq!(json!(a.human_allowed), case["human_allowed"], "{case}");
                assert_eq!(
                    json!(a.restricted_allowed),
                    case["restricted_allowed"],
                    "{case}"
                );
            }
        }
    }
}

/// The ids a case names by role.
struct Ids {
    by_name: BTreeMap<&'static str, u32>,
}

impl Ids {
    fn of(root: &Path) -> Self {
        let st = std::fs::metadata(root).unwrap();
        let mut gids: BTreeSet<u32> = own_groups();
        gids.insert(st.gid());
        let euid = st.uid();
        let nogid = gids.iter().max().unwrap() + 1000;
        Self {
            by_name: BTreeMap::from([
                ("self", euid),
                ("other", euid + 1),
                ("gid", st.gid()),
                ("nogid", nogid),
                ("root", 0),
            ]),
        }
    }

    fn get(&self, name: &str) -> u32 {
        self.by_name[name]
    }

    fn sub(&self, text: &str, root: &Path) -> String {
        let mut out = text.replace("{root}", &root.to_string_lossy());
        for (name, n) in &self.by_name {
            out = out.replace(&format!("{{{name}}}"), &n.to_string());
        }
        out
    }

    fn sub_json(&self, value: &Value, root: &Path) -> Value {
        match value {
            Value::String(s) => Value::from(self.sub(s, root)),
            Value::Array(items) => items.iter().map(|v| self.sub_json(v, root)).collect(),
            Value::Object(map) => map
                .iter()
                .map(|(k, v)| (k.clone(), self.sub_json(v, root)))
                .collect(),
            other => other.clone(),
        }
    }

    fn norm(&self, text: &str, root: &Path) -> String {
        let mut spellings = vec![
            root.to_string_lossy().into_owned(),
            std::fs::canonicalize(root)
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        ];
        spellings.sort_by_key(|s| std::cmp::Reverse(s.len()));
        spellings.dedup();
        let mut out = text.to_owned();
        for s in &spellings {
            out = out.replace(s.as_str(), "<root>");
        }
        for (label, word, name) in [
            ("self", "UID", "euid"),
            ("other", "UID", "other"),
            ("gid", "GID", "gid"),
            ("nogid", "GID", "nogid"),
        ] {
            out = out.replace(
                &format!("{word} {}", self.get(label)),
                &format!("{word} <{name}>"),
            );
        }
        out
    }
}

/// The supplementary groups and the effective group, from `/proc` or, where
/// there is none, the root's group only.
fn own_groups() -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line
                .strip_prefix("Groups:")
                .or_else(|| line.strip_prefix("Gid:"))
            {
                out.extend(rest.split_whitespace().map(|g| g.parse::<u32>().unwrap()));
            }
        }
    }
    out
}

fn build(root: &Path, layout: &Value, ids: &Ids) {
    let entries = layout.as_array().unwrap();
    for e in entries {
        let at = root.join(e[0].as_str().unwrap());
        match e[1].as_str().unwrap() {
            "dir" => std::fs::create_dir(&at).unwrap(),
            "file" => std::fs::write(&at, b"").unwrap(),
            _ => std::os::unix::fs::symlink(ids.sub(e[2].as_str().unwrap(), root), &at).unwrap(),
        }
    }
    let mut ordered: Vec<&Value> = entries.iter().collect();
    ordered.sort_by_key(|e| std::cmp::Reverse(e[0].as_str().unwrap().matches('/').count()));
    for e in ordered {
        if e[1] != "link" {
            let mode = u32::try_from(e[2].as_u64().unwrap()).unwrap();
            std::fs::set_permissions(
                root.join(e[0].as_str().unwrap()),
                PermissionsExt::from_mode(mode),
            )
            .unwrap();
        }
    }
}

/// Let the temporary directory's cleanup into every directory.
fn unbuild(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let st = std::fs::symlink_metadata(&p).unwrap();
        if st.is_dir() {
            std::fs::set_permissions(&p, PermissionsExt::from_mode(0o700)).unwrap();
            unbuild(&p);
        }
    }
}

fn answer(result: Result<Value, IsolationError>, ids: &Ids, root: &Path) -> Value {
    match result {
        Ok(ok) => json!({"ok": ok}),
        Err(e) => json!({"error": ids.norm(&e.to_string(), root)}),
    }
}

fn call(c: &[Value], ids: &Ids, root: &Path) -> Result<Value, IsolationError> {
    let s = |i: usize| ids.sub(c[i].as_str().unwrap(), root);
    let kind = c[0].as_str().unwrap();
    if kind == "inside" {
        return Ok(json!(inside(Path::new(&s(1)), Path::new(&s(2)))?));
    }
    let path = PathBuf::from(s(1));
    let who = ids.get(c[2].as_str().unwrap());
    match kind {
        "private_dir" => check_private(&path, who, true),
        "private_file" => check_private(&path, who, false),
        "data_dir" => check_data_dir(&path, who),
        "agent_dir" => check_agent_dir(&path, who, ids.get(c[3].as_str().unwrap())),
        "parents" => check_parents(&path, who, c[3].as_bool().unwrap()),
        other => panic!("{other}"),
    }
    .map(|()| json!(true))
}

/// Every directory above a temporary directory passes for its owner, as the
/// file was recorded under such a one.
fn root_ok(root: &Path) {
    let euid = std::fs::metadata(root).unwrap().uid();
    if let Err(e) = check_parents(&root.join("x"), euid, false) {
        panic!("the temporary directory's parents must pass for its owner (set TMPDIR): {e}");
    }
}

#[test]
fn the_checks_pass_and_refuse_as_the_python() {
    let v = vectors();
    let cases = v["checks"].as_array().unwrap();
    assert!(cases.len() > 60);
    for case in cases {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        root_ok(root);
        let ids = Ids::of(root);
        build(root, &case["layout"], &ids);
        let mut got = answer(
            call(case["call"].as_array().unwrap(), &ids, root),
            &ids,
            root,
        );
        if let Some(after) = case.get("after") {
            let mut out = serde_json::Map::new();
            for path in after.as_object().unwrap().keys() {
                let st = std::fs::symlink_metadata(root.join(path)).unwrap();
                let gid = if st.gid() == ids.get("gid") {
                    json!("<gid>")
                } else {
                    json!(st.gid())
                };
                out.insert(
                    path.clone(),
                    json!({"mode": st.mode() & 0o7777, "gid": gid}),
                );
            }
            got["after"] = Value::Object(out);
        }
        unbuild(root);
        let mut want = serde_json::Map::new();
        for key in ["ok", "error", "after"] {
            if let Some(value) = case.get(key) {
                want.insert(key.to_owned(), value.clone());
            }
        }
        assert_eq!(got, Value::Object(want), "{}", case["name"]);
    }
}

#[test]
fn from_config_refuses_and_serves_as_the_python() {
    let v = vectors();
    let cases = v["configs"].as_array().unwrap();
    assert!(cases.len() > 30);
    let accounts = SystemAccounts;
    for case in cases {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let ids = Ids::of(root);
        build(root, &case["layout"], &ids);
        let mut tables = ids.sub_json(&case["tables"], root);
        let daemon = tables
            .as_object_mut()
            .unwrap()
            .entry("daemon")
            .or_insert_with(|| json!({}));
        daemon
            .as_object_mut()
            .unwrap()
            .entry("data_dir")
            .or_insert_with(|| json!(root.join("data").to_string_lossy()));
        let environ = BTreeMap::from([("HOME".to_owned(), root.to_string_lossy().into_owned())]);
        let euid = ids.get(case["euid"].as_str().unwrap());
        let got = Config::from_tables(
            tables.as_object().unwrap(),
            false,
            &root.join("config.toml"),
            &environ,
        )
        .map_err(|e| e.to_string())
        .and_then(|cfg| {
            let gate = PeerGate::from_config(&cfg, euid, &accounts).map_err(|e| e.to_string())?;
            let open = isolation::gate(&cfg, euid, &accounts).map_err(|e| e.to_string())?;
            assert_eq!(
                open.restricted_socket(),
                gate.as_ref().and_then(Gate::restricted_socket)
            );
            Ok(gate)
        });
        let got = match got {
            Ok(gate) => json!({
                "enabled": gate.is_some(),
                "restricted_socket": gate
                    .and_then(|g| g.restricted_socket())
                    .map(|p| ids.norm(&p.to_string_lossy(), root)),
            }),
            Err(e) => json!({"error": ids.norm(&e, root)}),
        };
        unbuild(root);
        let mut want = serde_json::Map::new();
        for key in ["enabled", "restricted_socket", "error"] {
            if let Some(value) = case.get(key) {
                want.insert(key.to_owned(), value.clone());
            }
        }
        assert_eq!(got, Value::Object(want), "{}", case["name"]);
    }
}
