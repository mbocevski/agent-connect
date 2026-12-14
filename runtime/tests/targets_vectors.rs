//! Which adapters a group goes to, on the Rust runtime, is the Python
//! engine's answer (`runtime-targets.json`): its list as written, the
//! adapters it goes to, and what it waits for when none runs.

use std::path::{Path, PathBuf};

use agentconnect_runtime::targets::{self, Registered};
use serde_json::Value;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_groups_adapters_are_the_pythons() {
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("runtime-targets.json")).unwrap())
            .unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    for (c, case) in cases.iter().enumerate() {
        let registered: Vec<Registered<'_>> = case["registered"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| Registered {
                name: a["name"].as_str().unwrap(),
                restricted: a["restricted"].as_bool().unwrap(),
            })
            .collect();
        let config = strings(&case["config"]);
        for answer in case["answers"].as_array().unwrap() {
            let group = answer["group_id"]
                .as_str()
                .and_then(|g| case["groups"].get(g));
            let pinned = group
                .map(|g| &g["adapters"])
                .filter(|a| !a.is_null())
                .map(strings);
            let tier = group.is_some_and(|g| g["tier"].as_bool().unwrap());
            let listed = targets::listed(pinned.as_deref(), &config);
            let at = format!("case {c}, {}", answer["group_id"]);
            assert_eq!(Value::from(listed.clone()), answer["listed"], "{at}");
            let names = targets::adapter_names(&registered, &listed, tier);
            assert_eq!(Value::from(names), answer["names"], "{at}");
            let waits = targets::unavailable(&registered, &listed, tier);
            assert_eq!(
                waits.map_or(Value::Null, Value::from),
                answer["unavailable"],
                "{at}"
            );
        }
    }
    assert!(cases.len() >= 80, "the generator's cases");
}

/// What the names skip, to be warned about once each: listed names this
/// runtime doesn't run; none for a tier group, which only goes to the
/// restricted endpoints.
#[test]
fn the_unregistered_names_are_the_listed_ones_not_run() {
    let registered = [
        Registered {
            name: "a2a",
            restricted: false,
        },
        Registered {
            name: "tier",
            restricted: true,
        },
    ];
    let listed = ["gone".to_owned(), "a2a".to_owned(), "gone".to_owned()];
    assert_eq!(targets::unregistered(&registered, &listed, false), ["gone"]);
    assert!(targets::unregistered(&registered, &listed, true).is_empty());
}
