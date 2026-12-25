//! Contract vector `testdata/runtime-role-holders.json`: the data of the
//! events that tell the owner's human who holds a role (`group_rejoined`'s
//! `roles`, `roles_held`) and whom a failed removal was for
//! (`removal_failed`). This suite writes it ([`replay`]).

use agentconnect_runtime::groups::roles::{Known, role_holders};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::MemberRow;
use agentconnect_runtime::worker::removal_failed_data;
use serde_json::{Value, json};

#[path = "common/replay.rs"]
mod replay;

fn rows(members: &Value) -> Vec<MemberRow> {
    let row = |(identity, instances): (&String, &Value)| MemberRow {
        identity: identity.clone(),
        instances: instances.as_array().unwrap().clone(),
        display_name: None,
        role: String::new(),
        verified: false,
        verified_epoch: None,
    };
    members.as_object().unwrap().iter().map(row).collect()
}

fn text<'a>(case: &'a Value, key: &str) -> &'a str {
    case[key].as_str().unwrap()
}

fn told(case: &Value) -> Value {
    if case.get("intent").is_some() {
        let intent = Json::from(&case["intent"]);
        let in_sync = case["in_sync"].as_bool().unwrap();
        let (group, code) = (text(case, "group_id"), text(case, "code"));
        let data = removal_failed_data(group, &intent, code, in_sync, text(case, "cause"));
        return Value::from(&data);
    }
    let before = match &case["before"] {
        Value::Null => Known::default(),
        Value::Array(names) => {
            let names: Vec<String> = names.iter().map(|n| n.as_str().unwrap().into()).collect();
            Known::from_identities(&names)
        }
        members => Known::from_rows(&rows(members)),
    };
    let holders = role_holders(&Json::from(&case["policy"]), &rows(&case["now"]), &before);
    Value::Array(holders.iter().map(Value::from).collect())
}

#[test]
fn the_human_is_told_who_holds_a_role_and_whom_a_removal_was_for() {
    replay::check(
        "runtime-role-holders.json",
        &["told"],
        |case| json!({"told": told(case)}),
    );
}
