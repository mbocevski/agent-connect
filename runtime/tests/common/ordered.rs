//! The cases of a vector file with their objects' keys in the order the file
//! has them. `serde_json::Value` sorts them, so a test that hands what a vector
//! recorded to the runtime, or compares what the runtime wrote with it, reads the
//! file with [`load`] and takes what matters from the ordered side.

#![allow(dead_code)] // each test binary uses some of it

use std::collections::HashMap;

use agentconnect_runtime::pyjson::{self, Json};
use serde_json::Value;

/// The file as a `serde_json::Value` (for everything that doesn't depend on key
/// order) and as a [`Json`] (for what does).
pub fn load(path: &str) -> (Value, Json) {
    let text = std::fs::read_to_string(path).unwrap();
    let value = serde_json::from_str(&text).unwrap();
    let ordered = pyjson::loads(text.as_bytes(), 64).unwrap();
    (value, ordered)
}

/// The members of an ordered object.
pub fn members(json: &Json) -> &[(String, Json)] {
    match json {
        Json::Object(members) => members,
        other => panic!("not an object: {other:?}"),
    }
}

/// The items of an ordered array.
pub fn items(json: &Json) -> &[Json] {
    match json {
        Json::Array(items) => items,
        other => panic!("not an array: {other:?}"),
    }
}

/// The member `key` of an ordered object, `null` if it has none.
pub fn at<'a>(json: &'a Json, key: &str) -> &'a Json {
    static NULL: Json = Json::Null;
    json.get(key).unwrap_or(&NULL)
}

/// What a case's `answers` object holds: each name's queue of answers, ordered.
pub fn answers(case: &Json) -> HashMap<String, Vec<Json>> {
    members(at(case, "answers"))
        .iter()
        .map(|(name, queue)| (name.clone(), items(queue).to_vec()))
        .collect()
}
