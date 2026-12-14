//! The events route: `after` read as Python's `int()` reads it, the
//! route's reads and answer as the Python's own handlers give them
//! (`runtime-events-route.json`), and the route on a node's store.

use serde_json::{Value, json};

use super::{Feed, PyInt, Reader, answer, decimal, py_int, space};
use crate::node::api::Caller;
use crate::node::test_support::node;
use crate::platform::StorageError;
use crate::pyjson::Json;
use crate::store::events::Event;
use crate::tokens::HumanDigest;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/runtime-events-route.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Every character Python reads as a decimal digit, and every one
/// `str.strip()` removes, are this module's, and no other is.
#[test]
fn the_digits_and_spaces_are_pythons() {
    let v = vectors();
    let digits: std::collections::HashMap<u32, u32> = v["digits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            (
                u32::try_from(d[0].as_u64().unwrap()).unwrap(),
                u32::try_from(d[1].as_u64().unwrap()).unwrap(),
            )
        })
        .collect();
    let spaces: std::collections::HashSet<u32> = v["spaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| u32::try_from(c.as_u64().unwrap()).unwrap())
        .collect();
    for c in (0..=0x10_ffff).filter_map(char::from_u32) {
        let code = u32::from(c);
        assert_eq!(decimal(c), digits.get(&code).copied(), "{code:#x}");
        assert_eq!(space(c), spaces.contains(&code), "{code:#x}");
    }
}

/// `after` is read as Python's `int()` reads it: its value, or none.
#[test]
fn after_is_read_as_pythons_int_reads_it() {
    let v = vectors();
    for case in v["ints"].as_array().unwrap() {
        let raw = case["raw"].as_str().unwrap();
        let want = match &case["int"] {
            Value::Null => PyInt::Bad,
            n => n.as_i64().map_or(PyInt::Huge, PyInt::Int),
        };
        assert_eq!(py_int(raw), want, "{case}");
    }
    assert_eq!(
        py_int("99999999999999999999999999999999999999999999"),
        PyInt::Huge
    );
    assert_eq!(py_int("-9223372036854775809"), PyInt::Huge);
}

/// A feed that records each read and answers as the Python cases' store:
/// two events after `after` when `rows`, the purge marks as given.
struct Recording {
    calls: Vec<Value>,
    rows: bool,
    purged: [i64; 3],
}

fn reader_name(reader: Reader) -> &'static str {
    match reader {
        Reader::Human => "all",
        Reader::Agent => "agent",
        Reader::Restricted => "restricted",
    }
}

impl Feed for Recording {
    fn read(
        &mut self,
        reader: Reader,
        after: i64,
        group_id: Option<&str>,
    ) -> Result<Vec<Event>, StorageError> {
        self.calls
            .push(json!({"reader": reader_name(reader), "after": after, "group": group_id}));
        let event = |seq| Event {
            seq,
            group_id: None,
            kind: "member_joined".into(),
            data: Json::Object(Vec::new()),
            at: 0,
            event_id: None,
        };
        Ok(if self.rows {
            vec![event(after + 1), event(after + 3)]
        } else {
            Vec::new()
        })
    }

    fn mark_read(&mut self, seq: i64) -> Result<(), StorageError> {
        self.calls.push(json!({"read": seq}));
        Ok(())
    }

    fn purged(&mut self, reader: Reader) -> Result<i64, StorageError> {
        Ok(match reader {
            Reader::Human => self.purged[0],
            Reader::Agent => self.purged[1],
            Reader::Restricted => self.purged[2],
        })
    }
}

/// Each caller and query the Python answered: what it read and marked,
/// `gap` and `oldest_available`, or the refusal of an `after` that isn't
/// an integer.
#[test]
fn the_route_reads_as_the_pythons_handlers_do() {
    let v = vectors();
    for case in v["cases"].as_array().unwrap() {
        let query = &case["query"];
        let PyInt::Int(after) = query["after"]
            .as_str()
            .filter(|a| !a.is_empty())
            .map_or(PyInt::Int(0), py_int)
        else {
            assert_eq!(case["error"], "bad_request", "{case}");
            continue;
        };
        let group = query["group"].as_str().filter(|g| !g.is_empty());
        let reader = match case["caller"].as_str().unwrap() {
            "human" => Reader::Human,
            "agent" => Reader::Agent,
            _ => Reader::Restricted,
        };
        let purged: Vec<i64> = case["purged"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_i64().unwrap())
            .collect();
        let mut feed = Recording {
            calls: Vec::new(),
            rows: case["rows"].as_bool().unwrap(),
            purged: [purged[0], purged[1], purged[2]],
        };
        let got = Value::from(&answer(&mut feed, reader, after, group).unwrap());
        assert_eq!(json!(feed.calls), case["calls"], "{case}");
        assert_eq!(got["gap"], case["gap"], "{case}");
        assert_eq!(got["oldest_available"], case["oldest_available"], "{case}");
    }
}

/// On a node's store: the human reads every event and, without a group,
/// marks them read; the agent reads by its own sequence; an `after` that
/// isn't an integer is 400, and one past the store's is 500.
#[tokio::test(flavor = "current_thread")]
async fn the_node_answers_each_caller_from_its_store() {
    let (_dir, node, group) = node();
    // One event the agent sees, and one of the safety policy's, which only
    // the human does.
    for kind in ["member_joined", "message_held", "member_joined"] {
        node.emit_event(Some(&group), kind, None, &Json::Object(Vec::new()))
            .unwrap();
    }
    let digest = HumanDigest::for_tests("human token");
    let human = Caller::Human(digest.admit("human token").unwrap());
    let answered = node.events(&human, None, None).unwrap();
    let all = Value::from(&answered);
    let seqs: Vec<i64> = all["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_i64().unwrap())
        .collect();
    assert!(!seqs.is_empty(), "the fixture has events");
    // The keys in the Python's order (`Store._event`).
    let Json::Object(top) = &answered else {
        panic!("{answered:?}")
    };
    let Some(Json::Array(rows)) = top.iter().find(|(k, _)| k == "events").map(|(_, v)| v) else {
        panic!("{answered:?}")
    };
    let Json::Object(first) = &rows[0] else {
        panic!("{rows:?}")
    };
    let keys: Vec<&str> = first.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, ["seq", "group_id", "type", "data", "at", "event_id"]);
    let read = node
        .tx(|tx| crate::store::kv::get(&*tx, "events/human_read"))
        .unwrap();
    assert_eq!(read, Some(seqs.last().unwrap().to_string()), "marked read");
    let agents = Value::from(&node.events(&Caller::Agent, Some("0"), Some("")).unwrap());
    let agent_seqs: Vec<i64> = agents["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_i64().unwrap())
        .collect();
    let gap_free: Vec<i64> = (1..=i64::try_from(agent_seqs.len()).unwrap()).collect();
    assert_eq!(agent_seqs, gap_free, "the agent's own sequence");
    let bad = node.events(&Caller::Agent, Some("x"), None).unwrap_err();
    assert_eq!((bad.status, bad.code.as_str()), (400, "bad_request"));
    let huge = node
        .events(&Caller::Agent, Some("9223372036854775808"), None)
        .unwrap_err();
    assert_eq!((huge.status, huge.code.as_str()), (500, "internal"));
}

/// Each caller reads its own view and nothing of another's: the agent
/// never the human's events (`message_held`) nor the restricted tier's,
/// the tier's agent only its tier's groups' events; and each answer's
/// `oldest_available` follows that caller's own purge mark.
#[tokio::test(flavor = "current_thread")]
async fn each_caller_reads_its_own_view_and_purge_mark() {
    let (_dir, node, group) = node();
    let set = |sql: &str, params: &[crate::platform::SqlValue]| {
        node.tx(|tx| tx.execute(sql, params).map(drop)).unwrap();
    };
    let text = |s: &str| crate::platform::SqlValue::Text(s.to_owned());
    let emit = |kind: &str| {
        node.emit_event(Some(&group), kind, None, &Json::Object(Vec::new()))
            .unwrap();
    };
    // While the group is a tier's: the tier's agent's, never the main agent's.
    set(
        "UPDATE groups SET tier = 1 WHERE group_id = ?",
        &[text(&group)],
    );
    emit("member_left");
    set(
        "UPDATE groups SET tier = 0 WHERE group_id = ?",
        &[text(&group)],
    );
    // The main agent's, and one of the safety policy's, the human's alone.
    emit("member_joined");
    emit("message_held");
    emit("member_joined");
    for (key, mark) in [
        ("events/purged", "40"),
        ("events/purged_agent", "20"),
        ("events/purged_restricted", "10"),
    ] {
        set(
            "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
            &[text(key), text(mark)],
        );
    }
    let digest = HumanDigest::for_tests("human token");
    let human = Caller::Human(digest.admit("human token").unwrap());
    let read = |caller: &Caller<'_>| {
        let got = Value::from(&node.events(caller, None, Some(&group)).unwrap());
        let kinds: Vec<String> = got["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["type"].as_str().unwrap().to_owned())
            .collect();
        (kinds, got["oldest_available"].as_i64().unwrap())
    };
    let (humans, oldest) = read(&human);
    assert!(humans.iter().any(|k| k == "message_held"), "{humans:?}");
    assert!(humans.iter().any(|k| k == "member_left"), "{humans:?}");
    assert_eq!(oldest, 41, "the human's mark");
    let (agents, oldest) = read(&Caller::Agent);
    assert_eq!(
        agents,
        ["member_joined", "member_joined"],
        "the agent's alone"
    );
    assert_eq!(oldest, 21, "the agent's mark");
    let (tiers, oldest) = read(&Caller::Restricted);
    assert_eq!(tiers, ["member_left"], "the tier's alone");
    assert_eq!(oldest, 11, "the tier's mark");
}
