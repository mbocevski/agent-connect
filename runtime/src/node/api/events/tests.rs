//! The events route: `after` read as Python's `int()` reads it, the
//! route's reads and answer as the Python's own handlers give them
//! (`runtime-events-route.json`), and the route on a node's store.

use serde_json::{Value, json};

use super::{After, Feed, PersonsReading, Reader, answer, cursor};
use crate::node::api::Caller;
use crate::node::test_support::{Native, node};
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

/// `after` is read as Python's `int()` reads it, but where the case is
/// marked `stricter`: what `int()` takes and this route deliberately
/// refuses (underscores, other scripts' digits, non-ASCII spaces).
#[test]
fn after_is_read_as_pythons_int_reads_it_or_more_strictly() {
    let v = vectors();
    let ints = v["ints"].as_array().unwrap();
    for case in ints {
        let raw = case["raw"].as_str().unwrap();
        let want = match &case["int"] {
            _ if case["stricter"] == true => After::Bad,
            Value::Null => After::Bad,
            n => n.as_i64().map_or(After::Huge, After::Int),
        };
        assert_eq!(cursor(raw), want, "{case}");
    }
    assert!(
        ints.iter().any(|c| c["stricter"] == true),
        "a deliberate difference is pinned"
    );
    assert!(
        ints.iter()
            .any(|c| c["int"].is_i64() && c["stricter"] == false)
    );
    for raw in [
        "99999999999999999999999999999999999999999999",
        "-9223372036854775809",
    ] {
        assert_eq!(cursor(raw), After::Huge, "{raw}");
    }
    for raw in [
        "+",
        "-",
        "+-1",
        "1 2",
        "\u{3000}5",
        "5\u{85}",
        "\u{1c}5",
        "1_0",
        "٣",
        "é",
    ] {
        assert_eq!(cursor(raw), After::Bad, "{raw:?}");
    }
    assert_eq!(cursor(" \t-0042\r\n"), After::Int(-42));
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
        let After::Int(after) = query["after"]
            .as_str()
            .filter(|a| !a.is_empty())
            .map_or(After::Int(0), cursor)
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
/// isn't an integer, or is past an `i64`, is 400.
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
    // The largest cursor is read; one past it is the client's error, never
    // a 500.
    let largest = node.events(&Caller::Agent, Some("9223372036854775807"), None);
    assert!(largest.is_ok(), "{largest:?}");
    for past in [
        "9223372036854775808",
        "-9223372036854775809",
        &"9".repeat(60),
    ] {
        let huge = node.events(&Caller::Agent, Some(past), None).unwrap_err();
        assert_eq!(
            (huge.status, huge.code.as_str()),
            (400, "bad_request"),
            "{past}"
        );
    }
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

/// A human streams any group the node has; one it hasn't is 404 for them
/// too.
#[tokio::test(flavor = "current_thread")]
async fn a_human_streams_any_group_the_node_has() {
    let (_dir, node, group) = node();
    let digest = HumanDigest::for_tests("human token");
    let human = Caller::Human(digest.admit("human token").unwrap());
    node.stream_group(&human, &group).unwrap();
    let unknown = node.stream_group(&human, "no-such-group").unwrap_err();
    assert_eq!((unknown.status, unknown.code.as_str()), (404, "not_found"));
}

/// `testdata/runtime-human-events.json` sorts each event of the human's: shown
/// to a browser member's person, or not (ADR-011 §7). A new one is a decision
/// of its own. And the API's page names each, as what the agent doesn't get.
#[test]
fn every_event_of_the_humans_is_sorted_for_the_browser_and_documented() {
    use crate::emit::{BROWSER_EVENTS, HUMAN_EVENTS};

    let read = |path: &str| {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../");
        std::fs::read_to_string(format!("{root}{path}")).unwrap()
    };
    let sorted: Value = serde_json::from_str(&read("testdata/runtime-human-events.json")).unwrap();
    let list =
        |name: &str| -> Vec<String> { serde_json::from_value(sorted[name].clone()).unwrap() };
    let (shown, not_shown) = (list("shown_in_browser"), list("not_shown_in_browser"));
    for kind in HUMAN_EVENTS {
        let times = shown
            .iter()
            .chain(&not_shown)
            .filter(|k| *k == kind)
            .count();
        assert_eq!(
            times, 1,
            "{kind}: decide whether a browser member's person sees it, and look at what it \
             carries (ADR-011 §7)"
        );
    }
    assert_eq!(shown, BROWSER_EVENTS);
    assert_eq!(shown.len() + not_shown.len(), HUMAN_EVENTS.len());

    let page = read("docs/api.md");
    let (_, listed) = page
        .split_once("list leaves out what only the human is told:")
        .unwrap();
    let (listed, _) = listed.split_once("In a browser").unwrap();
    let missing: Vec<&str> = HUMAN_EVENTS
        .into_iter()
        .filter(|kind| !listed.contains(&format!("`{kind}`")))
        .collect();
    assert_eq!(missing, Vec::<&str>::new(), "docs/api.md");
}

/// The human's handle in a browser gets the events of its list and no other,
/// also none of a kind that nobody has listed.
#[tokio::test(flavor = "current_thread")]
async fn the_browsers_human_gets_the_listed_events_only() {
    let (_dir, node, group) = node();
    let every = crate::emit::HUMAN_EVENTS.iter().copied();
    for kind in every.chain(["member_joined", "a_kind_of_next_year"]) {
        node.emit_event(Some(&group), kind, None, &Json::Object(Vec::new()))
            .unwrap();
    }
    let digest = HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let handle = PersonsReading::default();
    let read = |after| node.persons_events(&human, after, &handle);
    let got = Value::from(&read(None).unwrap());
    let mut kinds: Vec<&str> = got["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["type"].as_str().unwrap())
        .collect();
    kinds.sort_unstable();
    assert_eq!(kinds, crate::emit::BROWSER_EVENTS);
    // The agent's handle gets none of them.
    let agents = Value::from(&node.events(&Caller::Agent, None, None).unwrap());
    let agents = agents["events"].as_array().unwrap().iter();
    let agents: Vec<&str> = agents.map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(agents, ["member_joined", "a_kind_of_next_year"]);
    for bad in ["x", "99999999999999999999"] {
        let e = read(Some(bad)).unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (400, "bad_request"));
    }
}

/// What a browser's human does, call by call, as an application makes them.
struct Reads<'a> {
    node: &'a Native,
    human: &'a crate::tokens::Human<'a>,
    handle: PersonsReading,
}

impl Reads<'_> {
    /// The events' numbers, `read_to` and `gap`.
    fn read(&self, after: i64) -> (Vec<i64>, i64, bool) {
        let after = after.to_string();
        let got = self
            .node
            .persons_events(self.human, Some(&after), &self.handle);
        let got = Value::from(&got.unwrap());
        let seqs = got["events"].as_array().unwrap().iter();
        let seqs = seqs.map(|e| e["seq"].as_i64().unwrap()).collect();
        (seqs, got["read_to"].as_i64().unwrap(), got["gap"] == true)
    }
}

fn stored(node: &Native) -> Vec<i64> {
    let all = node.tx(|tx| crate::store::events::all(&*tx, 0, 1000, None));
    all.unwrap().iter().map(|e| e.seq).collect()
}

/// Retention, long after everything happened.
fn retain(node: &Native, keep: i64) {
    node.tx(|tx| crate::store::events::purge(tx, i64::MAX, keep))
        .unwrap();
}

/// A page says how far it read, also past events it doesn't show. Whoever
/// goes on from there reads none of them again, and hears of a gap only if
/// something went since.
#[tokio::test(flavor = "current_thread")]
async fn the_browsers_human_goes_on_past_events_it_isnt_shown() {
    let (_dir, node, group) = node();
    let digest = HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let emit = |kind| {
        node.emit_event(Some(&group), kind, None, &Json::Object(Vec::new()))
            .unwrap();
    };
    let it = Reads {
        node: &node,
        human: &human,
        handle: PersonsReading::default(),
    };

    let start = stored(&node).last().copied().unwrap_or(0);
    assert_eq!(it.read(start), (vec![], start, false));
    emit("sas_requested");
    emit("member_joined");
    emit("member_joined");
    let (seqs, to, _) = it.read(start);
    assert_eq!((seqs, to), (vec![start + 1], start + 3));
    // What it has read past may go: from its last event that was a gap.
    retain(&node, 1);
    assert!(it.read(start + 1).2);
    assert_eq!(it.read(to), (vec![], to, false));

    // A full page goes no further than its last event.
    for _ in 0..super::PAGE {
        emit("sas_code");
    }
    emit("message_failed");
    emit("member_joined");
    let (seqs, next, _) = it.read(to);
    assert_eq!((seqs.len(), next), (200, to + super::PAGE));
    assert_eq!(it.read(next), (vec![next + 1], next + 2, false));
}

/// The next call's `after` says what the page has had: that is read, and
/// retention may take it. Being answered isn't enough, since the answer may
/// never have come.
#[tokio::test(flavor = "current_thread")]
async fn what_the_browsers_human_went_on_from_is_read() {
    let (_dir, node, group) = node();
    let digest = HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let emit = || {
        node.emit_event(
            Some(&group),
            "message_failed",
            None,
            &Json::Object(Vec::new()),
        )
        .unwrap();
        stored(&node).last().copied().unwrap()
    };
    let first = emit();
    let it = Reads {
        node: &node,
        human: &human,
        handle: PersonsReading::default(),
    };
    let (seqs, to, _) = it.read(0);
    assert!(seqs.contains(&first));
    let second = emit();
    retain(&node, 1000);
    assert!(stored(&node).contains(&first), "answered, not read");
    assert_eq!(it.read(to).0, [second]);
    retain(&node, 1000);
    let left = stored(&node);
    assert!(!left.contains(&first) && left.contains(&second), "{left:?}");

    // Another handle, as after a restart, marks nothing by its first call.
    let next = Reads {
        node: &node,
        human: &human,
        handle: PersonsReading::default(),
    };
    assert_eq!(next.read(second).0, Vec::<i64>::new());
    retain(&node, 1000);
    assert!(stored(&node).contains(&second));
    next.read(second);
    retain(&node, 1000);
    assert!(!stored(&node).contains(&second));
    // With all of the human's gone, `read_to` doesn't fall back, and what
    // comes next is unread.
    assert!(next.read(second).1 >= second);
    let third = emit();
    retain(&node, 1000);
    assert!(stored(&node).contains(&third));
    assert_eq!(next.read(second).0, [third]);
}

/// An `after` far ahead, however often, marks nothing that is still to come,
/// and the answer leads back to the events there are.
#[tokio::test(flavor = "current_thread")]
async fn an_after_far_ahead_marks_no_event_that_is_to_come() {
    let (_dir, node, group) = node();
    let digest = HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let emit = || {
        node.emit_event(
            Some(&group),
            "message_failed",
            None,
            &Json::Object(Vec::new()),
        )
        .unwrap();
        stored(&node).last().copied().unwrap()
    };
    let there = emit();
    let it = Reads {
        node: &node,
        human: &human,
        handle: PersonsReading::default(),
    };
    for far in [there + 1000, i64::MAX, i64::MAX] {
        assert_eq!(it.read(far), (vec![], there, false));
    }
    let later = emit();
    retain(&node, 1000);
    assert!(stored(&node).contains(&later), "unread");
    assert_eq!(it.read(there).0, [later]);
}

/// A database that fails is told as on any other call: which one, and what
/// helps. The call tells the log and the events as well.
#[tokio::test(flavor = "current_thread")]
async fn the_browsers_human_hears_of_a_database_that_fails() {
    let (_dir, node, _group) = node();
    let digest = HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let store = node.databases().unwrap().store().faults().clone();
    store.fail("query", 10);
    let e = node
        .persons_events(&human, None, &PersonsReading::default())
        .unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (503, "database_unusable"));
    assert!(e.message.contains("daemon.sqlite3"), "{}", e.message);
    store.heal();
    assert!(
        node.persons_events(&human, None, &PersonsReading::default())
            .is_ok()
    );
    // Nobody else has told of it: it could still be written, only not read.
    let all = node.tx(|tx| crate::store::events::all(&*tx, 0, 1000, None));
    let all = all.unwrap();
    assert!(all.iter().any(|e| e.kind == "database_unusable"));
}

/// A message that fails alone, as the browser module's tests make one, is told
/// to the person, and in the agent's list nothing says so.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "current_thread")]
async fn the_browsers_human_hears_of_a_message_that_failed() {
    let (_dir, node, group) = node();
    let state = node.fail_a_message_for_testing(&group).unwrap();
    assert_eq!(state, "failed");
    let digest = HumanDigest::for_tests("human token");
    let human = digest.admit("human token").unwrap();
    let told = node.persons_events(&human, None, &PersonsReading::default());
    let told = Value::from(&told.unwrap());
    let [event] = told["events"].as_array().unwrap().as_slice() else {
        panic!("one event: {told}");
    };
    assert_eq!(event["type"], "message_failed");
    assert_eq!(event["group_id"], group.as_str());
    let agents = node.events(&Caller::Agent, None, None).unwrap();
    assert_eq!(Value::from(&agents)["events"], json!([]));
}
