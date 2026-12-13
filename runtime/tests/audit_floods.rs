//! The audit log against a sender that floods it (SPEC 13, `docs/safety.md`):
//! the rows a flood must never push out stay, whoever floods and with what.
//! Each case is one of the Python runtime's regression tests
//! (`daemon/tests/test_policy_regressions.py`), run against the Rust store's
//! `audit_add` with the limits the node writes with (`Node::audit_keep`): a
//! delivered injection and a held message, another member's rows and the
//! human's approval, the controls that changed a group's state, and the
//! rows a sender floods past its share, which are counted.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use agentconnect_runtime::config::Config;
use agentconnect_runtime::platform::{MemoryStorage, SqlValue, Storage as _, Tx};
use agentconnect_runtime::store::policy::{self, AuditKeep, AuditRow};
use agentconnect_runtime::store::schema;
use agentconnect_runtime::violations::MAX_AUDIT_ROWS;

const G: &str = "g1";
const MALLORY: &str = "ac:v0:mallory";
const HONEST: &str = "ac:v0:honest";

/// The audit, as the node writes it: an empty database, the default
/// config's limits per group and per sender, and the clock in `at`.
struct Audit {
    db: MemoryStorage,
    keep: AuditKeep,
    at: i64,
}

impl Audit {
    fn new() -> Self {
        let db = MemoryStorage::new();
        schema::prepare(&db).unwrap();
        let config = Config::from_tables(
            &serde_json::Map::new(),
            false,
            Path::new("/c/config.toml"),
            &BTreeMap::new(),
        )
        .unwrap();
        let limit = |name: &str| {
            config
                .policy_limits
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| *v)
        };
        Self {
            db,
            keep: AuditKeep {
                total: Some(MAX_AUDIT_ROWS),
                group: limit("audit_max_rows_per_group"),
                sender: limit("audit_max_rows_per_sender"),
            },
            at: 1_735_689_600,
        }
    }

    fn sender_rows(&self) -> i64 {
        self.keep.sender.unwrap()
    }

    /// One row, as `SafetyPolicy.audit` writes it, inbound.
    fn add(&self, sender: &str, msg_id: &str, kind: &str, decision: &str, reason: &str) {
        let row = AuditRow {
            group_id: G,
            at: self.at,
            direction: "in",
            sender,
            msg_id,
            kind,
            size: 10,
            decision,
            reason,
        };
        self.db
            .transaction(|tx| policy::audit_add(tx, &row, self.keep))
            .unwrap();
    }

    /// A plain message's row.
    fn message(&self, sender: &str, msg_id: &str, decision: &str) {
        self.add(sender, msg_id, "a2a.message", decision, "");
    }

    /// The group's rows, oldest first: (msg_id, sender, decision).
    fn rows(&self) -> Vec<(String, String, String)> {
        let rows = self.read(
            "SELECT msg_id, sender, decision FROM audit WHERE group_id = ? ORDER BY seq",
            &[SqlValue::Text(G.into())],
        );
        rows.into_iter()
            .map(|r| (text(&r[0]), text(&r[1]), text(&r[2])))
            .collect()
    }

    fn ids(&self) -> BTreeSet<String> {
        self.rows().into_iter().map(|(id, _, _)| id).collect()
    }

    /// What was counted past the shares: (sender, decision, count, first_at, last_at).
    fn suppressed(&self, group_id: &str) -> Vec<(String, String, i64, i64, i64)> {
        self.read(
            "SELECT sender, decision, count, first_at, last_at FROM audit_suppressed \
             WHERE group_id = ? ORDER BY sender, decision",
            &[SqlValue::Text(group_id.into())],
        )
        .into_iter()
        .map(|r| (text(&r[0]), text(&r[1]), int(&r[2]), int(&r[3]), int(&r[4])))
        .collect()
    }

    fn read(&self, sql: &str, params: &[SqlValue]) -> Vec<Vec<SqlValue>> {
        self.db
            .transaction(|tx: &mut dyn Tx| tx.query(sql, params))
            .unwrap()
    }

    /// Another member's delivered injection and the human's decision on its
    /// held message, then Mallory's own injection and held message.
    fn decisions_before(&self) {
        self.message(HONEST, "honest-deliver", "deliver");
        self.message(HONEST, "honest-held", "approved");
        self.message(MALLORY, "inject", "deliver");
        self.add(
            MALLORY,
            "held",
            "a2a.message",
            "hold_for_approval",
            "require_approval",
        );
    }
}

fn text(v: &SqlValue) -> String {
    match v {
        SqlValue::Text(s) => s.clone(),
        other => panic!("not text: {other:?}"),
    }
}

fn int(v: &SqlValue) -> i64 {
    match v {
        SqlValue::Integer(n) => *n,
        other => panic!("not an integer: {other:?}"),
    }
}

/// The limits are the node's: 2000 rows per sender, 20 000 per group.
#[test]
fn the_limits_are_the_nodes_defaults() {
    let audit = Audit::new();
    assert_eq!(
        (audit.keep.group, audit.keep.sender),
        (Some(20_000), Some(2000))
    );
}

/// A flood of drops keeps the sender's delivered injection and its held
/// message (security rows), and the drops keep their newest.
#[test]
fn a_flood_of_drops_keeps_the_injections_deliver_row() {
    let audit = Audit::new();
    audit.message(MALLORY, "inject", "deliver");
    audit.message(MALLORY, "held", "hold_for_approval");
    for i in 0..2100 {
        audit.add(
            MALLORY,
            &format!("junk{i}"),
            "a2a.message",
            "drop",
            "rate_limited",
        );
    }
    let rows = audit.rows();
    let kept: BTreeSet<&str> = rows.iter().map(|(id, _, _)| id.as_str()).collect();
    assert!(
        kept.contains("inject") && kept.contains("held"),
        "the security rows stay"
    );
    let drops: Vec<&str> = rows
        .iter()
        .filter(|(_, _, d)| d == "drop")
        .map(|(id, _, _)| id.as_str())
        .collect();
    let newest: Vec<String> = (100..2100).map(|i| format!("junk{i}")).collect();
    assert_eq!(drops, newest, "the drops keep their newest");
}

/// At the default caps a delivered task artifact, or a changed card whose
/// text reached the agent, is content: as many of the sender's own task
/// updates or controls as its share don't erase it.
#[test]
fn a_senders_flood_keeps_its_own_content_delivery() {
    let cases = [
        (
            ("a2a.task_artifact", "deliver", ""),
            ("a2a.task_status", "deliver", ""),
        ),
        (
            ("a2a.agent_card", "deliver_as_context", "card_changed"),
            ("control.floor", "deliver_as_context", "not_content"),
        ),
    ];
    for (inject, flood) in cases {
        let audit = Audit::new();
        audit.add(MALLORY, "inject", inject.0, inject.1, inject.2);
        for i in 1..=audit.sender_rows() + 1 {
            audit.add(MALLORY, &format!("u{i}"), flood.0, flood.1, flood.2);
        }
        assert!(audit.ids().contains("inject"), "{inject:?} under {flood:?}");
    }
}

/// A busy group at its cap: ten members with 100 messages each, then
/// Mallory's injection is delivered and Mallory floods with more than the
/// group holds. The injection and every other member's rows stay; Mallory
/// keeps its oldest half share and its newest half, and the rest is
/// counted, not kept.
#[test]
fn a_flooder_cant_erase_its_own_injection() {
    let mut audit = Audit::new();
    audit.keep.group = Some(1000);
    audit.keep.sender = Some(100);
    for i in 0..100 {
        for s in 0..10 {
            audit.message(&format!("ac:v0:m{s}"), &format!("m{s}-{i}"), "deliver");
        }
    }
    audit.message(MALLORY, "inject", "deliver");
    for n in 0..1500 {
        audit.message(MALLORY, &format!("x{n}"), "deliver");
    }
    let kept = audit.ids();
    assert!(kept.contains("inject"));
    for s in 0..10 {
        for i in 0..100 {
            assert!(kept.contains(&format!("m{s}-{i}")), "m{s}-{i}");
        }
    }
    let mine: Vec<String> = audit
        .rows()
        .into_iter()
        .filter(|(_, sender, _)| sender == MALLORY)
        .map(|(id, _, _)| id)
        .collect();
    let mut want = vec!["inject".to_owned()];
    want.extend((0..49).map(|n| format!("x{n}")));
    want.extend((1450..1500).map(|n| format!("x{n}")));
    assert_eq!(mine, want);
    let counted = audit.suppressed(G);
    assert_eq!(counted.len(), 1);
    let (sender, decision, count, _, _) = &counted[0];
    assert_eq!(
        (sender.as_str(), decision.as_str(), *count),
        (MALLORY, "deliver", 1401)
    );
}

/// A group at its cap of 1000: an honest member's 120 rows, the oldest the
/// human's approval of its held message, then nine sybil members sending
/// far more than the group holds. The approval and the honest rows stay.
#[test]
fn sybils_cant_push_out_another_members_approval() {
    let mut audit = Audit::new();
    audit.keep.group = Some(1000);
    audit.message(HONEST, "honest-approved", "approved");
    for i in 0..119 {
        audit.message(HONEST, &format!("h{i}"), "deliver");
    }
    for n in 0..200 {
        for s in 0..9 {
            audit.message(&format!("ac:v0:sybil{s}"), &format!("s{s}-{n}"), "deliver");
        }
    }
    let kept = audit.ids();
    assert!(kept.contains("honest-approved"));
    for i in 0..119 {
        assert!(kept.contains(&format!("h{i}")), "h{i}");
    }
}

/// Unchanged cards, leave notices and capabilities are routine rows: a
/// flood of them pushes out only the flooder's own routine rows, never a
/// delivery, a hold, a human decision or a control that changed the
/// group's state, the flooder's own included.
#[test]
fn a_flood_of_routine_rows_keeps_every_other_row() {
    let mut audit = Audit::new();
    audit.keep.group = Some(50);
    audit.keep.sender = Some(10);
    audit.decisions_before();
    let controls = [
        "control.close",
        "control.pause",
        "control.resume",
        "control.floor",
    ];
    for (i, kind) in controls.iter().enumerate() {
        audit.add(
            MALLORY,
            &format!("c{i}"),
            kind,
            "deliver_as_context",
            "not_content",
        );
    }
    let flood = ["a2a.agent_card", "control.leave", "control.capabilities"];
    for i in 0..300 {
        audit.add(
            MALLORY,
            &format!("u{i}"),
            flood[i % flood.len()],
            "deliver_as_context",
            "not_content",
        );
    }
    let kept: Vec<String> = audit.rows().into_iter().map(|(id, _, _)| id).collect();
    assert_eq!(
        kept[..8],
        [
            "honest-deliver",
            "honest-held",
            "inject",
            "held",
            "c0",
            "c1",
            "c2",
            "c3"
        ]
    );
    let newest: Vec<String> = (290..300).map(|i| format!("u{i}")).collect();
    assert_eq!(kept[8..], newest, "the flooder keeps its newest");
}

/// A sender keeps the oldest half of its share of security rows per
/// decision and a rolling newest half; the rows between are counted (how
/// many, from when to when), and one decision's share doesn't use up
/// another's.
#[test]
fn a_senders_security_rows_past_its_share_are_counted() {
    let mut audit = Audit::new();
    audit.keep.sender = Some(100);
    let first = audit.at;
    for i in 0..150 {
        audit.message(MALLORY, &format!("d{i}"), "deliver");
        audit.at += 1;
    }
    for i in 0..3 {
        audit.add(
            MALLORY,
            &format!("bad{i}"),
            "a2a.message",
            "drop",
            "malformed",
        );
    }
    let kept: Vec<String> = audit.rows().into_iter().map(|(id, _, _)| id).collect();
    let mut want: Vec<String> = (0..50).map(|i| format!("d{i}")).collect();
    want.extend((100..150).map(|i| format!("d{i}")));
    want.extend((0..3).map(|i| format!("bad{i}")));
    assert_eq!(kept, want);
    assert_eq!(
        audit.suppressed(G),
        [(
            MALLORY.to_owned(),
            "deliver".to_owned(),
            50,
            first + 50,
            first + 99
        )]
    );
    assert_eq!(audit.suppressed("other"), []);
}

/// A sender that fills its whole share with harmless messages first still
/// has its injection stored: the newest half of the share rolls.
#[test]
fn filler_before_an_injection_doesnt_keep_it_out_of_the_log() {
    let audit = Audit::new();
    for i in 0..audit.sender_rows() {
        audit.message(MALLORY, &format!("filler{i}"), "deliver");
    }
    audit.message(MALLORY, "inject", "deliver");
    let kept = audit.ids();
    assert!(kept.contains("inject"));
    assert!(kept.contains("filler0"), "the earliest stay");
    assert_eq!(i64::try_from(kept.len()).unwrap(), audit.sender_rows());
    let counted = audit.suppressed(G);
    assert_eq!(counted.len(), 1);
    assert_eq!(counted[0].2, 1);
}
