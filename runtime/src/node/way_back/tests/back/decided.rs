//! What the person decided outlasts a return, which comes by itself.

use super::*;
use crate::node::api::Caller;
use crate::store::membership::{
    GROUP_KEYS, KEYS_DROPPED_ON_RETURN, REJOIN_KEYS, REJOINED, TABLES_DROPPED_ON_RETURN,
};

impl Trip {
    /// The person leaves the group.
    fn leaves(&self) {
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = Caller::Human(proof.admit("human token").unwrap());
        self.node.leave(&human, &self.group).unwrap();
    }

    fn agent_is_out(&self) -> bool {
        let out =
            |tx: &mut dyn crate::platform::Tx| crate::store::leaves::agent_is_out(tx, &self.group);
        self.node.tx(out).unwrap()
    }
}

const PROPOSALS: &str =
    "SELECT payload FROM outbox WHERE kind = 'proposal' AND state = 'queued' ORDER BY seq";

/// The person left the group, before or after the node fell out. The return,
/// which comes by itself, doesn't bring their agent back in: the leave is
/// proposed again.
#[tokio::test]
async fn a_leave_goes_on_after_the_return() {
    for (first, proposed) in [(true, false), (true, true), (false, false)] {
        let mut w = trip();
        write(&w.node, "DELETE FROM outbox");
        if first {
            w.leaves();
        }
        if proposed {
            // Sent in an epoch that is over by now.
            write(&w.node, "UPDATE outbox SET state = 'done'");
        }
        w.missed();
        let asked = w.asks();
        if !first {
            w.leaves();
        }
        let welcome = w.answer(&asked);
        w.clock.advance(Duration::from_hours(1));
        w.node.on_welcome_env(&welcome).unwrap();
        let what = format!("before: {first}, proposed: {proposed}");
        assert_eq!(w.texts("SELECT out_of_sync FROM groups"), ["0"], "{what}");
        assert!(w.agent_is_out(), "{what}");
        assert_eq!(w.texts(PROPOSALS), ["{}"], "{what}");
        assert_eq!(w.texts(RENEWS), Vec::<String>::new(), "{what}");
        let since = "SELECT value FROM kv WHERE key LIKE 'leaving_since/%'";
        assert_eq!(w.texts(since), [w.node.now_secs().to_string()], "{what}");
    }
}

pub(super) const CONNECTIONS: &str = "SELECT COALESCE(ending, '-') || ' ' || COALESCE(expires_at, '-') || \
                           ' ' || (ended_at IS NULL) FROM auto_connections";
pub(super) const QUEUED: &str =
    "SELECT payload FROM outbox WHERE state = 'queued' AND payload LIKE '%\"remove%'";
pub(super) const TOLD: &str =
    "SELECT type FROM events WHERE (type LIKE '%connection%' OR type LIKE '%failed')";
/// When the connection's time is up.
pub(super) const ENDS: i64 = 4_000_000_000;

impl Trip {
    /// Ann changes the policy. Her commit.
    pub(super) fn ann_sets(
        &mut self,
        change: impl FnOnce(&mut agentconnect_core::GroupPolicy),
    ) -> Vec<u8> {
        let ann = &mut self.ann;
        let mut policy = ann.group.policy().unwrap();
        change(&mut policy);
        let out = ann.group.set_policy(&ann.client, &policy).unwrap();
        ann.group
            .confirm_pending_commit(&ann.client, &out.msg_id)
            .unwrap();
        self.cat_reads(&out.commit);
        out.commit
    }

    /// Ann changes the policy, and the node reads her commit too.
    pub(super) fn both_read(
        &mut self,
        change: impl FnOnce(&mut agentconnect_core::GroupPolicy),
    ) -> Vec<u8> {
        let commit = self.ann_sets(change);
        self.node_reads(&commit);
        commit
    }

    pub(super) fn node_reads(&self, commit: &[u8]) {
        {
            let databases = self.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            let gid = b64_decode(&self.group, "group_id").unwrap();
            let mut own = core.load_group(&gid).unwrap().unwrap();
            own.process(&core, commit).unwrap();
        }
        self.node
            .transact(None, |t| {
                crate::node::groups::refresh_view_in(t, &self.group)
            })
            .unwrap();
    }

    fn is_admin(&mut self) {
        let me = self.node.me();
        self.both_read(|policy| policy.admins.push(me));
    }

    /// The node's person is an admin, and Cat is there through a rule of
    /// theirs. Her identity.
    pub(super) fn ruled_cat(&mut self) -> String {
        write(&self.node, "DELETE FROM outbox");
        let me = self.node.me();
        if !self.ann.group.policy().unwrap().admins.contains(&me) {
            self.is_admin();
        }
        let id = self.group.clone();
        let cat = self.cat.client.instance();
        let (identity, mailbox) = (cat.identity().to_owned(), cat.mailbox_id());
        write(
            &self.node,
            &format!(
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, \
                 rule_hash, approved_at, expires_at, mailbox_id) VALUES ('{id}', '{identity}', \
                 'od', 'owner_domain', 'knock', 'kn-1', 'h', 0, {ENDS}, '{mailbox}')"
            ),
        );
        identity
    }

    pub(super) fn revokes(&self, identity: &str, all_instances: bool) {
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        self.node
            .trust_revoke(&human, &self.group, Some(identity), all_instances, false)
            .unwrap();
    }

    /// Ann takes Cat out of the group, which the node misses.
    pub(super) fn cat_goes(&mut self) {
        let cat = self.cat.client.instance().identity().to_owned();
        let ann = &mut self.ann;
        let out = ann.group.remove(&ann.client, &cat).unwrap();
        ann.group
            .confirm_pending_commit(&ann.client, &out.msg_id)
            .unwrap();
        self.cat_reads(&out.commit);
    }

    pub(super) fn returns(&mut self) {
        let asked = self.asks();
        let welcome = self.answer(&asked);
        self.node.on_welcome_env(&welcome).unwrap();
        assert_eq!(self.texts("SELECT out_of_sync FROM groups"), ["0"]);
    }

    pub(super) fn held(&self) -> bool {
        let ending =
            |tx: &mut dyn crate::platform::Tx| crate::store::trust::ending(tx, &self.group);
        !self.node.tx(ending).unwrap().is_empty()
    }
}

/// A connection that the person revoked stays held, and its removal is queued
/// again. Nobody is told that it failed. One that failed while the node was out
/// of the group is made again, too: the note of it says for whom it was.
#[tokio::test]
async fn a_revoked_connection_stays_revoked() {
    for (all, failed) in [(false, false), (false, true), (true, false), (true, true)] {
        let what = format!("all: {all}, failed: {failed}");
        let mut w = trip();
        let cat = w.ruled_cat();
        w.revokes(&cat, all);
        let wanted = w.texts(QUEUED);
        assert_eq!(wanted.len(), 1, "{what}");
        assert_eq!(wanted[0].contains("remove_instances"), !all, "{what}");
        w.missed();
        if failed {
            write(
                &w.node,
                "UPDATE outbox SET state = 'failed', payload = '{}'",
            );
        }
        w.returns();
        w.confirmed();
        assert!(w.held(), "{what}");
        assert_eq!(
            w.texts(CONNECTIONS),
            [format!("revoked {ENDS} 1")],
            "{what}"
        );
        assert_eq!(w.texts(QUEUED), wanted, "{what}");
        assert_eq!(w.texts(TOLD), Vec::<String>::new(), "{what}");
        // The person sees it, and can revoke it once more.
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let seen = w.node.trust_connections(&human).unwrap();
        let seen = crate::pyjson::dumps(&seen);
        assert!(seen.contains(&cat), "{what}: {seen}");
        assert!(seen.contains(r#""state": "ending""#), "{what}: {seen}");
        w.revokes(&cat, all);
        assert!(w.held(), "{what}");
        assert_eq!(w.texts(QUEUED).len(), 1, "{what}");
    }
}

/// One with a time limit keeps it.
#[tokio::test]
async fn a_connection_keeps_its_time_limit() {
    let mut w = trip();
    w.ruled_cat();
    w.missed();
    w.returns();
    assert_eq!(w.texts(CONNECTIONS), [format!("- {ENDS} 1")]);
    assert_eq!(w.texts(QUEUED), Vec::<String>::new());
    assert!(!w.held());
}

/// One whose peer is gone has ended, and the person is told. What they revoked
/// is kept as such, so that no rule lets the peer in again.
#[tokio::test]
async fn a_connection_ends_if_its_peer_is_gone() {
    for (revoked, all) in [(false, false), (true, false), (true, true)] {
        let mut w = trip();
        let cat = w.ruled_cat();
        if revoked {
            w.revokes(&cat, all);
        }
        w.cat_goes();
        w.missed();
        w.returns();
        w.confirmed();
        let reason = if revoked { "revoked" } else { "-" };
        assert_eq!(w.texts(CONNECTIONS), [format!("{reason} {ENDS} 0")]);
        assert_eq!(w.texts(QUEUED), Vec::<String>::new(), "{revoked}");
        assert_eq!(w.texts(TOLD), ["auto_connection_ended"], "{revoked}");
        assert!(!w.held(), "{revoked}");
    }
}

/// So has one whose own device is gone, while the member stays with another.
#[tokio::test]
async fn a_connection_ends_if_only_its_device_is_gone() {
    for stays in [false, true] {
        let mut w = trip();
        let cat = w.ruled_cat();
        if !stays {
            // It brought in a device that is gone after the return.
            write(
                &w.node,
                &format!(
                    "UPDATE members SET instances = json_insert(instances, '$[#]', \
                     json('{{\"instance_id\": \"gone\", \"mailbox_id\": \"mb-gone\"}}')) \
                     WHERE identity = '{cat}'"
                ),
            );
            write(
                &w.node,
                "UPDATE auto_connections SET mailbox_id = 'mb-gone'",
            );
        }
        w.missed();
        w.returns();
        w.confirmed();
        let live = i32::from(stays);
        assert_eq!(w.texts(CONNECTIONS), [format!("- {ENDS} {live}")]);
        let told = if stays {
            vec![]
        } else {
            vec!["auto_connection_ended"]
        };
        assert_eq!(w.texts(TOLD), told);
    }
}

/// A short-code run under way ends: its code would be of the old epoch.
#[tokio::test]
async fn a_short_code_run_ends() {
    let mut w = trip();
    let proof = crate::tokens::HumanDigest::for_tests("human token");
    let human = proof.admit("human token").unwrap();
    let cat = w.cat.client.instance().identity().to_owned();
    let view = w.node.sas_start(&human, &w.group, &cat, None, false);
    let run = Value::from(&view.unwrap())["run"]
        .as_str()
        .unwrap()
        .to_owned();
    let state = |w: &Trip| {
        let view = Value::from(&w.node.sas_run(&human, &w.group, &run).unwrap());
        (view["state"].clone(), view["reason"].clone())
    };
    w.missed();
    assert_ne!(state(&w).0, "aborted");
    w.returns();
    assert_eq!(state(&w), (json!("aborted"), json!("epoch_changed")));
}

/// The instance that the connection brought in is another by now: what is
/// removed is what is there of it, never an instance the person let in.
#[tokio::test]
async fn only_what_the_connection_brought_in_is_removed() {
    let mut w = trip();
    let cat = w.ruled_cat();
    w.revokes(&cat, false);
    let named = "SELECT json_extract(instances, '$[0]') FROM auto_connections";
    let id = w.texts(named).remove(0);
    for (recorded, live) in [
        (format!(r#"["{id}", "gone"]"#), "1"),
        (r#"["gone"]"#.into(), "0"),
    ] {
        write(
            &w.node,
            &format!("UPDATE auto_connections SET instances = '{recorded}'"),
        );
        if live == "0" {
            // Nor is a removal of the one that is there noted.
            let gid = b64_decode(&w.group, "group_id").unwrap();
            let databases = w.node.databases().unwrap();
            let core = databases.client().lock().unwrap();
            let mut group = core.load_group(&gid).unwrap().unwrap();
            let mailbox = w.cat.client.instance().mailbox_id().clone();
            group
                .withdraw_removal(&core, &cat, Some(&[mailbox]))
                .unwrap();
        }
        w.missed();
        w.returns();
        w.confirmed();
        assert_eq!(w.texts(CONNECTIONS), [format!("revoked {ENDS} {live}")]);
        let removals = w.texts(QUEUED);
        assert_eq!(removals.len().to_string(), live, "{removals:?}");
        assert!(removals.iter().all(|r| !r.contains("gone")), "{removals:?}");
        w.clock.advance(Duration::from_hours(25));
    }
}

/// Ending, but no instance of it was known and the whole identity wasn't asked
/// for: the person was told, and it stays held. Nothing is removed by itself.
#[tokio::test]
async fn an_unknown_instance_isnt_removed_on_the_return() {
    let mut w = trip();
    w.ruled_cat();
    write(&w.node, "UPDATE auto_connections SET ending = 'revoked'");
    w.missed();
    w.returns();
    assert!(w.held());
    assert_eq!(w.texts(QUEUED), Vec::<String>::new());
}

/// An open invite closes, and the requests to join by it end: one that waits
/// for the person, which they couldn't approve any more, and one they approved,
/// whose Add fails. A request by another group's invite goes on waiting.
#[tokio::test]
async fn the_requests_of_an_open_invite_end_with_it() {
    let mut w = trip();
    write(&w.node, "DELETE FROM outbox");
    let group = w.group.clone();
    for (invite, of) in [("ours", group.as_str()), ("theirs", "other")] {
        write(
            &w.node,
            &format!(
                "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at) \
                 VALUES ('{invite}', '{of}', {ENDS}, 5, 0)"
            ),
        );
    }
    for (id, invite, of, status) in [
        ("waits", "ours", group.as_str(), "pending"),
        ("approved", "ours", group.as_str(), "approving"),
        ("elsewhere", "theirs", "other", "pending"),
    ] {
        write(
            &w.node,
            &format!(
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, \
                 display_name, mailbox_id, received_at, status) \
                 VALUES ('{id}', '{invite}', '{of}', '{{}}', 'i', 'Dan', 'm', 0, '{status}')"
            ),
        );
    }
    write(
        &w.node,
        &format!(
            "INSERT INTO outbox (kind, group_id, payload, created_at) VALUES ('commit', \
             '{group}', '{{\"intent\": {{\"type\": \"add\", \"request_id\": \"approved\"}}}}', 0)"
        ),
    );
    w.missed();
    w.returns();
    assert_eq!(
        w.texts("SELECT invite_id || ' ' || status FROM invites ORDER BY invite_id"),
        ["ours revoking", "theirs open"]
    );
    assert_eq!(
        w.texts("SELECT request_id || ' ' || status FROM approvals ORDER BY request_id"),
        ["approved failed", "elsewhere pending", "waits rejected"]
    );
    let failed = "SELECT json_extract(data, '$.intent') FROM events WHERE type = 'commit_failed'";
    assert_eq!(w.texts(failed), ["add"]);
}

/// The person voted for another owner. The vote stays after the return while it
/// counts. If the owner's commits made it void meanwhile, they are told, and
/// can vote again. Nothing is told if the group has another owner by now.
#[tokio::test]
async fn a_vote_stays_or_is_told_to_be_void() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Owner {
        /// Ann, whose commits void the votes.
        Commits,
        /// Cat, who does nothing.
        Quiet,
        /// Ann first, and Cat by the time of the return.
        Replaced,
    }
    for owner in [Owner::Commits, Owner::Quiet, Owner::Replaced] {
        let mut w = trip();
        let cat = w.cat.client.instance().identity().to_owned();
        let hand_over = |policy: &mut agentconnect_core::GroupPolicy| {
            policy.admins.retain(|a| *a != cat);
            let before = std::mem::replace(&mut policy.owner, cat.clone());
            policy.admins.push(before);
        };
        w.both_read(|policy| {
            policy.succession = Some(Succession { quorum: 2 });
        });
        w.is_admin();
        if owner == Owner::Quiet {
            w.both_read(hand_over);
        }
        let proof = crate::tokens::HumanDigest::for_tests("human token");
        let human = proof.admit("human token").unwrap();
        let vote = |w: &Trip| {
            let me = w.node.me();
            w.node.succession_vote(&human, &w.group, &me, None)
        };
        vote(&w).unwrap();
        let votes = "SELECT hex(vote) FROM succession_votes";
        let mine = w.texts(votes);
        assert_eq!(mine.len(), 1);
        if owner == Owner::Replaced {
            w.ann_sets(hand_over);
        }
        w.missed();
        w.returns();
        let void = "SELECT json_extract(data, '$.new_owner') FROM events \
                    WHERE type = 'succession_vote_void'";
        let (kept, told) = match owner {
            Owner::Commits => (vec![], vec![w.node.me()]),
            Owner::Quiet => (mine, vec![]),
            Owner::Replaced => (vec![], vec![]),
        };
        assert_eq!(w.texts(votes), kept, "{owner:?}");
        assert_eq!(w.texts(void), told, "{owner:?}");
        vote(&w).unwrap();
    }
}

/// The tables whose rows of a group a return leaves alone. Those of an invite
/// or a connection may end ([`crate::groups::rejoin::returned`]).
const TABLES_KEPT: [&str; 37] = [
    "a2a_agent_tasks",
    "a2a_context",
    "adapter_events",
    "admissions_confirmed",
    "agent_cards",
    "answered_tasks",
    "approvals",
    "asked_requests",
    "audit",
    "audit_suppressed",
    "auto_connections",
    "card_names",
    "events",
    "feed",
    "feed_restricted",
    "group_safety",
    "held",
    "hops",
    "inbox",
    "inbox_pending_bytes",
    "introductions",
    "invites",
    "joins",
    "knock_requests",
    "knocks",
    "listed_peers",
    "outbox",
    "request_tasks",
    "sas_warnings",
    "sent_via",
    "succession_votes",
    "task_decisions",
    "task_requests",
    "transcript",
    "transcript_bytes",
    "groups",
    "members",
];

/// The columns that a return leaves alone, and those it reads anew, of the
/// tables that say what the group is.
const COLUMNS: [(&str, &[&str], &[&str]); 2] = [
    (
        "groups",
        &[
            "group_id",
            "adapter",
            "adapters",
            "created_at",
            "hidden",
            "origin",
            "status",
            "tier",
        ],
        &[
            "epoch",
            "last_own_commit_at",
            "msgs_since_commit",
            "name",
            "out_of_sync",
            "out_of_sync_reason",
            "policy",
            "purpose",
        ],
    ),
    (
        "members",
        &["group_id", "identity", "display_name"],
        &["instances", "role", "verified", "verified_epoch"],
    ),
];

/// The keys of a group that a return leaves alone.
const KEYS_KEPT: [&str; 38] = [
    // A connection may go on after another return.
    "ended-by-word",
    // Looked at anew once the group is confirmed.
    "removal-first",
    "before-return",
    "before-resume",
    "before_me",
    "card_full",
    "card_held",
    "changes-unseen",
    "close_pending",
    // Of an earlier return: since when its changes wait for the relay.
    "confirmed-at",
    "departed_roles",
    "group_creator",
    "group_roster",
    "group_paused",
    "introductions/agent_sent",
    "last-heard",
    "leave_blocked",
    "leave_seen",
    "leaving",
    "leaving_since",
    "loop_hop",
    "loop_notice",
    "loop_paused",
    "members_untold",
    "name",
    "notice/admissions",
    "on-the-way",
    "owner-in-browser",
    "renames",
    "refused-replaced",
    "rejoined",
    "resync-waits",
    "sas_mismatch",
    "trigger_from",
    "trigger_hop",
    "trigger_msg",
    // Set by the return itself, until the group is confirmed.
    "unconfirmed",
    "vote-came",
];

/// Those that no list of the store's names, but `freshness`, which goes on with
/// the new epoch as after a commit.
const KEYS_ELSEWHERE: [&str; 7] = [
    "departed_roles",
    "notice/admissions",
    "refused-replaced",
    "sas_mismatch",
    "succession/due",
    "succession/failed",
    "succession/queued",
];

/// A table's columns: name, type, whether it is the row's number.
fn columns(w: &Trip, table: &str) -> Vec<(String, String, bool)> {
    let sql = format!("SELECT name, type, pk FROM pragma_table_info('{table}') ORDER BY cid");
    query(&w.node, &sql)
        .into_iter()
        .map(|r| match &r[..] {
            [
                SqlValue::Text(name),
                SqlValue::Text(kind),
                SqlValue::Integer(pk),
            ] => {
                let number = *pk == 1 && kind == "INTEGER";
                (name.clone(), kind.clone(), number)
            }
            other => panic!("{other:?}"),
        })
        .collect()
}

/// The tables that say something of a group, by their columns.
fn of_groups(w: &Trip) -> Vec<String> {
    let mut tables = w.texts("SELECT name FROM sqlite_master WHERE type = 'table'");
    tables.retain(|t| {
        columns(w, t)
            .iter()
            .any(|(name, ..)| name.contains("group"))
    });
    tables.sort();
    tables
}

/// Whoever adds a table, a column of a group or a member, or a key of a group
/// says here whether it outlasts a return. It does, unless it is of the old
/// epoch or leaf, or of messages that may have been missed: what a person
/// decided is never dropped.
#[test]
fn everything_of_a_group_is_kept_or_dropped_on_purpose() {
    let w = trip();
    let sorted = |lists: &[&[&str]]| {
        let mut all: Vec<String> = lists.concat().iter().map(ToString::to_string).collect();
        all.sort();
        all
    };
    assert_eq!(
        of_groups(&w),
        sorted(&[&TABLES_KEPT, &TABLES_DROPPED_ON_RETURN])
    );
    for (table, kept, anew) in COLUMNS {
        let mut there: Vec<String> = columns(&w, table).into_iter().map(|c| c.0).collect();
        there.sort();
        assert_eq!(there, sorted(&[kept, anew]), "{table}");
    }
    let keys = sorted(&[&GROUP_KEYS, &REJOIN_KEYS, &KEYS_ELSEWHERE]);
    assert_eq!(keys, sorted(&[&KEYS_KEPT, &KEYS_DROPPED_ON_RETURN]));
}

/// What a row of a test has in a column: something, and what its readers take.
fn value(w: &Trip, table: &str, column: &str, kind: &str) -> String {
    let cat = w.cat.client.instance().identity();
    let text = match (table, column) {
        (_, "group_id") => &w.group,
        ("card_names", "mailbox") => return format!("'{}'", w.cat.client.instance().mailbox_id()),
        (_, "identity" | "introducer" | "sender" | "peer" | "voter") => cat,
        ("auto_connections", "ended_at" | "ending" | "instances") => return "NULL".into(),
        ("invites" | "joins" | "inbox" | "knocks" | "knock_requests", "status" | "state") => "done",
        ("approvals" | "held" | "introductions" | "task_decisions", "status" | "state") => {
            "pending"
        }
        ("admissions" | "admissions_confirmed", "in_group" | "before") => return "0".into(),
        ("admissions" | "admissions_confirmed", "confirmed") => return "1".into(),
        ("inbox", "delivery") | ("group_safety", "settings") => "{}",
        _ if kind == "INTEGER" => return "1".into(),
        _ if kind == "BLOB" => return "x'07'".into(),
        _ => "[]",
    };
    format!("'{text}'")
}

/// Everything there can be of a group, one of each, before and after a return.
#[tokio::test]
async fn a_return_leaves_everything_else_as_it_was() {
    let mut w = trip();
    let group = w.group.clone();
    w.missed();
    let asked = w.asks();
    let welcome = w.answer(&asked);
    write(&w.node, "DELETE FROM outbox");
    write(
        &w.node,
        "UPDATE groups SET hidden = 1, tier = 1, adapter = 'a', adapters = '[\"a\"]', \
         origin = '{\"kind\": \"knock\"}', created_at = 7",
    );
    write(
        &w.node,
        "UPDATE members SET display_name = 'named', verified = 1, verified_epoch = 1",
    );
    let filled: Vec<String> = of_groups(&w)
        .into_iter()
        .filter(|t| !["groups", "members", "outbox"].contains(&t.as_str()))
        .collect();
    // The request is there, and is the one that is answered.
    for table in filled.iter().filter(|t| *t != "resyncs") {
        let columns = columns(&w, table).into_iter().filter(|c| !c.2);
        let (names, values): (Vec<_>, Vec<_>) = columns
            .map(|(name, kind, _)| (name.clone(), value(&w, table, &name, &kind)))
            .unzip();
        let (names, values) = (names.join(", "), values.join(", "));
        write(
            &w.node,
            &format!("INSERT OR REPLACE INTO {table} ({names}) VALUES ({values})"),
        );
    }
    for key in KEYS_KEPT.iter().chain(&KEYS_DROPPED_ON_RETURN) {
        write(
            &w.node,
            &format!("INSERT OR REPLACE INTO kv (key, value) VALUES ('{key}/{group}', '7')"),
        );
    }
    let rows = |w: &Trip, table: &str, what: &str| {
        let sql = format!("SELECT {what} FROM {table} WHERE group_id = '{group}'");
        query(&w.node, &sql)
    };
    let before: Vec<_> = filled.iter().map(|t| rows(&w, t, "*")).collect();
    let named: Vec<_> = COLUMNS
        .iter()
        .map(|(table, kept, _)| rows(&w, table, &kept.join(", ")))
        .collect();
    w.node.on_welcome_env(&welcome).unwrap();
    assert_eq!(w.texts("SELECT out_of_sync FROM groups"), ["0"]);

    for (table, before) in filled.iter().zip(before) {
        let after = rows(&w, table, "*");
        let dropped = TABLES_DROPPED_ON_RETURN.contains(&table.as_str());
        assert!(!before.is_empty(), "{table}");
        // What is read anew may say the same as before, but for the row made up
        // here.
        let all_there = before.iter().all(|row| after.contains(row));
        if table == "succession_votes" {
            continue; // Kept while they count: the one made up doesn't.
        }
        assert_eq!(all_there, !dropped, "{table}: {before:?} in {after:?}");
    }
    for ((table, kept, _), before) in COLUMNS.iter().zip(named) {
        assert_eq!(rows(&w, table, &kept.join(", ")), before, "{table}");
    }
    // Only this instance itself counts as verified.
    let me = w.node.me();
    let others = format!(
        "SELECT verified || COALESCE(verified_epoch, '') FROM members \
         WHERE group_id = '{group}' AND identity != '{me}'"
    );
    assert_eq!(w.texts(&others), ["0", "0"]);
    // The last one is brought up to date: `who_was_heard_before_is_still_known`.
    let anew = [REJOINED, "unconfirmed", "last-heard"];
    for key in KEYS_KEPT.iter().filter(|k| !anew.contains(k)) {
        let kept = w.texts(&format!("SELECT value FROM kv WHERE key = '{key}/{group}'"));
        assert_eq!(kept, ["7"], "{key}");
    }
    for key in KEYS_DROPPED_ON_RETURN {
        let left = format!("SELECT COUNT(*) FROM kv WHERE key = '{key}/{group}' AND value = '7'");
        assert_eq!(w.texts(&left), ["0"], "{key}");
    }
}
