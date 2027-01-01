//! A value that holds message content, a peer's note, a join request or a
//! credential doesn't print it with `{:?}` (`src/redact.rs`).
//!
//! Each public type below holds a marker in its sensitive field and another
//! in a field that is shown: the first is never in the output and the field's
//! name prints `[redacted]`, the second is, so a type that printed nothing at
//! all would fail as well. The three private types (`AdmittedOn`, `Stored`
//! and `MemRow`) have the same test in their own modules.

use agentconnect_core::listing::{ListingToken, TokenGrant};
use agentconnect_runtime::config::DirectoryConfig;
use agentconnect_runtime::group_routes::CreateCall;
use agentconnect_runtime::held::{Approved, ToHold};
use agentconnect_runtime::journal::Step;
use agentconnect_runtime::listing::Draft;
use agentconnect_runtime::listing::plan::Event as PlannedEvent;
use agentconnect_runtime::make::Made;
use agentconnect_runtime::notify::Row as NotifyRow;
use agentconnect_runtime::policy::{Decision, HoldRequest, Inbound, Outbound, Settings};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::send::Message;
use agentconnect_runtime::store::cards::Named;
use agentconnect_runtime::store::events::Event as StoredEvent;
use agentconnect_runtime::store::held::{HeldPartial, HeldRow};
use agentconnect_runtime::store::inbox::InboxRow;
use agentconnect_runtime::store::invites::{Approval, NewApproval, PendingJoin};
use agentconnect_runtime::store::knocks::KnockRequestRow;
use agentconnect_runtime::store::listings::ListingRow;
use agentconnect_runtime::store::outbox::OutboxRow;
use agentconnect_runtime::store::trust::AutoConnection;
use serde_json::{Map, Value, json};

/// What a hidden field holds in each test.
const SECRET: &str = "the-hidden-content-0xC0FFEE";
/// What a shown field holds.
const SHOWN: &str = "the-shown-field";

fn body() -> Json {
    Json::Object(vec![("text".into(), Json::String(SECRET.into()))])
}

fn inner() -> Map<String, Value> {
    let Value::Object(map) = json!({"kind": "a2a.message", "body": {"text": SECRET}}) else {
        unreachable!()
    };
    map
}

/// `shown` is in the output, the secret is not, and the hidden field is named
/// as redacted.
fn redacted(output: &str, hidden: &str) {
    assert!(!output.contains(SECRET), "content printed: {output}");
    assert!(
        output.contains(SHOWN),
        "the shown field is missing: {output}"
    );
    assert!(
        output.contains(&format!("{hidden}: [redacted]")),
        "`{hidden}` is not marked redacted: {output}"
    );
}

#[test]
fn a_message_to_queue_hides_its_body() {
    let message = Message {
        group_id: SHOWN.into(),
        body: body(),
        to: None,
        kind: "a2a.message".into(),
        origin: "agent".into(),
        reply_to: None,
        internal: false,
        addressee: None,
        floor_grant: false,
        daemon_control: false,
        instance: None,
    };
    redacted(&format!("{message:?}"), "body");
    redacted(&format!("{message:#?}"), "body");
}

#[test]
fn a_message_to_hold_hides_its_inner_message_and_its_payload() {
    let (inner, payload) = (body(), body());
    let held = ToHold {
        group_id: SHOWN,
        direction: "in",
        inner: &inner,
        sender: "s",
        instance: "i",
        msg_id: "m",
        size: 1,
        inbox_seq: None,
        payload: Some(&payload),
    };
    let output = format!("{held:?}");
    redacted(&output, "inner");
    assert!(output.contains("payload: [redacted]"), "{output}");
}

#[test]
fn the_policy_messages_hide_their_inner_message() {
    let inbound = Inbound {
        group_id: SHOWN.into(),
        sender: "s".into(),
        instance: "i".into(),
        inner: inner(),
        size: 1,
        owner: None,
        hop: 0,
        max_turns: 1,
        addressed: true,
        replayed: false,
        name_card: false,
        card_changed: false,
        card_held: false,
        card_problem: String::new(),
        requested: false,
        progress: false,
        trigger: false,
        admitted: false,
    };
    redacted(&format!("{inbound:?}"), "inner");
    let outbound = Outbound {
        group_id: SHOWN.into(),
        sender: "s".into(),
        instance: "i".into(),
        inner: inner(),
        size: 1,
        internal: false,
        grant: false,
        trigger: false,
    };
    redacted(&format!("{outbound:?}"), "inner");
    let settings = Settings::default();
    let inner = inner();
    let hold = HoldRequest {
        group_id: SHOWN,
        sender: "s",
        instance: "i",
        inner: &inner,
        size: 1,
        settings: &settings,
        trigger: false,
        direction: "in",
    };
    redacted(&format!("{hold:?}"), "inner");
}

#[test]
fn a_held_row_and_a_queued_row_hide_their_payload() {
    let held = HeldRow {
        hold_id: SHOWN.into(),
        group_id: "g".into(),
        direction: "in".into(),
        sender: "s".into(),
        instance: "i".into(),
        msg_id: "m".into(),
        kind: "a2a.message".into(),
        size: 1,
        task_id: None,
        inbox_seq: None,
        payload: Some(body()),
        created_at: 0,
        expires_at: 1,
        status: "pending".into(),
    };
    redacted(&format!("{held:?}"), "payload");
    let queued = OutboxRow {
        seq: 1,
        kind: SHOWN.into(),
        group_id: None,
        payload: body(),
        state: "queued".into(),
    };
    redacted(&format!("{queued:?}"), "payload");
}

#[test]
fn a_knock_and_an_automatic_connection_hide_the_peers_note() {
    let knock = KnockRequestRow {
        request_id: SHOWN.into(),
        note: Some(SECRET.into()),
        ..KnockRequestRow::default()
    };
    redacted(&format!("{knock:?}"), "note");
    let connection = AutoConnection {
        group_id: SHOWN.into(),
        note: Some(SECRET.into()),
        ..AutoConnection::default()
    };
    redacted(&format!("{connection:?}"), "note");
}

#[test]
fn a_join_request_awaiting_approval_hides_the_request() {
    let approval = Approval {
        request_id: SHOWN.into(),
        invite_id: "i".into(),
        group_id: "g".into(),
        request: SECRET.into(),
        identity: "id".into(),
        display_name: "n".into(),
        mailbox_id: "mb".into(),
        received_at: 0,
        status: "pending".into(),
        instance_id: None,
    };
    redacted(&format!("{approval:?}"), "request");
    let new = NewApproval {
        request_id: SHOWN,
        invite_id: "i",
        group_id: "g",
        request: SECRET,
        identity: "id",
        display_name: "n",
        mailbox_id: "mb",
        received_at: 0,
        kp_ref: None,
        instance_id: None,
    };
    redacted(&format!("{new:?}"), "request");
}

#[test]
fn an_events_data_is_hidden_wherever_the_event_is_kept_or_handed_on() {
    let emitted = agentconnect_runtime::emit::Event {
        kind: SHOWN.into(),
        group_id: None,
        data: body(),
        event_id: "e".into(),
    };
    redacted(&format!("{emitted:?}"), "data");
    let stored = StoredEvent {
        seq: 1,
        group_id: None,
        kind: SHOWN.into(),
        data: body(),
        at: 0,
        event_id: None,
    };
    redacted(&format!("{stored:?}"), "data");
    let row = NotifyRow {
        event_id: "e".into(),
        kind: SHOWN.into(),
        group_id: None,
        data: body(),
    };
    redacted(&format!("{row:?}"), "data");
    let planned = PlannedEvent {
        kind: "listing_published",
        cause: SHOWN.into(),
        data: body(),
    };
    redacted(&format!("{planned:?}"), "data");
}

#[test]
fn a_listings_token_is_hidden_in_its_row_and_its_draft() {
    let row = ListingRow {
        directory: SHOWN.into(),
        token: SECRET.into(),
        ..listing_row()
    };
    redacted(&format!("{row:?}"), "token");
    let draft = Draft {
        entry: DirectoryConfig {
            host: SHOWN.into(),
            keys: vec![],
            url: "https://directory.example.org".into(),
        },
        name: "n".into(),
        token: SECRET.as_bytes().to_vec(),
        token_info: ListingToken {
            token_id: [0; 16],
            grant: TokenGrant {
                directory: "directory.example.org".into(),
                name: "n".into(),
                identity: "ac:v0:x".into(),
                owner_domain: None,
                issued_at: 0,
                expires_at: 1,
            },
            key_id: [0; 16],
            sig: [0; 64],
        },
        content: Vec::new(),
        owner_domain: None,
    };
    let output = format!("{draft:?}");
    assert!(!output.contains(SECRET), "{output}");
    assert!(output.contains("token: [redacted]"), "{output}");
    assert!(output.contains(SHOWN), "{output}");
}

fn listing_row() -> ListingRow {
    ListingRow {
        directory: String::new(),
        name: "n".into(),
        state: "draft".into(),
        content: String::new(),
        token: String::new(),
        token_expires_at: 0,
        owner_domain: None,
        seq: 0,
        max_signed_seq: 0,
        published: None,
        published_sha256: None,
        published_at: None,
        pending: None,
        pending_door: None,
        owner_state: None,
        next_renewal_at: None,
        retry_at: None,
        attempts: 0,
        failing_since: None,
        stale_since: None,
        last_error: None,
        token_warned: 0,
        restore_state: None,
        restore_renewal_at: None,
        created_at: 0,
        updated_at: 0,
    }
}

#[test]
fn a_stored_delivery_hides_its_json_wherever_it_is_kept_or_made() {
    let inbox = InboxRow {
        seq: 1,
        sender: SHOWN.into(),
        msg_id: "m".into(),
        group_id: None,
        delivery: Some(body()),
        state: "pending".into(),
    };
    redacted(&format!("{inbox:?}"), "delivery");
    let row = agentconnect_runtime::deliver::Row {
        seq: 1,
        sender: SHOWN.into(),
        msg_id: SHOWN.into(),
        group_id: None,
        delivery: Some(body()),
    };
    redacted(&format!("{row:?}"), "delivery");
    let made = Made {
        delivery: Some(body()),
        decision: Decision::drop(SHOWN),
        kind: "a2a.message".into(),
        hop: None,
        names: Some(Named {
            new: Some(SECRET.into()),
            ..Named::default()
        }),
    };
    redacted(&format!("{made:?}"), "delivery");
}

#[test]
fn a_join_request_the_joiner_waits_on_hides_its_meta() {
    let pending = PendingJoin {
        invite_id: SHOWN.into(),
        meta: body(),
        display_name: "n".into(),
    };
    redacted(&format!("{pending:?}"), "meta");
}

#[test]
fn a_journal_step_hides_the_envelope_it_carries_in_every_variant() {
    let env = || inner();
    let steps = [
        Step::KnockWelcome {
            env: env(),
            knock_id: SHOWN.into(),
            sender: "s".into(),
        },
        Step::Welcome {
            env: env(),
            invite_id: SHOWN.into(),
            sender: "s".into(),
        },
        Step::Message {
            env: env(),
            from_relay: true,
            path: SHOWN,
        },
    ];
    for step in steps {
        redacted(&format!("{step:?}"), "env");
        redacted(&format!("{step:#?}"), "env");
    }
    assert_eq!(format!("{:?}", Step::Drop), "Drop");
}

#[test]
fn what_an_approval_did_hides_the_events_it_hands_on() {
    let approved = Approved {
        answer: Json::Object(vec![("hold_id".into(), Json::String(SHOWN.into()))]),
        events: vec![body()],
    };
    redacted(&format!("{approved:?}"), "events");
}

#[test]
fn a_partly_read_held_row_hides_the_columns_it_lists() {
    let partial = HeldPartial {
        hold_id: SHOWN.into(),
        listed: vec![("sender".into(), body())],
        inbox_seq: Some(3),
    };
    redacted(&format!("{partial:?}"), "listed");
    redacted(&format!("{partial:#?}"), "listed");
}

#[test]
fn a_create_request_hides_the_policy_the_human_sent() {
    let call = CreateCall {
        name: SHOWN.into(),
        purpose: "p".into(),
        policy: Some(body()),
    };
    redacted(&format!("{call:?}"), "policy");
    redacted(&format!("{call:#?}"), "policy");
}
