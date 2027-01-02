//! Each type that holds a peer's words, or the human's own free text,
//! keeps them out of its `Debug`: a planted string formats as nothing of
//! itself.

use serde_json::{Value, json};

use crate::pyjson::Json;

const PLANTED: &str = "PLANTED-PEER-TEXT";

fn hides(debug: &str) {
    assert!(!debug.contains(PLANTED), "{debug}");
    assert!(!debug.contains("PLANTED"), "{debug}");
}

fn text() -> String {
    PLANTED.to_owned()
}

#[test]
fn a_peers_agent_card_formats_as_its_message_type_only() {
    let body = Json::from(&json!({
        "name": PLANTED, "description": PLANTED,
        "skills": [{"id": "s", "name": PLANTED, "description": PLANTED, "tags": [PLANTED]}],
        "capabilities": {"extensions": [{"uri": PLANTED, "params": {"k": PLANTED}}]},
    }));
    let card = crate::agent_card::parse_card(&body).expect("a card");
    let debug = format!("{card:?}");
    hides(&debug);
    assert!(debug.contains("AgentCard"), "{debug}");
}

#[test]
fn a_standing_rules_anchors_and_purpose_are_hidden() {
    let row = crate::store::trust::RuleRow {
        name: "friends".into(),
        kind: "pinned".into(),
        enabled: true,
        created_at: 1,
        changed_at: 2,
        caps: Json::Object(Vec::new()),
        profile: "standard".into(),
        purpose: Some(text()),
        fields: Json::from(&json!({"keys": [{"fingerprint": PLANTED, "label": PLANTED}]})),
    };
    let debug = format!("{row:?}");
    hides(&debug);
    assert!(debug.contains("friends"), "{debug}");
}

#[test]
fn a_pending_joins_expiry_as_the_relay_gave_it_is_hidden() {
    let join = crate::expire::PendingJoin {
        invite_id: "inv".into(),
        expires_at: Some(Value::String(text())),
    };
    hides(&format!("{join:?}"));
}

#[test]
fn a_joined_groups_name_and_purpose_are_hidden() {
    let row = crate::store::GroupRow {
        group_id: "g".into(),
        name: text(),
        purpose: text(),
        policy: json!({}),
        adapter: "a2a".into(),
        status: "active".into(),
        out_of_sync: false,
        out_of_sync_reason: None,
        epoch: 0,
        created_at: 0,
        last_own_commit_at: 0,
        msgs_since_commit: 0,
        hidden: false,
        origin: None,
        adapters: None,
        tier: false,
    };
    hides(&format!("{row:?}"));
    let new = crate::store::membership::NewGroup {
        group_id: "g".into(),
        name: text(),
        purpose: text(),
        policy: Json::Object(Vec::new()),
        adapter: "a2a".into(),
        status: "active".into(),
        out_of_sync: false,
        out_of_sync_reason: None,
        epoch: 0,
        created_at: 0,
        last_own_commit_at: 0,
        msgs_since_commit: 0,
        hidden: false,
        origin: None,
        adapters: None,
        tier: false,
    };
    hides(&format!("{new:?}"));
    let planted = text();
    let joined = crate::welcome::Joined {
        group_id: "g",
        name: &planted,
        purpose: &planted,
        epoch: 0,
    };
    hides(&format!("{joined:?}"));
    let meta = crate::welcome::GroupMeta {
        name: text(),
        purpose: text(),
        created_by: "ac:v0:c".into(),
    };
    hides(&format!("{meta:?}"));
}

#[test]
fn what_a_member_calls_itself_is_hidden() {
    let row = crate::store::MemberRow {
        identity: "ac:v0:p".into(),
        display_name: Some(text()),
        role: "member".into(),
        verified: false,
        instances: Vec::new(),
        verified_epoch: None,
    };
    hides(&format!("{row:?}"));
    let member = crate::deliver::Member {
        new_since_verified: None,
        verified: true,
        display_name: Some(text()),
        name_when_verified: Some(text()),
        verified_name_recorded: true,
    };
    hides(&format!("{member:?}"));
    let verified = crate::joins::receive::Verified {
        identity: "ac:v0:j".into(),
        display_name: text(),
        mailbox_id: "m".into(),
        instance_id: "i".into(),
        sig_key: [0; 32],
        key_package_ref: Vec::new(),
        forget_after: 0,
    };
    hides(&format!("{verified:?}"));
}

#[test]
fn a_knock_groups_purpose_is_hidden() {
    let planted = text();
    let decision = crate::store::knocks::Decision {
        purpose: Some(&planted),
        ..crate::store::knocks::Decision::default()
    };
    hides(&format!("{decision:?}"));
}

/// A configured URL may carry a token or a secret (the relay's query, a
/// callback's query): the configuration prints each
/// URL as its origin only, and none of them.
#[test]
fn a_configured_urls_credentials_are_hidden() {
    use std::collections::BTreeMap;
    use std::path::Path;

    let mut tables = serde_json::Map::new();
    tables.insert(
        "relay".into(),
        json!({"url": format!("wss://relay.example.org/?token={PLANTED}")}),
    );
    tables.insert(
        "webhook".into(),
        json!({"callback_url": format!("http://127.0.0.1:9000/hook?secret={PLANTED}")}),
    );
    let config = crate::config::Config::from_tables(
        &tables,
        false,
        Path::new("/c/config.toml"),
        &BTreeMap::new(),
    )
    .expect("a config");
    // Planted where the configuration keeps them.
    assert!(config.relay_url.contains(PLANTED));
    assert!(
        config
            .webhook_url
            .as_deref()
            .is_some_and(|u| u.contains(PLANTED))
    );
    let debug = format!("{config:?}");
    hides(&debug);
    // Each as its origin, where it has one a password can't hide in.
    assert!(
        debug.contains(r#"webhook_url: Some("http://127.0.0.1:9000")"#),
        "{debug}"
    );
}
