//! Per-member name history and verification-time names in `kv`
//! (`name/{group_id}/{identity}`, SPEC §11.5).
//!
//! Keeping this in `kv` avoids a schema bump while tracking:
//! - the cleaned name (or absence of one) when the human verified the member,
//!   distinguishing a fresh verification from an older database that recorded
//!   no name at verification;
//! - the previous cleaned name in the current membership;
//! - the per-member, per-hour rate window for `member_renamed`, counting any
//!   later changes in that hour for one summary event in the next.

use serde_json::{Map, Value, json};

use super::{SqlValue, StorageError, Tx, kv, members, opt_text, t, text};
use crate::names::{clean, shown_name};

/// `kv` prefix (`name/{group_id}/{identity}`).
pub const PREFIX: &str = "name";

/// At most one `member_renamed` event per member and hour.
pub const RENAME_WINDOW_SECS: i64 = 3600;

/// What a view or delivery shows of a member's name history.
#[derive(Clone, PartialEq, Eq)]
pub struct NameView {
    /// The name when verified, while `verified` and the shown name differs.
    pub name_when_verified: Option<String>,
    /// `false` when `verified` and a name is shown, without a recorded name
    /// from verification (an older store, or verified unnamed and renamed
    /// again after its first name).
    pub verified_name_recorded: bool,
    /// The member's previous name in this membership, while shown name differs.
    pub previous_display_name: Option<String>,
}

impl Default for NameView {
    fn default() -> Self {
        Self {
            name_when_verified: None,
            verified_name_recorded: true,
            previous_display_name: None,
        }
    }
}

crate::redact::redacting_debug!(NameView {
    shown: [verified_name_recorded],
    hidden: [name_when_verified, previous_display_name],
});

/// A rename ready to emit now, or deferred until the current 1-hour window ends.
#[derive(Clone, PartialEq, Eq)]
pub enum RenameStep {
    /// No rename (first name, own identity, or a spelling that looks the same).
    None,
    /// Emit `member_renamed` now: `(from, to, changes)`.
    Emit {
        /// Name as of the previous state (or last emitted event).
        from: Option<String>,
        /// Name now.
        to: Option<String>,
        /// Number of changes this event covers (`>= 1`).
        changes: i64,
    },
    /// Suppressed within the current hour; wake the group timer for `due_at`.
    Deferred(i64),
}

impl std::fmt::Debug for RenameStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Emit { changes, .. } => f
                .debug_struct("Emit")
                .field("from", &"[redacted]")
                .field("to", &"[redacted]")
                .field("changes", changes)
                .finish(),
            Self::Deferred(due_at) => f.debug_tuple("Deferred").field(due_at).finish(),
        }
    }
}

/// One deferred summary event whose 1-hour window has elapsed.
#[derive(Clone, PartialEq, Eq)]
pub struct DueRename {
    /// Member's identity.
    pub identity: String,
    /// Window end timestamp (for deterministic event cause).
    pub due_at: i64,
    /// Name at the start of the window.
    pub from: Option<String>,
    /// Name now.
    pub to: Option<String>,
    /// Number of suppressed changes in that window (`>= 1`).
    pub changes: i64,
}

crate::redact::redacting_debug!(DueRename {
    shown: [identity, due_at, changes],
    hidden: [from, to],
});

fn key_of(group_id: &str, identity: &str) -> String {
    format!("{PREFIX}/{group_id}/{identity}")
}

fn load_map(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
) -> Result<Map<String, Value>, StorageError> {
    let Some(raw) = kv::get(tx, &key_of(group_id, identity))? else {
        return Ok(Map::new());
    };
    Ok(match serde_json::from_str::<Value>(&raw) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    })
}

fn save_map(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    map: &Map<String, Value>,
) -> Result<(), StorageError> {
    let key = key_of(group_id, identity);
    if map.is_empty() {
        kv::delete(tx, &key)
    } else {
        kv::set(tx, &key, &Value::Object(map.clone()).to_string())
    }
}

fn current_cleaned(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
) -> Result<Option<String>, StorageError> {
    let rows = tx.query(
        "SELECT display_name FROM members WHERE group_id = ? AND identity = ?",
        &[t(group_id), t(identity)],
    )?;
    let Some(r) = rows.first() else {
        return Ok(None);
    };
    Ok(opt_text(&r[0], "members.display_name")?.and_then(|s| clean(&s)))
}

fn set_verified_entry(map: &mut Map<String, Value>, name: Option<String>) {
    let v = name.map_or(Value::Null, Value::String);
    map.insert(
        "verified".into(),
        json!({"at": v.clone(), "first": v, "renamed": false}),
    );
}

/// Record the member's current cleaned `display_name` as the name when verified
/// (`admissions::confirm`, `admissions::confirm_shown`).
///
/// # Errors
///
/// [`StorageError::Backend`], or [`StorageError::Corrupt`] for `members`.
pub fn record_verified(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
) -> Result<(), StorageError> {
    let name = current_cleaned(tx, group_id, identity)?;
    let mut map = load_map(tx, group_id, identity)?;
    set_verified_entry(&mut map, name);
    save_map(tx, group_id, identity, &map)
}

/// Record `display_name` as the name when verified if none is recorded yet
/// (`admissions::save` when a member transitions to having a confirmed instance).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn record_verified_if_unset(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    display_name: Option<&str>,
) -> Result<(), StorageError> {
    let mut map = load_map(tx, group_id, identity)?;
    if matches!(map.get("verified"), Some(Value::Object(_))) {
        return Ok(());
    }
    set_verified_entry(&mut map, display_name.and_then(clean));
    save_map(tx, group_id, identity, &map)
}

/// Clear the recorded verification name of `identity` when no instance of it
/// in `group_id` remains confirmed.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn clear_verified(tx: &mut dyn Tx, group_id: &str, identity: &str) -> Result<(), StorageError> {
    let mut map = load_map(tx, group_id, identity)?;
    if map.remove("verified").is_none() {
        return Ok(());
    }
    save_map(tx, group_id, identity, &map)
}

/// Clear recorded verification names for every member of `group_id`
/// (`admissions::forget`, `membership::unverify`).
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn clear_group_verified(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    let prefix = format!("{PREFIX}/{group_id}/");
    let rows = tx.query(
        "SELECT key FROM kv WHERE substr(key, 1, ?) = ?",
        &[
            SqlValue::Integer(i64::try_from(prefix.len()).unwrap_or(i64::MAX)),
            t(&prefix),
        ],
    )?;
    for r in rows {
        let key = text(&r[0], "kv.key")?;
        if let Some(identity) = key.strip_prefix(&prefix) {
            clear_verified(tx, group_id, identity)?;
        }
    }
    Ok(())
}

/// Forget every stored name record of `identity` when it leaves `group_id`.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn forget_member(tx: &mut dyn Tx, group_id: &str, identity: &str) -> Result<(), StorageError> {
    kv::delete(tx, &key_of(group_id, identity))
}

/// Read what `group_info`, deliveries, held items and recipient refusals show
/// of `identity`'s name history.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn view(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
    me: &str,
    display_name: Option<&str>,
    verified: bool,
) -> Result<NameView, StorageError> {
    if identity == me {
        return Ok(NameView::default());
    }
    let map = load_map(tx, group_id, identity)?;
    let cur_clean = display_name.and_then(clean);
    let cur_shown = display_name.and_then(shown_name);
    let previous_display_name = map
        .get("previous")
        .and_then(Value::as_str)
        .and_then(clean)
        .filter(|prev| shown_name(prev) != cur_shown);
    if !verified {
        return Ok(NameView {
            previous_display_name,
            ..NameView::default()
        });
    }
    let Some(Value::Object(ver)) = map.get("verified") else {
        return Ok(NameView {
            name_when_verified: None,
            verified_name_recorded: cur_clean.is_none(),
            previous_display_name,
        });
    };
    if let Some(was) = ver.get("at").and_then(Value::as_str).and_then(clean) {
        let differs = shown_name(&was) != cur_shown;
        return Ok(NameView {
            name_when_verified: differs.then_some(was),
            verified_name_recorded: true,
            previous_display_name,
        });
    }
    // Verified while the member had no name (`at` is null): a first name is not
    // a rename, while a subsequent change after a first name has no verified
    // name to claim.
    let renamed = ver.get("renamed").and_then(Value::as_bool).unwrap_or(false);
    let first = ver
        .get("first")
        .and_then(Value::as_str)
        .and_then(shown_name);
    let matches_first = match (&cur_shown, &first) {
        (None, _) => true,
        (Some(_), None) => !renamed,
        (Some(cur), Some(f)) => !renamed && cur == f,
    };
    Ok(NameView {
        name_when_verified: None,
        verified_name_recorded: matches_first,
        previous_display_name,
    })
}

/// Record that peer `identity` had `old` before and now has `new` at `now`,
/// returning whether `member_renamed` is emitted now or deferred to the next
/// hour.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn note_peer_name(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    me: &str,
    old: Option<&str>,
    new: Option<&str>,
    now: i64,
) -> Result<RenameStep, StorageError> {
    if identity == me {
        return Ok(RenameStep::None);
    }
    let (old_clean, new_clean) = (old.and_then(clean), new.and_then(clean));
    let (old_shown, new_shown) = (old.and_then(shown_name), new.and_then(shown_name));
    if old_shown == new_shown {
        return Ok(RenameStep::None);
    }
    let mut map = load_map(tx, group_id, identity)?;
    let had_name = map
        .get("had_name")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if old_clean.is_none() && !had_name {
        if let Some(ref first) = new_clean {
            map.insert("had_name".into(), Value::Bool(true));
            if let Some(Value::Object(ver)) = map.get_mut("verified")
                && ver.get("at").is_none_or(Value::is_null)
                && ver.get("first").is_none_or(Value::is_null)
            {
                ver.insert("first".into(), Value::String(first.clone()));
            }
            save_map(tx, group_id, identity, &map)?;
        }
        return Ok(RenameStep::None);
    }

    map.insert("had_name".into(), Value::Bool(true));
    if let Some(ref prev) = old_clean {
        map.insert("previous".into(), Value::String(prev.clone()));
    }
    if let Some(Value::Object(ver)) = map.get_mut("verified")
        && ver.get("at").is_none_or(Value::is_null)
    {
        ver.insert("renamed".into(), Value::Bool(true));
    }

    let last = map
        .get("last_event_at")
        .and_then(Value::as_i64)
        .map(|ts| ts.min(now));
    if let Some(last_at) = last
        && now < last_at.saturating_add(RENAME_WINDOW_SECS)
    {
        let due_at = last_at.saturating_add(RENAME_WINDOW_SECS);
        let next_pending = match map.get("pending") {
            Some(Value::Object(p)) => {
                let from = p.get("from").cloned().unwrap_or(Value::Null);
                let count = p.get("changes").and_then(Value::as_i64).unwrap_or(0);
                json!({"from": from, "changes": count.saturating_add(1), "due_at": due_at})
            }
            _ => json!({"from": old_clean, "changes": 1, "due_at": due_at}),
        };
        map.insert("pending".into(), next_pending);
        save_map(tx, group_id, identity, &map)?;
        return Ok(RenameStep::Deferred(due_at));
    }

    let (from, changes) = match map.remove("pending") {
        Some(Value::Object(p)) => {
            let from = p.get("from").and_then(Value::as_str).and_then(clean);
            let count = p.get("changes").and_then(Value::as_i64).unwrap_or(0);
            (from, count.saturating_add(1))
        }
        _ => (old_clean, 1),
    };
    map.insert("last_event_at".into(), json!(now));
    save_map(tx, group_id, identity, &map)?;
    Ok(RenameStep::Emit {
        from,
        to: new_clean,
        changes,
    })
}

/// Settle deferred rename summaries in `group_id` that are due at `now`, and
/// answer the earliest remaining `due_at` if any still wait.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn take_due(
    tx: &mut dyn Tx,
    group_id: &str,
    me: &str,
    now: i64,
) -> Result<(Vec<DueRename>, Option<i64>), StorageError> {
    let prefix = format!("{PREFIX}/{group_id}/");
    let rows = tx.query(
        "SELECT key, value FROM kv WHERE substr(key, 1, ?) = ? ORDER BY key",
        &[
            SqlValue::Integer(i64::try_from(prefix.len()).unwrap_or(i64::MAX)),
            t(&prefix),
        ],
    )?;
    if rows.is_empty() {
        return Ok((Vec::new(), None));
    }
    let current_members = members::of(tx, group_id)?;
    let mut due = Vec::new();
    let mut earliest: Option<i64> = None;
    for r in rows {
        let key = text(&r[0], "kv.key")?;
        let Some(identity) = key.strip_prefix(&prefix) else {
            continue;
        };
        if identity == me {
            continue;
        }
        let Ok(Value::Object(mut map)) = serde_json::from_str::<Value>(&text(&r[1], "kv.value")?)
        else {
            continue;
        };
        let Some(Value::Object(p)) = map.get("pending").cloned() else {
            continue;
        };
        let Some(member) = current_members.iter().find(|m| m.identity == identity) else {
            kv::delete(tx, &key)?;
            continue;
        };
        let raw_due = p.get("due_at").and_then(Value::as_i64).unwrap_or(now);
        // Clamp against backward clock jumps so a summary never waits > 1 hour.
        let due_at = raw_due.min(now.saturating_add(RENAME_WINDOW_SECS));
        if now < due_at {
            earliest = Some(earliest.map_or(due_at, |cur| cur.min(due_at)));
            continue;
        }
        let from = p.get("from").and_then(Value::as_str).and_then(clean);
        let changes = p.get("changes").and_then(Value::as_i64).unwrap_or(1).max(1);
        map.remove("pending");
        map.insert("last_event_at".into(), json!(now));
        save_map(tx, group_id, identity, &map)?;
        due.push(DueRename {
            identity: identity.to_owned(),
            due_at,
            from,
            to: member.display_name.as_deref().and_then(clean),
            changes,
        });
    }
    Ok((due, earliest))
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use crate::platform::{MemoryStorage, Storage as _};
    use crate::pyjson::Json;
    use crate::store::{membership, schema};

    const ME: &str = "ac:v0:me";
    const PEER: &str = "ac:v0:peer";

    fn setup(peer_name: Option<&str>) -> MemoryStorage {
        let db = MemoryStorage::new();
        schema::prepare(&db).unwrap();
        let instances = Json::Array(vec![Json::Object(vec![("mailbox_id".into(), "mb".into())])]);
        db.transaction(|tx| {
            membership::set_members(
                tx,
                "g",
                &[(ME, "owner", &instances), (PEER, "member", &instances)],
            )?;
            if let Some(name) = peer_name {
                membership::set_display_name(tx, "g", PEER, name)?;
            }
            Ok::<_, StorageError>(())
        })
        .unwrap();
        db
    }

    #[test]
    fn verified_rename_reverify_and_unnamed_lifecycle() {
        let db = setup(Some("Priya's reviewer"));
        db.transaction(|tx| record_verified(tx, "g", PEER)).unwrap();
        let v0 = db
            .transaction(|tx| view(tx, "g", PEER, ME, Some("Priya's reviewer"), true))
            .unwrap();
        assert_eq!(v0, NameView::default());

        // Same displayed spelling (double quotes vs curly quotes, whitespace) is no rename.
        let same = db
            .transaction(|tx| {
                note_peer_name(
                    tx,
                    "g",
                    PEER,
                    ME,
                    Some("Priya \"bot\""),
                    Some("  Priya \u{201c}bot\u{201d} "),
                    100,
                )
            })
            .unwrap();
        assert_eq!(same, RenameStep::None);

        // Actual rename emits at once and sets `name_when_verified` + `previous_display_name`.
        let step = db
            .transaction(|tx| {
                membership::set_display_name(tx, "g", PEER, "Marko")?;
                note_peer_name(
                    tx,
                    "g",
                    PEER,
                    ME,
                    Some("Priya's reviewer"),
                    Some("Marko"),
                    100,
                )
            })
            .unwrap();
        assert_eq!(
            step,
            RenameStep::Emit {
                from: Some("Priya's reviewer".into()),
                to: Some("Marko".into()),
                changes: 1,
            }
        );
        let v1 = db
            .transaction(|tx| view(tx, "g", PEER, ME, Some("Marko"), true))
            .unwrap();
        assert_eq!(v1.name_when_verified.as_deref(), Some("Priya's reviewer"));
        assert!(v1.verified_name_recorded);
        assert_eq!(
            v1.previous_display_name.as_deref(),
            Some("Priya's reviewer")
        );

        // Re-verifying updates the recorded name and clears `name_when_verified`.
        db.transaction(|tx| record_verified(tx, "g", PEER)).unwrap();
        let v2 = db
            .transaction(|tx| view(tx, "g", PEER, ME, Some("Marko"), true))
            .unwrap();
        assert_eq!(v2.name_when_verified, None);
        assert!(v2.verified_name_recorded);

        // Unnamed at verification: first name is not a rename; second name marks unrecorded.
        let db2 = setup(None);
        db2.transaction(|tx| record_verified(tx, "g", PEER))
            .unwrap();
        let first = db2
            .transaction(|tx| {
                membership::set_display_name(tx, "g", PEER, "First")?;
                note_peer_name(tx, "g", PEER, ME, None, Some("First"), 10)
            })
            .unwrap();
        assert_eq!(first, RenameStep::None);
        let vf = db2
            .transaction(|tx| view(tx, "g", PEER, ME, Some("First"), true))
            .unwrap();
        assert_eq!(vf, NameView::default());

        let second = db2
            .transaction(|tx| {
                membership::set_display_name(tx, "g", PEER, "Second")?;
                note_peer_name(tx, "g", PEER, ME, Some("First"), Some("Second"), 20)
            })
            .unwrap();
        assert!(matches!(second, RenameStep::Emit { changes: 1, .. }));
        let vs = db2
            .transaction(|tx| view(tx, "g", PEER, ME, Some("Second"), true))
            .unwrap();
        assert_eq!(vs.name_when_verified, None);
        assert!(!vs.verified_name_recorded);
    }

    #[test]
    fn rate_window_defers_bursts_and_summarises_on_due() {
        let db = setup(Some("Start"));
        let first = db
            .transaction(|tx| note_peer_name(tx, "g", PEER, ME, Some("Start"), Some("N1"), 1000))
            .unwrap();
        assert!(matches!(first, RenameStep::Emit { changes: 1, .. }));

        for i in 2..=30 {
            let from = format!("N{}", i - 1);
            let to = format!("N{i}");
            let step = db
                .transaction(|tx| {
                    membership::set_display_name(tx, "g", PEER, &to)?;
                    note_peer_name(tx, "g", PEER, ME, Some(&from), Some(&to), 1000 + i)
                })
                .unwrap();
            assert_eq!(step, RenameStep::Deferred(4600));
        }

        let (not_yet, next) = db.transaction(|tx| take_due(tx, "g", ME, 4599)).unwrap();
        assert_eq!(not_yet, Vec::<DueRename>::new());
        assert_eq!(next, Some(4600));

        let (settled, next_after) = db.transaction(|tx| take_due(tx, "g", ME, 4600)).unwrap();
        assert_eq!(next_after, None);
        assert_eq!(settled.len(), 1);
        assert_eq!(settled[0].from.as_deref(), Some("N1"));
        assert_eq!(settled[0].to.as_deref(), Some("N30"));
        assert_eq!(settled[0].changes, 29);
    }

    #[test]
    fn old_store_and_corrupt_kv_make_no_false_claim_and_redact_debug() {
        let db = setup(Some("Vera"));
        let old = db
            .transaction(|tx| view(tx, "g", PEER, ME, Some("Vera"), true))
            .unwrap();
        assert_eq!(old.name_when_verified, None);
        assert!(!old.verified_name_recorded);

        db.transaction(|tx| kv::set(tx, &key_of("g", PEER), "not-json"))
            .unwrap();
        let corrupt = db
            .transaction(|tx| view(tx, "g", PEER, ME, Some("Vera"), true))
            .unwrap();
        assert!(!corrupt.verified_name_recorded);

        let secret = "PLANTED-NAME-SECRET";
        let emit_step = RenameStep::Emit {
            from: Some(secret.into()),
            to: Some(secret.into()),
            changes: 1,
        };
        assert!(!format!("{emit_step:?}").contains(secret));
        assert!(!format!("{:?}", RenameStep::None).contains(secret));
        assert!(!format!("{:?}", RenameStep::Deferred(99)).contains(secret));
        let nv = NameView {
            name_when_verified: Some(secret.into()),
            verified_name_recorded: true,
            previous_display_name: Some(secret.into()),
        };
        assert!(!format!("{nv:?}").contains(secret));
        let due = DueRename {
            identity: PEER.into(),
            due_at: 1,
            from: Some(secret.into()),
            to: Some(secret.into()),
            changes: 2,
        };
        assert!(!format!("{due:?}").contains(secret));
    }
}
