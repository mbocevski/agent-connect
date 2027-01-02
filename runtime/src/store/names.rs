//! Per-member name history and verification-time names in `kv`
//! (`name/{group_id}/{identity}`, SPEC §11.5):
//!
//! - `verified`: the name the human saw when they compared codes, or that there
//!   was none. An older database recorded nothing;
//! - `last_known`: without that record, the name before the first change;
//! - `previous`: the name before the last change;
//! - `told` and `pending`: when the human last heard of a change, and what
//!   waits to be told.
//!
//! `kv` `renames/{group_id}` counts the events of the group's other members.

use serde_json::{Map, Value, json};

use super::{StorageError, Tx, kv, members, t, text};
use crate::names::{clean, shown_name};

/// `kv` prefix (`name/{group_id}/{identity}`).
pub const PREFIX: &str = "name";
/// `kv` prefix (`renames/{group_id}`).
pub const TOLD_PREFIX: &str = "renames";

/// At most one `member_renamed` event per member in this time.
pub const RENAME_WINDOW_SECS: i64 = 3600;

/// At most this many in it for a whole group, those of members with a verified
/// device aside: the others can't hold back or hide what concerns somebody whom
/// the human verified.
pub const GROUP_RENAMES: i64 = 10;

/// What a view or delivery shows of a member's name history.
#[derive(Clone, PartialEq, Eq)]
pub struct NameView {
    /// The name when verified, while the shown name differs.
    pub name_when_verified: Option<String>,
    /// `false` if a name is shown, and the one from the verification isn't known:
    /// an older store, or verified without a name and renamed after its first.
    pub verified_name_recorded: bool,
    /// Then the first name that is known, while the shown name differs. Nobody
    /// verified it.
    pub last_known_name: Option<String>,
    /// The name before the last change, while the shown name differs.
    pub previous_display_name: Option<String>,
}

impl Default for NameView {
    fn default() -> Self {
        Self {
            name_when_verified: None,
            verified_name_recorded: true,
            last_known_name: None,
            previous_display_name: None,
        }
    }
}

crate::redact::redacting_debug!(NameView {
    shown: [verified_name_recorded],
    hidden: [name_when_verified, last_known_name, previous_display_name],
});

/// A change of a member's name that the human is told of.
#[derive(Clone, PartialEq, Eq)]
pub struct Rename {
    /// The member's identity.
    pub identity: String,
    /// Its name before the first change that this covers.
    pub from: Option<String>,
    /// Its name now.
    pub to: Option<String>,
    /// How many changes this covers.
    pub changes: i64,
    /// Since when it waited to be told.
    pub due_at: i64,
}

crate::redact::redacting_debug!(Rename {
    shown: [identity, changes, due_at],
    hidden: [from, to],
});

/// What [`note_peer_name`] makes of a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenameStep {
    /// No rename: a first name, one's own, or a spelling that looks the same.
    None,
    /// Tell the human now.
    Tell(Rename),
    /// Told later: the group timer settles it ([`take_due`]).
    Later,
}

fn key_of(group_id: &str, identity: &str) -> String {
    format!("{PREFIX}/{group_id}/{identity}")
}

fn object(raw: Option<String>) -> Map<String, Value> {
    match raw.map(|raw| serde_json::from_str(&raw)) {
        Some(Ok(Value::Object(map))) => map,
        _ => Map::new(),
    }
}

fn load_map(
    tx: &dyn Tx,
    group_id: &str,
    identity: &str,
) -> Result<Map<String, Value>, StorageError> {
    Ok(object(kv::get(tx, &key_of(group_id, identity))?))
}

fn save_map(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    map: Map<String, Value>,
) -> Result<(), StorageError> {
    let key = key_of(group_id, identity);
    if map.is_empty() {
        kv::delete(tx, &key)
    } else {
        kv::set(tx, &key, &Value::Object(map).to_string())
    }
}

/// The group's records, by identity.
fn records(tx: &dyn Tx, group_id: &str) -> Result<Vec<(String, String)>, StorageError> {
    let prefix = format!("{PREFIX}/{group_id}/");
    // A range, for which the key's index serves: `0` comes after `/`.
    let sql = "SELECT key, value FROM kv WHERE key > ? AND key < ? ORDER BY key";
    let end = format!("{PREFIX}/{group_id}0");
    let mut found = Vec::new();
    for r in tx.query(sql, &[t(&prefix), t(&end)])? {
        let key = text(&r[0], "kv.key")?;
        if let Some(identity) = key.strip_prefix(&prefix) {
            found.push((identity.to_owned(), text(&r[1], "kv.value")?));
        }
    }
    Ok(found)
}

fn name_in(map: &Map<String, Value>, field: &str) -> Option<String> {
    map.get(field).and_then(Value::as_str).and_then(clean)
}

/// Record that the human compared codes with the member while they saw it as
/// `name`.
///
/// # Errors
///
/// [`StorageError::Backend`], or [`StorageError::Corrupt`] for `members`.
pub fn record_verified(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    name: Option<&str>,
) -> Result<(), StorageError> {
    let mut map = load_map(tx, group_id, identity)?;
    let at = name.and_then(clean);
    let mut verified = json!({"at": at});
    if at.is_none() {
        // A first name may have come since: that is no rename. Another one is.
        let now = members::of(tx, group_id)?
            .into_iter()
            .find(|m| m.identity == identity)
            .and_then(|m| m.display_name.as_deref().and_then(clean));
        let before = name_in(&map, "previous").filter(|_| now.is_some());
        verified["renamed"] = json!(before.is_some());
        verified["first"] = json!(before.or(now));
    }
    map.insert("verified".into(), verified);
    map.remove("last_known");
    save_map(tx, group_id, identity, map)
}

/// No device of `identity` in the group is verified any more: nor is a name.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn clear_verified(tx: &mut dyn Tx, group_id: &str, identity: &str) -> Result<(), StorageError> {
    let mut map = load_map(tx, group_id, identity)?;
    let was = (map.remove("verified"), map.remove("last_known"));
    if was == (None, None) {
        return Ok(());
    }
    save_map(tx, group_id, identity, map)
}

/// [`clear_verified`] for every member of the group.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn clear_group_verified(tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError> {
    for (identity, _) in records(tx, group_id)? {
        clear_verified(tx, group_id, &identity)?;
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

/// What is shown of `identity`'s names beside `display_name`, the one it has
/// now. `verified`: for a message whether its device is, for a member whether
/// any of its devices is.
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
    let now = display_name.and_then(shown_name);
    let other = |name: &String| shown_name(name) != now;
    let mut view = NameView {
        previous_display_name: name_in(&map, "previous").filter(other),
        ..NameView::default()
    };
    if !verified {
        return Ok(view);
    }
    let first = match map.get("verified") {
        Some(Value::Object(at)) => {
            if let Some(was) = name_in(at, "at") {
                view.name_when_verified = Some(was).filter(other);
                return Ok(view);
            }
            // Compared while it had no name: its first one is no rename.
            if at.get("renamed") != Some(&Value::Bool(true)) {
                return Ok(view);
            }
            name_in(at, "first")
        }
        _ => name_in(&map, "last_known"),
    };
    view.verified_name_recorded = now.is_none();
    view.last_known_name = first.filter(other);
    Ok(view)
}

/// Whether the human verified one of `identity`'s devices in the group.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn any_verified(tx: &dyn Tx, group_id: &str, identity: &str) -> Result<bool, StorageError> {
    let sql = "SELECT 1 FROM admissions WHERE group_id = ? AND identity = ? AND in_group = 1 \
               AND confirmed = 1 LIMIT 1";
    Ok(!tx.query(sql, &[t(group_id), t(identity)])?.is_empty())
}

/// Whether the human may hear of `identity` now; if not, when they may.
fn take_turn(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    now: i64,
) -> Result<Option<i64>, StorageError> {
    if any_verified(tx, group_id, identity)? {
        return Ok(None);
    }
    let key = format!("{TOLD_PREFIX}/{group_id}");
    let told = object(kv::get(tx, &key)?);
    let of = |field: &str| told.get(field).and_then(Value::as_i64);
    // One from the future is from before the clock was set back.
    let (since, count) = match (of("since"), of("count")) {
        (Some(since), Some(count)) if (0..RENAME_WINDOW_SECS).contains(&(now - since)) => {
            (since, count)
        }
        _ => (now, 0),
    };
    if count >= GROUP_RENAMES {
        return Ok(Some(since + RENAME_WINDOW_SECS));
    }
    kv::set(
        tx,
        &key,
        &json!({"since": since, "count": count + 1}).to_string(),
    )?;
    Ok(None)
}

/// Record that peer `identity` had the name `old` and has `new` now, and whether
/// the human hears of it at once or later.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn note_peer_name(
    tx: &mut dyn Tx,
    (group_id, identity, me): (&str, &str, &str),
    old: Option<&str>,
    new: Option<&str>,
    now: i64,
) -> Result<RenameStep, StorageError> {
    if identity == me || old.and_then(shown_name) == new.and_then(shown_name) {
        return Ok(RenameStep::None);
    }
    let (old, new) = (old.and_then(clean), new.and_then(clean));
    let mut map = load_map(tx, group_id, identity)?;
    if old.is_none() && !map.contains_key("previous") {
        if let Some(Value::Object(at)) = map.get_mut("verified")
            && at.get("at").is_some_and(Value::is_null)
        {
            at.insert("first".into(), json!(new));
            save_map(tx, group_id, identity, map)?;
        }
        return Ok(RenameStep::None);
    }
    if let Some(old) = &old {
        map.insert("previous".into(), json!(old));
    }
    if let Some(Value::Object(at)) = map.get_mut("verified") {
        at.insert("renamed".into(), Value::Bool(true));
    } else if !map.contains_key("last_known") && any_verified(tx, group_id, identity)? {
        // Verified in an older store, which kept no name: this one is the oldest.
        map.insert("last_known".into(), json!(old));
    }

    let mut waits = if let Some(Value::Object(waits)) = map.remove("pending") {
        waits
    } else {
        // Times from the future are from before the clock was set back.
        let told = map.get("told").and_then(Value::as_i64);
        let due = told.map_or(now, |told| now.max(told.min(now) + RENAME_WINDOW_SECS));
        let mut waits = Map::new();
        waits.insert("from".into(), json!(old));
        waits.insert("due_at".into(), json!(due));
        waits
    };
    let changes = waits.get("changes").and_then(Value::as_i64).unwrap_or(0) + 1;
    let due_at = waits.get("due_at").and_then(Value::as_i64).unwrap_or(now);
    if due_at > now || take_turn(tx, group_id, identity, now)?.is_some() {
        waits.insert("changes".into(), json!(changes));
        map.insert("pending".into(), Value::Object(waits));
        save_map(tx, group_id, identity, map)?;
        return Ok(RenameStep::Later);
    }
    map.insert("told".into(), json!(now));
    save_map(tx, group_id, identity, map)?;
    Ok(RenameStep::Tell(Rename {
        identity: identity.to_owned(),
        from: name_in(&waits, "from"),
        to: new,
        changes,
        due_at,
    }))
}

/// The changes in the group that the human is told of at `now`, those that wait
/// longest first, and when there may be more to tell.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn take_due(
    tx: &mut dyn Tx,
    group_id: &str,
    now: i64,
) -> Result<(Vec<Rename>, Option<i64>), StorageError> {
    let mut waiting = Vec::new();
    let mut next: Option<i64> = None;
    let mut wait = |at: i64| next = Some(next.map_or(at, |next| next.min(at)));
    for (identity, raw) in records(tx, group_id)? {
        let mut map = object(Some(raw));
        let Some(Value::Object(mut waits)) = map.remove("pending") else {
            continue;
        };
        let due_at = waits.get("due_at").and_then(Value::as_i64).unwrap_or(now);
        if due_at <= now {
            waiting.push((due_at, identity, map, waits));
            continue;
        }
        // Later than it can be: from before the clock was set back. Kept, or it
        // would go on with the clock.
        let latest = now + RENAME_WINDOW_SECS;
        wait(due_at.min(latest));
        if due_at > latest {
            waits.insert("due_at".into(), json!(latest));
            map.insert("pending".into(), Value::Object(waits));
            save_map(tx, group_id, &identity, map)?;
        }
    }
    if waiting.is_empty() {
        return Ok((Vec::new(), next));
    }
    waiting.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let there = members::of(tx, group_id)?;
    let mut due = Vec::new();
    for (due_at, identity, mut map, waits) in waiting {
        if let Some(at) = take_turn(tx, group_id, &identity, now)? {
            wait(at);
            continue;
        }
        map.insert("told".into(), json!(now));
        save_map(tx, group_id, &identity, map)?;
        let member = there.iter().find(|m| m.identity == identity);
        due.push(Rename {
            from: name_in(&waits, "from"),
            to: member.and_then(|m| m.display_name.as_deref().and_then(clean)),
            changes: waits.get("changes").and_then(Value::as_i64).unwrap_or(1),
            identity,
            due_at,
        });
    }
    Ok((due, next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{MemoryStorage, Storage as _};
    use crate::pyjson::Json;
    use crate::store::{membership, schema};

    const ME: &str = "ac:v0:me";
    const PEER: &str = "ac:v0:peer";

    fn setup(name: Option<&str>) -> MemoryStorage {
        let db = MemoryStorage::new();
        schema::prepare(&db).unwrap();
        let instances = Json::Array(vec![Json::Object(vec![("mailbox_id".into(), "mb".into())])]);
        db.transaction(|tx| {
            membership::set_members(
                tx,
                "g",
                &[(ME, "owner", &instances), (PEER, "member", &instances)],
            )?;
            if let Some(name) = name {
                membership::set_display_name(tx, "g", PEER, name)?;
            }
            Ok::<_, StorageError>(())
        })
        .unwrap();
        db
    }

    /// The human verified a device of `identity`.
    fn device(db: &MemoryStorage, identity: &str) {
        db.transaction(|tx| {
            tx.execute(
                "INSERT INTO admissions(group_id, id, identity, instance_id, mailbox_id, confirmed, \
                 in_group, since) VALUES ('g', 1, ?, 'aa', 'mb', 1, 1, 0)",
                &[t(identity)],
            )
        })
        .unwrap();
    }

    /// `identity` renames itself as the runtime hears of it.
    fn rename(
        db: &MemoryStorage,
        identity: &str,
        from: Option<&str>,
        to: &str,
        now: i64,
    ) -> RenameStep {
        db.transaction(|tx| {
            membership::set_display_name(tx, "g", identity, to)?;
            note_peer_name(tx, ("g", identity, ME), from, Some(to), now)
        })
        .unwrap()
    }

    fn compared(db: &MemoryStorage, name: Option<&str>) {
        db.transaction(|tx| record_verified(tx, "g", PEER, name))
            .unwrap();
    }

    fn seen(db: &MemoryStorage, now: &str) -> NameView {
        db.transaction(|tx| view(tx, "g", PEER, ME, Some(now), true))
            .unwrap()
    }

    fn due(db: &MemoryStorage, now: i64) -> (Vec<Rename>, Option<i64>) {
        db.transaction(|tx| take_due(tx, "g", now)).unwrap()
    }

    fn told(step: &RenameStep) -> bool {
        matches!(step, RenameStep::Tell(_))
    }

    #[test]
    fn a_verification_counts_for_the_name_that_was_shown() {
        let db = setup(Some("Priya"));
        compared(&db, Some("Priya"));
        assert_eq!(seen(&db, "Priya"), NameView::default());
        // Another spelling that looks the same is no rename.
        let same = rename(&db, PEER, Some("Pri \"x\""), " Pri \u{201c}x\u{201d} ", 5);
        assert_eq!(same, RenameStep::None);

        let RenameStep::Tell(said) = rename(&db, PEER, Some("Priya"), "Marko", 10) else {
            panic!("not told");
        };
        assert_eq!(
            (said.from.as_deref(), said.to.as_deref(), said.changes),
            (Some("Priya"), Some("Marko"), 1)
        );
        // Renamed between the code and the yes: what was shown is recorded.
        compared(&db, Some("Priya"));
        let after = seen(&db, "Marko");
        assert_eq!(after.name_when_verified.as_deref(), Some("Priya"));
        assert_eq!(after.previous_display_name.as_deref(), Some("Priya"));
        assert!(after.verified_name_recorded);
        // Compared again under the new one.
        compared(&db, Some("Marko"));
        assert_eq!(seen(&db, "Marko").name_when_verified, None);
    }

    #[test]
    fn a_first_name_is_no_rename_but_the_next_one_is() {
        let db = setup(None);
        compared(&db, None);
        assert_eq!(rename(&db, PEER, None, "First", 10), RenameStep::None);
        assert_eq!(seen(&db, "First"), NameView::default());
        assert!(told(&rename(&db, PEER, Some("First"), "Second", 20)));
        let after = seen(&db, "Second");
        assert_eq!(after.name_when_verified, None);
        assert!(!after.verified_name_recorded);
        assert_eq!(after.last_known_name.as_deref(), Some("First"));
    }

    #[test]
    fn names_that_came_between_an_unnamed_comparison_and_the_yes_are_told() {
        let db = setup(None);
        rename(&db, PEER, None, "First", 10);
        compared(&db, None);
        assert_eq!(seen(&db, "First"), NameView::default(), "only a first name");

        let db = setup(None);
        rename(&db, PEER, None, "First", 10);
        rename(&db, PEER, Some("First"), "Second", 20);
        compared(&db, None);
        let after = seen(&db, "Second");
        assert!(!after.verified_name_recorded);
        assert_eq!(after.last_known_name.as_deref(), Some("First"));
    }

    #[test]
    fn an_older_store_keeps_the_first_old_name_as_last_known() {
        let db = setup(Some("Vera"));
        device(&db, PEER);
        let old = seen(&db, "Vera");
        assert!(!old.verified_name_recorded);
        assert_eq!((old.name_when_verified, old.last_known_name), (None, None));
        rename(&db, PEER, Some("Vera"), "Two", 10);
        rename(&db, PEER, Some("Two"), "Three", 20);
        let after = seen(&db, "Three");
        assert_eq!(after.last_known_name.as_deref(), Some("Vera"));
        assert_eq!(after.previous_display_name.as_deref(), Some("Two"));
        assert_eq!(after.name_when_verified, None, "never as verified");
        assert!(!after.verified_name_recorded);
        // Taken back: nothing is verified, so there is no such name.
        db.transaction(|tx| clear_group_verified(tx, "g")).unwrap();
        let gone = db
            .transaction(|tx| view(tx, "g", PEER, ME, Some("Three"), false))
            .unwrap();
        assert_eq!(gone.last_known_name, None);
        assert!(gone.verified_name_recorded);
        // Of somebody whom nobody verified, none is kept.
        let other = setup(Some("Vera"));
        rename(&other, PEER, Some("Vera"), "Two", 10);
        assert_eq!(seen(&other, "Two").last_known_name, None);
    }

    #[test]
    fn a_member_is_told_of_once_in_the_hour_and_the_rest_after_it() {
        let db = setup(Some("Start"));
        assert!(told(&rename(&db, PEER, Some("Start"), "N1", 1000)));
        for i in 2..=30 {
            let (from, to) = (format!("N{}", i - 1), format!("N{i}"));
            let step = rename(&db, PEER, Some(&from), &to, 1000 + i);
            assert_eq!(step, RenameStep::Later);
        }
        assert_eq!(due(&db, 4599), (vec![], Some(4600)));
        let (said, next) = due(&db, 4600);
        assert_eq!((said.len(), next), (1, None));
        assert_eq!(
            (
                said[0].from.as_deref(),
                said[0].to.as_deref(),
                said[0].changes
            ),
            (Some("N1"), Some("N30"), 29)
        );
        assert_eq!(due(&db, 4601), (vec![], None), "told once");
    }

    #[test]
    fn a_clock_that_was_ahead_holds_nothing_back_for_longer_than_an_hour() {
        let db = setup(Some("A"));
        assert!(told(&rename(&db, PEER, Some("A"), "B", 1_000_000)));
        // Set back: an hour from now, not from the time that was ahead.
        assert_eq!(rename(&db, PEER, Some("B"), "C", 1000), RenameStep::Later);
        assert_eq!(due(&db, 1000).1, Some(4600));
        assert_eq!(due(&db, 4600).0.len(), 1);
        // One that waited already when the clock was set back.
        rename(&db, PEER, Some("C"), "D", 4700);
        assert_eq!(due(&db, 100), (vec![], Some(3700)));
        assert_eq!(due(&db, 3700).0.len(), 1);
    }

    #[test]
    fn a_group_has_a_limit_that_hides_nobody_who_is_verified() {
        let db = setup(Some("Priya"));
        device(&db, PEER);
        compared(&db, Some("Priya"));
        let who: Vec<String> = (0..GROUP_RENAMES + 3)
            .map(|i| format!("ac:v0:x{i:02}"))
            .collect();
        let instances = Json::Array(vec![]);
        let mut all: Vec<(&str, &str, &Json)> = who
            .iter()
            .map(|w| (w.as_str(), "member", &instances))
            .collect();
        all.push((PEER, "member", &instances));
        db.transaction(|tx| membership::set_members(tx, "g", &all))
            .unwrap();
        let now = |i: usize| 100 + i64::try_from(i).unwrap();
        let at_once = who
            .iter()
            .enumerate()
            .filter(|(i, w)| told(&rename(&db, w, Some("Old"), "New", now(*i))))
            .count();
        assert_eq!(i64::try_from(at_once).unwrap(), GROUP_RENAMES);
        assert!(told(&rename(&db, PEER, Some("Priya"), "Marko", 200)));
        // The others come when the group's hour is over, with nothing lost.
        assert_eq!(due(&db, 300), (vec![], Some(3700)));
        let (said, next) = due(&db, 3700);
        let names: Vec<&str> = said.iter().map(|r| r.identity.as_str()).collect();
        assert_eq!(names, ["ac:v0:x10", "ac:v0:x11", "ac:v0:x12"]);
        assert_eq!(next, None);
    }

    #[test]
    fn a_record_that_cannot_be_read_claims_nothing_and_debug_hides_names() {
        let db = setup(Some("Vera"));
        db.transaction(|tx| kv::set(tx, &key_of("g", PEER), "not-json"))
            .unwrap();
        assert!(!seen(&db, "Vera").verified_name_recorded);

        let secret = || Some("PLANTED-NAME".to_owned());
        let said = Rename {
            identity: PEER.into(),
            from: secret(),
            to: secret(),
            changes: 1,
            due_at: 1,
        };
        let view = NameView {
            name_when_verified: secret(),
            verified_name_recorded: true,
            last_known_name: secret(),
            previous_display_name: secret(),
        };
        for shown in [format!("{:?}", RenameStep::Tell(said)), format!("{view:?}")] {
            assert!(!shown.contains("PLANTED"), "{shown}");
        }
    }
}
