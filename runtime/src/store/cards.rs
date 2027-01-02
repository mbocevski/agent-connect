//! Which of a member's cards counts, and its name (SPEC §6.5).
//!
//! Each device of a member has one row in `card_names`: the newest card that
//! took effect from it, full or a name card, and the name in it. A full card
//! takes effect when it is received, or when it is delivered if the human had
//! to approve it. `seq` is the card's place in the inbox, so a card that waited
//! is never taken for newer than one that came after it. The newest full card
//! of all the devices counts, else the newest name card. `kept` marks the row
//! whose full card is the one in `agent_cards`.
//!
//! A card kept by a version before this table has no row: the next card that
//! takes effect replaces it.

use super::{MemberRow, int, members, opt_text, t, text};
use crate::admissions::Instance;
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::Json;

/// What a name card did to the name that is shown, each name as it is shown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Named {
    /// The name before.
    pub old: Option<String>,
    /// The name now.
    pub new: Option<String>,
    /// The name in the card, if a full card of another device counts instead.
    pub ignored: Option<String>,
}

impl Named {
    /// As the audit has it.
    #[must_use]
    pub fn to_json(&self) -> Json {
        let name = |n: &Option<String>| n.clone().map_or(Json::Null, Json::String);
        let mut names = vec![
            ("old".to_owned(), name(&self.old)),
            ("new".to_owned(), name(&self.new)),
        ];
        if self.ignored.is_some() {
            names.push(("ignored".to_owned(), name(&self.ignored)));
        }
        Json::Object(names)
    }
}

/// The member that `sender` is a device of, if it is one now.
fn member_of(
    tx: &dyn Tx,
    group_id: &str,
    sender: &Instance,
) -> Result<Option<MemberRow>, StorageError> {
    Ok(members::of(tx, group_id)?.into_iter().find(|m| {
        m.identity == sender.identity
            && m.instances
                .iter()
                .any(|i| i.get("mailbox_id").and_then(|v| v.as_str()) == Some(&sender.mailbox_id))
    }))
}

/// A card of `sender` took effect, unless it is from before `sender`'s return
/// or a newer one of that device did already; whether it is now the newest of
/// the device.
fn took_effect(
    tx: &mut dyn Tx,
    group_id: &str,
    sender: &Instance,
    (seq, full, name): (i64, bool, Option<&str>),
) -> Result<bool, StorageError> {
    if seq <= super::membership::before_return_seq(tx, group_id, &sender.identity)? {
        return Ok(false);
    }
    let done = tx.execute(
        "INSERT INTO card_names (group_id, identity, mailbox, seq, full, name, kept) \
         VALUES (?, ?, ?, ?, ?, ?, 0) ON CONFLICT (group_id, identity, mailbox) DO UPDATE SET \
         seq = excluded.seq, full = excluded.full, name = excluded.name, \
         kept = kept AND excluded.full WHERE excluded.seq >= seq",
        &[
            t(group_id),
            t(&sender.identity),
            t(&sender.mailbox_id),
            SqlValue::Integer(seq),
            SqlValue::Integer(i64::from(full)),
            name.map_or(SqlValue::Null, t),
        ],
    )?;
    Ok(done.changes == 1)
}

/// Forget the full card kept of a member if no device of it has it any more.
fn forget_kept(tx: &mut dyn Tx, group_id: &str, identity: &str) -> Result<(), StorageError> {
    tx.execute(
        "DELETE FROM agent_cards WHERE group_id = ?1 AND identity = ?2 AND NOT EXISTS \
         (SELECT 1 FROM card_names WHERE group_id = ?1 AND identity = ?2 AND kept)",
        &[t(group_id), t(identity)],
    )
    .map(drop)
}

fn shown_for(tx: &dyn Tx, group_id: &str, identity: &str) -> Result<Option<String>, StorageError> {
    let rows = tx.query(
        "SELECT display_name FROM members WHERE group_id = ? AND identity = ?",
        &[t(group_id), t(identity)],
    )?;
    rows.first()
        .map_or(Ok(None), |r| opt_text(&r[0], "members.display_name"))
}

/// Show the name of the card that counts, if there is one. The mailbox of the
/// device whose card it is.
fn show(tx: &mut dyn Tx, group_id: &str, identity: &str) -> Result<Option<String>, StorageError> {
    let rows = tx.query(
        "SELECT mailbox, name FROM card_names WHERE group_id = ? AND identity = ? \
         ORDER BY full DESC, seq DESC LIMIT 1",
        &[t(group_id), t(identity)],
    )?;
    let Some(r) = rows.first() else {
        return Ok(None);
    };
    tx.execute(
        "UPDATE members SET display_name = ?3 WHERE group_id = ?1 AND identity = ?2",
        &[t(group_id), t(identity), r[1].clone()],
    )?;
    text(&r[0], "card_names.mailbox").map(Some)
}

/// A card of `sender` that nobody has to approve was received as `msg_id`: its
/// name is shown, if it is the card that counts. Nothing for a device that isn't
/// in the group.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn received(
    tx: &mut dyn Tx,
    group_id: &str,
    sender: &Instance,
    msg_id: &str,
    name: &str,
    full: bool,
) -> Result<Option<Named>, StorageError> {
    let Some(member) = member_of(&*tx, group_id, sender)? else {
        return Ok(None);
    };
    // Its own place if it has one, else the one that it gets at the earliest.
    let rows = tx.query(
        "SELECT COALESCE((SELECT seq FROM inbox WHERE sender = ? AND msg_id = ?), \
         (SELECT seq FROM sqlite_sequence WHERE name = 'inbox') + 1, 1)",
        &[t(&sender.mailbox_id), t(msg_id)],
    )?;
    let seq = int(&rows[0][0], "inbox.seq")?;
    let name = crate::names::clean(name);
    super::savepoint(tx, |tx| {
        took_effect(tx, group_id, sender, (seq, full, name.as_deref()))?;
        if !full {
            forget_kept(tx, group_id, &sender.identity)?;
        }
        let counts = show(tx, group_id, &sender.identity)?;
        let new = shown_for(tx, group_id, &sender.identity)?;
        Ok(Some(Named {
            old: member.display_name,
            new,
            ignored: name.filter(|_| counts.as_deref() != Some(&sender.mailbox_id)),
        }))
    })
}

/// The full card `card` of `sender`, at `seq` in the inbox, is delivered: keep
/// it if it is the one that counts. Whether it is.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn keep(
    tx: &mut dyn Tx,
    group_id: &str,
    sender: &Instance,
    seq: i64,
    card: &Json,
) -> Result<bool, StorageError> {
    keep_named(tx, group_id, sender, seq, card).map(|r| r.is_some())
}

/// `(old_display_name, new_display_name)` when a card step changed or kept it.
pub type NamePair = (Option<String>, Option<String>);

/// [`keep`], answering `(old_display_name, new_display_name)` when the card is
/// kept.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn keep_named(
    tx: &mut dyn Tx,
    group_id: &str,
    sender: &Instance,
    seq: i64,
    card: &Json,
) -> Result<Option<NamePair>, StorageError> {
    let Some(member) = member_of(&*tx, group_id, sender)? else {
        return Ok(None);
    };
    let name = match card.get("name") {
        Some(Json::String(name)) => crate::names::clean(name),
        _ => None,
    };
    super::savepoint(tx, |tx| {
        if !took_effect(tx, group_id, sender, (seq, true, name.as_deref()))?
            || show(tx, group_id, &sender.identity)?.as_deref() != Some(&sender.mailbox_id)
        {
            return Ok(None);
        }
        tx.execute(
            "UPDATE card_names SET kept = (mailbox = ?) WHERE group_id = ? AND identity = ?",
            &[t(&sender.mailbox_id), t(group_id), t(&sender.identity)],
        )?;
        super::membership::put_card(tx, group_id, &sender.identity, card)?;
        let new = shown_for(tx, group_id, &sender.identity)?;
        Ok(Some((member.display_name, new)))
    })
}

/// The cards of `identity`'s devices that aren't among `instances` any more
/// count no more; `(old_display_name, new_display_name)` if another device's
/// card replaced the shown name.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub(super) fn only_of(
    tx: &mut dyn Tx,
    group_id: &str,
    identity: &str,
    instances: &Json,
) -> Result<Option<NamePair>, StorageError> {
    let before = shown_for(tx, group_id, identity)?;
    let gone = tx.execute(
        "DELETE FROM card_names WHERE group_id = ? AND identity = ? AND mailbox NOT IN \
         (SELECT json_extract(value, '$.mailbox_id') FROM json_each(?) \
         WHERE json_extract(value, '$.mailbox_id') IS NOT NULL)",
        &[
            t(group_id),
            t(identity),
            SqlValue::Text(crate::pyjson::dumps(instances)),
        ],
    )?;
    if gone.changes > 0 {
        forget_kept(tx, group_id, identity)?;
        show(tx, group_id, identity)?;
        let after = shown_for(tx, group_id, identity)?;
        if before != after {
            return Ok(Some((before, after)));
        }
    }
    Ok(None)
}

/// The hold of the newest full card of `sender` that the human was asked about,
/// if it still waits and nothing newer of that device took effect: the one that
/// a copy of it is a copy of.
///
/// # Errors
///
/// [`StorageError::Backend`].
pub fn newest_held(
    tx: &dyn Tx,
    group_id: &str,
    sender: &Instance,
) -> Result<Option<super::held::HeldRow>, StorageError> {
    let after = super::membership::before_return_seq(tx, group_id, &sender.identity)?;
    let rows = tx.query(
        "SELECT h.hold_id FROM held h JOIN inbox i ON i.seq = h.inbox_seq \
         WHERE h.group_id = ?1 AND h.sender = ?2 AND h.direction = 'in' \
         AND h.kind = 'a2a.agent_card' AND h.status IN ('pending', 'approved') \
         AND i.sender = ?3 AND i.seq > MAX(COALESCE((SELECT seq FROM card_names \
         WHERE group_id = ?1 AND identity = ?2 AND mailbox = ?3), 0), ?4) \
         ORDER BY i.seq DESC LIMIT 1",
        &[
            t(group_id),
            t(&sender.identity),
            t(&sender.mailbox_id),
            SqlValue::Integer(after),
        ],
    )?;
    let Some(r) = rows.first() else {
        return Ok(None);
    };
    Ok(super::held::held(tx, &text(&r[0], "held.hold_id")?)?
        .filter(|held| held.status == "pending"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{MemoryStorage, Storage as _};
    use crate::store::{membership, schema};

    const PEER: &str = "ac:v0:p";

    fn device(mailbox: &str) -> Instance {
        Instance {
            identity: PEER.into(),
            instance_id: "00".into(),
            mailbox_id: mailbox.into(),
        }
    }

    fn members(db: &MemoryStorage, mailboxes: &[&str]) {
        let instances = Json::Array(
            mailboxes
                .iter()
                .map(|m| Json::Object(vec![("mailbox_id".into(), (*m).into())]))
                .collect(),
        );
        db.transaction(|tx| membership::set_members(tx, "g", &[(PEER, "member", &instances)]))
            .unwrap();
    }

    fn with(mailboxes: &[&str]) -> MemoryStorage {
        let db = MemoryStorage::new();
        schema::prepare(&db).unwrap();
        members(&db, mailboxes);
        db.transaction(|tx| tx.execute("INSERT INTO sqlite_sequence VALUES ('inbox', 3)", &[]))
            .unwrap();
        db
    }

    fn card(name: &str) -> Json {
        Json::Object(vec![("name".into(), name.into())])
    }

    fn name_card(db: &MemoryStorage, mailbox: &str, name: &str) -> Option<Named> {
        db.transaction(|tx| {
            let made = received(tx, "g", &device(mailbox), name, name, false)?;
            crate::store::inbox::record(tx, mailbox, name, Some("g"), "done", 0, None, None)?;
            Ok::<_, StorageError>(made)
        })
        .unwrap()
    }

    fn delivered(db: &MemoryStorage, mailbox: &str, seq: i64, name: &str) -> bool {
        db.transaction(|tx| keep(tx, "g", &device(mailbox), seq, &card(name)))
            .unwrap()
    }

    /// The name shown, and the one in the card kept.
    fn now(db: &MemoryStorage) -> (Option<String>, Option<String>) {
        db.transaction(|tx| {
            let shown = super::super::members::of(&*tx, "g")?.remove(0).display_name;
            let kept = membership::cards(&*tx, "g")?.pop();
            let kept = kept.and_then(|(_, card)| match card.get("name") {
                Some(Json::String(name)) => Some(name.clone()),
                _ => None,
            });
            Ok::<_, StorageError>((shown, kept))
        })
        .unwrap()
    }

    fn names(shown: &str, kept: Option<&str>) -> (Option<String>, Option<String>) {
        (Some(shown.into()), kept.map(Into::into))
    }

    /// What a laptop said while the phone's full card counted is shown once the
    /// phone is gone, and the phone's card isn't kept.
    #[test]
    fn a_device_that_is_gone_takes_its_card_with_it() {
        let db = with(&["phone", "laptop"]);
        assert!(delivered(&db, "phone", 1, "Phone"));
        let named = name_card(&db, "laptop", "Laptop").unwrap();
        assert_eq!(named.ignored.as_deref(), Some("Laptop"));
        assert_eq!(now(&db), names("Phone", Some("Phone")));
        members(&db, &["phone", "laptop"]);
        assert_eq!(now(&db), names("Phone", Some("Phone")), "nobody is gone");
        members(&db, &["laptop"]);
        assert_eq!(now(&db), names("Laptop", None));
        assert!(
            !delivered(&db, "phone", 9, "Phone"),
            "it isn't in the group"
        );
        assert_eq!(name_card(&db, "phone", "Phone"), None);
        assert_eq!(now(&db), names("Laptop", None));
    }

    /// Nobody else said a name: the last one stays until somebody does.
    #[test]
    fn the_last_name_stays_when_no_other_is_known() {
        let db = with(&["phone", "laptop"]);
        assert!(delivered(&db, "phone", 1, "Phone"));
        members(&db, &["laptop"]);
        assert_eq!(now(&db), names("Phone", None));
        name_card(&db, "laptop", "Laptop");
        assert_eq!(now(&db), names("Laptop", None));
    }

    /// Of two full cards the newest in the inbox counts, in whatever order they
    /// are delivered; when its device gives up its card, the other one's name
    /// counts again, and its card once it comes again.
    #[test]
    fn of_two_devices_full_cards_the_newest_counts() {
        let db = with(&["a", "b"]);
        assert!(delivered(&db, "b", 2, "B"));
        assert!(!delivered(&db, "a", 1, "A"));
        assert_eq!(now(&db), names("B", Some("B")));
        name_card(&db, "b", "Name of b");
        assert_eq!(now(&db), names("A", None));
        assert!(delivered(&db, "a", 7, "A"));
        assert_eq!(now(&db), names("A", Some("A")));
    }

    /// A card that a version before the table kept: a full card replaces it, and
    /// a name card does too, as nobody knows whose it was.
    #[test]
    fn a_card_kept_without_its_device_gives_way_to_the_next() {
        for full in [true, false] {
            let db = with(&["a"]);
            db.transaction(|tx| membership::put_card(tx, "g", PEER, &card("Before")))
                .unwrap();
            members(&db, &["a"]);
            assert_eq!(now(&db).1.as_deref(), Some("Before"));
            if full {
                assert!(delivered(&db, "a", 1, "New"));
            } else {
                name_card(&db, "a", "New");
            }
            assert_eq!(now(&db), names("New", full.then_some("New")));
        }
    }

    /// A member that leaves and comes back starts without a name.
    #[test]
    fn the_cards_go_with_the_member() {
        let db = with(&["a"]);
        name_card(&db, "a", "Name");
        db.transaction(|tx| membership::set_members(tx, "g", &[]))
            .unwrap();
        members(&db, &["a"]);
        assert_eq!(now(&db), (None, None));
        name_card(&db, "a", "Again");
        db.transaction(|tx| membership::delete_data(tx, "g"))
            .unwrap();
        let left = db
            .transaction(|tx| tx.query("SELECT 1 FROM card_names", &[]))
            .unwrap();
        assert_eq!(left.len(), 0);
    }

    /// A message processed again keeps its place, behind what came after it.
    #[test]
    fn a_card_received_again_is_no_newer() {
        let db = with(&["a"]);
        name_card(&db, "a", "One");
        // What was settled long ago is deleted: the place is counted on.
        db.transaction(|tx| tx.execute("DELETE FROM inbox WHERE msg_id != 'One'", &[]))
            .unwrap();
        name_card(&db, "a", "Two");
        name_card(&db, "a", "One");
        assert_eq!(now(&db), names("Two", None));
    }

    /// A card that waited in the inbox before its sender left and came back
    /// neither sets a name nor renews an earlier membership's hold.
    #[test]
    fn a_card_from_before_a_return_counts_no_more() {
        let db = with(&["a"]);
        let stored = Json::Object(vec![(
            "sender".into(),
            Json::Object(vec![("identity".into(), PEER.into())]),
        )]);
        let seq = db
            .transaction(|tx| {
                crate::store::inbox::record(
                    tx,
                    "a",
                    "old",
                    Some("g"),
                    "held",
                    0,
                    Some(&stored),
                    None,
                )?;
                let seq = crate::store::inbox::seq(tx, "a", "old")?.unwrap();
                super::super::held::add_held(
                    tx,
                    &super::super::held::HeldRow {
                        hold_id: "h-old".into(),
                        group_id: "g".into(),
                        direction: "in".into(),
                        sender: PEER.into(),
                        instance: "00".into(),
                        msg_id: "old".into(),
                        kind: "a2a.agent_card".into(),
                        size: 2,
                        task_id: None,
                        inbox_seq: Some(seq),
                        payload: None,
                        created_at: 1,
                        expires_at: 100,
                        status: "pending".into(),
                    },
                )?;
                membership::set_members(tx, "g", &[])?;
                Ok::<_, StorageError>(seq)
            })
            .unwrap();
        members(&db, &["a"]);
        db.transaction(|tx| membership::set_display_name(tx, "g", PEER, "Fresh"))
            .unwrap();
        assert_eq!(
            db.transaction(|tx| newest_held(tx, "g", &device("a")))
                .unwrap(),
            None,
            "an earlier membership's hold isn't renewed"
        );
        assert!(!delivered(&db, "a", seq, "Old"));
        assert_eq!(now(&db), names("Fresh", None));
        assert!(delivered(&db, "a", seq + 1, "After"));
        assert_eq!(now(&db), names("After", Some("After")));
    }
}
