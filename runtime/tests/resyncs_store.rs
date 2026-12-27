//! What a group is asked for a way back outlives a restart, and what was known
//! of its last confirmed state outlives the return.

use agentconnect_core::Rng;
use agentconnect_runtime::admissions::{Admissions, Instance};
use agentconnect_runtime::platform::{MemoryStorage, Storage as _, StorageError};
use agentconnect_runtime::resync::Asked;
use agentconnect_runtime::store::resyncs::{self, Live, Resync};
use agentconnect_runtime::store::{admissions, schema};

const NOW: i64 = 1_800_000_000;

fn store() -> MemoryStorage {
    let db = MemoryStorage::new();
    schema::prepare(&db).unwrap();
    db
}

fn asked() -> Resync {
    let rng = Rng::for_test("resyncs-store");
    let (mut ct, mut digest) = (vec![0; 40], [0; 32]);
    rng.fill(&mut ct).unwrap();
    rng.fill(&mut digest).unwrap();
    Resync {
        live: Some(Live {
            epoch: 7,
            ct,
            digest,
            expires_at: NOW + 60,
        }),
        asked: Asked {
            made: 3,
            made_at: Some(NOW - 5),
            sent_at: Some(NOW - 4),
            replaced_at: Some(NOW - 3),
            early: vec![NOW - 2, NOW - 1],
        },
    }
}

#[test]
fn what_was_asked_is_read_back() {
    let db = store();
    let times_only = Resync {
        live: None,
        ..asked()
    };
    for resync in [asked(), times_only, Resync::default()] {
        db.transaction(|tx| resyncs::put(tx, "g", &resync)).unwrap();
        let kept = db.transaction(|tx| resyncs::get(tx, "g")).unwrap();
        assert_eq!(kept, Some(resync));
    }
    assert_eq!(db.transaction(|tx| resyncs::get(tx, "h")).unwrap(), None);
    db.transaction(|tx| resyncs::delete(tx, "g")).unwrap();
    assert_eq!(db.transaction(|tx| resyncs::get(tx, "g")).unwrap(), None);
}

#[test]
fn a_request_is_live_until_it_expires() {
    let db = store();
    db.transaction(|tx| {
        resyncs::put(tx, "g", &asked())?;
        resyncs::put(tx, "h", &Resync::default())
    })
    .unwrap();
    let live = |now| db.transaction(|tx| resyncs::live_groups(tx, now)).unwrap();
    assert_eq!(live(NOW + 59), ["g"]);
    assert_eq!(live(NOW + 60), [""; 0]);
}

/// A damaged row is an error, never "nothing was asked".
#[test]
fn a_row_that_cant_be_read_is_an_error() {
    for damage in [
        "ct = NULL",
        "epoch = NULL",
        "digest = x'00'",
        "expires_at = 'soon'",
        "made = -1",
        "early = '[1'",
        "sent_at = 'x'",
    ] {
        let db = store();
        let sql = format!("UPDATE resyncs SET {damage}");
        let read = db.transaction(|tx| {
            resyncs::put(tx, "g", &asked())?;
            tx.execute(&sql, &[])?;
            resyncs::get(tx, "g")
        });
        assert!(matches!(read, Err(StorageError::Corrupt(_))), "{damage}");
    }
}

fn instance(name: &str) -> Instance {
    Instance {
        identity: format!("ac:v0:{name}"),
        instance_id: format!("i-{name}"),
        mailbox_id: format!("mb-{name}"),
    }
}

fn group_of(names: &[&str]) -> Admissions {
    let there: Vec<Instance> = names.iter().map(|n| instance(n)).collect();
    Admissions::welcomed(&there, &there[0], 0)
}

/// A second return before the group was confirmed keeps the first one's
/// record: the state in between is one that nobody vouched for.
#[test]
fn only_the_last_confirmed_admissions_are_kept() {
    let db = store();
    let (known, between, other) = (
        group_of(&["me", "ada"]),
        group_of(&["me", "eve", "bob"]),
        group_of(&["me", "cy"]),
    );
    let kept = |group: &str| {
        db.transaction(|tx| admissions::confirmed(tx, group))
            .unwrap()
    };
    db.transaction(|tx| {
        admissions::save(tx, "g", &known)?;
        admissions::save(tx, "h", &other)?;
        admissions::keep_confirmed(tx, "g")?;
        admissions::save(tx, "g", &between)?;
        admissions::keep_confirmed(tx, "g")
    })
    .unwrap();
    assert_eq!(kept("g").all(), known.all(), "ids and all");
    assert_eq!(kept("h").all(), [], "only of the group that was asked for");

    // Once confirmed, the next return starts from what is known then.
    db.transaction(|tx| {
        admissions::keep_confirmed(tx, "h")?;
        admissions::drop_confirmed(tx, "g")?;
        admissions::keep_confirmed(tx, "g")
    })
    .unwrap();
    assert_eq!(kept("g").all(), between.all());
    assert_eq!(kept("h").all(), other.all(), "the other group's stay");
}
