//! The Add of an approved join, as the Python runtime's `Engine._build`
//! builds one (its `add` arm), on a real store: only an approval still
//! `approving`, with its invite's secret, from the mailbox it names, and one
//! its rule still approves, is verified again and added.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentconnect_core::encoding::b64;
use agentconnect_core::invite::{Invite, InviteSecret};
use agentconnect_core::{Error as CoreError, Rng};
use agentconnect_runtime::approvals::ApproveHost;
use agentconnect_runtime::commit::{Built, NotBuilt};
use agentconnect_runtime::data_dir::{DB_KEY, DataDir};
use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::groups::GroupError;
use agentconnect_runtime::joins::add::{AddError, AddHost, build_add};
use agentconnect_runtime::platform::{
    KeyStore, MemoryKeyStore, SqlCipherStorage, Storage as _, StorageError, Tx,
};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::store::invites::{self, InviteRow, NewApproval, NewInvite};
use agentconnect_runtime::store::{inbox, trust};
use agentconnect_runtime::trust::Introduced;
use sha2::{Digest, Sha256};

const GROUP: &str = "fIdXQ_h9VnIUKzSKeIp6xw";
const NOW: i64 = 1_735_689_600;
const MAILBOX: &str = "mbjoinerAAAAAAAAAAAAAA";

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

fn open() -> (tempfile::TempDir, SqlCipherStorage) {
    let keys = MemoryKeyStore::new();
    keys.put(
        DB_KEY,
        &Sha256::digest(b"agentconnect/test/data-dir-db-key"),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    for f in ["mls.sqlite3", "daemon.sqlite3"] {
        std::fs::copy(testdata("data-dir").join(f), dir.path().join(f)).unwrap();
    }
    let store = DataDir::open(dir.path(), &keys).unwrap().daemon;
    (dir, store)
}

/// The keystore and the core, scripted.
#[derive(Default)]
struct Host {
    secret: bool,
    keystore_fails: bool,
    verify: Option<fn() -> CoreError>,
    add: Option<fn() -> CoreError>,
    calls: Mutex<Vec<String>>,
}

impl Host {
    fn call(&self, text: String) {
        self.calls.lock().unwrap().push(text);
    }
}

impl ApproveHost for Host {
    fn now(&self) -> i64 {
        NOW
    }

    fn rules_active(&self) -> bool {
        true
    }

    fn room(&self, _: &dyn Tx, _: &str) -> Result<Option<i64>, GroupError> {
        Ok(None)
    }

    fn used_by(&self, _: &dyn Tx, _: Option<&str>) -> Result<Vec<Introduced>, StorageError> {
        Ok(Vec::new())
    }

    fn withdraw_join(
        &self,
        _: &mut dyn Tx,
        group_id: &str,
        identity: &str,
        request_id: &str,
    ) -> Result<(), StorageError> {
        self.call(format!("withdraw_join:{group_id}:{identity}:{request_id}"));
        Ok(())
    }

    fn wake_outbox(&self) {}
}

impl AddHost for Host {
    type Request = String;

    fn tell(&self, _: &mut dyn Tx, _: &str, _: &str, _: Json) -> Result<(), GroupError> {
        Ok(())
    }

    fn invite_object(&self, invite: &InviteRow) -> Result<Option<Invite>, GroupError> {
        self.call(format!("invite_object:{}", invite.invite_id));
        if self.keystore_fails {
            return Err(GroupError::Failed("keystore".into()));
        }
        Ok(self.secret.then(|| {
            // Generated from the per-run seed, never literal key material.
            let rng = Rng::for_test("join_add");
            let id: [u8; 16] = rng.array().unwrap();
            let secret: [u8; 32] = rng.array().unwrap();
            Invite::from_parts(
                "relay.example.org".into(),
                InviteSecret::from_parts(id, &secret),
                0,
            )
        }))
    }

    fn verify(&self, raw: &[u8], _: &Invite, mailbox: &str) -> Result<String, CoreError> {
        self.call(format!("verify:{}:{mailbox}", String::from_utf8_lossy(raw)));
        match self.verify {
            Some(e) => Err(e()),
            None => Ok("verified".into()),
        }
    }

    fn add_member(&self, group_id: &str, request: &String, _: &Invite) -> Result<Built, CoreError> {
        self.call(format!("add_member:{group_id}:{request}"));
        if let Some(e) = self.add {
            return Err(e());
        }
        Ok(Built {
            epoch: 2,
            msg_id: "c1".into(),
            routing: Json::Null,
            commit: b"commit".to_vec(),
            welcome: Some(b"welcome".to_vec()),
        })
    }
}

/// An approval of `r1` on invite `inv1`, `status`, its request received
/// from its mailbox when `from_mailbox`.
fn seed(tx: &mut dyn Tx, status: &str, from_mailbox: bool) -> Result<(), StorageError> {
    invites::add_invite(
        tx,
        &NewInvite {
            invite_id: "inv1",
            group_id: GROUP,
            expires_at: NOW + 86_400,
            max_uses: 1,
            status: "open",
            replica: false,
            instance: None,
            pinned_only: false,
            no_fallback: false,
            or_introduced: false,
        },
        NOW,
    )?;
    invites::add_approval(
        tx,
        &NewApproval {
            request_id: "r1",
            invite_id: "inv1",
            group_id: GROUP,
            request: &b64(b"the request"),
            identity: "ac:v0:jo",
            display_name: "Jo",
            mailbox_id: MAILBOX,
            received_at: NOW,
            kp_ref: Some("kp1"),
            instance_id: Some("0000000000000000"),
        },
    )?;
    invites::set_approval_status(tx, "r1", status)?;
    if from_mailbox {
        inbox::record(
            tx,
            &format!("join:{MAILBOX}"),
            "r1",
            None,
            "done",
            NOW,
            None,
            None,
        )?;
    }
    Ok(())
}

fn gone(e: &AddError) -> bool {
    matches!(e, AddError::Refused(r) if r.code == "gone" && r.message == "approval or invite no longer available")
}

fn status(tx: &dyn Tx) -> String {
    invites::approval(tx, "r1").unwrap().unwrap().status
}

#[test]
fn an_approved_join_is_verified_again_and_added() {
    let (_dir, store) = open();
    let host = Host {
        secret: true,
        ..Host::default()
    };
    let built = store
        .transaction(|tx| {
            seed(tx, "approving", true)?;
            Ok(build_add(&host, tx, GROUP, "r1").unwrap())
        })
        .unwrap();
    assert_eq!(built.msg_id, "c1");
    assert_eq!(
        *host.calls.lock().unwrap(),
        [
            "invite_object:inv1",
            &format!("verify:the request:{MAILBOX}"),
            &format!("add_member:{GROUP}:verified"),
        ]
    );
}

#[test]
fn only_an_approving_request_with_its_invites_secret_builds() {
    for (status, secret) in [("pending", true), ("expired", true), ("approving", false)] {
        let (_dir, store) = open();
        let host = Host {
            secret,
            ..Host::default()
        };
        store
            .transaction(|tx| {
                seed(tx, status, true)?;
                let e = build_add(&host, tx, GROUP, "r1").unwrap_err();
                assert!(gone(&e), "{status} {secret}: {e:?}");
                assert_eq!(e.not_built(), Some(NotBuilt::Other));
                Ok(())
            })
            .unwrap();
        assert!(
            !host
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.starts_with("add_member"))
        );
    }
    // No approval at all, or its invite gone.
    let (_dir, store) = open();
    let host = Host {
        secret: true,
        ..Host::default()
    };
    store
        .transaction(|tx| {
            assert!(gone(&build_add(&host, tx, GROUP, "r1").unwrap_err()));
            seed(tx, "approving", true)?;
            tx.execute("DELETE FROM invites", &[])?;
            assert!(gone(&build_add(&host, tx, GROUP, "r1").unwrap_err()));
            Ok(())
        })
        .unwrap();
}

/// A revoke is stored before the invite's secret goes, and a crash can come
/// between the two: the stored revoke alone keeps the Add from being built.
#[test]
fn an_approved_join_isnt_added_once_its_invite_is_revoked() {
    for revoke in ["revoking", "revoked"] {
        let (_dir, store) = open();
        let host = Host {
            secret: true,
            ..Host::default()
        };
        store
            .transaction(|tx| {
                seed(tx, "approving", true)?;
                invites::set_invite_status(tx, "inv1", revoke)?;
                let e = build_add(&host, tx, GROUP, "r1").unwrap_err();
                assert!(gone(&e), "{revoke}: {e:?}");
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn a_request_from_another_mailbox_expires_and_isnt_added() {
    let (_dir, store) = open();
    let host = Host {
        secret: true,
        ..Host::default()
    };
    store
        .transaction(|tx| {
            seed(tx, "approving", false)?;
            let e = build_add(&host, tx, GROUP, "r1").unwrap_err();
            assert!(
                matches!(&e, AddError::Refused(r) if r.code == "expired"
                    && r.message == "the request didn't come from the mailbox it names"),
                "{e:?}"
            );
            assert_eq!(status(&*tx), "expired");
            Ok(())
        })
        .unwrap();
    assert!(
        !host
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("verify"))
    );
}

#[test]
fn a_rule_connection_whose_lifetime_passed_withdraws_its_join() {
    let (_dir, store) = open();
    let host = Host {
        secret: true,
        ..Host::default()
    };
    store
        .transaction(|tx| {
            seed(tx, "approving", true)?;
            trust::add_auto(
                tx,
                &trust::AutoConnection {
                    group_id: GROUP.into(),
                    identity: "ac:v0:jo".into(),
                    rule: "friends".into(),
                    anchor: "pinned".into(),
                    via: "join".into(),
                    request_id: "r1".into(),
                    rule_hash: "h".into(),
                    approved_at: NOW - 100,
                    expires_at: Some(NOW - 1),
                    ..trust::AutoConnection::default()
                },
            )?;
            let e = build_add(&host, tx, GROUP, "r1").unwrap_err();
            assert!(
                matches!(&e, AddError::Refused(r) if r.code == "lifetime"),
                "{e:?}"
            );
            Ok(())
        })
        .unwrap();
    let calls = host.calls.lock().unwrap();
    assert!(calls.contains(&format!("withdraw_join:{GROUP}:ac:v0:jo:r1")));
    // The rule is re-checked before the request is verified again
    // (ADR-007 Decision 1), as the Python does.
    assert!(
        !calls
            .iter()
            .any(|c| c.starts_with("verify") || c.starts_with("add_member"))
    );
}

#[test]
fn the_cores_refusals_are_taken_as_the_commit_runner_takes_them() {
    for (verify, add, want) in [
        (
            Some((|| CoreError::BadMac) as fn() -> CoreError),
            None,
            NotBuilt::Other,
        ),
        (
            None,
            Some((|| CoreError::NotPermitted("no")) as fn() -> CoreError),
            NotBuilt::Refused,
        ),
        (
            None,
            Some((|| CoreError::NothingToCommit) as fn() -> CoreError),
            NotBuilt::Benign,
        ),
        (
            None,
            Some((|| CoreError::Unauthorized("no")) as fn() -> CoreError),
            NotBuilt::Refused,
        ),
    ] {
        let (_dir, store) = open();
        let host = Host {
            secret: true,
            verify,
            add,
            ..Host::default()
        };
        store
            .transaction(|tx| {
                seed(tx, "approving", true)?;
                let e = build_add(&host, tx, GROUP, "r1").unwrap_err();
                assert!(matches!(e, AddError::Core(_)), "{e:?}");
                assert_eq!(e.not_built(), Some(want));
                Ok(())
            })
            .unwrap();
    }
    // A store failure is reported as it is; a corrupt row fails alone.
    assert_eq!(AddError::Failed("disk".into()).not_built(), None);
    let corrupt = AddError::from(GroupError::Corrupt("invites.status".into()));
    assert!(matches!(&corrupt, AddError::Corrupt(w) if w == "invites.status"));
    assert_eq!(corrupt.not_built(), Some(NotBuilt::Other));
}

#[test]
fn a_refusal_is_taken_by_its_code_as_the_commit_runner_takes_it() {
    for (code, want) in [
        ("unchanged", NotBuilt::Benign),
        ("not_permitted", NotBuilt::Refused),
        ("gone", NotBuilt::Other),
    ] {
        let e = AddError::Refused(ApiError::new(409, code, "why"));
        assert_eq!(e.not_built(), Some(want), "{code}");
    }
}

#[test]
fn a_store_or_keystore_failure_is_reported_as_it_is_and_nothing_is_added() {
    // The keystore can't read the invite's secret.
    let (_dir, store) = open();
    let host = Host {
        secret: true,
        keystore_fails: true,
        ..Host::default()
    };
    store
        .transaction(|tx| {
            seed(tx, "approving", true)?;
            let e = build_add(&host, tx, GROUP, "r1").unwrap_err();
            assert!(
                matches!(&e, AddError::Failed(w) if w == "keystore"),
                "{e:?}"
            );
            Ok(())
        })
        .unwrap();
    // A stored request that isn't base64.
    let (_dir, store) = open();
    let host = Host {
        secret: true,
        ..Host::default()
    };
    store
        .transaction(|tx| {
            seed(tx, "approving", true)?;
            tx.execute(
                "UPDATE approvals SET request = '!' WHERE request_id = 'r1'",
                &[],
            )?;
            let e = build_add(&host, tx, GROUP, "r1").unwrap_err();
            assert!(matches!(e, AddError::Failed(_)), "{e:?}");
            Ok(())
        })
        .unwrap();
    // The store can't read the approval's invite.
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            seed(tx, "approving", true)?;
            tx.execute("ALTER TABLE invites RENAME TO invites_gone", &[])?;
            let e = build_add(&host, tx, GROUP, "r1").unwrap_err();
            assert!(matches!(e, AddError::Failed(_)), "{e:?}");
            Ok(())
        })
        .unwrap();
    // The store can't read the approval.
    let (_dir, store) = open();
    store
        .transaction(|tx| {
            tx.execute("DROP TABLE approvals", &[])?;
            let e = build_add(&host, tx, GROUP, "r1").unwrap_err();
            assert!(matches!(e, AddError::Failed(_)), "{e:?}");
            Ok(())
        })
        .unwrap();
    assert!(
        !host
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("verify") || c.starts_with("add_member"))
    );
}
