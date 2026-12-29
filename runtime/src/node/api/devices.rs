//! A member's devices one by one, and the human's word for one of them (SPEC
//! 11.5): one of the member just compared with, or one of their own identity,
//! with which no codes can be compared. **The human's only.**
//!
//! A device is named by its device key and the epoch it is in the group since,
//! as the human was shown it. Its `instance_id` isn't enough: whoever holds a
//! copy of the identity key can remove a device and add another one with the
//! same id while the human is asked.

use std::collections::BTreeMap;

use agentconnect_core::identity::mailbox_id;

use super::super::Node;
use super::super::groups::GroupsHost;
use super::super::tx::InTx;
use super::Stop;
use super::hosts::ApiHost;
use crate::admissions::{Admissions, Instance, LetIn};
use crate::device_key::device_key;
use crate::errors::ApiError;
use crate::json_object;
use crate::platform::{StorageError, Timer, Transport};
use crate::pyjson::Json;
use crate::sas::run as sas;
use crate::store::{admissions, groups as group_rows};
use crate::tokens::Human;

/// A device as the human was shown it.
#[derive(Clone, Copy, Debug)]
pub struct Shown {
    /// Its public signing key.
    pub key: [u8; 32],
    /// The epoch it is in the group since.
    pub since: i64,
}

fn failed(f: crate::inbound::Failure) -> Stop {
    Stop::Storage(StorageError::Backend(f.reason))
}

fn missing(what: &str) -> Stop {
    Stop::Refused(ApiError::new(404, "not_found", what))
}

fn active<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
) -> Result<(), Stop> {
    let group = t
        .stored(|tx| group_rows::get(tx, group_id))
        .map_err(failed)?;
    if group.is_some_and(|g| g.status == "active") {
        return Ok(());
    }
    Err(missing("no such active group"))
}

fn named(instance: &Instance) -> Json {
    json_object! {
        "identity": instance.identity.as_str(),
        "instance_id": instance.instance_id.as_str(),
    }
}

/// The devices in the group that one of `identity`'s `instances` (`None`: any
/// of them) let in, directly or through others. Not all of them lose
/// "verified" once those are removed ([`Admissions::distrust`]).
pub(super) fn let_in_by<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    (identity, instances): (&str, Option<&[String]>),
) -> Result<Json, Stop> {
    let known = t
        .stored(|tx| admissions::load(tx, group_id))
        .map_err(failed)?;
    Ok(Json::Array(
        let_in(&known, identity, instances)
            .iter()
            .map(named)
            .collect(),
    ))
}

fn let_in(known: &Admissions, identity: &str, instances: Option<&[String]>) -> Vec<Instance> {
    let goes = |i: &Instance| {
        i.identity == identity && instances.is_none_or(|ids| ids.contains(&i.instance_id))
    };
    let there = || {
        known
            .all()
            .iter()
            .filter(|a| a.in_group)
            .map(|a| &a.instance)
    };
    let gone: Vec<Instance> = there().filter(|i| goes(i)).cloned().collect();
    there()
        .filter(|i| !goes(i) && known.let_in_by(i, &gone) == LetIn::Yes)
        .cloned()
        .collect()
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// `GET /v0/groups/{gid}/members/{identity}/devices`: each device of the
    /// member, or of one's own identity, with its device key and who let it in.
    ///
    /// # Errors
    ///
    /// `404 not_found`, `409 conflict` while a commit is applied, or `500
    /// internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>) {
    ///     let _ = node.devices("gA", "ac:v0:x");
    /// }
    /// ```
    pub fn devices(
        &self,
        _human: &Human<'_>,
        group_id: &str,
        identity: &str,
    ) -> Result<Json, ApiError> {
        let mailbox = self.mailbox();
        self.route(|t| {
            let host = GroupsHost::new(t);
            let answer = (|| {
                active(t, group_id)?;
                let known = t
                    .stored(|tx| admissions::load(tx, group_id))
                    .map_err(failed)?;
                let leaves = host.active_or_applying(group_id, |g, _| g.members())?;
                let keys: BTreeMap<_, _> = leaves
                    .into_iter()
                    .flatten()
                    .map(|m| (m.mailbox_id, m.signature_key))
                    .collect();
                let mut listed = Vec::new();
                let of = |i: &Instance| i.identity == identity;
                for a in known.all().iter().filter(|a| a.in_group && of(&a.instance)) {
                    let i = &a.instance;
                    let key = keys
                        .get(&i.mailbox_id)
                        .and_then(|k| k.as_slice().try_into().ok());
                    let Some(key) = key else {
                        return Err(Stop::Refused(ApiError::new(
                            409,
                            "conflict",
                            "a change to the group is being applied: try again",
                        )));
                    };
                    let by = known.added_by(i);
                    listed.push(json_object! {
                        "instance_id": i.instance_id.as_str(),
                        "device_key": device_key(key),
                        "joined_epoch": a.since,
                        "verified": a.confirmed,
                        "self": i.mailbox_id == mailbox,
                        "added_by": by.map_or(Json::Null, named),
                        "added_here": by.is_some_and(|by| by.mailbox_id == mailbox),
                    });
                }
                if listed.is_empty() {
                    return Err(missing("no such member"));
                }
                Ok(json_object! {"devices": Json::Array(listed)})
            })();
            (answer, host.seam())
        })
    }

    /// `POST /v0/groups/{gid}/sas/runs/{run}/devices`: the human of the member
    /// that the run was made with says that this device is theirs too. It was
    /// in the group at the comparison, and the device compared still counts as
    /// verified. `{verified}`.
    ///
    /// # Errors
    ///
    /// `404 not_found`, `409 not_done` or `409 stale_epoch` for the run,
    /// `409 device_changed`, or `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::node::api::devices::Shown;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>, d: &Shown) {
    ///     let _ = node.confirm_compared("gA", "run", d);
    /// }
    /// ```
    pub fn confirm_compared(
        &self,
        human: &Human<'_>,
        group_id: &str,
        run: &str,
        device: &Shown,
    ) -> Result<Json, ApiError> {
        self.route(|t| {
            let host = ApiHost::new(t);
            let answer = (|| {
                active(t, group_id)?;
                let mut with = None;
                self.sas_on_route(t, group_id, |h, runs| {
                    with = Some(sas::compared(human, h, runs, group_id, run)?);
                    Ok(Json::Null)
                })?;
                let Some(run) = with else {
                    return Err(missing("no such comparison"));
                };
                let known = t
                    .stored(|tx| admissions::load(tx, group_id))
                    .map_err(failed)?;
                // Not one that was taken back, removed or came back since.
                let stands = known
                    .compared(&run.peer, &run.instance, run.epoch)
                    .is_some_and(|i| known.confirmed(i));
                // The code showed that both saw the same group then, so the id
                // that the other human read out names the same device here. Of
                // one that came later it doesn't say so.
                if !stands || device.since > run.epoch {
                    return Err(Stop::Refused(ApiError::new(
                        409,
                        "stale_epoch",
                        "that device, or the one you compared with, isn't the one of the \
                         comparison any more: compare again",
                    )));
                }
                confirm(t, group_id, &run.peer, device)
            })();
            (answer, host.seam())
        })
    }

    /// `POST /v0/groups/{gid}/own-devices`: the human says that this device of
    /// their own identity is theirs. It counts at this instance only.
    /// `{verified}`.
    ///
    /// # Errors
    ///
    /// `404 not_found`, `409 device_changed`, or `500 internal`.
    ///
    /// The human's only: it takes the [`Human`] that admitted the request.
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::node::Node;
    /// use agentconnect_runtime::node::api::devices::Shown;
    /// use agentconnect_runtime::platform::{Timer, Transport};
    ///
    /// fn agent<T: Transport + 'static, M: Timer + 'static>(node: &Node<T, M>, d: &Shown) {
    ///     let _ = node.confirm_own_device("gA", d);
    /// }
    /// ```
    pub fn confirm_own_device(
        &self,
        _human: &Human<'_>,
        group_id: &str,
        device: &Shown,
    ) -> Result<Json, ApiError> {
        let me = self.me();
        self.route(|t| {
            let answer = active(t, group_id).and_then(|()| confirm(t, group_id, &me, device));
            (answer, None)
        })
    }
}

/// Confirm `device` of `identity`, and let go what waited for that.
fn confirm<T: Transport + 'static, M: Timer + 'static>(
    t: &InTx<'_, T, M>,
    group_id: &str,
    identity: &str,
    device: &Shown,
) -> Result<Json, Stop> {
    let shown = (mailbox_id(&device.key), device.since);
    let found = t
        .stored(|tx| admissions::confirm_shown(tx, group_id, identity, (&shown.0, shown.1)))
        .map_err(failed)?;
    if !found {
        return Err(Stop::Refused(ApiError::new(
            409,
            "device_changed",
            "that device isn't in the group any more, or it came back since it was shown: look \
             at the list again",
        )));
    }
    t.wake_delivery();
    Ok(json_object! {"verified": true})
}

#[cfg(test)]
mod cut_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::admissions::Change;

    fn of(identity: &str, id: &str) -> Instance {
        Instance {
            identity: identity.into(),
            instance_id: id.into(),
            mailbox_id: format!("mb-{id}"),
        }
    }

    /// The list is longer than what loses "verified": somebody else, and what
    /// they let in, was confirmed on its own and keeps that.
    #[test]
    fn a_removal_leaves_others_verified_that_the_device_let_in() {
        let [me, phone, tablet, dan, laptop] = [
            ("me", "0"),
            ("ann", "a"),
            ("ann", "b"),
            ("dan", "d"),
            ("ann", "c"),
        ]
        .map(|(who, id)| of(who, id));
        let mut known = Admissions::default();
        let settle = |known: &mut Admissions, epoch, by, added: &[Instance], removed: &[_]| {
            let change = Change {
                epoch,
                committer: by,
                added,
                removed,
                left: &[],
                returned: &[],
            };
            known.settle(&change, &me);
        };
        for (epoch, by, new) in [
            (1, &me, &me),
            (2, &me, &phone),
            (3, &phone, &tablet),
            (4, &phone, &dan),
            (5, &dan, &laptop),
        ] {
            settle(&mut known, epoch, by, std::slice::from_ref(new), &[]);
        }
        let others = [&tablet, &dan, &laptop];
        for i in [&phone, &tablet, &dan, &laptop] {
            known.confirm(i);
        }
        let one = ["a".to_owned()];
        assert_eq!(let_in(&known, "ann", Some(&one)), others.map(Clone::clone));
        settle(&mut known, 6, &me, &[], std::slice::from_ref(&phone));
        assert_eq!(others.map(|i| known.confirmed(i)), [false, true, true]);
    }

    /// What a removal names: all that the device let in, also through others,
    /// of any identity; not those removed with it.
    #[test]
    fn a_removal_names_all_that_the_device_let_in() {
        let [me, phone, tablet, laptop, dan, eve] = [
            ("me", "0"),
            ("ann", "a"),
            ("ann", "b"),
            ("ann", "c"),
            ("dan", "d"),
            ("eve", "e"),
        ]
        .map(|(who, id)| of(who, id));
        let mut known = Admissions::default();
        for (epoch, by, new) in [
            (1, &me, &me),
            (2, &me, &phone),
            (3, &phone, &tablet),
            (4, &tablet, &dan),
            (5, &dan, &laptop),
            (6, &me, &eve),
        ] {
            let change = Change {
                epoch,
                committer: by,
                added: std::slice::from_ref(new),
                removed: &[],
                left: &[],
                returned: &[],
            };
            known.settle(&change, &me);
        }
        let one = |id: &str| vec![id.to_owned()];
        assert_eq!(
            let_in(&known, "ann", Some(&one("a"))),
            [tablet.clone(), dan.clone(), laptop.clone()]
        );
        assert_eq!(
            let_in(&known, "ann", Some(&one("b"))),
            [dan.clone(), laptop.clone()]
        );
        assert_eq!(let_in(&known, "ann", None), std::slice::from_ref(&dan));
        assert_eq!(let_in(&known, "ann", Some(&one("c"))), []);
        // An id is one of an identity's: another's with the same doesn't go.
        assert_eq!(let_in(&known, "eve", Some(&one("a"))), []);
        // Somebody in between is gone: it still counts.
        let change = Change {
            epoch: 7,
            committer: &tablet,
            added: &[],
            removed: std::slice::from_ref(&tablet),
            left: std::slice::from_ref(&tablet),
            returned: &[],
        };
        known.settle(&change, &me);
        assert_eq!(let_in(&known, "ann", Some(&one("a"))), [dan, laptop]);
    }
}
