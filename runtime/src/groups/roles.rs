//! Who holds a role, for the owner's human (SPEC 9.2, "Departed roles"): the
//! identities in `admins` and the `floor_moderator`, each with what this
//! instance knows of its instances. One that lost sync, or that joined later,
//! may not have seen an identity go and come back, so it can't tell a role
//! that was left over from one that was granted. It lists everyone who holds
//! one and leaves the check to the human: an identity whose instances it knew
//! may have been removed and added again with the same ones.

use super::{admins_of, is, listed, object};
use crate::pyjson::Json;
use crate::store::MemberRow;

/// An instance: its id and its mailbox. The mailbox comes from the key it
/// signs with, so a leaf that repeats an id isn't taken for the instance that
/// had it.
type Instance = (String, String);

/// The instances a stored row names, or `None` if it names none, or one
/// without an id or a mailbox: too little to compare with.
fn instances(member: &MemberRow) -> Option<Vec<Instance>> {
    let field = |i: &serde_json::Value, key: &str| Some(i.get(key)?.as_str()?.to_owned());
    let found: Option<Vec<Instance>> = member
        .instances
        .iter()
        .map(|i| Some((field(i, "instance_id")?, field(i, "mailbox_id")?)))
        .collect();
    found.filter(|list| !list.is_empty())
}

/// What an instance knows of the members a group had, for [`role_holders`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Known(Vec<(String, Option<Vec<Instance>>)>);

impl Known {
    /// What the stored rows say.
    #[must_use]
    pub fn from_rows(rows: &[MemberRow]) -> Self {
        Self(
            rows.iter()
                .map(|m| (m.identity.clone(), instances(m)))
                .collect(),
        )
    }

    /// Who was a member, with nothing about their instances.
    #[must_use]
    pub fn from_identities(identities: &[String]) -> Self {
        Self(identities.iter().map(|i| (i.clone(), None)).collect())
    }

    /// `identity`'s instances: none for someone who wasn't a member, and
    /// `None` if that can't be told.
    fn of(&self, identity: &str) -> Option<&[Instance]> {
        if self.0.is_empty() {
            return None;
        }
        match self.0.iter().find(|(i, _)| i == identity) {
            Some((_, known)) => known.as_deref(),
            None => Some(&[]),
        }
    }
}

/// Everyone who holds a role in `policy`, in its order, the moderator last:
/// `identity`, `roles`, `seen`, `known_instances` and `new_instances`
/// (docs/groups.md, "Departed roles"). `now` is who is in the group and
/// `before` who was when this instance last saw it.
#[must_use]
pub fn role_holders(policy: &Json, now: &[MemberRow], before: &Known) -> Vec<Json> {
    let moderator = match policy.get("floor_moderator") {
        Some(Json::String(m)) => Some(m.as_str()),
        _ => None,
    };
    let mut holders: Vec<&str> = Vec::new();
    let admins = admins_of(policy).unwrap_or_default().iter();
    let admins = admins.filter_map(|a| match a {
        Json::String(s) => Some(s.as_str()),
        _ => None,
    });
    for identity in admins.chain(moderator) {
        if !holders.contains(&identity) {
            holders.push(identity);
        }
    }
    holders
        .into_iter()
        .map(|identity| holder(policy, identity, now, before))
        .collect()
}

fn holder(policy: &Json, identity: &str, now: &[MemberRow], before: &Known) -> Json {
    let texts = |list: Vec<&str>| Json::Array(list.into_iter().map(Json::from).collect());
    let mut roles = Vec::new();
    if listed(admins_of(policy), identity) {
        roles.push("admin");
    }
    if is(policy.get("floor_moderator"), identity) {
        roles.push("floor_moderator");
    }
    let member = now.iter().find(|m| m.identity == identity);
    let (seen, known, new) = match (member, before.of(identity)) {
        (None, _) => ("absent", Vec::new(), Vec::new()),
        (Some(m), Some(before)) => match instances(m) {
            Some(there) => {
                let (known, new): (Vec<_>, Vec<_>) =
                    there.into_iter().partition(|i| before.contains(i));
                let seen = match (known.is_empty(), new.is_empty()) {
                    (false, true) => "known",
                    (true, false) => "new",
                    _ => "mixed",
                };
                (seen, known, new)
            }
            None => ("unknown", Vec::new(), Vec::new()),
        },
        (Some(_), None) => ("unknown", Vec::new(), Vec::new()),
    };
    let ids = |list: Vec<Instance>| {
        let mut ids: Vec<String> = list.into_iter().map(|(id, _)| id).collect();
        ids.sort();
        Json::Array(ids.into_iter().map(Json::String).collect())
    };
    object(vec![
        ("identity", Json::from(identity)),
        ("roles", texts(roles)),
        ("seen", Json::from(seen)),
        ("known_instances", ids(known)),
        ("new_instances", ids(new)),
    ])
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn row(identity: &str, instances: &[(&str, &str)]) -> MemberRow {
        MemberRow {
            identity: identity.into(),
            instances: instances
                .iter()
                .map(|(id, mailbox)| json!({"instance_id": id, "mailbox_id": mailbox}))
                .collect(),
            display_name: None,
            role: String::new(),
            verified: false,
            verified_epoch: None,
        }
    }

    /// What is told of each holder: identity, roles, `seen`, the instances
    /// known and the new ones.
    fn told(policy: &Value, now: &[MemberRow], before: &Known) -> Vec<Value> {
        role_holders(&Json::from(policy), now, before)
            .iter()
            .map(|h| {
                let h = Value::from(h);
                let keys = [
                    "identity",
                    "roles",
                    "seen",
                    "known_instances",
                    "new_instances",
                ];
                assert_eq!(h.as_object().unwrap().len(), keys.len());
                Value::Array(keys.iter().map(|k| h[k].clone()).collect())
            })
            .collect()
    }

    #[test]
    fn every_holder_is_listed_with_what_is_known_of_its_instances() {
        let before = Known::from_rows(&[
            row("same", &[("1", "m1")]),
            row("moved", &[("2", "m2")]),
            row("grew", &[("3", "m3")]),
            row("gone", &[("4", "m4")]),
            row("bare", &[]),
        ]);
        let now = [
            row("same", &[("1", "m1")]),
            row("moved", &[("5", "m5")]),
            row("grew", &[("6", "m6"), ("3", "m3")]),
            row("bare", &[("7", "m7")]),
            row("later", &[("8", "m8")]),
            row("plain", &[("9", "m9")]),
        ];
        let policy = json!({
            "owner": "plain",
            "admins": ["same", "moved", "grew", "gone", "bare"],
            "floor_moderator": "later",
        });
        assert_eq!(
            told(&policy, &now, &before),
            [
                json!(["same", ["admin"], "known", ["1"], []]),
                json!(["moved", ["admin"], "new", [], ["5"]]),
                json!(["grew", ["admin"], "mixed", ["3"], ["6"]]),
                json!(["gone", ["admin"], "absent", [], []]),
                json!(["bare", ["admin"], "unknown", [], []]),
                json!(["later", ["floor_moderator"], "new", [], ["8"]]),
            ]
        );
    }

    #[test]
    fn a_holder_of_both_roles_is_listed_once() {
        let policy = json!({"admins": ["a", "b"], "floor_moderator": "a"});
        let now = [row("a", &[("1", "m1")]), row("b", &[("2", "m2")])];
        let list = told(&policy, &now, &Known::from_rows(&now));
        assert_eq!(list.len(), 2);
        assert_eq!(list[0][1], json!(["admin", "floor_moderator"]));
        assert_eq!(list[1][1], json!(["admin"]));
        assert_eq!(
            told(
                &json!({"admins": [], "floor_moderator": null}),
                &now,
                &Known::default()
            ),
            Vec::<Value>::new()
        );
    }

    /// Too little to compare with is `unknown`, never `known`: nothing kept,
    /// only who was a member, or a row without an id or a mailbox. Someone
    /// who wasn't a member is new.
    #[test]
    fn too_little_to_compare_with_is_never_known() {
        let policy = json!({"admins": ["a"]});
        let now = [row("a", &[("1", "m1")])];
        let seen = |now: &[MemberRow], before: &Known| told(&policy, now, before)[0][2].clone();
        assert_eq!(seen(&now, &Known::default()), "unknown");
        assert_eq!(
            seen(&now, &Known::from_identities(&["a".into()])),
            "unknown"
        );
        assert_eq!(seen(&now, &Known::from_identities(&["b".into()])), "new");
        for part in [json!({"instance_id": "1"}), json!({"mailbox_id": "m1"})] {
            let mut half = row("a", &[("1", "m1")]);
            half.instances.push(part);
            let before = Known::from_rows(std::slice::from_ref(&half));
            assert_eq!(seen(&now, &before), "unknown");
            assert_eq!(seen(&[half], &Known::from_rows(&now)), "unknown");
        }
    }

    /// An instance picks its own id, so one that repeats a known id with
    /// another key isn't the instance that was known.
    #[test]
    fn a_repeated_id_with_another_mailbox_is_new() {
        let policy = json!({"admins": ["a"]});
        let before = Known::from_rows(&[row("a", &[("1", "m1")])]);
        assert_eq!(
            told(&policy, &[row("a", &[("1", "m2")])], &before),
            [json!(["a", ["admin"], "new", [], ["1"]])]
        );
        // Nor is another member's.
        let other = Known::from_rows(&[row("b", &[("1", "m1")])]);
        assert_eq!(
            told(&policy, &[row("a", &[("1", "m1")])], &other)[0][2],
            "new"
        );
    }
}
