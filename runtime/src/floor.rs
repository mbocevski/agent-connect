//! Floor control in `moderated` groups (SPEC §7.3, §9.3; `docs/groups.md`),
//! as `agentconnect.runtime.floor` does it: the rules every member computes
//! the same.
//!
//! In a `moderated` group the instances of the **floor holder** and of the
//! **effective moderator** are triggered ([`addressed_to_me`]). The
//! effective moderator is `floor_moderator` while it is a member, otherwise
//! the owner.
//!
//! The holder is a register: the result of folding the valid writes in key
//! order (epoch, counter, sender identity, sender instance), so members
//! that have seen the same writes have the same holder whatever order the
//! writes reached them in. A grant (`control.floor{holder, counter}`) is
//! judged against the **floor facts of the epoch it was sent in**
//! ([`Facts`]), never the receiver's current view ([`floor_write`]). A
//! commit that changes the floor writes a reset, and one after which an
//! identity has no instance writes a drop, both at (new epoch, 0)
//! ([`WriteKind`]). [`fold`] is the register's value after a run of writes.
//!
//! [`register`] keeps each group's register: what received and sealed
//! grants, copies, outbox answers and merged commits do to it
//! (`FloorService`).
//!
//! `testdata/runtime-floor-rules.json` holds the Python's answers for these
//! rules (`scripts/gen_floor_vectors.py`); `tests/floor_rules_vectors.rs`
//! checks this module against them, and `tests/floor_register_vectors.rs`
//! replays the Python register's scenarios
//! (`testdata/runtime-floor-register.json`).

use serde_json::{Map, Value};

use crate::pyjson::Json;

pub mod register;
use crate::schemas::normalize;

/// The kind of a floor grant, and of the copy of the floor sent to members
/// that join.
pub const FLOOR_KIND: &str = "control.floor";

/// Past epochs whose application messages members can still decrypt (the
/// core's `MAX_PAST_EPOCHS`, the relay's one-epoch grace window, SPEC §8.3).
pub const PAST_EPOCHS: u64 = 1;

/// The longest identity an `addressee` list may name and still trigger
/// (the Python engine's `MAX_ID_LEN`), in characters.
pub const MAX_ID_LEN: usize = 64;

/// The key a register write is ordered by.
///
/// A grant's sender and instance are its sender's; a reset has `""` for
/// both and a drop `""` and the identity dropped, each with counter 0.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    /// The MLS epoch the write was made in.
    pub epoch: u64,
    /// Orders the grants of one epoch; 0 for a commit's writes.
    pub counter: u64,
    /// The sending identity, or `""`.
    pub sender: String,
    /// The sending instance, `""`, or the identity a drop names.
    pub instance: String,
}

/// What a register write does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteKind {
    /// A grant: the holder becomes the write's holder (or nobody).
    Grant,
    /// A commit changed the floor: nobody holds it.
    Reset,
    /// A commit left an identity with no instance: it no longer holds it.
    Drop,
}

impl WriteKind {
    /// The name the store keeps it under.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            WriteKind::Grant => "grant",
            WriteKind::Reset => "reset",
            WriteKind::Drop => "drop",
        }
    }

    /// The kind a stored name stands for.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "grant" => WriteKind::Grant,
            "reset" => WriteKind::Reset,
            "drop" => WriteKind::Drop,
            _ => return None,
        })
    }
}

/// One register write: its key, what it does and the identity it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write {
    /// Where it stands in the fold.
    pub key: Key,
    /// What it does.
    pub kind: WriteKind,
    /// The holder a grant sets, or the identity a drop names.
    pub holder: Option<String>,
}

/// The floor facts of an epoch: what a grant sent in it is judged on
/// (`facts_of`).
///
/// `mode`, `moderator` and `owner` are the policy's `floor`,
/// `floor_moderator` and `owner` as the policy holds them (`null` when it
/// has none), whatever their type, an object's members in the order the
/// policy gave them: `floor_changed` reports them as they are
/// ([`floor_event`]).
#[derive(Clone, Debug, PartialEq)]
pub struct Facts {
    /// The policy's `floor`.
    pub mode: Json,
    /// The policy's `floor_moderator`.
    pub moderator: Json,
    /// The policy's `owner`.
    pub owner: Json,
    /// The effective moderator ([`effective_moderator`]).
    pub effective: Option<String>,
    /// The member identities, sorted, each once.
    pub identities: Vec<String>,
}

impl Facts {
    /// Whether `identity` may grant under these facts: the floor is
    /// `moderated` and it is the effective moderator or the owner (SPEC
    /// §7.3).
    #[must_use]
    pub fn may_grant(&self, identity: &str) -> bool {
        let is = |v: &Json, s: &str| matches!(v, Json::String(v) if v == s);
        is(&self.mode, "moderated")
            && (self.effective.as_deref() == Some(identity) || is(&self.owner, identity))
    }

    fn is_member(&self, identity: &str) -> bool {
        self.identities.iter().any(|m| m == identity)
    }
}

/// `floor_moderator` while it is a member, otherwise the owner (SPEC §9.3).
/// `policy` is the group policy as the core gives it, a JSON object read
/// with its members in order ([`crate::pyjson::loads`]).
#[must_use]
pub fn effective_moderator<S: AsRef<str>>(policy: &Json, identities: &[S]) -> Option<String> {
    if let Some(Json::String(moderator)) = policy.get("floor_moderator")
        && identities.iter().any(|m| m.as_ref() == moderator)
    {
        return Some(moderator.clone());
    }
    match policy.get("owner") {
        Some(Json::String(owner)) => Some(owner.clone()),
        _ => None,
    }
}

/// The floor facts of an epoch whose policy is `policy` (as for
/// [`effective_moderator`]) and whose members are `identities` (one per
/// instance, in any order).
#[must_use]
pub fn facts_of<S: AsRef<str>>(policy: &Json, identities: &[S]) -> Facts {
    let mut members: Vec<String> = identities.iter().map(|m| m.as_ref().to_owned()).collect();
    members.sort_unstable();
    members.dedup();
    let field = |name: &str| policy.get(name).cloned().unwrap_or(Json::Null);
    Facts {
        mode: field("floor"),
        moderator: field("floor_moderator"),
        owner: field("owner"),
        effective: effective_moderator(policy, &members),
        identities: members,
    }
}

/// The key a floor copy carries: the key of the write that set the value
/// it copies, and the join and sequence number it is sent for (SPEC §9.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyKey {
    /// The epoch of the write copied.
    pub epoch: u64,
    /// Its sender, or `""`.
    pub sender: String,
    /// Its instance, `""` or the identity a drop names.
    pub instance: String,
    /// The epoch the instances it is sent to joined in.
    pub join: u64,
    /// Orders the copies sent for one join.
    pub seq: u64,
}

/// A `control.floor` body in its schema's shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// Whom it grants the floor to; `None` releases it.
    pub holder: Option<String>,
    /// Orders the grants of one epoch.
    pub counter: u64,
    /// For a copy, the key of the write it copies.
    pub copy: Option<CopyKey>,
}

impl Grant {
    /// The body as its schema keeps it (`schemas.normalize`), or `None`
    /// when it is malformed.
    #[must_use]
    pub fn from_body(body: &Map<String, Value>) -> Option<Self> {
        let shaped = normalize(FLOOR_KIND, body)?;
        let text = |v: &Value| v.as_str().map(str::to_owned);
        let copy = match shaped.get("copy") {
            None => None,
            Some(copy) => Some(CopyKey {
                epoch: copy.get("epoch")?.as_u64()?,
                sender: text(copy.get("sender")?)?,
                instance: text(copy.get("instance")?)?,
                join: copy.get("join")?.as_u64()?,
                seq: copy.get("seq")?.as_u64()?,
            }),
        };
        Some(Grant {
            holder: text(shaped.get("holder")?),
            counter: shaped.get("counter")?.as_u64()?,
            copy,
        })
    }

    /// The body, in its schema's shape.
    #[must_use]
    pub fn to_body(&self) -> Map<String, Value> {
        let mut body = Map::new();
        body.insert(
            "holder".into(),
            self.holder.clone().map_or(Value::Null, Value::String),
        );
        body.insert("counter".into(), self.counter.into());
        if let Some(copy) = &self.copy {
            let mut key = Map::new();
            key.insert("epoch".into(), copy.epoch.into());
            key.insert("sender".into(), copy.sender.clone().into());
            key.insert("instance".into(), copy.instance.clone().into());
            key.insert("join".into(), copy.join.into());
            key.insert("seq".into(), copy.seq.into());
            body.insert("copy".into(), Value::Object(key));
        }
        body
    }
}

/// The register write a `control.floor` sent in `epoch` by `sender`'s
/// `instance` makes, judged on that epoch's `facts`: its key and holder, or
/// `None` when it isn't valid (no facts kept for the epoch, a sender that
/// may not grant, a holder that isn't a member, or a copy of a write from a
/// later epoch).
#[must_use]
pub fn floor_write(
    facts: Option<&Facts>,
    epoch: u64,
    sender: &str,
    instance: &str,
    grant: &Grant,
) -> Option<(Key, Option<String>)> {
    let facts = facts.filter(|f| f.may_grant(sender))?;
    if let Some(holder) = &grant.holder
        && !facts.is_member(holder)
    {
        return None;
    }
    let key = match &grant.copy {
        None => Key {
            epoch,
            counter: grant.counter,
            sender: sender.to_owned(),
            instance: instance.to_owned(),
        },
        Some(copy) if copy.epoch > epoch => return None,
        Some(copy) => Key {
            epoch: copy.epoch,
            counter: grant.counter,
            sender: copy.sender.clone(),
            instance: copy.instance.clone(),
        },
    };
    Some((key, grant.holder.clone()))
}

/// The register after `writes` (in key order) over a base value: the holder
/// and the key of the write that last set it. A write at or below the
/// base's key is part of the base already.
#[must_use]
pub fn fold(
    mut holder: Option<String>,
    mut source: Option<Key>,
    writes: &[Write],
) -> (Option<String>, Option<Key>) {
    for w in writes {
        if source.as_ref().is_some_and(|s| w.key <= *s) {
            continue;
        }
        let sets = match w.kind {
            WriteKind::Grant | WriteKind::Reset => true,
            WriteKind::Drop => holder == w.holder,
        };
        if sets {
            holder = match w.kind {
                WriteKind::Grant => w.holder.clone(),
                WriteKind::Reset | WriteKind::Drop => None,
            };
            source = Some(w.key.clone());
        }
    }
    (holder, source)
}

/// The data of a `floor_changed` event, its members in the Python's order.
#[must_use]
pub fn floor_event(facts: &Facts, holder: Option<&str>, by: &str, reason: &str) -> Json {
    let text = |s: Option<&str>| s.map_or(Json::Null, |s| Json::String(s.to_owned()));
    Json::Object(vec![
        ("mode".into(), facts.mode.clone()),
        ("moderator".into(), facts.moderator.clone()),
        (
            "effective_moderator".into(),
            text(facts.effective.as_deref()),
        ),
        ("holder".into(), text(holder)),
        ("by".into(), Json::String(by.to_owned())),
        ("reason".into(), Json::String(reason.to_owned())),
    ])
}

/// Whether `value` is a list of identities short enough to trigger
/// (`_str_list`): each a string of 1 to [`MAX_ID_LEN`] characters.
fn short_strs(value: &Value) -> Option<&Vec<Value>> {
    let list = value.as_array()?;
    list.iter()
        .all(|x| {
            x.as_str()
                .is_some_and(|s| (1..=MAX_ID_LEN).contains(&s.chars().count()))
        })
        .then_some(list)
}

/// SPEC §9.3/§9.4: is this instance (`me`'s `my_instance`) *triggered* by
/// `inner`?
///
/// `moderator` is the effective moderator and `holder` the floor holder;
/// only `moderated` reads them (any `floor` other than `free` and `mention`
/// is taken as `moderated`). `sender` is the sending identity: in `free`
/// and `moderated` mode a member is never triggered by its own identity's
/// messages (a sibling instance's); in `free` mode only when they name it
/// in `addressee`, which names exactly who is triggered in `free` and
/// `mention` mode (a malformed one triggers nobody).
///
/// `body.metadata.instance` is the sender's word: it is read only after
/// the floor has picked this member, so it can narrow who is triggered and
/// never widen it. A value that isn't this instance's id, malformed ones
/// included, leaves this instance untriggered.
///
/// `inner` has passed the SPEC §7.2 checks ([`crate::limits`]): its `to`,
/// when present, is a list of strings.
#[must_use]
pub fn addressed_to_me(
    floor: &str,
    inner: &Map<String, Value>,
    me: &str,
    my_instance: &str,
    moderator: Option<&str>,
    holder: Option<&str>,
    sender: Option<&str>,
) -> bool {
    let named = |list: &[Value], who: &str| list.iter().any(|x| x.as_str() == Some(who));
    // `inner.get("to") or ["*"]`: a missing, null or empty list is everyone.
    let to = match inner.get("to") {
        Some(Value::Array(list)) if !list.is_empty() => Some(list),
        _ => None,
    };
    let addressee = inner.get("addressee").filter(|a| !a.is_null());
    let hit = match (addressee, floor) {
        (Some(addressee), "free" | "mention") => {
            short_strs(addressee).is_some_and(|list| named(list, me))
        }
        (_, "free") => sender != Some(me),
        (_, "mention") => match to {
            Some(list) => {
                named(list, me)
                    || (list.len() == 1
                        && list[0] == "*"
                        && inner.get("origin").and_then(Value::as_str) == Some("human"))
            }
            None => inner.get("origin").and_then(Value::as_str) == Some("human"),
        },
        // moderated: the effective moderator and the floor holder, except
        // the sender's own instances (SR-35).
        _ => (moderator == Some(me) || holder == Some(me)) && sender != Some(me),
    };
    if !hit {
        return false;
    }
    let target = inner
        .get("body")
        .and_then(Value::as_object)
        .and_then(|body| body.get("metadata"))
        .and_then(Value::as_object)
        .and_then(|metadata| metadata.get("instance"));
    match target {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s == my_instance,
        Some(_) => false,
    }
}
