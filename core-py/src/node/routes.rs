//! The local API's routes the node serves, as [`super::Node::call`]
//! dispatches them: one row per `RouteSpec` handler of the Python
//! `ApiServer` that is on the node.
//!
//! A row declares who it lets in itself, and parses its path parameters and
//! body as the Python handler does, with the same refusals. The Python
//! server's table is checked against the rows (`call` refuses a request
//! whose flags are weaker than its row's), never trusted alone. A handler
//! with no row is answered `501 not_ported`, and the Python server keeps
//! serving it until it is ported.
//!
//! No refusal or log line here carries a value from the request: a message
//! names the field, never what it held.

use std::collections::BTreeMap;

use agentconnect_runtime::errors::ApiError;
use agentconnect_runtime::introductions::Asker;
use agentconnect_runtime::node::api::{Access, Caller};
use agentconnect_runtime::pyjson::Json;
use agentconnect_runtime::rules::DisableOptions;
use agentconnect_runtime::tokens::Human;

use super::{Native, rt};

/// A route's path and query parameters, by name.
pub(super) type Params = BTreeMap<String, String>;

/// What a row's body answers.
type Answer = Result<Json, ApiError>;

/// A row's body: the node's method, after the Python handler's checks.
type Serve = fn(&Native, &Caller<'_>, &Params, &Json) -> Answer;

/// One route on the node.
pub(super) struct Row {
    /// Who it lets in.
    pub(super) access: Access,
    /// Its body.
    pub(super) serve: Serve,
}

const HUMAN: Access = Access {
    human: true,
    restricted: false,
};
const EITHER: Access = Access {
    human: false,
    restricted: false,
};

/// The row of `handler`, if it is on the node.
pub(super) fn row(handler: &str) -> Option<Row> {
    let (access, serve): (Access, Serve) = match handler {
        "_rules" => (HUMAN, rules),
        "_rule" => (HUMAN, rule),
        "_rule_preview" => (HUMAN, rule_preview),
        "_rule_commit" => (HUMAN, rule_commit),
        "_rule_disable" => (HUMAN, rule_disable),
        "_rule_remove" => (HUMAN, rule_remove),
        "_trust_connections" => (HUMAN, trust_connections),
        "_trust_revoke" => (HUMAN, trust_revoke),
        "_trust_revoke_introduced" => (HUMAN, trust_revoke_introduced),
        "_agent_introductions" => (HUMAN, agent_introductions),
        "_introduce" => (EITHER, introduce),
        "_floor" => (EITHER, floor),
        "_succession" => (HUMAN, succession),
        "_succession_vote" => (HUMAN, succession_vote),
        "_succession_withdraw" => (HUMAN, succession_withdraw),
        "_succession_present" => (HUMAN, succession_present),
        "_sas_start" => (HUMAN, sas_start),
        "_sas_run" => (HUMAN, sas_run),
        "_sas_peer_started" => (HUMAN, sas_peer_started),
        "_sas_cancel" => (HUMAN, sas_cancel),
        "_sas_labels" => (HUMAN, sas_labels),
        "_sas_mismatch" => (HUMAN, sas_mismatch),
        "_verify" => (HUMAN, verify),
        _ => return None,
    };
    Some(Row { access, serve })
}

/// Every handler with a row, for the binding's check against the Python
/// server's table.
pub(super) const HANDLERS: &[&str] = &[
    "_rules",
    "_rule",
    "_rule_preview",
    "_rule_commit",
    "_rule_disable",
    "_rule_remove",
    "_trust_connections",
    "_trust_revoke",
    "_trust_revoke_introduced",
    "_agent_introductions",
    "_introduce",
    "_floor",
    "_succession",
    "_succession_vote",
    "_succession_withdraw",
    "_succession_present",
    "_sas_start",
    "_sas_run",
    "_sas_peer_started",
    "_sas_cancel",
    "_sas_labels",
    "_sas_mismatch",
    "_verify",
];

fn bad_request(message: &str) -> ApiError {
    ApiError::new(400, "bad_request", message)
}

fn internal() -> ApiError {
    ApiError::new(500, "internal", "internal error")
}

/// A path parameter the route's pattern always has; missing, the host
/// called the row wrongly.
fn param<'p>(p: &'p Params, name: &str) -> Result<&'p str, ApiError> {
    p.get(name).map(String::as_str).ok_or_else(|| {
        eprintln!("agentconnect: api_param_missing param={name}");
        internal()
    })
}

/// The human's proof: a human-only row is admitted only with it.
fn human<'c, 'req>(caller: &'c Caller<'req>) -> Result<&'c Human<'req>, ApiError> {
    match caller {
        Caller::Human(proof) => Ok(proof),
        _ => Err(internal()),
    }
}

/// The body's member names.
fn keys(b: &Json) -> Vec<&str> {
    match b {
        Json::Object(members) => members.iter().map(|(k, _)| k.as_str()).collect(),
        _ => Vec::new(),
    }
}

/// `b.get(key, default)` where it is a boolean; `None` for any other value.
fn bool_or(b: &Json, key: &str, default: bool) -> Option<bool> {
    match b.get(key) {
        None => Some(default),
        Some(Json::Bool(v)) => Some(*v),
        Some(_) => None,
    }
}

/// `b.get(key)` where it is a string or absent or null: `Ok(None)` for
/// absent or null, `Err(())` for any other value.
fn opt_str<'b>(b: &'b Json, key: &str) -> Result<Option<&'b str>, ()> {
    match b.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(s)) => Ok(Some(s)),
        Some(_) => Err(()),
    }
}

/// `_str(b, key)`: a string, else `400 <key> must be a string`.
fn str_of<'b>(b: &'b Json, key: &str) -> Result<&'b str, ApiError> {
    match b.get(key) {
        Some(Json::String(s)) => Ok(s),
        _ => Err(bad_request(&format!("{key} must be a string"))),
    }
}

fn rules(n: &Native, c: &Caller<'_>, _p: &Params, _b: &Json) -> Answer {
    n.trust_rules(human(c)?)
}

fn rule(n: &Native, c: &Caller<'_>, p: &Params, _b: &Json) -> Answer {
    n.trust_rule(human(c)?, param(p, "name")?)
}

fn rule_preview(n: &Native, c: &Caller<'_>, _p: &Params, b: &Json) -> Answer {
    n.trust_rule_preview(human(c)?, b)
}

fn rule_commit(n: &Native, c: &Caller<'_>, _p: &Params, b: &Json) -> Answer {
    n.trust_rule_commit(human(c)?, b)
}

fn rule_disable(n: &Native, c: &Caller<'_>, p: &Params, b: &Json) -> Answer {
    const FLAGS: [&str; 3] = ["end_connections", "withdraw_listing", "withdraw"];
    let flag = |f| bool_or(b, f, false);
    let (Some(end_connections), Some(withdraw_listing), Some(withdraw)) =
        (flag(FLAGS[0]), flag(FLAGS[1]), flag(FLAGS[2]))
    else {
        return Err(disable_refused());
    };
    if keys(b).iter().any(|k| !FLAGS.contains(k)) {
        return Err(disable_refused());
    }
    let options = DisableOptions {
        end_connections,
        withdraw_listing,
        withdraw,
    };
    let (proof, name) = (human(c)?, param(p, "name")?);
    rt().block_on(n.trust_rule_disable(proof, name, options))
}

fn disable_refused() -> ApiError {
    bad_request("the body takes only end_connections, withdraw_listing and withdraw, booleans")
}

fn rule_remove(n: &Native, c: &Caller<'_>, p: &Params, _b: &Json) -> Answer {
    n.trust_rule_remove(human(c)?, param(p, "name")?)
}

fn trust_connections(n: &Native, c: &Caller<'_>, _p: &Params, _b: &Json) -> Answer {
    n.trust_connections(human(c)?)
}

fn trust_revoke(n: &Native, c: &Caller<'_>, _p: &Params, b: &Json) -> Answer {
    let refused = || {
        bad_request("group_id, optionally identity (strings), all_instances and abandon (booleans)")
    };
    let Some(Json::String(group_id)) = b.get("group_id") else {
        return Err(refused());
    };
    let identity = opt_str(b, "identity").map_err(|()| refused())?;
    let (Some(whole), Some(abandon)) = (
        bool_or(b, "all_instances", false),
        bool_or(b, "abandon", false),
    ) else {
        return Err(refused());
    };
    n.trust_revoke(human(c)?, group_id, identity, whole, abandon)
}

fn trust_revoke_introduced(n: &Native, c: &Caller<'_>, _p: &Params, b: &Json) -> Answer {
    let refused =
        || bad_request("the body is introducer, a string, and expect, a list of group ids");
    let mut names = keys(b);
    names.sort_unstable();
    let (Some(Json::String(introducer)), Some(Json::Array(expect))) =
        (b.get("introducer"), b.get("expect"))
    else {
        return Err(refused());
    };
    if names != ["expect", "introducer"] {
        return Err(refused());
    }
    let expect = expect
        .iter()
        .map(|g| match g {
            Json::String(g) => Ok(g.clone()),
            _ => Err(refused()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    n.trust_revoke_introduced(human(c)?, introducer, &expect)
}

fn agent_introductions(n: &Native, c: &Caller<'_>, _p: &Params, b: &Json) -> Answer {
    let mut names = keys(b);
    names.sort_unstable();
    let Some(Json::String(group_id)) = b.get("group_id") else {
        return Err(bad_request("the body is group_id, a string, and allow"));
    };
    if names != ["allow", "group_id"] {
        return Err(bad_request("the body is group_id, a string, and allow"));
    }
    let Some(Json::Bool(allow)) = b.get("allow") else {
        return Err(bad_request("allow is true or false"));
    };
    n.agent_introductions(human(c)?, group_id, *allow)
}

fn introduce(n: &Native, c: &Caller<'_>, p: &Params, b: &Json) -> Answer {
    let identity = match b.get("identity") {
        Some(Json::String(s))
            if keys(b)
                .iter()
                .all(|k| ["identity", "confirm_stale"].contains(k)) =>
        {
            s
        }
        _ => return Err(bad_request("the body is identity, a string")),
    };
    let Some(confirm) = bool_or(b, "confirm_stale", false) else {
        return Err(bad_request("confirm_stale is true or false"));
    };
    let asker = match c {
        Caller::Human(proof) => Asker::Human(proof),
        Caller::Agent => Asker::Agent,
        Caller::Restricted => return Err(internal()),
    };
    n.introduce(asker, param(p, "gid")?, identity, confirm)
}

fn floor(n: &Native, c: &Caller<'_>, p: &Params, b: &Json) -> Answer {
    let holder = match b.get("holder") {
        None => return Err(bad_request("holder is required (an identity or null)")),
        Some(Json::Null) => None,
        Some(Json::String(s)) => Some(s.as_str()),
        Some(_) => return Err(bad_request("holder must be an identity or null")),
    };
    n.grant_floor(c, param(p, "gid")?, holder)
}

fn succession(n: &Native, c: &Caller<'_>, p: &Params, _b: &Json) -> Answer {
    n.succession_status(human(c)?, param(p, "gid")?)
}

fn succession_vote(n: &Native, c: &Caller<'_>, p: &Params, b: &Json) -> Answer {
    if keys(b)
        .iter()
        .any(|k| !["new_owner", "old_owner"].contains(k))
    {
        return Err(bad_request(
            "the body is new_owner and, optionally, old_owner",
        ));
    }
    let old = opt_str(b, "old_owner").map_err(|()| bad_request("old_owner must be a string"))?;
    let new = str_of(b, "new_owner")?;
    n.succession_vote(human(c)?, param(p, "gid")?, new, old)
}

fn succession_withdraw(n: &Native, c: &Caller<'_>, p: &Params, _b: &Json) -> Answer {
    n.succession_withdraw(human(c)?, param(p, "gid")?)
}

fn succession_present(n: &Native, c: &Caller<'_>, p: &Params, _b: &Json) -> Answer {
    n.succession_present(human(c)?, param(p, "gid")?)
}

fn sas_start(n: &Native, c: &Caller<'_>, p: &Params, b: &Json) -> Answer {
    let instance =
        opt_str(b, "instance").map_err(|()| bad_request("instance must be an instance id"))?;
    let Some(acknowledge) = bool_or(b, "acknowledge", false) else {
        return Err(bad_request("acknowledge must be a boolean"));
    };
    let (gid, identity) = (param(p, "gid")?, param(p, "identity")?);
    n.sas_start(human(c)?, gid, identity, instance, acknowledge)
}

fn sas_run(n: &Native, c: &Caller<'_>, p: &Params, _b: &Json) -> Answer {
    n.sas_run(human(c)?, param(p, "gid")?, param(p, "run")?)
}

fn sas_peer_started(n: &Native, c: &Caller<'_>, p: &Params, _b: &Json) -> Answer {
    n.sas_peer_started(human(c)?, param(p, "gid")?, param(p, "run")?)
}

fn sas_cancel(n: &Native, c: &Caller<'_>, p: &Params, _b: &Json) -> Answer {
    n.sas_cancel(human(c)?, param(p, "gid")?, param(p, "run")?)
}

fn sas_labels(n: &Native, c: &Caller<'_>, p: &Params, b: &Json) -> Answer {
    let (Some(Json::String(mine)), Some(Json::String(yours))) = (b.get("self"), b.get("peer"))
    else {
        return Err(bad_request(
            "self and peer are the labels the other human reads",
        ));
    };
    let (gid, run) = (param(p, "gid")?, param(p, "run")?);
    rt().block_on(n.sas_labels(human(c)?, gid, run, (mine, yours)))
}

fn sas_mismatch(n: &Native, c: &Caller<'_>, p: &Params, b: &Json) -> Answer {
    // Never refused for its body (SPEC 11.5): an `epoch` is ignored, and a
    // `run` that isn't a string is no run.
    let run = match b.get("run") {
        Some(Json::String(s)) => Some(s.as_str()),
        _ => None,
    };
    rt().block_on(n.sas_mismatch(human(c)?, param(p, "gid")?, run))
}

fn verify(n: &Native, c: &Caller<'_>, p: &Params, b: &Json) -> Answer {
    let Some(verified) = bool_or(b, "verified", true) else {
        return Err(bad_request("verified must be a boolean"));
    };
    if b.get("epoch").is_some() {
        // SPEC 11.8: the old answer for a group-wide code, never mapped.
        return Err(bad_request(
            "verify takes the run compared (`run`), not an epoch: compare again",
        ));
    }
    let run = match b.get("run") {
        None | Some(Json::Null) if !verified => None,
        Some(Json::String(s)) => Some(s.as_str()),
        _ => return Err(bad_request("run must name the SAS run the human compared")),
    };
    let (gid, identity) = (param(p, "gid")?, param(p, "identity")?);
    n.verify_member(human(c)?, gid, identity, verified, run)
}
