//! The human's short-code comparison (SPEC 11.5): `POST
//! /v0/groups/{gid}/members/{identity}/sas`, a run's `GET`, `peer-started`,
//! `cancel` and `labels`, the group's `sas/mismatch`, and a member's
//! `verify` (`ApiServer._sas_start`, `_sas_run`, `_sas_peer_started`,
//! `_sas_cancel`, `_sas_labels`, `_sas_mismatch`, `_verify`). Each is the
//! human's only: it takes the human's proof from admission, and no agent
//! path reaches it. Bodies are read as the Python's handlers read them,
//! with their messages.

use super::{Request, Served, human_only, ready, refuse};
use crate::device_key;
use crate::errors::ApiError;
use crate::node::Node;
use crate::node::api::Caller;
use crate::node::api::devices::Shown;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::tokens::Human;

/// The handler names this group serves.
pub(super) const NAMES: &[&str] = &[
    "_sas_start",
    "_sas_run",
    "_sas_peer_started",
    "_sas_cancel",
    "_sas_labels",
    "_sas_mismatch",
    "_verify",
    "_devices",
    "_confirm_compared",
    "_confirm_own",
];

/// The files in testdata that record the Python's answers for this group's
/// routes.
#[cfg(test)]
pub(super) const VECTORS: &[&str] = &[
    "runtime-api-routes-sas.json",
    "runtime-api-routes-sas-devices.json",
];

/// This group's route `handler` on `node` for `req`; `None` for a name it
/// doesn't serve.
pub(super) fn serve<'a, T: Transport + 'static, M: Timer + 'static, const ALL: bool>(
    node: &'a Node<T, M>,
    handler: &str,
    req: &'a Request<'a>,
) -> Option<Served<'a>> {
    Some(match handler {
        "_sas_start" => start(node, req),
        "_sas_run" => run(node, req),
        "_sas_peer_started" => peer_started(node, req),
        "_sas_cancel" => cancel(node, req),
        "_sas_labels" => labels(node, req),
        "_sas_mismatch" => mismatch(node, req),
        "_verify" => verify(node, req),
        "_devices" if ALL => devices(node, req),
        "_confirm_compared" if ALL => confirm_compared(node, req),
        "_confirm_own" if ALL => confirm_own(node, req),
        _ => return None,
    })
}

fn bad(message: &str) -> ApiError {
    refuse(400, "bad_request", message)
}

/// The human's proof, or the refusal the router's admission gives first.
fn human<'a>(req: &'a Request<'a>) -> Option<&'a Human<'a>> {
    match &req.caller {
        Caller::Human(human) => Some(human),
        _ => None,
    }
}

/// `POST /v0/groups/{gid}/members/{identity}/sas`: an optional `instance`
/// (an instance id) and `acknowledge` (a boolean, missing is false).
pub(super) fn start<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    let instance = match req.body.get("instance") {
        None | Some(Json::Null) => None,
        Some(Json::String(s)) => Some(s.as_str()),
        Some(_) => return ready(Err(bad("instance must be an instance id"))),
    };
    let acknowledge = match req.body.get("acknowledge") {
        None => false,
        Some(Json::Bool(b)) => *b,
        Some(_) => return ready(Err(bad("acknowledge must be a boolean"))),
    };
    ready(node.sas_start(
        human,
        req.params.path("gid"),
        req.params.path("identity"),
        instance,
        acknowledge,
    ))
}

/// `GET /v0/groups/{gid}/sas/runs/{run}`.
pub(super) fn run<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    ready(node.sas_run(human, req.params.path("gid"), req.params.path("run")))
}

/// `POST /v0/groups/{gid}/sas/runs/{run}/peer-started`.
pub(super) fn peer_started<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    ready(node.sas_peer_started(human, req.params.path("gid"), req.params.path("run")))
}

/// `POST /v0/groups/{gid}/sas/runs/{run}/cancel`.
pub(super) fn cancel<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    ready(node.sas_cancel(human, req.params.path("gid"), req.params.path("run")))
}

/// `POST /v0/groups/{gid}/sas/runs/{run}/labels`: `self` and `peer`, the
/// labels the other human reads, each a string.
pub(super) fn labels<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    let (Some(Json::String(mine)), Some(Json::String(yours))) =
        (req.body.get("self"), req.body.get("peer"))
    else {
        return ready(Err(bad(
            "self and peer are the labels the other human reads",
        )));
    };
    Box::pin(node.sas_labels(
        human,
        req.params.path("gid"),
        req.params.path("run"),
        (mine.as_str(), yours.as_str()),
    ))
}

/// `POST /v0/groups/{gid}/sas/mismatch`: never refused for its body (SPEC
/// 11.5); a `run` that isn't a string is no run.
pub(super) fn mismatch<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    let run = match req.body.get("run") {
        Some(Json::String(s)) => Some(s.as_str()),
        _ => None,
    };
    Box::pin(node.sas_mismatch(human, req.params.path("gid"), run))
}

/// Whether `s` is an instance id's shape (SPEC §2).
fn instance_id(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// `POST /v0/groups/{gid}/members/{identity}/verify`: `verified` (a
/// boolean, missing is true), never an `epoch`, and the `run` compared,
/// which marking verified needs.
pub(super) fn verify<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    let b = &req.body;
    let verified = match b.get("verified") {
        None => true,
        Some(Json::Bool(v)) => *v,
        Some(_) => return ready(Err(bad("verified must be a boolean"))),
    };
    if b.get("epoch").is_some() {
        // SPEC 11.8: the old answer for a group-wide code, never mapped.
        return ready(Err(bad(
            "verify takes the run compared (`run`), not an epoch: compare again",
        )));
    }
    let run = match b.get("run") {
        None | Some(Json::Null) if verified => {
            return ready(Err(bad("run must name the SAS run the human compared")));
        }
        None | Some(Json::Null) => None,
        Some(Json::String(s)) => Some(s.as_str()),
        Some(_) => return ready(Err(bad("run must name the SAS run the human compared"))),
    };
    let instance = match b.get("instance") {
        None | Some(Json::Null) => None,
        Some(Json::String(s)) if !verified && instance_id(s) => Some(s.as_str()),
        Some(_) if verified => {
            return ready(Err(bad("the run names the instance that was compared")));
        }
        Some(_) => return ready(Err(bad("instance must be 16 lowercase hex characters"))),
    };
    ready(node.verify_member(
        human,
        req.params.path("gid"),
        req.params.path("identity"),
        verified,
        (run, instance),
    ))
}

/// `GET /v0/groups/{gid}/members/{identity}/devices`.
fn devices<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    ready(node.devices(human, req.params.path("gid"), req.params.path("identity")))
}

/// The device a body names as it was shown: its `device_key`, and the
/// `joined_epoch` it is in the group since.
fn device(b: &Json) -> Result<Shown, ApiError> {
    let key = match b.get("device_key") {
        Some(Json::String(s)) => device_key::parse(s),
        _ => None,
    };
    let since = match b.get("joined_epoch") {
        Some(Json::Number(n)) => n.as_i64(),
        _ => None,
    };
    match (key, since) {
        (Some(key), Some(since)) => Ok(Shown { key, since }),
        (None, _) => Err(bad(
            "device_key must be a device key (device:v0: and 43 characters)",
        )),
        (_, None) => Err(bad("joined_epoch must be the device's, as it was shown")),
    }
}

/// `POST /v0/groups/{gid}/sas/runs/{run}/devices`.
fn confirm_compared<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    let (gid, run) = (req.params.path("gid"), req.params.path("run"));
    ready(device(&req.body).and_then(|d| node.confirm_compared(human, gid, run, &d)))
}

/// `POST /v0/groups/{gid}/own-devices`.
fn confirm_own<'a, T: Transport + 'static, M: Timer + 'static>(
    node: &'a Node<T, M>,
    req: &'a Request<'a>,
) -> Served<'a> {
    let Some(human) = human(req) else {
        return ready(Err(human_only()));
    };
    ready(device(&req.body).and_then(|d| node.confirm_own_device(human, req.params.path("gid"), &d)))
}
