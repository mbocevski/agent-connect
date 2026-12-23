//! This instance's leave proposal, sent from its outbox row
//! (`GroupService.run_proposal`, SPEC 9.1): built in the epoch it runs
//! in, once per epoch, and only while the leave is under way and this
//! instance isn't the owner's last one (SPEC 9.2). A proposal built in an
//! epoch that ended is dropped and built again; one the relay refuses for now
//! is sent again after a backoff; any other refusal goes through the group's
//! (`Engine.on_group_refused`), and the next commit processed proposes again.

use super::own_leaf;
use crate::commit::Refusal;
use crate::outbox::{Refused, retryable};
use crate::pyjson::Json;
use crate::send::{BoxFuture, Ran, Stop};
use crate::store::GroupRow;
use crate::store::outbox::OutboxRow;

/// What running a leave proposal's row asks of the runtime.
pub trait ProposalHost {
    /// This instance's mailbox, the envelope's sender.
    fn mailbox(&self) -> &str;

    /// The group's epoch in the core.
    ///
    /// # Errors
    ///
    /// The core's, as a stop.
    fn epoch(&self, group_id: &str) -> Result<i64, Stop>;

    /// Whether this instance's leave of the group is under way
    /// (`GroupService.leaving`).
    ///
    /// # Errors
    ///
    /// The store's, as a stop.
    fn leaving(&self, group_id: &str) -> Result<bool, Stop>;

    /// Whether this instance is the owner's last one, which may not leave
    /// before it hands ownership over (`GroupService.owner_must_transfer`).
    ///
    /// # Errors
    ///
    /// The core's, as a stop.
    fn owner_must_transfer(&self, group_id: &str) -> Result<bool, Stop>;

    /// Tell the human the leave is blocked until ownership is handed over
    /// (`GroupService._blocked`), once.
    fn blocked<'a>(&'a self, group_id: &'a str) -> BoxFuture<'a, Result<(), Stop>>;

    /// The group's members, a leaf each, as the core lists them.
    ///
    /// # Errors
    ///
    /// The core's, as a stop.
    fn members(&self, group_id: &str) -> Result<Vec<Json>, Stop>;

    /// The leaves whose removal is proposed in this epoch.
    ///
    /// # Errors
    ///
    /// The core's, as a stop.
    fn pending_leaves(&self, group_id: &str) -> Result<Vec<Json>, Stop>;

    /// This instance's proposal to remove itself, as the core builds it;
    /// `None` when the core refuses to (`AgentConnectError`).
    ///
    /// # Errors
    ///
    /// A failure of the core that may pass (`CoreError`), as a stop.
    fn propose_leave(&self, group_id: &str) -> Result<Option<(Vec<u8>, i64)>, Stop>;

    /// Whether the core has left `epoch`. A commit may be followed on another
    /// task between any two of these calls, which Python's one loop rules
    /// out.
    ///
    /// # Errors
    ///
    /// As [`ProposalHost::epoch`].
    fn left_epoch(&self, group_id: &str, epoch: i64) -> Result<bool, Stop>;

    /// A new message id (`new_msg_id`).
    ///
    /// # Errors
    ///
    /// The random source's, as a stop.
    fn new_msg_id(&self) -> Result<String, Stop>;

    /// Store the row's payload, the envelope built in it.
    ///
    /// # Errors
    ///
    /// The store's, as a stop.
    fn update_outbox(&self, seq: i64, payload: &Json) -> Result<(), Stop>;

    /// Send `frame` to the relay under `msg_id`: the relay's refusal, or a
    /// stop when the answer can't be had.
    fn request<'a>(
        &'a self,
        frame: Json,
        msg_id: &'a str,
    ) -> BoxFuture<'a, Result<Result<(), Refusal>, Stop>>;

    /// The relay answered row `seq`'s send "not now" with `code`: whether
    /// the row waits and is tried again (`_refused_for_now`).
    fn refused(&self, seq: i64, code: &str) -> Refused;

    /// What the relay's refusal of a send does to the group
    /// (`Engine.on_group_refused`).
    fn on_group_refused<'a>(
        &'a self,
        group_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<(), Stop>>;
}

fn failed() -> Ran {
    Ran::Failed("failed".into())
}

/// Python's `int()` of a stored epoch, where it has one.
fn epoch_of(env: &Json) -> Option<i64> {
    env.get("epoch").and_then(super::py_int)
}

/// Build this epoch's proposal into the row's payload `fields` and store
/// them (row `seq`): the envelope, or what the row ends with instead. A
/// commit followed before they were stored found a row that would still
/// propose in its epoch, and asked for no other: so the row does.
async fn build<H: ProposalHost + ?Sized>(
    host: &H,
    seq: i64,
    group_id: &str,
    mut fields: Vec<(String, Json)>,
) -> Result<Result<Json, Ran>, Stop> {
    loop {
        if !host.leaving(group_id)? {
            return Ok(Err(failed())); // the leave ended meanwhile
        }
        if host.owner_must_transfer(group_id)? {
            host.blocked(group_id).await?;
            return Ok(Err(failed()));
        }
        let own = own_leaf(&host.members(group_id)?, host.mailbox());
        let pending = host.pending_leaves(group_id)?;
        if own.is_some()
            && pending
                .iter()
                .any(|m| m.get("leaf_index").and_then(super::py_int) == own)
        {
            return Ok(Err(Ran::Done)); // proposed in this epoch already: once is enough
        }
        let Some((proposal, epoch)) = host.propose_leave(group_id)? else {
            tracing::info!("leave_not_possible");
            if host.owner_must_transfer(group_id)? {
                host.blocked(group_id).await?;
            }
            return Ok(Err(failed()));
        };
        let env = Json::Object(vec![
            ("v".into(), Json::Number(0.into())),
            ("kind".into(), Json::String("proposal".into())),
            ("group_id".into(), Json::String(group_id.into())),
            ("epoch".into(), Json::Number(epoch.into())),
            ("msg_id".into(), Json::String(host.new_msg_id()?)),
            ("sender".into(), Json::String(host.mailbox().into())),
            (
                "ct".into(),
                Json::String(agentconnect_core::encoding::b64(&proposal)),
            ),
        ]);
        fields.push(("env".into(), env.clone()));
        host.update_outbox(seq, &Json::Object(fields.clone()))?;
        if !host.left_epoch(group_id, epoch)? {
            return Ok(Ok(env));
        }
        fields.pop();
    }
}

/// Send this instance's leave proposal from its outbox row `row` of
/// `group` (`GroupService.run_proposal`): `done` once the relay took it,
/// or once this epoch already holds it; `failed` when the leave ended,
/// this instance must hand ownership over first, the core refuses to
/// propose, or the relay refuses the send. A refusal that says "not now"
/// keeps the row for another try, up to the outbox's bound.
///
/// # Errors
///
/// What the host stops on: the link down, a failure that may pass.
pub async fn run_proposal<H: ProposalHost + ?Sized>(
    host: &H,
    row: &OutboxRow,
    group: &GroupRow,
) -> Result<Ran, Stop> {
    let group_id = group.group_id.as_str();
    let mut fields = match &row.payload {
        Json::Object(fields) => fields.clone(),
        _ => Vec::new(),
    };
    let built = fields.iter().position(|(k, _)| k == "env");
    if let Some(i) = built {
        let env_epoch = epoch_of(&fields[i].1);
        if env_epoch != Some(host.epoch(group_id)?) {
            // Built in an epoch that ended: propose in this one.
            fields.remove(i);
        }
    }
    let env = if let Some((_, env)) = fields.iter().find(|(k, _)| k == "env") {
        env.clone()
    } else {
        match build(host, row.seq, group_id, fields).await? {
            Ok(env) => env,
            Err(ran) => return Ok(ran),
        }
    };
    let msg_id = match env.get("msg_id") {
        Some(Json::String(s)) => s.clone(),
        other => other.map_or_else(String::new, crate::pyjson::dumps),
    };
    let frame = Json::Object(vec![
        ("t".into(), Json::String("send".into())),
        ("env".into(), env),
    ]);
    match host.request(frame, &msg_id).await? {
        Ok(()) => Ok(Ran::Done),
        Err(refusal) => {
            // A stale proposal: the next commit processed proposes again.
            tracing::info!(code = refusal.code.known(), "proposal_failed");
            if retryable(&refusal.code) {
                // Not now: the same proposal again after a backoff.
                match host.refused(row.seq, &refusal.code) {
                    Refused::Pause => return Err(Stop::RateLimited),
                    Refused::Postpone => return Err(Stop::Transient),
                    Refused::Fail => {}
                }
            }
            host.on_group_refused(group_id, &refusal.code).await?;
            Ok(failed())
        }
    }
}
