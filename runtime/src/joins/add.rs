//! The Add of an approved join (the `add` arm of the Python runtime's
//! `Engine._build`): only an approval still `approving`, with its invite's
//! secret, from the mailbox it names, and, if a standing rule approved it,
//! one the rule still approves, is verified again and added to the group.

use agentconnect_core::encoding::b64_decode;
use agentconnect_core::group::KEY_PACKAGE_ENDS_TOO_SOON;
use agentconnect_core::invite::Invite;
use agentconnect_core::{Error as CoreError, ErrorKind};

use crate::approvals::{
    ApproveHost, check_approval_sender, needs_human, role_needs_human, rule_still_approves,
};
use crate::commit::{Built, NotBuilt};
use crate::errors::{ApiError, status_for};
use crate::groups::GroupError;
use crate::platform::Tx;
use crate::pyjson::Json;
use crate::store::invites::{self, InviteRow};

/// What building an Add asks of the rest of the runtime: the keystore and
/// the core.
pub trait AddHost: ApproveHost {
    /// The core's verified request.
    type Request;

    /// Tell the human `kind` with `data` once the transaction commits.
    ///
    /// # Errors
    ///
    /// The store's.
    fn tell(
        &self,
        tx: &mut dyn Tx,
        group_id: &str,
        kind: &str,
        data: Json,
    ) -> Result<(), GroupError>;

    /// The invite with its secret (`_invite_object`), or `None` when the
    /// keystore holds none.
    ///
    /// # Errors
    ///
    /// The keystore's, always as [`GroupError::Failed`]: a refusal would
    /// fail the approval for good, where a locked keystore is transient.
    fn invite_object(&self, invite: &InviteRow) -> Result<Option<Invite>, GroupError>;

    /// SPEC §6.2 steps 2 and 3 again, from the mailbox the request names
    /// (`client.verify_join_request`).
    ///
    /// # Errors
    ///
    /// The core's refusal.
    fn verify(
        &self,
        raw: &[u8],
        invite: &Invite,
        mailbox: &str,
    ) -> Result<Self::Request, CoreError>;

    /// The Add commit and its Welcome (`client.add_member`).
    ///
    /// # Errors
    ///
    /// The core's refusal.
    fn add_member(
        &self,
        group_id: &str,
        request: &Self::Request,
        invite: &Invite,
    ) -> Result<Built, CoreError>;
}

/// Why an Add wasn't built.
#[derive(Debug)]
pub enum AddError {
    /// Refused, as the Python's `DaemonError`: the approval is gone, came
    /// from another mailbox, or its rule no longer approves it.
    Refused(ApiError),
    /// The core refused it.
    Core(CoreError),
    /// The store's or the keystore's failure, reported as it is.
    Failed(String),
    /// A stored row that isn't the Python store's shape: the Add fails
    /// alone, never retried as a passing failure.
    Corrupt(String),
    /// The keystore can't be read now ([`GroupError::Locked`]): the row
    /// waits for its unlock at the end of the queue, uncounted, and the
    /// approval stands.
    Locked,
}

impl AddError {
    /// How the commit runner takes it (`_build_commit`): `None` for a
    /// failure it reports as it is. Nothing left to commit is benign; an
    /// Add this member may not make is refused; a failure the core itself
    /// says may pass runs the row again, counted toward its tries; a locked
    /// keystore moves it to the end of the queue, uncounted; anything else
    /// wasn't built.
    #[must_use]
    pub fn not_built(&self) -> Option<NotBuilt> {
        match self {
            Self::Core(CoreError::InvalidKeyPackage(KEY_PACKAGE_ENDS_TOO_SOON)) => {
                Some(NotBuilt::KeyPackageEnds)
            }
            Self::Core(e) => Some(match e.kind() {
                ErrorKind::NothingToCommit => NotBuilt::Benign,
                ErrorKind::Unauthorized | ErrorKind::NotPermitted => NotBuilt::Refused,
                // The core's own classification of a failure that may pass
                // (storage, keys, randomness): the row runs again, the
                // intent kept. A refusal is never this kind.
                ErrorKind::Transient => NotBuilt::Transient,
                _ => NotBuilt::Other,
            }),
            Self::Refused(e) => Some(match e.code.as_str() {
                crate::groups::UNCHANGED => NotBuilt::Benign,
                "not_permitted" => NotBuilt::Refused,
                _ => NotBuilt::Other,
            }),
            Self::Corrupt(_) => Some(NotBuilt::Other),
            Self::Locked => Some(NotBuilt::Requeue),
            Self::Failed(_) => None,
        }
    }
}

impl From<GroupError> for AddError {
    fn from(e: GroupError) -> Self {
        match e {
            GroupError::Refused(e) => Self::Refused(e),
            GroupError::Failed(why) => Self::Failed(why),
            GroupError::Corrupt(what) => Self::Corrupt(what),
            GroupError::Locked => Self::Locked,
        }
    }
}

fn failed(e: &dyn std::fmt::Display) -> AddError {
    AddError::Failed(e.to_string())
}

/// Build the Add of `request_id`'s approved join in `group_id` (`_build`,
/// `add`).
///
/// # Errors
///
/// [`AddError`]: refused as `gone`, `expired`, `rule_withdrawn`, `lifetime`
/// or `needs_human`; the core's refusal; or the store's.
pub fn build_add<H: AddHost>(
    host: &H,
    tx: &mut dyn Tx,
    group_id: &str,
    request_id: &str,
) -> Result<Built, AddError> {
    let approval = invites::approval(&*tx, request_id).map_err(|e| failed(&e))?;
    let invite = match &approval {
        Some(a) => invites::invite(&*tx, &a.invite_id).map_err(|e| failed(&e))?,
        None => None,
    }
    // Its secret goes only after the revoke is stored.
    .filter(|i| !i.revoked());
    let obj = match &invite {
        Some(i) => host.invite_object(i)?,
        None => None,
    };
    // Only an approved request builds: not one that expired or failed
    // meanwhile, nor one handed back to the human (a rule withdrawn while
    // its Add waited) whose intent is still queued.
    let (Some(approval), Some(obj)) = (approval.filter(|a| a.status == "approving"), obj) else {
        return Err(AddError::Refused(ApiError::new(
            status_for("gone"),
            "gone",
            "approval or invite no longer available",
        )));
    };
    check_approval_sender(tx, &approval)?;
    rule_still_approves(host, tx, group_id, &approval)?;
    if let Some(told) = role_needs_human(host, tx, group_id, &approval)? {
        host.tell(tx, group_id, "pending_approval", told)?;
        return Err(needs_human().into());
    }
    let raw = b64_decode(&approval.request, "request").map_err(|e| failed(&e))?;
    let request = host
        .verify(&raw, &obj, &approval.mailbox_id)
        .map_err(AddError::Core)?;
    host.add_member(group_id, &request, &obj)
        .map_err(AddError::Core)
}
