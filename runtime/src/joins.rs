//! The inviter's side of a join request (SPEC §6.2): receiving and
//! verifying one ([`receive`]) and recording it ([`record`]), and building
//! the Add of an approved one ([`add`]), and telling the human of a
//! malformed one ([`malformed`]). Approving one is `crate::approvals`'.
//! The joiner's check of its pending joins on each connect is [`check`].

pub mod add;
pub mod check;
pub mod malformed;
pub mod receive;
pub mod record;

/// Join requests claiming one identity that wait per invite
/// (`MAX_PENDING_PER_IDENTITY`, docs/groups.md).
pub const MAX_PENDING_PER_IDENTITY: i64 = 4;

/// Too many requests claim one identity (`JOIN_IDENTITY_FULL`).
pub const JOIN_IDENTITY_FULL: &str = "join_identity_full";

/// Requests with a wrong invite MAC (`JOIN_FAILURES`).
pub const JOIN_FAILURES: &str = "join_failures";

/// Requests from a mailbox other than the one they name, never seen from
/// it (`JOIN_FORGED`).
pub const JOIN_FORGED: &str = "join_forged";

/// Copies of requests already taken, delivered under another mailbox
/// (`JOIN_RESENT`).
pub const JOIN_RESENT: &str = "join_resent";
