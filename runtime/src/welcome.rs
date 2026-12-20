//! The joiner's side: Welcomes and rejoins.
//!
//! What a join records once the core has joined a group, shared by a
//! Welcome that finishes (`_finish_welcome`) and one whose bookkeeping
//! failed (`_joined_out_of_sync`): the group's row, from the core's
//! metadata and epoch ([`add_joined_group`]). The rest of the joiner's side
//! is not ported yet (ADR-011).

use crate::platform::{StorageError, Tx};
use crate::pyjson::Json;
use crate::store::membership::{self, NewGroup};

/// What the core holds of a group it joined, for its row: its name and
/// purpose (from its metadata, empty when that can't be read) and the MLS
/// epoch the core is at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Joined<'a> {
    /// The group, base64url.
    pub group_id: &'a str,
    /// Its name.
    pub name: &'a str,
    /// What it is for.
    pub purpose: &'a str,
    /// The core's epoch.
    pub epoch: i64,
}

/// Record the row of a group the core joined (`add_group` in
/// `_finish_welcome` and `_joined_out_of_sync`): active, with an empty
/// policy (the refresh fills it from the core), the configured `adapter`,
/// joined and last committed `now`. `out_of_sync`: the reason, for a join
/// whose bookkeeping failed (`welcome_failed`), so the human sees the group
/// and can leave it.
///
/// # Errors
///
/// The store's.
pub fn add_joined_group(
    tx: &mut dyn Tx,
    joined: &Joined<'_>,
    adapter: &str,
    now: i64,
    out_of_sync: Option<&str>,
) -> Result<(), StorageError> {
    membership::add(
        tx,
        &NewGroup {
            group_id: joined.group_id.to_owned(),
            name: joined.name.to_owned(),
            purpose: joined.purpose.to_owned(),
            policy: Json::Object(Vec::new()),
            adapter: adapter.to_owned(),
            status: "active".into(),
            out_of_sync: out_of_sync.is_some(),
            out_of_sync_reason: out_of_sync.map(str::to_owned),
            epoch: joined.epoch,
            created_at: now,
            last_own_commit_at: now,
            msgs_since_commit: 0,
            hidden: false,
            origin: None,
            adapters: None,
            tier: false,
        },
    )
}
