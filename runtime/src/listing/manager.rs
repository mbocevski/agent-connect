//! The owner's listing and its doors, one round at a time
//! (`agentconnect.runtime.listing.ListingManager`): a door registered at
//! the relay, the listing signed for it and posted to the directory, and
//! what each answer makes of the row ([`super::plan`]).
//!
//! The manager holds its own state (the door keys it keeps, and when each
//! door the relay hasn't confirmed closed is tried again) and reaches
//! everything else through a [`ListingHost`]: the store, the clock, the
//! relay's door calls, the directory, the failpoints and the events.
//!
//! A row change and the events it raises are one transaction; the events
//! go to the adapters once it commits (`ListingManager._commit`).
//!
//! The Python logs each step (`listing_renewed`, `listing_retry`, ...)
//! without any content. This crate has no log yet; the engine adds them.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::sync::Mutex;

use agentconnect_core::Identity;
use agentconnect_core::encoding::b64;
use agentconnect_core::knock::Door;
use agentconnect_core::listing::{
    E2eParams, ListingCard, ListingContent, ListingToken, SignedListing,
};
use agentconnect_core::rng::Rng;
use serde_json::{Map, Value};

use super::plan::{self, Plan};
use crate::config::DirectoryConfig;
use crate::directory::{DirectoryError, clean_detail};
use crate::emit::{self, Causes, Recording};
use crate::errors::ApiError;
use crate::inbound::{Failure, Kind};
use crate::platform::{FailpointError, SqlValue, Storage, StorageError, Tx};
use crate::pyjson::Json;
use crate::relay::RelayError;
use crate::store::Store;
use crate::store::doors::{self, DoorRow};
use crate::store::events;
use crate::store::listings::{self, ListingRow};

/// No renewal with less token life left than this.
pub const MIN_TOKEN_LEFT_SECS: i64 = 7200;
/// A door the relay found too long is asked for again this much shorter.
pub const EXPIRY_SLACK_SECS: i64 = 3600;
/// The states of a door not yet in a published listing.
pub const PENDING_DOOR: [&str; 2] = ["registering", "registered"];
/// SPEC 6.6.1/13.2: the refusals of a renewal that stop renewing. Any other
/// refusal is retried (with a fresh door and signature) and reported, and so
/// is `unknown_key` while this daemon still pins the token's key.
pub const STOP_RENEWING: [&str; 4] = ["token_revoked", "bad_token", "name_held", "unknown_key"];
/// Relay answers to a door registration that say the relay doesn't hold it.
pub const NOT_REGISTERED: [&str; 2] = ["bad_request", "quota_exceeded"];

/// The directory's refusals and the status the local API answers them
/// with; any other refusal is `502 directory`.
#[must_use]
pub fn refusal_status(code: &str) -> Option<u16> {
    Some(match code {
        "name_held" => 409,
        "bad_token" | "token_revoked" | "unknown_key" | "bad_signature" | "wrong_identity"
        | "owner_revoked" => 403,
        "wrong_relay" | "wrong_directory" | "bad_door" | "stale_ts" | "bad_listing"
        | "unknown_directory" => 400,
        "too_large" => 413,
        _ => return None,
    })
}

/// What the runtime gives the listing manager. The engine implements it;
/// a test implements it with scripted answers.
pub trait ListingHost: Send + Sync {
    /// The daemon database's storage.
    type Storage: Storage;

    /// The daemon database.
    fn store(&self) -> &Store<Self::Storage>;
    /// The time, in seconds.
    fn now(&self) -> i64;
    /// The runtime's identity, which signs the listing.
    fn identity(&self) -> &Identity;
    /// The relay the listing names (`config.relay_host`).
    fn relay_host(&self) -> &str;
    /// The configured directories.
    fn directories(&self) -> &[DirectoryConfig];
    /// How long a fresh door lives (`listing_door_lifetime_secs`).
    fn door_lifetime_secs(&self) -> i64;
    /// The random source an event's id may need.
    fn rng(&self) -> &Rng;
    /// A fresh door that expires at `expires_at` (`client.generate_door`).
    ///
    /// # Errors
    ///
    /// The core's, when the random source fails.
    fn generate_door(&self, expires_at: u64) -> Result<Door, agentconnect_core::Error>;
    /// Pass the failpoint `name`.
    ///
    /// # Errors
    ///
    /// [`FailpointError`] when it is armed to fail.
    fn failpoint(&self, name: &str) -> Result<(), FailpointError>;
    /// The engine's events: who may see one, and the events worker.
    fn events(&self) -> &dyn Recording;
    /// Register the door at the relay (`rest.create_door`).
    fn create_door(
        &self,
        door_id: &str,
        expires_at: u64,
    ) -> impl Future<Output = Result<(), RelayError>> + Send;
    /// Close the door at the relay (`rest.close_door`).
    fn close_door(&self, door_id: &str) -> impl Future<Output = Result<(), RelayError>> + Send;
    /// Post a signed listing to `directory` (`DirectoryClient.publish`).
    fn publish(
        &self,
        directory: &DirectoryConfig,
        listing: &[u8],
    ) -> impl Future<Output = Result<Map<String, Value>, DirectoryError>> + Send;
    /// The listing `directory` lists under `name`
    /// (`DirectoryClient.fetch_listing`).
    fn fetch_listing(
        &self,
        directory: &DirectoryConfig,
        name: &str,
    ) -> impl Future<Output = Result<Vec<u8>, DirectoryError>> + Send;
}

/// Why a step stopped.
#[derive(Debug, thiserror::Error)]
pub enum ListingError {
    /// An answer for the local API.
    #[error("{} {}: {}", .0.status, .0.code, .0.message)]
    Api(ApiError),
    /// The relay's.
    #[error(transparent)]
    Relay(#[from] RelayError),
    /// The store's.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// A failpoint's.
    #[error(transparent)]
    Failpoint(#[from] FailpointError),
    /// The core's.
    #[error(transparent)]
    Core(#[from] agentconnect_core::Error),
    /// Recording an event failed.
    #[error("event: {}", .0.reason)]
    Event(Failure),
    /// A door this round needs isn't kept (a state the Python can't reach).
    #[error("door key not kept")]
    NoDoorKey,
}

impl From<ApiError> for ListingError {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

/// How far a round went (`_round`'s answer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Listed.
    Published,
    /// The worker goes on later.
    Retrying,
    /// The directory refused it.
    Refused,
    /// The token has too little life left to renew.
    Waiting,
}

impl Outcome {
    /// The Python's word for it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::Retrying => "retrying",
            Self::Refused => "refused",
            Self::Waiting => "waiting",
        }
    }
}

type Result<T, E = ListingError> = std::result::Result<T, E>;

fn detail(e: &RelayError) -> &str {
    match e {
        RelayError::Refused { detail, .. } => detail,
        RelayError::NotConnected(d) | RelayError::Pending(d) => d,
    }
}

fn unsigned(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn signed(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// A row just written or read is gone: rows are never deleted under the
/// manager, so this is a store that changed under it.
fn vanished(what: &str) -> ListingError {
    StorageError::Backend(format!("{what} row vanished")).into()
}

#[allow(clippy::needless_pass_by_value)] // a map_err callback
fn stored(e: StorageError) -> Failure {
    Failure {
        kind: Kind::Transient,
        group_id: None,
        reason: e.to_string(),
    }
}

/// The engine's events, with the event itself written in the transaction
/// it belongs to.
struct InTx<'a> {
    tx: RefCell<&'a mut dyn Tx>,
    engine: &'a dyn Recording,
    now: i64,
}

impl Recording for InTx<'_> {
    fn now(&self) -> i64 {
        self.now
    }

    fn hidden_from_agent(&self, group_id: Option<&str>) -> Result<bool, Failure> {
        match group_id {
            None => Ok(false),
            Some(_) => self.engine.hidden_from_agent(group_id),
        }
    }

    fn visible_to_restricted(&self, group_id: &str) -> Result<bool, Failure> {
        self.engine.visible_to_restricted(group_id)
    }

    fn add_event(
        &self,
        group_id: Option<&str>,
        kind: &str,
        data: &Json,
        now: i64,
        event_id: &str,
        agent: bool,
        restricted: bool,
    ) -> Result<bool, Failure> {
        let mut tx = self.tx.borrow_mut();
        events::add(
            &mut **tx, group_id, kind, data, now, event_id, agent, restricted,
        )
        .map_err(stored)
    }

    fn event_notified(&self, event_id: &str) -> Result<bool, Failure> {
        events::notified(&**self.tx.borrow(), event_id).map_err(stored)
    }

    fn agent_visible(&self, event_id: &str) -> Result<bool, Failure> {
        events::agent_visible(&**self.tx.borrow(), event_id).map_err(stored)
    }

    fn mark_notified(&self, event_id: &str) -> Result<(), Failure> {
        events::mark_notified(&mut **self.tx.borrow_mut(), event_id).map_err(stored)
    }

    fn wake_events(&self) {
        self.engine.wake_events();
    }

    fn pulse(&self) {
        self.engine.pulse();
    }
}

/// The runtime's listing and its doors.
pub struct ListingManager<H> {
    host: H,
    /// `door_id` → its key pair: what the owner opens knocks with.
    doors: Mutex<HashMap<String, Door>>,
    /// `door_id` → (next close attempt, attempts) for doors the relay
    /// hasn't confirmed closed; after a restart they are tried at once.
    close_retry: Mutex<HashMap<String, (i64, i64)>>,
}

impl<H> std::fmt::Debug for ListingManager<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListingManager").finish_non_exhaustive()
    }
}

impl<H: ListingHost> ListingManager<H> {
    /// A manager with no door keys (they are loaded with the worker).
    pub fn new(host: H) -> Self {
        Self {
            host,
            doors: Mutex::new(HashMap::new()),
            close_retry: Mutex::new(HashMap::new()),
        }
    }

    /// The door keys from the database (`_load_doors`). A key that doesn't
    /// load (the core checks the key pair) is dropped and its door closed by
    /// the worker.
    ///
    /// # Errors
    ///
    /// The store's.
    ///
    /// # Panics
    ///
    /// When the keys' lock was poisoned.
    pub fn load_doors(&self) -> Result<()> {
        for secret in self.store().transaction(|tx| doors::secrets(tx))? {
            if let Ok(door) = Door::from_secret_bytes(&secret.secret) {
                self.doors.lock().unwrap().insert(secret.door_id, door);
            } else {
                self.store()
                    .transaction(|tx| doors::drop_secret(tx, &secret.door_id, "closing"))?;
            }
        }
        Ok(())
    }

    /// The host.
    pub fn host(&self) -> &H {
        &self.host
    }

    /// Whether the key of the door `door_id` is kept.
    ///
    /// # Panics
    ///
    /// When the keys' lock was poisoned.
    #[must_use]
    pub fn keeps(&self, door_id: &str) -> bool {
        self.doors.lock().unwrap().contains_key(door_id)
    }

    /// The ids of the doors whose keys are kept, sorted.
    ///
    /// # Panics
    ///
    /// When the keys' lock was poisoned.
    #[must_use]
    pub fn kept(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.doors.lock().unwrap().keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Each door the relay hasn't confirmed closed: when it is tried again,
    /// and how many tries failed; sorted by id.
    ///
    /// # Panics
    ///
    /// When the lock was poisoned.
    #[must_use]
    pub fn close_retries(&self) -> Vec<(String, (i64, i64))> {
        let mut all: Vec<_> = self
            .close_retry
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        all.sort();
        all
    }

    // -- plumbing ---------------------------------------------------------

    fn now(&self) -> i64 {
        self.host.now()
    }

    fn store(&self) -> &Store<H::Storage> {
        self.host.store()
    }

    fn refresh(&self, row: &ListingRow) -> Result<ListingRow> {
        self.store()
            .transaction(|tx| listings::get(tx, &row.directory, &row.name))?
            .ok_or_else(|| vanished("listing"))
    }

    fn doors_of(&self, host: Option<&str>, name: Option<&str>) -> Result<Vec<DoorRow>> {
        Ok(self.store().transaction(|tx| doors::of(tx, host, name))?)
    }

    fn door_row(&self, door_id: &str) -> Result<Option<DoorRow>> {
        Ok(self
            .doors_of(None, None)?
            .into_iter()
            .find(|d| d.door_id == door_id))
    }

    fn update(&self, row: &ListingRow, fields: &[(&str, SqlValue)]) -> Result<()> {
        Ok(self
            .store()
            .transaction(|tx| listings::update(tx, &row.directory, &row.name, fields))?)
    }

    fn update_door(&self, door_id: &str, state: &str) -> Result<()> {
        let fields = [("state", SqlValue::Text(state.to_owned()))];
        Ok(self
            .store()
            .transaction(|tx| doors::update(tx, door_id, &fields))?)
    }

    fn delete_door(&self, door_id: &str) -> Result<()> {
        Ok(self.store().transaction(|tx| doors::delete(tx, door_id))?)
    }

    /// The plan `make` draws from the row's doors as they are in the
    /// transaction, and the events it raises, in one transaction; the
    /// adapters hear of the events once it commits (`_commit`, `_apply`).
    fn commit(
        &self,
        row: &ListingRow,
        make: impl FnOnce(&[DoorRow]) -> Result<Plan>,
    ) -> Result<()> {
        let mut failed = None;
        let mut batch = Vec::new();
        let now = self.now();
        let done = self.store().transaction(|tx| {
            let abort = |e: ListingError, failed: &mut Option<ListingError>| {
                *failed = Some(e);
                StorageError::Backend("rolled back".into())
            };
            let doors = doors::of(tx, Some(&row.directory), Some(&row.name))?;
            let plan = make(&doors).map_err(|e| abort(e, &mut failed))?;
            for (door_id, state) in &plan.doors {
                doors::update(tx, door_id, &[("state", SqlValue::Text((*state).into()))])?;
            }
            if !plan.fields.is_empty() {
                listings::update(tx, &row.directory, &row.name, &plan.fields)?;
            }
            let recording = InTx {
                tx: RefCell::new(tx),
                engine: self.host.events(),
                now,
            };
            for event in &plan.events {
                emit::emit(
                    &recording,
                    None,
                    event.kind,
                    Some(&event.cause),
                    &event.data,
                    &mut Causes::default(),
                    self.host.rng(),
                    Some(&mut batch),
                )
                .map_err(|e| abort(ListingError::Event(e), &mut failed))?;
            }
            self.host
                .failpoint("listing.in_tx")
                .map_err(|e| abort(e.into(), &mut failed))
        });
        if let Some(e) = failed {
            return Err(e);
        }
        done?;
        self.host.failpoint("listing.after_tx")?;
        for event in &batch {
            emit::queue(self.host.events(), event).map_err(ListingError::Event)?;
        }
        Ok(())
    }

    // -- doors ------------------------------------------------------------

    fn pending_door(&self, row: &mut ListingRow) -> Result<Option<DoorRow>> {
        if let Some(pending) = row.pending_door.clone() {
            if let Some(door) = self.door_row(&pending)?
                && self.keeps(&door.door_id)
            {
                return Ok(Some(door));
            }
            // Signed for a door that is gone: sign again for a fresh one.
            self.update(
                row,
                &[
                    ("pending", SqlValue::Null),
                    ("pending_door", SqlValue::Null),
                ],
            )?;
            row.pending = None;
            row.pending_door = None;
        }
        Ok(self
            .doors_of(Some(&row.directory), Some(&row.name))?
            .into_iter()
            .find(|d| PENDING_DOOR.contains(&d.state.as_str()) && self.keeps(&d.door_id)))
    }

    /// A fresh door, recorded (`registering`, with its key) before the
    /// relay hears of it.
    fn new_door(&self, row: &ListingRow, expires_at: Option<i64>) -> Result<DoorRow> {
        let now = self.now();
        let expires_at = expires_at
            .unwrap_or_else(|| (now + self.host.door_lifetime_secs()).min(row.token_expires_at));
        let door = self.host.generate_door(unsigned(expires_at))?;
        let door_id = b64(door.id());
        let secret = door.to_secret_bytes();
        self.store().transaction(|tx| {
            doors::add(
                tx,
                &door_id,
                &row.directory,
                &row.name,
                &secret,
                expires_at,
                now,
            )
        })?;
        self.doors.lock().unwrap().insert(door_id.clone(), door);
        self.door_row(&door_id)?.ok_or_else(|| vanished("door"))
    }

    /// Delete a door's key and row: the relay doesn't hold it, or it is over.
    fn drop_door(&self, door_id: &str) -> Result<()> {
        self.doors.lock().unwrap().remove(door_id);
        self.delete_door(door_id)
    }

    /// The key goes at once; the row stays until the relay confirms.
    fn closing(&self, door_id: &str) -> Result<()> {
        self.doors.lock().unwrap().remove(door_id);
        Ok(self
            .store()
            .transaction(|tx| doors::drop_secret(tx, door_id, "closing"))?)
    }

    /// Close a door at the relay. Its key is deleted at once, whatever the
    /// relay says. Only success or `door_not_open` counts as closed; any
    /// other answer leaves it `closing`, tried again after a backoff (5
    /// minutes doubling to an hour).
    async fn close_door(&self, door: &DoorRow) -> Result<bool> {
        let door_id = door.door_id.as_str();
        self.closing(door_id)?;
        let closed = match self.host.close_door(door_id).await {
            Ok(()) => true,
            Err(e) => e.code() == "door_not_open",
        };
        if closed {
            self.delete_door(door_id)?;
            self.close_retry.lock().unwrap().remove(door_id);
        } else {
            let mut retry = self.close_retry.lock().unwrap();
            let attempts = retry.get(door_id).map_or(0, |r| r.1);
            retry.insert(
                door_id.to_owned(),
                (self.now() + plan::close_delay(attempts), attempts + 1),
            );
        }
        Ok(closed)
    }

    /// The relay holds at most 4 open doors per mailbox: close the doors no
    /// listing uses, or else the oldest retiring one.
    async fn free_door_slot(&self, keep: &str, row: &ListingRow) -> Result<()> {
        let mut unused: Vec<DoorRow> = self
            .doors_of(None, None)?
            .into_iter()
            .filter(|d| {
                d.door_id != keep
                    && (PENDING_DOOR.contains(&d.state.as_str()) || d.state == "closing")
            })
            .collect();
        if unused.is_empty() {
            let mut retiring: Vec<DoorRow> = self
                .doors_of(Some(&row.directory), Some(&row.name))?
                .into_iter()
                .filter(|d| d.state == "retiring")
                .collect();
            retiring.sort_by_key(|d| d.expires_at);
            retiring.truncate(1);
            unused = retiring;
        }
        for d in &unused {
            self.close_door(d).await?;
        }
        Ok(())
    }

    /// Register a door at the relay. "Already exists" means an earlier
    /// attempt got through (the id is ours and not yet public).
    async fn register(&self, row: &ListingRow, mut door: DoorRow) -> Result<DoorRow> {
        let (mut shortened, mut freed) = (false, false);
        loop {
            let answer = self
                .host
                .create_door(&door.door_id, unsigned(door.expires_at))
                .await;
            if let Err(e) = answer {
                let (code, detail) = (e.code(), detail(&e));
                if code == "bad_request" && detail.contains("already exists") {
                    // Registered by an earlier attempt.
                } else if code == "bad_request" && detail.contains("expires_at") && !shortened {
                    // The relay's clock is behind ours: ask for an hour less.
                    shortened = true;
                    self.drop_door(&door.door_id)?;
                    door = self.new_door(row, Some(door.expires_at - EXPIRY_SLACK_SECS))?;
                    continue;
                } else if code == "quota_exceeded" && !freed {
                    freed = true;
                    self.free_door_slot(&door.door_id, row).await?;
                    continue;
                } else {
                    return Err(e.into());
                }
            }
            self.host.failpoint("door.after_register")?;
            self.update_door(&door.door_id, "registered")?;
            door.state = "registered".into();
            return Ok(door);
        }
    }

    // -- one round: door, signature, post --------------------------------

    fn sign(&self, row: &ListingRow, door: &DoorRow) -> Result<SignedListing> {
        let now = self.now();
        let seq = unsigned((row.max_signed_seq + 1).max(now));
        let listed = {
            let doors = self.doors.lock().unwrap();
            doors
                .get(&door.door_id)
                .ok_or(ListingError::NoDoorKey)?
                .listed()
        };
        let identity = self.host.identity();
        if row.state == "publishing" {
            let content = ListingContent::from_json(row.content.as_bytes())?;
            let token = ListingToken::from_json(row.token.as_bytes())?;
            let params = E2eParams {
                identity: identity.id(),
                name: token.grant.name.clone(),
                directory: row.directory.clone(),
                relay: self.host.relay_host().to_owned(),
                seq,
                issued_at: unsigned(now),
                door: Some(listed),
                owner_domain: row
                    .owner_domain
                    .clone()
                    .or_else(|| token.grant.owner_domain.clone()),
                token,
            };
            return Ok(ListingCard::new(content, params, None)?.sign(identity)?);
        }
        // A renewal: the human's listing, re-signed with only the door, seq
        // and issued_at changed (SPEC 6.6.1, 13.2.2).
        let published = row.published.as_deref().unwrap_or_default();
        let previous = SignedListing::from_bytes(published)?;
        let issued_at = unsigned(now).max(previous.params().issued_at);
        Ok(previous.renew(identity, seq, issued_at, Some(listed))?)
    }

    /// Drive one publish or renewal as far as it goes now (`_round`).
    ///
    /// # Errors
    ///
    /// For the human's publish (`interactive`), an [`ApiError`] for a
    /// refusal; the store's, the relay's and the failpoints' failures.
    pub async fn round(&self, row: &ListingRow, interactive: bool) -> Result<Outcome> {
        let mut row = row.clone();
        let Some(mut door) = self.door_for(&mut row).await? else {
            return Ok(Outcome::Waiting);
        };
        if door.state == "registering" {
            match self.registered(&row, door, interactive).await? {
                Some(registered) => door = registered,
                None => return Ok(Outcome::Retrying),
            }
        }
        let mut row = self.refresh(&row)?;
        if row.pending.is_none() {
            let signed_listing = self.sign(&row, &door)?;
            self.update(
                &row,
                &[
                    (
                        "max_signed_seq",
                        SqlValue::Integer(signed(signed_listing.params().seq)),
                    ),
                    ("pending", SqlValue::Blob(signed_listing.bytes().to_vec())),
                    ("pending_door", SqlValue::Text(door.door_id.clone())),
                    ("updated_at", SqlValue::Integer(self.now())),
                ],
            )?;
            self.host.failpoint("listing.after_sign")?;
            row = self.refresh(&row)?;
        }
        self.post(&mut row, &door, interactive).await
    }

    /// The door this round publishes: the one waiting, or a fresh one;
    /// `None` when the token has too little life left to renew.
    async fn door_for(&self, row: &mut ListingRow) -> Result<Option<DoorRow>> {
        let now = self.now();
        let Some(door) = self.pending_door(row)? else {
            if row.state != "publishing" && row.token_expires_at - now < MIN_TOKEN_LEFT_SECS {
                // The door runs out with the token; a new token is a new
                // publish.
                self.update(
                    row,
                    &[
                        ("next_renewal_at", SqlValue::Null),
                        ("retry_at", SqlValue::Null),
                    ],
                )?;
                return Ok(None);
            }
            return self.new_door(row, None).map(Some);
        };
        let (made, expires) = (door.created_at, door.expires_at);
        if now - made > (expires - made).div_euclid(2) {
            // Half the waiting door's life went by without the relay or the
            // directory: a fresh door (and signature), so a listing never
            // carries a door about to expire.
            self.discard_pending(row, &door).await?;
            return self.new_door(row, None).map(Some);
        }
        Ok(Some(door))
    }

    /// The door, registered; `None` when the worker tries again later.
    async fn registered(
        &self,
        row: &ListingRow,
        door: DoorRow,
        interactive: bool,
    ) -> Result<Option<DoorRow>> {
        let door_id = door.door_id.clone();
        let e = match self.register(row, door).await {
            Ok(door) => return Ok(Some(door)),
            Err(ListingError::Relay(e)) => e,
            Err(other) => return Err(other),
        };
        if !interactive {
            self.retry_later(row, e.code(), false)?;
            return Ok(None);
        }
        // The relay may hold the door if its answer was lost: keep the row
        // until it confirms the close.
        if NOT_REGISTERED.contains(&e.code()) {
            self.drop_door(&door_id)?;
        } else {
            self.closing(&door_id)?;
        }
        self.restore(row, e.code())?;
        let message = format!(
            "the relay didn't register the door ({}); nothing was published",
            e.code()
        );
        Err(ApiError::new(502, "relay", message).into())
    }

    async fn post(
        &self,
        row: &mut ListingRow,
        door: &DoorRow,
        interactive: bool,
    ) -> Result<Outcome> {
        let pending = row.pending.clone().unwrap_or_default();
        let entry = super::directory(self.host.directories(), &row.directory).cloned();
        let answer = match &entry {
            None => Err(DirectoryError::new(
                "unknown_directory",
                400,
                "the directory is no longer configured",
            )),
            Some(entry) => self.host.publish(entry, &pending).await,
        };
        let answer = match answer {
            Ok(answer) => answer,
            Err(e) => {
                let landed = match &entry {
                    Some(entry) if e.maybe_accepted() => {
                        self.landed(entry, &row.name, &pending).await
                    }
                    _ => false,
                };
                if landed {
                    Map::new() // listed as signed; the answer just can't be read
                } else if (e.transient() || e.maybe_accepted())
                    && !(interactive && e.code == "blocked")
                {
                    self.retry_later(row, &e.code, false)?;
                    return Ok(Outcome::Retrying);
                } else {
                    return self.refusal(row, door, &e, interactive).await;
                }
            }
        };
        self.host.failpoint("listing.after_post")?;
        self.published(row, door, &answer)?;
        Ok(Outcome::Published)
    }

    /// Whether the directory lists exactly the bytes posted (it answered
    /// with a 2xx that couldn't be read).
    async fn landed(&self, entry: &DirectoryConfig, name: &str, pending: &[u8]) -> bool {
        self.host
            .fetch_listing(entry, name)
            .await
            .is_ok_and(|listed| listed == pending)
    }

    async fn discard_pending(&self, row: &mut ListingRow, door: &DoorRow) -> Result<()> {
        self.close_door(door).await?;
        self.update(
            row,
            &[
                ("pending", SqlValue::Null),
                ("pending_door", SqlValue::Null),
            ],
        )?;
        row.pending = None;
        row.pending_door = None;
        Ok(())
    }

    /// A refusal (of known bytes; never an unreadable 2xx). A publish is
    /// put back as it was. A renewal stops only for the SPEC's reasons;
    /// otherwise it is tried again with a fresh door and signature.
    async fn refusal(
        &self,
        row: &mut ListingRow,
        door: &DoorRow,
        e: &DirectoryError,
        interactive: bool,
    ) -> Result<Outcome> {
        let code = e.code.as_str();
        let stops = STOP_RENEWING.contains(&code)
            && !(code == "unknown_key" && plan::key_still_pinned(row, self.host.directories()));
        if row.state != "publishing" && !stops {
            self.discard_pending(row, door).await?;
            self.retry_later(row, code, true)?;
            return Ok(Outcome::Retrying);
        }
        self.close_door(door).await?;
        if row.state == "publishing" {
            self.restore(row, code)?;
        } else {
            self.stop_renewing(row, code)?;
        }
        if !interactive {
            return Ok(Outcome::Refused);
        }
        let mut message = format!("the directory refused the listing ({code})");
        if !e.detail.is_empty() {
            message.push_str(": ");
            message.push_str(&clean_detail(&e.detail));
        }
        Err(match refusal_status(code) {
            None => ApiError::new(502, "directory", message),
            Some(status) => ApiError::new(status, code, &message),
        }
        .into())
    }

    // -- what each answer makes of the row (`plan`) -----------------------

    fn retry_later(&self, row: &ListingRow, code: &str, report: bool) -> Result<()> {
        let now = self.now();
        self.commit(row, |doors| {
            Ok(plan::retry_later(row, doors, code, report, now))
        })
    }

    fn restore(&self, row: &ListingRow, code: &str) -> Result<()> {
        let now = self.now();
        self.commit(row, |_| Ok(plan::restore(row, code, now)?))
    }

    fn stop_renewing(&self, row: &ListingRow, code: &str) -> Result<()> {
        let now = self.now();
        self.commit(row, |doors| Ok(plan::stop_renewing(row, doors, code, now)))
    }

    fn published(
        &self,
        row: &ListingRow,
        door: &DoorRow,
        answer: &Map<String, Value>,
    ) -> Result<()> {
        let now = self.now();
        self.commit(row, |doors| {
            Ok(plan::published(row, door, doors, answer, now)?)
        })
    }
}

#[cfg(all(test, feature = "native"))]
mod tests;
