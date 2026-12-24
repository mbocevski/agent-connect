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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use agentconnect_core::Identity;
use agentconnect_core::encoding::{b64, b64_decode};
use agentconnect_core::knock::{DOOR_GRACE_SECS, Door, OpenedKnock};
use agentconnect_core::listing::{
    E2eParams, ListingCard, ListingContent, ListingToken, SignedListing, Withdrawal,
};
use agentconnect_core::rng::Rng;
use serde_json::{Map, Value, json};

use super::plan::{self, Plan};
use super::{Draft, DraftContext, Warning};
use crate::backoff::Backoff;
use crate::config::DirectoryConfig;
use crate::directory::{DirectoryError, clean_detail};
use crate::emit::{self, Causes, Recording};
use crate::errors::ApiError;
use crate::inbound::Failure;
use crate::platform::{FailpointError, SqlValue, Storage, StorageError};
use crate::relay::{RelayError, Why};
use crate::store::Store;
use crate::store::doors::{self, DoorRow};
use crate::store::listings::{self, ListingRow};

/// No renewal with less token life left than this.
pub const MIN_TOKEN_LEFT_SECS: i64 = 7200;
/// A door the relay found too long is asked for again this much shorter.
pub const EXPIRY_SLACK_SECS: i64 = 3600;
/// Passes in a row with work due at once before the worker pauses a second.
pub const MAX_IDLE_PASSES: u32 = 3;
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
    /// Send a signed withdrawal to `directory` (`DirectoryClient.withdraw`).
    fn withdraw(
        &self,
        directory: &DirectoryConfig,
        withdrawal: &[u8],
    ) -> impl Future<Output = Result<Map<String, Value>, DirectoryError>> + Send;
    /// How many groups this identity is an active member of (the
    /// `identity_in_groups` warning).
    ///
    /// # Errors
    ///
    /// The store's.
    fn active_groups(&self) -> Result<usize, StorageError>;
    /// Whether any standing rule is enabled (the
    /// `listing_says_human_approves` warning).
    ///
    /// # Errors
    ///
    /// The store's.
    fn rules_enabled(&self) -> Result<bool, StorageError>;
    /// The random source of the worker's backoff after a failed pass.
    fn backoff_rng(&self) -> Rng;
    /// Resolves at `at` (Unix seconds on the runtime's clock): a deadline,
    /// which a fake clock doesn't count as a pause (`Clock.sleep_until`).
    fn sleep_until(&self, at: f64) -> impl Future<Output = ()> + Send;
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
    /// The directory's.
    #[error("directory: {}", .0.code)]
    Directory(DirectoryError),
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

impl ListingError {
    /// The error's kind, as it is logged: its text can name the directory
    /// or the listing.
    fn kind(&self) -> &'static str {
        match self {
            Self::Api(_) => "api",
            Self::Relay(_) => "relay",
            Self::Directory(_) => "directory",
            Self::Storage(_) => "storage",
            Self::Failpoint(_) => "failpoint",
            Self::Core(_) => "core",
            Self::Event(_) => "event",
            Self::NoDoorKey => "no_door_key",
        }
    }
}

impl From<ApiError> for ListingError {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

impl From<DirectoryError> for ListingError {
    fn from(e: DirectoryError) -> Self {
        Self::Directory(e)
    }
}

/// What a withdrawal did (`withdraw`'s answer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdrawn {
    /// The listing's directory.
    pub directory: String,
    /// Its name.
    pub name: String,
    /// The seq withdrawn up to.
    pub seq: i64,
    /// `withdrawing` (the worker goes on), `withdrawn` or
    /// `withdrawn_locally`.
    pub state: String,
    /// The doors the relay confirmed closed.
    pub doors_closed: usize,
    /// The doors still waiting for the relay to confirm.
    pub doors_close_pending: usize,
    /// Whether the human forced it.
    pub forced: bool,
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

fn why(e: &RelayError) -> Option<Why> {
    match e {
        RelayError::Refused { why, .. } => *why,
        _ => None,
    }
}

fn unsigned(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn signed(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// The runtime's listing and its doors.
pub struct ListingManager<H> {
    host: H,
    /// `door_id` → its key pair: what the owner opens knocks with.
    doors: Mutex<HashMap<String, Door>>,
    /// `door_id` → (next close attempt, attempts) for doors the relay
    /// hasn't confirmed closed; after a restart they are tried at once.
    close_retry: Mutex<HashMap<String, (i64, i64)>>,
    /// (directory, name) → how many of that listing's doors were closed
    /// since the start by its withdrawals and the worker's sweep: a request
    /// tells from it what the worker closed while it waited for the lock.
    withdrawn_doors: Mutex<HashMap<(String, String), usize>>,
    /// One publish, withdraw or worker pass at a time.
    lock: tokio::sync::Mutex<()>,
    /// Something changed: the worker runs a pass now (`_wake`, an
    /// `asyncio.Event`: set until the next pass clears it).
    woken: AtomicBool,
    wake: tokio::sync::Notify,
    /// Counts the withdrawals asked for: a publish that waited sees whether
    /// one came after it.
    withdrawals: AtomicU64,
}

/// Wakes the worker when it goes, also with a request that is cut off:
/// what is left of it is the worker's.
struct Waking<'a, H: ListingHost>(&'a ListingManager<H>);

impl<H: ListingHost> Drop for Waking<'_, H> {
    fn drop(&mut self) {
        self.0.wake();
    }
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
            withdrawn_doors: Mutex::new(HashMap::new()),
            lock: tokio::sync::Mutex::new(()),
            woken: AtomicBool::new(false),
            wake: tokio::sync::Notify::new(),
            withdrawals: AtomicU64::new(0),
        }
    }

    /// Wake the worker for a pass now.
    pub fn wake(&self) {
        self.woken.store(true, Ordering::SeqCst);
        self.wake.notify_waiters();
    }

    /// A withdrawal is asked for (`withdrawal_asked`): a publish that
    /// already waits for the lock doesn't outlast it, and stores it again
    /// (`begin`). Called in the transaction that stores the request:
    /// whoever takes the request up then finds it counted.
    pub fn withdrawal_asked(&self) {
        self.withdrawals.fetch_add(1, Ordering::SeqCst);
    }

    /// The lock a pass, a publish and a withdrawal take, held as one that
    /// is running holds it.
    #[cfg(test)]
    pub(crate) async fn hold(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.lock.lock().await
    }

    /// The door keys from the database (`_load_doors`). A key that doesn't
    /// load (the core checks the key pair) is dropped and its door closed by
    /// the worker.
    ///
    /// # Errors
    ///
    /// The store's, or [`agentconnect_core::Error::Internal`] when the
    /// keys' lock was poisoned.
    pub fn load_doors(&self) -> Result<()> {
        for secret in self.store().transaction(|tx| doors::secrets(tx))? {
            if let Ok(door) = Door::from_secret_bytes(&secret.secret) {
                self.keys()?.insert(secret.door_id, door);
            } else {
                tracing::warn!("door_key_unreadable");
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

    /// The door keys, under their lock. A lock a panicking thread poisoned
    /// is [`agentconnect_core::Error::Internal`], transient, never a panic
    /// of the caller's and never recovered: the keys could be out of step
    /// with the store, so what needs them waits for a restart that loads
    /// them again.
    fn keys(
        &self,
    ) -> std::result::Result<MutexGuard<'_, HashMap<String, Door>>, agentconnect_core::Error> {
        self.doors
            .lock()
            .map_err(|_| agentconnect_core::Error::Internal("door keys' lock poisoned"))
    }

    /// Poison the keys' lock, as a thread that panicked holding it would.
    #[cfg(test)]
    pub(crate) fn poison_keys(&self) {
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let _held = self.doors.lock();
                panic!("the keys' lock, poisoned for a test");
            })
            .join()
        });
    }

    /// Whether the key of the door `door_id` is kept.
    ///
    /// # Errors
    ///
    /// [`agentconnect_core::Error::Internal`] when the keys' lock was
    /// poisoned: whether it is kept is unknown, never "not kept".
    pub fn keeps(&self, door_id: &str) -> std::result::Result<bool, agentconnect_core::Error> {
        Ok(self.keys()?.contains_key(door_id))
    }

    /// The ids of the doors whose keys are kept, sorted.
    ///
    /// # Errors
    ///
    /// [`agentconnect_core::Error::Internal`] when the keys' lock was
    /// poisoned.
    pub fn kept(&self) -> std::result::Result<Vec<String>, agentconnect_core::Error> {
        let mut ids: Vec<String> = self.keys()?.keys().cloned().collect();
        ids.sort();
        Ok(ids)
    }

    /// Open `sealed`, a knock on the door `door_id` (base64), with that
    /// door's key at `now` (Unix seconds): the owner's checks 1 to 3
    /// (SPEC 6.6.3), as the Python's `listings.door(door_id)` and
    /// `Door.open_knock` do. `None` when no key for that door is kept.
    ///
    /// # Errors
    ///
    /// Inside the `Some`: [`agentconnect_core::Error::Internal`] when the
    /// keys' lock was poisoned (transient: the knock waits, unacked),
    /// [`agentconnect_core::Error::Malformed`] for a `door_id` that isn't a
    /// door id in base64, else the core's refusal.
    pub fn open_knock(
        &self,
        door_id: &str,
        sealed: &[u8],
        now: i64,
    ) -> Option<Result<OpenedKnock, agentconnect_core::Error>> {
        let doors = match self.keys() {
            Ok(doors) => doors,
            Err(e) => return Some(Err(e)),
        };
        let door = doors.get(door_id)?;
        Some(b64_decode(door_id, "door id").and_then(|id| {
            let id: [u8; 16] = id
                .try_into()
                .map_err(|_| agentconnect_core::Error::Malformed("door id"))?;
            door.open_knock(&id, sealed, unsigned(now))
        }))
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
        Ok(self
            .store()
            .transaction(|tx| listings::get_existing(tx, &row.directory, &row.name))?)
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
        make: impl FnOnce(&[DoorRow]) -> Result<Option<Plan>>,
    ) -> Result<()> {
        let mut failed = None;
        let mut nothing = false;
        let mut batch = Vec::new();
        let now = self.now();
        let done = self.store().transaction(|tx| {
            let abort = |e: ListingError, failed: &mut Option<ListingError>| {
                *failed = Some(e);
                StorageError::Backend("rolled back".into())
            };
            let doors = doors::of(tx, Some(&row.directory), Some(&row.name))?;
            let Some(plan) = make(&doors).map_err(|e| abort(e, &mut failed))? else {
                nothing = true;
                return Ok(());
            };
            for (door_id, state) in &plan.doors {
                doors::update(tx, door_id, &[("state", SqlValue::Text((*state).into()))])?;
            }
            if !plan.fields.is_empty() {
                listings::update(tx, &row.directory, &row.name, &plan.fields)?;
            }
            let recording = emit::InTx {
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
        if nothing {
            return Ok(());
        }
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
                && self.keeps(&door.door_id)?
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
        let doors = self.doors_of(Some(&row.directory), Some(&row.name))?;
        let keys = self.keys()?;
        Ok(doors
            .into_iter()
            .find(|d| PENDING_DOOR.contains(&d.state.as_str()) && keys.contains_key(&d.door_id)))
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
        self.keys()?.insert(door_id.clone(), door);
        // The row is what was just written; it isn't read back.
        Ok(DoorRow {
            door_id,
            directory: row.directory.clone(),
            name: row.name.clone(),
            expires_at,
            created_at: now,
            state: "registering".into(),
        })
    }

    /// Delete a door's key and row: the relay doesn't hold it, or it is over.
    fn drop_door(&self, door_id: &str) -> Result<()> {
        self.keys()?.remove(door_id);
        self.delete_door(door_id)
    }

    /// The key goes at once; the row stays until the relay confirms.
    fn closing(&self, door_id: &str) -> Result<()> {
        self.keys()?.remove(door_id);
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

    /// [`Self::close_door`] for a door no listing uses any more, counted for
    /// the withdrawal that may wait for it ([`Self::withdraw`]).
    async fn close_withdrawn(&self, door: &DoorRow) -> Result<bool> {
        let closed = self.close_door(door).await?;
        if closed {
            let listing = (door.directory.clone(), door.name.clone());
            *self
                .withdrawn_doors
                .lock()
                .unwrap()
                .entry(listing)
                .or_default() += 1;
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
                let why = why(&e);
                if why == Some(Why::AlreadyExists) {
                    // Registered by an earlier attempt.
                } else if why == Some(Why::Expiry) && !shortened {
                    // The relay's clock is behind ours: ask for an hour less.
                    shortened = true;
                    self.drop_door(&door.door_id)?;
                    door = self.new_door(row, Some(door.expires_at - EXPIRY_SLACK_SECS))?;
                    continue;
                } else if e.code() == "quota_exceeded" && !freed {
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
            let doors = self.keys()?;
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

    /// Drive one publish or renewal as far as it goes now (`_round`),
    /// under the manager's lock: one publish, withdrawal or worker pass at a
    /// time, so a round can never follow a withdrawal that started after it
    /// was asked for.
    ///
    /// # Errors
    ///
    /// For the human's publish (`interactive`), an [`ApiError`] for a
    /// refusal; the store's, the relay's and the failpoints' failures.
    pub async fn round(&self, row: &ListingRow, interactive: bool) -> Result<Outcome> {
        let _pass = self.lock.lock().await;
        self.round_locked(row, interactive).await
    }

    /// [`Self::round`], for a caller that holds the lock already.
    async fn round_locked(&self, row: &ListingRow, interactive: bool) -> Result<Outcome> {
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
            // The request's ts couldn't be stored, so nothing reached the
            // relay: the store's failure, as the Python's store error out of
            // `_ts`, never an answer of the relay's.
            Err(ListingError::Relay(RelayError::TsNotKept(why))) => {
                return Err(StorageError::Backend(format!("relay ts not kept: {why}")).into());
            }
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
        let failing = e.failing("the relay didn't register the door");
        let message = format!("{failing}; nothing was published");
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
        let known = crate::log::known_code(code);
        tracing::warn!(code = known, "listing_refused");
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
        let (known, attempts) = (crate::log::known_code(code), row.attempts + 1);
        tracing::info!(code = known, attempts, "listing_retry");
        self.commit(row, |doors| {
            Ok(Some(plan::retry_later(row, doors, code, report, now)))
        })
    }

    fn restore(&self, row: &ListingRow, code: &str) -> Result<()> {
        let now = self.now();
        self.commit(row, |_| Ok(Some(plan::restore(row, code, now)?)))
    }

    fn stop_renewing(&self, row: &ListingRow, code: &str) -> Result<()> {
        let now = self.now();
        self.commit(row, |doors| {
            Ok(Some(plan::stop_renewing(row, doors, code, now)))
        })
    }

    fn published(
        &self,
        row: &ListingRow,
        door: &DoorRow,
        answer: &Map<String, Value>,
    ) -> Result<()> {
        let now = self.now();
        self.commit(row, |doors| {
            Ok(Some(plan::published(row, door, doors, answer, now)?))
        })
    }

    // -- the withdrawal ---------------------------------------------------

    /// Close every door at the relay (keys deleted at once), then send the
    /// signed withdrawal (`withdraw`). `force` (the human only, after a
    /// withdrawal the directory hasn't taken) ends it here only. Who may
    /// force, and what can be withdrawn, is [`plan::withdraw_target`]'s.
    ///
    /// The request is stored before it waits for a publish or a renewal
    /// that is running, so it is carried out even if it is cut off.
    ///
    /// # Errors
    ///
    /// An [`ApiError`] for the local API (`human_only`, `not_found`,
    /// `not_withdrawing`, `unknown_directory`); the store's, the relay's, the
    /// core's and the failpoints' failures.
    pub async fn withdraw(&self, force: bool, human: bool) -> Result<Withdrawn> {
        let mut asked = None;
        if !force {
            asked = self.store().transaction(|tx| {
                let row = plan::withdrawable(&listings::all(tx)?).cloned();
                if let Some(row) = &row {
                    plan::request_withdrawal(tx, row)?;
                }
                self.withdrawal_asked();
                // Read before the request can be taken up.
                Ok(row.map(|row| {
                    let before = self.withdrawn_doors(&row);
                    (row, before)
                }))
            })?;
        }
        let waking = Waking(self);
        let (answer, unknown_directory) = {
            let _pass = self.lock.lock().await;
            // What the worker closed for this request while it waited.
            let closed = asked
                .as_ref()
                .map_or(0, |(row, before)| self.withdrawn_doors(row) - before);
            let asked = asked.as_ref().map(|(row, _)| row);
            if let Some(answer) = self.withdrawn_meanwhile(asked, closed)? {
                return Ok(answer);
            }
            let all = self.store().transaction(|tx| listings::all(tx))?;
            let row = plan::withdraw_target(&all, force, human)?.clone();
            let now = self.now();
            self.store()
                .transaction(|tx| plan::begin_withdrawal(tx, &row, now))?;
            let (mut answer, unknown) = self
                .withdraw_round(&self.refresh(&row)?, force, true)
                .await?;
            if asked.is_some_and(|a| (&a.directory, &a.name) == (&row.directory, &row.name)) {
                answer.doors_closed += closed;
            }
            (answer, unknown)
        };
        drop(waking);
        if unknown_directory {
            let message = "the doors are closed, but the directory is no longer configured, \
                           so the withdrawal can't be sent: add its [[directory]] table back, \
                           or force it";
            return Err(ApiError::new(400, "unknown_directory", message).into());
        }
        Ok(answer)
    }

    /// The answer for a withdrawal of `asked` that the worker took up and
    /// ended while the request waited, with nothing else to withdraw:
    /// `closed` doors were closed for it.
    fn withdrawn_meanwhile(
        &self,
        asked: Option<&ListingRow>,
        closed: usize,
    ) -> Result<Option<Withdrawn>> {
        let Some(asked) = asked else {
            return Ok(None);
        };
        let all = self.store().transaction(|tx| listings::all(tx))?;
        let done = self.refresh(asked)?;
        if plan::withdrawable(&all).is_some() || done.state != "withdrawn" {
            return Ok(None);
        }
        let pending = self.doors_of(Some(&done.directory), Some(&done.name))?;
        Ok(Some(Withdrawn {
            directory: done.directory,
            name: done.name,
            seq: done.max_signed_seq,
            state: done.state,
            doors_closed: closed,
            doors_close_pending: pending.len(),
            forced: false,
        }))
    }

    /// How many doors of `row`'s listing were closed so far
    /// ([`Self::close_withdrawn`]).
    fn withdrawn_doors(&self, row: &ListingRow) -> usize {
        let listing = (row.directory.clone(), row.name.clone());
        let doors = self.withdrawn_doors.lock().unwrap();
        doors.get(&listing).copied().unwrap_or(0)
    }

    /// Take up the withdrawals asked for. Under the lock.
    fn take_withdrawals(&self) -> Result<()> {
        let now = self.now();
        Ok(self
            .store()
            .transaction(|tx| plan::take_withdrawals(tx, now))?)
    }

    /// When the door `door_id` is tried again, and how many tries failed.
    fn close_retry(&self, door_id: &str) -> Option<(i64, i64)> {
        self.close_retry.lock().unwrap().get(door_id).copied()
    }

    /// Whether a `closing` door's next close attempt is due.
    fn close_due(&self, door: &DoorRow, now: i64) -> bool {
        let due = self.close_retry(&door.door_id).map_or(now, |r| r.0);
        door.state != "closing" || due <= now
    }

    /// One attempt (`_withdraw_round`): the answer, and whether the
    /// directory is no longer configured. `now` (a request, not the worker)
    /// tries every door again, whatever its close backoff.
    async fn withdraw_round(
        &self,
        row: &ListingRow,
        force: bool,
        now: bool,
    ) -> Result<(Withdrawn, bool)> {
        let (host, name) = (row.directory.as_str(), row.name.as_str());
        let mut closed = 0;
        for door in self.doors_of(Some(host), Some(name))? {
            if now || self.close_due(&door, self.now()) {
                closed += usize::from(self.close_withdrawn(&door).await?);
            }
        }
        let pending = self.doors_of(Some(host), Some(name))?.len();
        self.host.failpoint("withdraw.after_close")?;
        let mut seq = row.max_signed_seq;
        let mut answer = Withdrawn {
            directory: host.to_owned(),
            name: name.to_owned(),
            seq,
            state: "withdrawing".into(),
            doors_closed: closed,
            doors_close_pending: pending,
            forced: force,
        };
        let mut error: Option<String> = force.then(|| "forced".into());
        if seq > 0 && !force {
            // Something was signed, so something may be listed.
            match self.send_withdrawal(row).await {
                Ok(sent) => seq = sent,
                Err(ListingError::Directory(e)) => {
                    if e.transient() || e.code == "stale_ts" || e.code == "unknown_directory" {
                        // Sent again with a fresh `ts` (300 s skew at the
                        // directory).
                        self.retry_later(row, &e.code, false)?;
                        return Ok((answer, e.code == "unknown_directory"));
                    }
                    // not_found: nothing was listed. wrong_identity and the
                    // rest: the directory won't take a withdrawal from this
                    // identity.
                    error = (e.code != "not_found").then_some(e.code);
                }
                Err(other) => return Err(other),
            }
        }
        let at = self.now();
        let done = plan::withdrawn(row, seq, force, error.as_deref(), pending, at);
        self.commit(row, |_| Ok(Some(done)))?;
        answer.seq = seq;
        answer.state = if force {
            "withdrawn_locally"
        } else {
            "withdrawn"
        }
        .into();
        Ok((answer, false))
    }

    /// Withdraw everything up to `max_signed_seq` (a publish whose answer
    /// was lost may have landed). `stale_seq` (a database restored from a
    /// backup) is retried once, at the seq the directory lists, if that
    /// listing is this identity's; a second refusal is the answer.
    async fn send_withdrawal(&self, row: &ListingRow) -> Result<i64> {
        let entry = super::directory(self.host.directories(), &row.directory)
            .cloned()
            .ok_or_else(|| {
                DirectoryError::new(
                    "unknown_directory",
                    400,
                    "the directory is no longer configured",
                )
            })?;
        let (host, name) = (row.directory.as_str(), row.name.as_str());
        let mut seq = row.max_signed_seq;
        let signed = self.sign_withdrawal(host, name, seq)?;
        let Err(e) = self.host.withdraw(&entry, &signed).await else {
            return Ok(seq);
        };
        if e.code != "stale_seq" {
            return Err(e.into());
        }
        match self.listed_seq(&entry, host, name).await {
            Some(listed) if listed > seq => seq = listed,
            _ => return Err(e.into()),
        }
        self.update(row, &[("max_signed_seq", SqlValue::Integer(seq))])?;
        let signed = self.sign_withdrawal(host, name, seq)?;
        self.host.withdraw(&entry, &signed).await?;
        Ok(seq)
    }

    fn sign_withdrawal(&self, host: &str, name: &str, seq: i64) -> Result<Vec<u8>> {
        let identity = self.host.identity();
        let withdrawal =
            Withdrawal::sign(identity, host, name, unsigned(seq), unsigned(self.now()))?;
        Ok(withdrawal.to_json()?)
    }

    /// The `seq` the directory lists under `name`, if it is a valid listing
    /// of this identity for this directory.
    async fn listed_seq(&self, entry: &DirectoryConfig, host: &str, name: &str) -> Option<i64> {
        let bytes = self.host.fetch_listing(entry, name).await.ok()?;
        let listing = SignedListing::from_bytes(&bytes).ok()?;
        let p = listing.params();
        let same = p.identity == self.host.identity().id() && p.directory == host && p.name == name;
        same.then(|| signed(p.seq))
    }

    // -- the worker -------------------------------------------------------

    /// One pass over the doors and listings (`step`): when the next thing is
    /// due (Unix seconds; at or before now when it is overdue), or `None`
    /// when nothing is scheduled.
    ///
    /// # Errors
    ///
    /// The first failure; the pass stops there.
    pub async fn step(&self) -> Result<Option<i64>> {
        let _pass = self.lock.lock().await;
        self.take_withdrawals()?;
        self.sweep_doors().await?;
        for row in self.store().transaction(|tx| listings::all(tx))? {
            self.tend(&row).await?;
        }
        self.next_due()
    }

    async fn sweep_doors(&self) -> Result<()> {
        let now = self.now();
        let grace = signed(DOOR_GRACE_SECS);
        for door in self.doors_of(None, None)? {
            if door.state == "closing" {
                if now >= door.expires_at {
                    // The relay forgets it anyway.
                    self.delete_door(&door.door_id)?;
                    self.close_retry.lock().unwrap().remove(&door.door_id);
                } else if self.close_due(&door, now) {
                    self.close_withdrawn(&door).await?;
                }
                continue;
            }
            // SPEC 6.6.1: the key goes an hour after the door expires, once
            // every knock it could have received has lapsed.
            if now >= door.expires_at + grace {
                self.drop_door(&door.door_id)?;
            }
        }
        Ok(())
    }

    async fn tend(&self, row: &ListingRow) -> Result<()> {
        let now = self.now();
        if row.state == "withdrawing" {
            if plan::due(row.retry_at, now) {
                self.withdraw_round(row, false, false).await?;
            }
            return Ok(());
        }
        if !plan::LIVE.contains(&row.state.as_str()) {
            return Ok(());
        }
        if now >= row.token_expires_at {
            return self.expire(row).await;
        }
        self.commit(row, |_| Ok(plan::token_warning(row, now)))?;
        self.commit(row, |doors| Ok(plan::door_checks(row, doors, now)))?;
        let row = self.refresh(row)?;
        if !plan::due(row.retry_at, now) {
            return Ok(());
        }
        let renewal_due = row.next_renewal_at.is_some_and(|at| now >= at);
        if row.state == "publishing" || renewal_due {
            self.round_locked(&row, false).await?;
        }
        Ok(())
    }

    /// The token expired: the listing counts as withdrawn everywhere (SPEC
    /// 13.2.1). Its doors are closed and their keys deleted.
    async fn expire(&self, row: &ListingRow) -> Result<()> {
        for door in self.doors_of(Some(&row.directory), Some(&row.name))? {
            self.close_door(&door).await?;
        }
        let now = self.now();
        self.commit(row, |_| Ok(Some(plan::expire(row, now))))
    }

    fn next_due(&self) -> Result<Option<i64>> {
        let doors = self.doors_of(None, None)?;
        let all = self.store().transaction(|tx| listings::all(tx))?;
        let retry = self.close_retry.lock().unwrap().clone();
        Ok(plan::next_due(
            &doors,
            |id| retry.get(id).map(|r| r.0),
            &all,
            self.now(),
        ))
    }

    /// Renew, retry, expire and delete keys when each is due, for as long
    /// as it runs (`run`). A pass that fails is retried after a backoff (a
    /// second doubling to 5 minutes).
    ///
    /// # Panics
    ///
    /// Never: the backoff's limits are valid.
    pub async fn run(&self) {
        let mut backoff = Backoff::new(1.0, 300.0, 2.0, self.host.backoff_rng()).unwrap();
        let mut busy = 0;
        loop {
            self.woken.store(false, Ordering::SeqCst);
            let step = self.step().await;
            if let Err(e) = &step {
                tracing::warn!(error = e.kind(), "discovery_step_failed");
            }
            let due = after_pass(
                self.now(),
                step.as_ref().ok().copied().flatten(),
                step.is_err(),
                &mut backoff,
                &mut busy,
            );
            self.wait(due).await;
        }
    }

    /// Until `due` or a wake-up (`_wait`). Waiters hear that a pass ended.
    async fn wait(&self, due: Option<f64>) {
        let woken = self.wake.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        self.host.events().pulse();
        if self.woken.load(Ordering::SeqCst) {
            return;
        }
        match due {
            None => woken.await,
            Some(at) => {
                tokio::select! {
                    () = woken => {}
                    () = self.host.sleep_until(at) => {}
                }
            }
        }
    }

    // -- the human's publish --------------------------------------------

    /// What [`Self::publish`] would sign, for the human to check
    /// (`preview`): [`super::preview`] over the configured directories, the
    /// listings kept and the warnings' counts, with `fetch` reading an owner
    /// domain's file. Nothing is registered, signed or sent but that fetch,
    /// and the manager's lock isn't taken, as the Python's isn't.
    ///
    /// # Errors
    ///
    /// [`ApiError`]: the draft's checks and `listing_exists`; the store's.
    pub async fn preview(
        &self,
        body: &Map<String, Value>,
        fetch: impl AsyncFnOnce(&str) -> crate::ownerfile::OwnerFetch,
    ) -> Result<Value> {
        let ctx = DraftContext {
            directories: self.host.directories(),
            relay_host: self.host.relay_host(),
            identity: self.host.identity(),
            now: unsigned(self.now()),
        };
        let all = self.store().transaction(|tx| listings::all(tx))?;
        let active = self.host.active_groups()?;
        let enabled = self.host.rules_enabled()?;
        Ok(super::preview(body, ctx, &all, active, enabled, fetch).await?)
    }

    /// The human's publish (`publish`): the draft checked against what the
    /// human approved (`content_sha256`), then, under the manager's lock, a
    /// fresh door registered, the listing signed and posted. A directory
    /// that doesn't answer is retried by the worker with the same bytes
    /// (`retrying`); a refusal is an [`ApiError`] with the directory's code.
    ///
    /// The local API calls this for the human token only: an agent can't
    /// publish.
    ///
    /// # Errors
    ///
    /// [`ApiError`]: the draft's checks, `card_changed`, `listing_exists`,
    /// and a refusal; the store's, the relay's, the core's and the
    /// failpoints' failures.
    pub async fn publish(&self, body: &Map<String, Value>) -> Result<Value> {
        let identity = self.host.identity();
        let ctx = DraftContext {
            directories: self.host.directories(),
            relay_host: self.host.relay_host(),
            identity,
            now: unsigned(self.now()),
        };
        let draft = super::draft(body, ctx)?;
        let Some(sha) = body.get("content_sha256").and_then(Value::as_str) else {
            return Err(
                ApiError::new(400, "bad_request", "content_sha256 must be a string").into(),
            );
        };
        if sha != draft.sha256() {
            let message =
                "the card, the token or the directory changed since it was shown; preview again";
            return Err(ApiError::new(409, "card_changed", message).into());
        }
        let withdrawals = self.withdrawals.load(Ordering::SeqCst);
        let (row, outcome) = {
            let _pass = self.lock.lock().await;
            // Asked for before this publish, which is the later word.
            self.take_withdrawals()?;
            let all = self.store().transaction(|tx| listings::all(tx))?;
            super::single(&all, &draft)?;
            // One asked for while this waited comes after it: stored again.
            let withdraw = withdrawals != self.withdrawals.load(Ordering::SeqCst);
            let row = self.begin(&draft, withdraw).await?;
            let outcome = self.round_locked(&row, true).await?;
            (self.refresh(&row)?, outcome)
        };
        self.wake();
        let doors = self.doors_of(Some(&row.directory), Some(&row.name))?;
        let door = doors
            .iter()
            .rev()
            .find(|d| d.state == "current" || PENDING_DOOR.contains(&d.state.as_str()));
        let retrying = outcome == Outcome::Retrying;
        let warnings = super::warnings(
            self.host.active_groups()?,
            self.host.rules_enabled()?,
            &draft,
            unsigned(self.now()),
        );
        Ok(json!({
            "directory": row.directory,
            "name": row.name,
            "url": plan::url(&row),
            "seq": if retrying { row.max_signed_seq } else { row.seq },
            "state": row.state,
            "door_expires_at": door.map(|d| d.expires_at),
            "renews_at": row.next_renewal_at,
            "token_expires_at": row.token_expires_at,
            "owner_domain": row.owner_domain,
            "owner_state": row.owner_state,
            "warnings": warnings.iter().map(Warning::to_json).collect::<Vec<_>>(),
            "retrying": retrying,
        }))
    }

    /// Record the approved text and token as `publishing`, with the state
    /// to go back to if this publish fails (`_begin`); a door still waiting
    /// from an earlier attempt is closed. `withdraw` stores a withdrawal to
    /// follow it ([`plan::request_withdrawal`]).
    async fn begin(&self, draft: &Draft, withdraw: bool) -> Result<ListingRow> {
        let (host, name, now) = (draft.entry.host.as_str(), draft.name.as_str(), self.now());
        let prev = self
            .store()
            .transaction(|tx| listings::get(tx, host, name))?;
        let stale: Vec<DoorRow> = self
            .doors_of(Some(host), Some(name))?
            .into_iter()
            .filter(|d| PENDING_DOOR.contains(&d.state.as_str()))
            .collect();
        let token = String::from_utf8_lossy(&draft.token).into_owned();
        let (restore_state, restore_renewal_at) = match &prev {
            // A republish over a retry keeps what the retry would go back to.
            Some(p) if p.state == "publishing" => (p.restore_state.clone(), p.restore_renewal_at),
            Some(p) => (Some(p.state.clone()), p.next_renewal_at),
            None => (Some("refused".to_owned()), None),
        };
        let token_warned = match &prev {
            Some(p) if p.token == token => p.token_warned,
            _ => 0,
        };
        let row = ListingRow {
            directory: host.to_owned(),
            name: name.to_owned(),
            state: "publishing".into(),
            content: String::from_utf8_lossy(&draft.content).into_owned(),
            token,
            token_expires_at: signed(draft.token_info.grant.expires_at),
            owner_domain: draft.owner_domain.clone(),
            pending: None,
            pending_door: None,
            next_renewal_at: None,
            retry_at: None,
            attempts: 0,
            failing_since: None,
            last_error: None,
            token_warned,
            restore_state,
            restore_renewal_at,
            created_at: prev.as_ref().map_or(now, |p| p.created_at),
            updated_at: now,
            // What the row had, or nothing yet.
            seq: prev.as_ref().map_or(0, |p| p.seq),
            max_signed_seq: prev.as_ref().map_or(0, |p| p.max_signed_seq),
            published: prev.as_ref().and_then(|p| p.published.clone()),
            published_sha256: prev.as_ref().and_then(|p| p.published_sha256.clone()),
            published_at: prev.as_ref().and_then(|p| p.published_at),
            owner_state: prev.as_ref().and_then(|p| p.owner_state.clone()),
            stale_since: prev.as_ref().and_then(|p| p.stale_since),
        };
        self.store().transaction(|tx| {
            listings::put(tx, &row)?;
            if withdraw {
                plan::request_withdrawal(tx, &row)?;
            }
            Ok(())
        })?;
        for door in &stale {
            self.close_door(door).await?;
        }
        self.refresh(&row)
    }
}

/// When the worker runs again after a pass at `now` that said the next
/// thing is `due` (or `failed`, retried after the backoff). Work due at once runs at once, but a pass that makes no
/// progress can't spin: after [`MAX_IDLE_PASSES`] in a row, the worker
/// pauses a second.
#[allow(clippy::cast_precision_loss)] // Unix seconds fit in an f64
pub(crate) fn after_pass(
    now: i64,
    due: Option<i64>,
    failed: bool,
    backoff: &mut Backoff,
    busy: &mut u32,
) -> Option<f64> {
    let now = now as f64;
    let mut due = if failed {
        Some(now + backoff.next_delay())
    } else {
        backoff.reset();
        due.map(|d| d as f64)
    };
    *busy = if due.is_some_and(|d| d <= now) {
        *busy + 1
    } else {
        0
    };
    if *busy > MAX_IDLE_PASSES {
        due = Some(now + 1.0);
        *busy = 0;
    }
    due
}

#[cfg(all(test, feature = "native"))]
mod tests;
