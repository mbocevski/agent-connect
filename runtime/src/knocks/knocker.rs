//! The knocker's side of knocking (`KnockService`'s knocks, SPEC 6.6.2,
//! 6.6.6): a knock built by the core on a listing checked again, queued for
//! the relay, sent, and ended when it fails, lapses or is answered.
//!
//! Only a Welcome answers a knock: nothing tells the knocker it was refused
//! or dropped. A knock waits until `gives_up_at`, its secret (the welcome
//! secret and the KeyPackage's private keys) kept only while it waits.

use agentconnect_core::Error as CoreError;
use agentconnect_core::encoding::b64;
use agentconnect_core::knock::Knock;
use agentconnect_core::rng::Rng;
use serde_json::{Value, json};

use super::{Checked, KnockerHost, LookupError, Lookups, check_claim, relay_code};
use crate::emit::{self, Causes, Event, Recording};
use crate::errors::ApiError;
use crate::inbound::Failure;
use crate::platform::{FailpointError, StorageError, Tx};
use crate::pyjson::Json;
use crate::relay::RelayError;
use crate::send::{BoxFuture, Stop};
use crate::store::sent::{self, SentKnock};
use crate::store::{kv, outbox};
use crate::tokens::Human;

/// A knock lapses `ts` + this (SPEC 6.6.4, `LAPSE_SECS`).
pub const LAPSE_SECS: i64 = 3_600;
/// A queued knock this close to its lapse isn't sent (`SEND_STALE_SECS`).
pub const SEND_STALE_SECS: i64 = 300;
/// One knock per door and sender in 10 minutes (SPEC 8.3,
/// `DOOR_REPEAT_SECS`).
pub const DOOR_REPEAT_SECS: i64 = 600;
const HOUR_SECS: i64 = 3_600;
/// Where the owner domain this daemon's knocks claim is kept (`CLAIM_KEY`).
pub const CLAIM_KEY: &str = "knock/owner_domain";
/// The relay's `rate_limited` details that refused a frame before reading
/// it (SPEC 8.2): nothing was charged or delivered (`NOT_PROCESSED`).
const NOT_PROCESSED: [&str; 2] = ["frame rate exceeded", "send rate exceeded"];

/// What sending a knock needs from the runtime besides its lookups.
pub trait KnockSender: KnockerHost {
    /// Whether the agent may knock (`config.knock_agent_may_knock`).
    fn agent_may_knock(&self) -> bool;
    /// Knocks that may wait for an answer at once (`knock_max_outgoing`).
    fn max_outgoing(&self) -> i64;
    /// Knocks in an hour (`knock_per_hour`).
    fn per_hour(&self) -> i64;
    /// The name a knock is sent under unless given (`config.display_name`).
    fn display_name(&self) -> String;
    /// This runtime's mailbox.
    fn mailbox(&self) -> String;
    /// A new relay message id (`new_msg_id`).
    fn new_msg_id(&self) -> String;
    /// The core's knock (`client.create_knock`): the sealed knock and the
    /// knock to keep, at `ts`.
    ///
    /// # Errors
    ///
    /// The core's.
    fn create_knock(
        &self,
        door: (&[u8; 16], &[u8]),
        display_name: &str,
        note: Option<&str>,
        ts: u64,
        owner_domain: Option<&str>,
    ) -> Result<(Vec<u8>, Knock), CoreError>;
    /// Delete a knock's KeyPackage private keys (`client.forget_knock`).
    ///
    /// # Errors
    ///
    /// The core's.
    fn forget_knock(&self, knock: &Knock) -> Result<(), CoreError>;
    /// A failpoint (`failpoints.hit`), for tests.
    ///
    /// # Errors
    ///
    /// The failpoint's.
    fn failpoint(&self, name: &str) -> Result<(), FailpointError>;
    /// The engine's events.
    fn events(&self) -> &dyn Recording;
    /// The random source an event's id may need.
    fn rng(&self) -> &Rng;
    /// Tell the adapters of `events` once the transaction under way commits
    /// (`_notify_soon`).
    fn notify_soon(&self, events: Vec<Event>);
    /// Wake the outbox once the transaction under way commits.
    fn wake_outbox(&self);
    /// Wake the knock timer.
    fn wake(&self);
    /// Something changed (`_pulse`).
    fn pulse(&self);
    /// Send `frame` to the relay and wait for its answer (`_request`);
    /// `on_sent` runs once the frame reached the socket.
    fn request<'a>(
        &'a self,
        frame: Value,
        msg_id: &'a str,
        on_sent: Box<dyn FnOnce() + Send + 'a>,
    ) -> BoxFuture<'a, Result<(), RelayError>>;
    /// Open a knock-wrapped Welcome under `knock`'s secret
    /// (`PendingKnock.unwrap_welcome`).
    ///
    /// # Errors
    ///
    /// The core's: it isn't this knock's.
    fn unwrap_welcome(&self, knock: &Knock, wrapped: &[u8]) -> Result<(), CoreError>;
    /// The core's journalled join of a knock's Welcome (`client.join_knock`),
    /// the listing's `(identity, name)` expected: the group's id.
    ///
    /// # Errors
    ///
    /// The core's.
    fn join_knock(
        &self,
        knock: &Knock,
        expected: (&str, &str),
        wrapped: &[u8],
        journal: (&str, &[u8]),
        known: &[Vec<u8>],
    ) -> Result<Vec<u8>, CoreError>;
    /// A joined group's name and purpose (`client.meta`).
    ///
    /// # Errors
    ///
    /// The core's.
    fn group_meta(&self, gid: &[u8]) -> Result<(String, String), CoreError>;
    /// A joined group's epoch (`client.epoch`).
    ///
    /// # Errors
    ///
    /// The core's.
    fn group_epoch(&self, gid: &[u8]) -> Result<i64, CoreError>;
    /// The adapter a new group uses (`config.default_adapter`).
    fn default_adapter(&self) -> String;
    /// Read a group's members and state from the core (`_refresh`), in `tx`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn refresh(&self, tx: &mut dyn Tx, group_id: &str) -> Result<(), StorageError>;
    /// Tell the group what this daemon can do (`send_capabilities`).
    fn send_capabilities(&self, group_id: &str);
    /// Send this daemon's Agent Card to `to` (`_send_card`).
    fn send_card(&self, group_id: &str, to: &[&str]);
    /// Consume a journal entry (`client.journal_consume`); a failure is
    /// suppressed, as the Python's is.
    fn journal_consume(&self, key: &str);
    /// Ack the relay's message (`_ack`).
    fn ack(&self, msg_id: &str);
    /// The knocks whose join the core journalled and hasn't consumed
    /// (`client.journal_pending`'s contexts' `knock_id`).
    ///
    /// # Errors
    ///
    /// The core's.
    fn journal_pending_knocks(&self) -> Result<Vec<String>, CoreError>;
}

/// What sending a knock's frame came to (`send_frame`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// The relay took it.
    Done,
    /// The knock failed (or wasn't one to send).
    Failed,
}

/// The knocker's side: its lookups, and the knocks it sends.
pub struct Knocks<H> {
    lookups: Lookups<H>,
    /// One knock built at a time (`_knock_lock`).
    lock: tokio::sync::Mutex<()>,
    /// A Welcome taken and a lapse run one at a time, as the Python's one
    /// event loop runs them: a knock is never lapsed while its Welcome is
    /// being joined.
    ///
    /// Lock order: this lock first, then the store. It is taken (by
    /// [`Knocks::ends`]) before any store transaction of `on_welcome` and
    /// `lapse_due`, and neither is called while a store transaction is
    /// held: the knock timer's pass calls `lapse_due` between its
    /// transactions, and the inbound route calls `on_welcome` between its.
    ends: std::sync::Mutex<()>,
}

/// A knock's options, as the route takes them.
#[derive(Clone, Default)]
pub struct KnockOptions<'a> {
    /// The listing as it was shown, which it must still be.
    pub listing_sha256: Option<&'a str>,
    /// The name to send it under.
    pub display_name: Option<&'a str>,
    /// Its note.
    pub note: Option<&'a str>,
    /// Whether to check the listing's owner domain.
    pub domain_check: Option<bool>,
    /// An owner domain to claim, the human's only.
    pub owner_domain: Option<&'a str>,
}

// The note is the knocker's own words: never shown.
crate::redact::redacting_debug!(KnockOptions<'a> {
    shown: [listing_sha256, display_name, domain_check, owner_domain],
    hidden: [note],
});

fn api(status: u16, code: &str, message: impl Into<String>) -> LookupError {
    ApiError::new(status, code, message).into()
}

fn stored(e: StorageError) -> LookupError {
    LookupError::Storage(e)
}

impl<H: KnockSender> Knocks<H> {
    /// The knocker's side over `lookups`.
    pub fn new(lookups: Lookups<H>) -> Self {
        Self {
            lookups,
            lock: tokio::sync::Mutex::new(()),
            ends: std::sync::Mutex::new(()),
        }
    }

    /// The lookups.
    pub fn lookups(&self) -> &Lookups<H> {
        &self.lookups
    }

    fn host(&self) -> &H {
        self.lookups.host()
    }

    /// Whether a knock waits for an answer (`waiting`).
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn waiting(&self) -> Result<bool, StorageError> {
        self.host()
            .store()
            .transaction(|tx| Ok(!sent::in_states(tx, &["queued", "sent"])?.is_empty()))
    }

    /// This runtime's own knocks, oldest first (`knocks`), each with what
    /// it knocked on: the listing's name, its owner's fingerprint and owner
    /// state, and its card's name and description (the listing owner's
    /// text, untrusted). A knock the agent started is readable by its human
    /// afterwards (SPEC 6.6.2).
    ///
    /// # Errors
    ///
    /// The store's; [`StorageError::Corrupt`] for a kept listing or
    /// identity that doesn't read back.
    pub fn knocks(&self) -> Result<Json, StorageError> {
        let rows = self
            .host()
            .store()
            .transaction(|tx| sent::in_states(tx, &[]))?;
        let mut out = Vec::with_capacity(rows.len());
        for k in rows {
            let listing = agentconnect_core::listing::SignedListing::from_bytes(&k.listing)
                .map_err(|_| StorageError::Corrupt("knocks.listing".into()))?;
            let fingerprint = crate::trust::identity_fingerprint(&k.identity)
                .map_err(|_| StorageError::Corrupt("knocks.identity".into()))?;
            let card = listing.card();
            out.push(obj(vec![
                ("knock_id", s(&k.knock_id)),
                ("directory", s(&k.directory)),
                ("name", s(&k.name)),
                ("fingerprint", s(&fingerprint)),
                ("owner_state", s(&k.owner_state)),
                ("display_name", s(&card.name)),
                ("description", s(&card.description)),
                ("status", s(&k.status)),
                ("created_at", n(k.created_at)),
                ("gives_up_at", n(k.gives_up_at)),
                ("group_id", k.group_id.as_deref().map_or(Json::Null, s)),
            ]));
        }
        Ok(Json::Array(out))
    }

    /// Knock on a listing (`knock`, SPEC 6.6.2): checked again, then built
    /// by the core and queued. It waits for an answer until `gives_up_at`;
    /// only a Welcome is an answer. It claims the human's owner domain, or
    /// `owner_domain`, which only the human names. The agent knocks only
    /// where the config lets it.
    ///
    /// # Errors
    ///
    /// An answer for the local API, or the store's.
    pub async fn knock(
        &self,
        human: Option<&Human<'_>>,
        reference: &str,
        options: &KnockOptions<'_>,
    ) -> Result<Json, LookupError> {
        if human.is_none() && !self.host().agent_may_knock() {
            return Err(api(
                403,
                "human_only",
                "knocking needs the human token here",
            ));
        }
        if options.owner_domain.is_some() && human.is_none() {
            return Err(api(
                403,
                "human_only",
                "only the human claims an owner domain",
            ));
        }
        let claim = match options.owner_domain {
            Some(domain) => Some(domain.to_owned()),
            None => self.claim().map_err(stored)?,
        };
        if let Some(domain) = &claim {
            check_claim(domain)?;
        }
        let _guard = self.lock.lock().await;
        self.knock_locked(reference, options, claim.as_deref())
            .await
    }

    fn claim(&self) -> Result<Option<String>, StorageError> {
        self.host().store().transaction(|tx| kv::get(tx, CLAIM_KEY))
    }

    /// **Human-only.** The owner domain this daemon's knocks claim
    /// (`claimed_domain`). The agent can't read it without the human's
    /// proof:
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::knocks::knocker::{KnockSender, Knocks};
    ///
    /// fn agent<H: KnockSender>(knocks: &Knocks<H>) {
    ///     let _ = knocks.claimed_domain();
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn claimed_domain(&self, _human: &Human<'_>) -> Result<Value, StorageError> {
        Ok(json!({"owner_domain": self.claim()?}))
    }

    /// **Human-only.** Claim `domain` on every knock from now on (`None`
    /// stops), `claim_domain`. The claim is a pointer: a door owner's rule
    /// trusts it only once that domain's file vouches for this identity
    /// (SPEC 6.6.2, 13.2.4). The agent can't set it without the human's
    /// proof:
    ///
    /// ```compile_fail,E0061
    /// use agentconnect_runtime::knocks::knocker::{KnockSender, Knocks};
    ///
    /// fn agent<H: KnockSender>(knocks: &Knocks<H>) {
    ///     let _ = knocks.claim_domain(Some("example.com"));
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// `400 bad_request` for a domain not in the SPEC §13.1.1 form; the
    /// store's.
    pub fn claim_domain(
        &self,
        human: &Human<'_>,
        domain: Option<&str>,
    ) -> Result<Value, LookupError> {
        if let Some(domain) = domain {
            check_claim(domain)?;
        }
        self.host()
            .store()
            .transaction(|tx| match domain {
                None => kv::delete(tx, CLAIM_KEY),
                Some(domain) => kv::set(tx, CLAIM_KEY, domain),
            })
            .map_err(stored)?;
        self.claimed_domain(human).map_err(stored)
    }

    /// The knocks waiting and the hour's (`_limits`).
    fn limits(&self, now: i64) -> Result<(), LookupError> {
        let host = self.host();
        let (waiting, hour) = host
            .store()
            .transaction(|tx| {
                Ok((
                    i64::try_from(sent::in_states(tx, &["queued", "sent"])?.len())
                        .unwrap_or(i64::MAX),
                    sent::since(tx, now - HOUR_SECS, None)?,
                ))
            })
            .map_err(stored)?;
        if waiting >= host.max_outgoing() {
            let max = host.max_outgoing();
            return Err(api(
                429,
                "too_many_knocks",
                format!("{max} knocks already wait for an answer"),
            ));
        }
        if hour >= host.per_hour() {
            return Err(api(
                429,
                "rate_limited",
                "over this runtime's knocks per hour",
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // the Python's one method
    async fn knock_locked(
        &self,
        reference: &str,
        options: &KnockOptions<'_>,
        claim: Option<&str>,
    ) -> Result<Json, LookupError> {
        let host = self.host();
        let (entry, name) = self.lookups.reference(reference)?;
        let now = host.now();
        self.limits(now)?;
        let checked = match self.lookups.cached(options.listing_sha256) {
            Some(c)
                if (c.entry.host.as_str(), c.name.as_str())
                    == (entry.host.as_str(), name.as_str()) =>
            {
                let listing = self.lookups.verified(&entry, &name, c.listing.bytes())?;
                Checked { listing, ..c }
            }
            _ => self.lookups.check(reference, options.domain_check).await?,
        };
        let sha = checked.sha256();
        if options.listing_sha256.is_some_and(|want| want != sha) {
            return Err(api(
                409,
                "listing_changed",
                "the listing changed since it was shown; inspect it again",
            ));
        }
        let params = checked.listing.params();
        let Some(door) = params.door.as_ref() else {
            return Err(api(409, "door_closed", "the listing has no open door"));
        };
        let door_id = b64(&door.id);
        let (pending, repeated) = host
            .store()
            .transaction(|tx| {
                Ok((
                    sent::in_states(tx, &["queued", "sent"])?,
                    sent::since(tx, now - DOOR_REPEAT_SECS, Some(&door_id))?,
                ))
            })
            .map_err(stored)?;
        if pending
            .iter()
            .any(|k| k.door_id == door_id || (k.directory == entry.host && k.name == name))
        {
            return Err(api(
                409,
                "already_pending",
                "a knock on this listing waits already",
            ));
        }
        if repeated > 0 {
            return Err(api(429, "rate_limited", "one knock per door in 10 minutes"));
        }
        let shown = options
            .display_name
            .map_or_else(|| host.display_name(), str::to_owned);
        let (sealed, knock) = host
            .create_knock(
                (&door.id, &door.key),
                &shown,
                options.note,
                u64::try_from(now).unwrap_or(0),
                claim,
            )
            .map_err(|e| match e.kind().as_str() {
                "bad_door_key" | "key_length" => api(
                    422,
                    "listing_invalid",
                    "the listing's door key is not usable",
                ),
                _ => api(400, "bad_request", format!("display name or note: {e}")),
            })?;
        let knock_id = b64(&knock.knock_id);
        let msg_id = host.new_msg_id();
        // In the Python's key order: the stored payload is its text.
        let env = obj(vec![
            ("v", n(0)),
            ("kind", s("knock")),
            ("door_id", s(&door_id)),
            ("msg_id", s(&msg_id)),
            ("sender", s(&host.mailbox())),
            ("ct", s(&b64(&sealed))),
        ]);
        let owner_domain = checked.owner["domain"].as_str().map(str::to_owned);
        let owner_state = checked.owner["state"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let gives_up_at = i64::try_from(knock.gives_up_at()).unwrap_or(i64::MAX);
        let summary = vec![
            ("directory", s(&entry.host)),
            ("name", s(&name)),
            ("identity", s(&params.identity)),
            ("fingerprint", s(&checked.listing.fingerprint())),
        ];
        let row = SentKnock {
            knock_id: knock_id.clone(),
            directory: entry.host.clone(),
            name: name.clone(),
            identity: params.identity.clone(),
            door_id: door_id.clone(),
            listing: checked.listing.bytes().to_vec(),
            listing_sha256: sha,
            owner_domain: owner_domain.clone(),
            owner_state: owner_state.clone(),
            display_name: shown,
            msg_id: msg_id.clone(),
            ts: i64::try_from(knock.ts).unwrap_or(i64::MAX),
            gives_up_at,
            created_at: now,
            status: "queued".into(),
            ..SentKnock::default()
        };
        let mut batch = Vec::new();
        let queued = host
            .failpoint("knock_send.after_core")
            .map_err(|e| StorageError::Backend(e.to_string()))
            .and_then(|()| {
                crate::after_commit::transaction(|| {
                    host.store().transaction(|tx| {
                        sent::add(tx, &row, &knock.to_json())?;
                        let payload = obj(vec![
                            (
                                "frame",
                                obj(vec![
                                    ("t", s("knock")),
                                    ("door_id", s(&door_id)),
                                    ("env", env.clone()),
                                ]),
                            ),
                            ("msg_id", s(&msg_id)),
                            ("knock_id", s(&knock_id)),
                        ]);
                        outbox::enqueue(tx, "frame", None, &payload, now)?;
                        host.wake_outbox();
                        let mut data = summary.clone();
                        data.extend([
                            ("knock_id", s(&knock_id)),
                            ("owner_state", s(&owner_state)),
                            ("gives_up_at", n(gives_up_at)),
                        ]);
                        let cause = format!("knock={knock_id}/sent");
                        record(host, tx, &mut batch, "knock_sent", &cause, &obj(data))
                    })
                })
            });
        if let Err(e) = queued {
            // The core's KeyPackage goes with the knock that wasn't kept.
            let _ = host.forget_knock(&knock);
            return Err(stored(e));
        }
        host.notify_soon(batch);
        tracing::info!("knock_queued");
        host.wake();
        Ok(obj(vec![
            ("knock_id", s(&knock_id)),
            ("status", s("queued")),
            ("gives_up_at", n(gives_up_at)),
            ("listing", obj(summary)),
            (
                "owner",
                obj(vec![
                    ("domain", owner_domain.as_deref().map_or(Json::Null, s)),
                    ("state", s(&owner_state)),
                ]),
            ),
            ("owner_domain", claim.map_or(Json::Null, s)),
        ]))
    }

    /// The outbox's `knock` frame (`send_frame`). What the relay answers
    /// decides the knock (SPEC 6.6.6, 8.3); a dropped connection leaves it
    /// queued, and it is sent again under the same `msg_id`.
    ///
    /// # Errors
    ///
    /// A [`Stop`]: not now (the relay refused the frame before reading it,
    /// or the link is down), the row is tried again.
    pub async fn send_frame(&self, payload: &Json) -> Result<Sent, Stop> {
        let host = self.host();
        let knock_id = match field(payload, "knock_id") {
            Some(Json::String(id)) => id.clone(),
            _ => String::new(),
        };
        let k = host
            .store()
            .transaction(|tx| sent::get(tx, &knock_id))
            .map_err(|_| Stop::Transient)?;
        let Some(k) = k.filter(|k| matches!(k.status.as_str(), "queued" | "sent")) else {
            return Ok(Sent::Failed);
        };
        if host.now() >= k.ts + LAPSE_SECS - SEND_STALE_SECS {
            self.fail(&k, "stale").map_err(|_| Stop::Transient)?;
            return Ok(Sent::Failed);
        }
        let resent = k.sent_once;
        let frame = field(payload, "frame").map_or(Value::Null, Value::from);
        let msg_id = match field(payload, "msg_id") {
            Some(Json::String(id)) => id.clone(),
            _ => String::new(),
        };
        let written = {
            let knock_id = knock_id.clone();
            move || {
                // The frame reached the socket: from now on it may have
                // arrived.
                if !resent {
                    let _ = host
                        .store()
                        .transaction(|tx| sent::set_sent_once(tx, &knock_id));
                }
            }
        };
        match host.request(frame, &msg_id, Box::new(written)).await {
            Ok(()) => {}
            Err(RelayError::Refused { code, detail, .. }) => {
                if code == "rate_limited" && NOT_PROCESSED.contains(&detail.as_str()) {
                    // Refused before the relay looked at the knock: not now;
                    // the outbox pauses and sends it again.
                    tracing::info!(code = %code, "knock_retry");
                    return Err(Stop::RateLimited);
                }
                // The relay answers any retry within 10 minutes with
                // rate_limited, whether or not the first copy was delivered.
                if !(code == "rate_limited" && resent) {
                    let code = relay_code(&code);
                    tracing::info!(code, "knock_not_sent");
                    self.fail(&k, code).map_err(|_| Stop::Transient)?;
                    return Ok(Sent::Failed);
                }
            }
            Err(RelayError::NotConnected(_)) => return Err(Stop::NotConnected),
            Err(_) => return Err(Stop::Transient),
        }
        if k.status == "queued" {
            host.store()
                .transaction(|tx| sent::set_status(tx, &knock_id, "sent"))
                .map_err(|_| Stop::Transient)?;
        }
        tracing::info!("knock_sent");
        host.pulse();
        Ok(Sent::Done)
    }

    /// Delete a knock's KeyPackage private keys (`_forget`, SPEC 6.6.6).
    fn forget(&self, knock_id: &str) -> Result<(), StorageError> {
        let host = self.host();
        let Some(secret) = host.store().transaction(|tx| sent::secret(tx, knock_id))? else {
            return Ok(());
        };
        if let Ok(knock) = Knock::from_json(&secret) {
            let _ = host.forget_knock(&knock);
        }
        Ok(())
    }

    /// The knock failed (`_fail`).
    fn fail(&self, k: &SentKnock, code: &str) -> Result<(), Failure> {
        self.end(
            k,
            "failed",
            "knock_failed",
            vec![("code", s(code))],
            Some(code),
        )
    }

    /// The knock is over (`_end`): its keys forgotten, its row ended, and
    /// the agent told once that commits.
    ///
    /// # Errors
    ///
    /// The store's, or the event's.
    pub fn end(
        &self,
        k: &SentKnock,
        status: &str,
        kind: &str,
        data: Vec<(&str, Json)>,
        reason: Option<&str>,
    ) -> Result<(), Failure> {
        let host = self.host();
        let knock_id = k.knock_id.as_str();
        self.forget(knock_id).map_err(emit::stored)?;
        let mut batch = Vec::new();
        let mut failed = None;
        let done = crate::after_commit::transaction(|| {
            host.store().transaction(|tx| {
                if sent::end(tx, knock_id, status, host.now(), reason, None)? {
                    let mut fields = vec![("knock_id", s(knock_id))];
                    fields.extend(data);
                    let cause = format!("knock={knock_id}/{status}");
                    if let Err(e) =
                        record_event(host, tx, &mut batch, None, kind, Some(&cause), &obj(fields))
                    {
                        failed = Some(e);
                        return Err(StorageError::Backend("rolled back".into()));
                    }
                }
                Ok(())
            })
        });
        if let Some(f) = failed {
            return Err(f);
        }
        done.map_err(emit::stored)?;
        host.notify_soon(batch);
        Ok(())
    }
}

impl<H: KnockSender> Knocks<H> {
    /// The Welcome-and-lapse lock (`ends`), taken before any store
    /// transaction. When another holds it, the failpoint `waiting` is hit
    /// before this waits, so a test sees the wait. It guards no data, only
    /// the order: a panic elsewhere doesn't stop it.
    fn ends(&self, host: &H, waiting: &str) -> Result<std::sync::MutexGuard<'_, ()>, Failure> {
        match self.ends.try_lock() {
            Ok(guard) => Ok(guard),
            Err(std::sync::TryLockError::Poisoned(p)) => Ok(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {
                host.failpoint(waiting)
                    .map_err(|e| failed(&e.to_string()))?;
                Ok(self
                    .ends
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner))
            }
        }
    }

    /// Try a Welcome no pending join opened against each waiting knock
    /// (`on_welcome`, SPEC 6.6.5): the group joined, or `None` (the caller
    /// records and acks it). A knock past its deadline is skipped before
    /// its Welcome is opened.
    ///
    /// # Errors
    ///
    /// A transient failure: the Welcome waits, unacked.
    pub fn on_welcome(&self, env: &Value, wrapped: &[u8]) -> Result<Option<String>, Failure> {
        let host = self.host();
        let _ends = self.ends(host, "knock_welcome.waiting")?;
        let msg_id = env["msg_id"].as_str().unwrap_or_default().to_owned();
        let now = host.now();
        let waiting = host
            .store()
            .transaction(|tx| sent::in_states(tx, &["queued", "sent"]))
            .map_err(emit::stored)?;
        for k in waiting {
            let secret = host
                .store()
                .transaction(|tx| sent::secret(tx, &k.knock_id))
                .map_err(emit::stored)?;
            let Some(secret) = secret.filter(|_| now <= k.gives_up_at) else {
                continue; // past the deadline: dropped before it is unwrapped
            };
            let Ok(knock) = Knock::from_json(&secret) else {
                continue;
            };
            if host.unwrap_welcome(&knock, wrapped).is_err() {
                continue;
            }
            host.failpoint("knock_welcome.before_core")
                .map_err(|e| failed(&e.to_string()))?;
            let key = crate::envelope::journal_key(&crate::envelope::inbox_sender(env), &msg_id);
            let context = crate::journal::context(env, true, None, Some(&k.knock_id));
            // A knock makes a new group: a Welcome for a group id this
            // daemon knows is another group reusing it.
            let known = host
                .store()
                .transaction(|tx| crate::store::groups::all(tx))
                .map_err(emit::stored)?
                .iter()
                .filter_map(|g| agentconnect_core::encoding::b64_decode(&g.group_id, "group").ok())
                .collect::<Vec<_>>();
            let joined = host.join_knock(
                &knock,
                (&k.identity, &k.name),
                wrapped,
                (&key, &context),
                &known,
            );
            let gid = match joined {
                Ok(gid) => gid,
                Err(e) => {
                    self.join_failed(&k, &e)?;
                    return Ok(None);
                }
            };
            host.failpoint("knock_welcome.after_core")
                .map_err(|e| failed(&e.to_string()))?;
            return self.finish_welcome(env, &k.knock_id, &gid, None).map(Some);
        }
        Ok(None)
    }

    /// A Welcome the core wouldn't join (`_join_failed`): not now, consumed
    /// already, lapsed, or not the listed identity's new group.
    fn join_failed(&self, k: &SentKnock, e: &CoreError) -> Result<(), Failure> {
        match e.kind().as_str() {
            "transient" => Err(failed("AgentConnectError")),
            // Journalled and consumed: recorded already.
            "duplicate" => Ok(()),
            "expired" => self.end(
                k,
                "lapsed",
                "knock_lapsed",
                vec![("directory", s(&k.directory)), ("name", s(&k.name))],
                None,
            ),
            kind => {
                // It opened under this knock's secret but isn't the listed
                // identity's new group: the owner is broken or the knock key
                // leaked. The KeyPackage is spent, so the knock ends.
                tracing::warn!(kind, "knock_welcome_mismatch");
                let host = self.host();
                emit::emit(
                    host.events(),
                    None,
                    "relay_misbehaviour",
                    Some(&format!("knock={}/mismatch", k.knock_id)),
                    &obj(vec![("reason", s("knock_welcome_mismatch"))]),
                    &mut Causes::default(),
                    host.rng(),
                    None,
                )?;
                self.fail(k, "welcome_invalid")
            }
        }
    }

    /// Knocks with no Welcome by `gives_up_at` lapse (`lapse_due`): "no
    /// answer", which says nothing about why (SPEC 6.6.6). A knock whose
    /// join the core journalled is finished by the journal's replay
    /// instead.
    ///
    /// # Errors
    ///
    /// The store's, the core's, or an event's.
    pub fn lapse_due(&self) -> Result<(), Failure> {
        let host = self.host();
        let _ends = self.ends(host, "knock_lapse.waiting")?;
        let now = host.now();
        let journalled = host
            .journal_pending_knocks()
            .map_err(|e| failed(e.kind().as_str()))?;
        let waiting = host
            .store()
            .transaction(|tx| sent::in_states(tx, &["queued", "sent"]))
            .map_err(emit::stored)?;
        for k in waiting {
            if now >= k.gives_up_at && !journalled.contains(&k.knock_id) {
                self.end(
                    &k,
                    "lapsed",
                    "knock_lapsed",
                    vec![("directory", s(&k.directory)), ("name", s(&k.name))],
                    None,
                )?;
                tracing::info!("knock_lapsed");
            }
        }
        Ok(())
    }

    /// Finish a knock join the core journalled and nothing finished, from
    /// the journal replay (`_replay_entry`): [`Knocks::finish_welcome`]
    /// under the Welcome-and-lapse lock, which `on_welcome` holds for its
    /// own, so a replayed join and a lapse never overlap. Waiting for the
    /// lock hits the failpoint `knock_welcome.replay_waiting`. A join
    /// finished already is recorded once: its entry is consumed and acked
    /// again, nothing else.
    ///
    /// # Errors
    ///
    /// As [`Knocks::finish_welcome`]: the entry stays pending.
    pub fn replay_welcome(
        &self,
        env: &Value,
        knock_id: &str,
        gid: &[u8],
        sender: Option<&str>,
    ) -> Result<String, Failure> {
        let host = self.host();
        let _ends = self.ends(host, "knock_welcome.replay_waiting")?;
        self.finish_welcome(env, knock_id, gid, sender)
    }

    /// Record a journalled knock join once, consume its entry and ack it
    /// (`finish_welcome`, ADR-004; also from the journal replay after a
    /// crash). `sender` keys its row and entry, if not the envelope's own
    /// (an entry an older daemon journalled).
    ///
    /// The caller holds the Welcome-and-lapse lock (`ends`): `on_welcome`
    /// does, and the journal replay comes through
    /// [`Knocks::replay_welcome`], which takes it.
    ///
    /// # Errors
    ///
    /// The store's, the core's, or an event's: the entry stays pending,
    /// to be finished again.
    pub fn finish_welcome(
        &self,
        env: &Value,
        knock_id: &str,
        gid: &[u8],
        sender: Option<&str>,
    ) -> Result<String, Failure> {
        let host = self.host();
        let sender = sender.map_or_else(|| crate::envelope::inbox_sender(env), str::to_owned);
        let msg_id = env["msg_id"].as_str().unwrap_or_default().to_owned();
        let group_id = b64(gid);
        let applied = host
            .store()
            .transaction(|tx| crate::store::inbox::state(tx, &sender, &msg_id))
            .map_err(emit::stored)?;
        if applied.is_none() {
            self.join_once(knock_id, gid, &group_id, (&sender, &msg_id))?;
        }
        host.journal_consume(&crate::envelope::journal_key(&sender, &msg_id));
        host.failpoint("knock_welcome.after_consume")
            .map_err(|e| failed(&e.to_string()))?;
        host.ack(&msg_id);
        host.pulse();
        tracing::info!("knock_joined");
        Ok(group_id)
    }

    /// The join's effects, in one transaction (`finish_welcome`'s body).
    #[allow(clippy::too_many_lines)] // the Python's one body
    fn join_once(
        &self,
        knock_id: &str,
        gid: &[u8],
        group_id: &str,
        (sender, msg_id): (&str, &str),
    ) -> Result<(), Failure> {
        let host = self.host();
        let core = |e: CoreError| failed(e.kind().as_str());
        let (name, purpose) = host.group_meta(gid).map_err(core)?;
        let epoch = host.group_epoch(gid).map_err(core)?;
        let mut batch = Vec::new();
        let mut forget = None;
        let mut failure = None;
        let done = crate::after_commit::transaction(|| {
            host.store().transaction(|tx| {
                let mut body = || -> Result<(), Result<StorageError, Failure>> {
                    let now = host.now();
                    let k = sent::get(tx, knock_id).map_err(Ok)?;
                    if crate::store::groups::get(tx, group_id)
                        .map_err(Ok)?
                        .is_none()
                    {
                        crate::store::membership::add(
                            tx,
                            &crate::store::membership::NewGroup {
                                group_id: group_id.to_owned(),
                                name: name.clone(),
                                purpose: purpose.clone(),
                                policy: Json::Object(Vec::new()),
                                adapter: host.default_adapter(),
                                status: "active".into(),
                                out_of_sync: false,
                                out_of_sync_reason: None,
                                epoch,
                                created_at: now,
                                last_own_commit_at: now,
                                msgs_since_commit: 0,
                                hidden: false,
                                origin: None,
                                adapters: None,
                                tier: false,
                            },
                        )
                        .map_err(Ok)?;
                    }
                    host.refresh(tx, group_id).map_err(Ok)?;
                    let mut data = vec![("knock_id", s(knock_id))];
                    if let Some(k) = &k {
                        let listing =
                            agentconnect_core::listing::SignedListing::from_bytes(&k.listing)
                                .map_err(|_| Ok(StorageError::Corrupt("knocks.listing".into())))?;
                        let identity = listing.params().identity.clone();
                        crate::store::membership::set_display_name(
                            tx,
                            group_id,
                            &host.me(),
                            &k.display_name,
                        )
                        .map_err(Ok)?;
                        // The listing's name: its owner's claim, shown
                        // unverified.
                        let shown: String = listing.card().name.chars().take(80).collect();
                        crate::store::membership::set_display_name(tx, group_id, &identity, &shown)
                            .map_err(Ok)?;
                        sent::add_listed_peer(
                            tx,
                            &sent::ListedPeer {
                                group_id: group_id.to_owned(),
                                identity: identity.clone(),
                                directory: k.directory.clone(),
                                name: k.name.clone(),
                                owner_domain: k.owner_domain.clone(),
                                owner_state: k.owner_state.clone(),
                                listing_sha256: k.listing_sha256.clone(),
                                recorded_at: now,
                            },
                        )
                        .map_err(Ok)?;
                        forget = sent::secret(tx, knock_id).map_err(Ok)?;
                        sent::joined(tx, knock_id, group_id, now).map_err(Ok)?;
                        data.extend([
                            (
                                "listing",
                                obj(vec![
                                    ("directory", s(&k.directory)),
                                    ("name", s(&k.name)),
                                    ("identity", s(&identity)),
                                ]),
                            ),
                            ("owner_state", s(&k.owner_state)),
                        ]);
                    }
                    crate::store::inbox::record(
                        tx,
                        sender,
                        msg_id,
                        Some(group_id),
                        "done",
                        now,
                        None,
                        None,
                    )
                    .map_err(Ok)?;
                    record_event(
                        host,
                        tx,
                        &mut batch,
                        Some(group_id),
                        "joined",
                        None,
                        &obj(data),
                    )
                    .map_err(Err)?;
                    host.send_capabilities(group_id);
                    host.send_card(group_id, &["*"]);
                    Ok(())
                };
                body().map_err(|e| match e {
                    Ok(e) => e,
                    Err(f) => {
                        failure = Some(f);
                        StorageError::Backend("rolled back".into())
                    }
                })
            })
        });
        if let Some(f) = failure {
            return Err(f);
        }
        done.map_err(emit::stored)?;
        host.notify_soon(batch);
        // The knock's KeyPackage goes once the join committed.
        if let Some(knock) = forget.and_then(|secret| Knock::from_json(&secret).ok()) {
            let _ = host.forget_knock(&knock);
        }
        Ok(())
    }
}

fn failed(reason: &str) -> Failure {
    Failure {
        kind: crate::inbound::Kind::Transient,
        group_id: None,
        reason: reason.to_owned(),
    }
}

/// Record one event in `tx`, to tell once it commits; a failure is the
/// store's.
fn record<H: KnockSender + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    batch: &mut Vec<Event>,
    kind: &str,
    cause: &str,
    data: &Json,
) -> Result<(), StorageError> {
    record_event(host, tx, batch, None, kind, Some(cause), data)
        .map_err(|f| StorageError::Backend(f.reason))
}

fn record_event<H: KnockSender + ?Sized>(
    host: &H,
    tx: &mut dyn Tx,
    batch: &mut Vec<Event>,
    group_id: Option<&str>,
    kind: &str,
    cause: Option<&str>,
    data: &Json,
) -> Result<(), Failure> {
    let recording = emit::InTx {
        tx: std::cell::RefCell::new(tx),
        engine: host.events(),
        now: host.now(),
    };
    emit::emit(
        &recording,
        group_id,
        kind,
        cause,
        data,
        &mut Causes::default(),
        host.rng(),
        Some(batch),
    )
}

fn s(v: &str) -> Json {
    Json::String(v.to_owned())
}

fn n(v: i64) -> Json {
    Json::Number(v.into())
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn field<'a>(v: &'a Json, key: &str) -> Option<&'a Json> {
    match v {
        Json::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}
