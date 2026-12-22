//! What the owner's listing becomes at each step (the Python runtime's
//! `ListingManager`): the fields of its row to set, the states of its
//! doors, and the events the step raises, planned from the row, its doors
//! and the time, before anything is written. The manager writes a plan's
//! fields and door states and records its events in one transaction
//! (`_commit`), so a crash leaves all of it or none.
//!
//! An event is planned with its cause, from which its id is derived, so one
//! planned again after a crash is the same event. Its data keeps the Python
//! runtime's key order, which is how the event is stored.

use agentconnect_core::encoding::{b64, hex};
use agentconnect_core::knock::DOOR_GRACE_SECS;
use agentconnect_core::listing::SignedListing;
use serde_json::{Map, Number, Value, json};

use crate::config::DirectoryConfig;
use crate::directory;
use crate::errors::ApiError;
use crate::platform::{SqlValue, StorageError, Tx};
use crate::pyjson::Json;
use crate::store::doors::DoorRow;
use crate::store::kv;
use crate::store::listings::{self, ListingRow};

use super::{HOLDING, TOKEN_WARNING_SECS};

/// A renewal or withdrawal failing this long is reported.
pub const STALE_AFTER_SECS: i64 = 3600;
/// Past every door's life: a withdrawal is no longer retried.
pub const WITHDRAW_GIVE_UP_SECS: i64 = 7 * 86_400;
/// A door this close to expiry while a republish waits is reported.
pub const DOOR_WARNING_SECS: i64 = 86_400;
/// A failed publish, renewal or withdrawal is tried again after this,
/// doubling.
pub const RETRY_BASE_SECS: i64 = 60;
/// ... up to this.
pub const RETRY_CAP_SECS: i64 = 3600;
/// A door the relay hasn't confirmed closed is tried again after this,
/// doubling up to [`RETRY_CAP_SECS`].
pub const CLOSE_RETRY_SECS: i64 = 300;

/// The states a listing is live in: it is renewed and its doors kept.
pub const LIVE: [&str; 3] = ["publishing", "published", "stale"];
/// The states a withdrawal can take back (`withdrawn_locally`: a forced
/// withdrawal, which the directory may still list).
pub const WITHDRAWABLE: [&str; 7] = [
    "publishing",
    "published",
    "stale",
    "withdrawing",
    "expired",
    "withdraw_failed",
    "withdrawn_locally",
];
/// What `force` may end: a withdrawal the directory hasn't taken.
pub const FORCEABLE: [&str; 2] = ["withdrawing", "withdraw_failed"];
/// The door states that are open at the relay.
pub const OPEN_DOOR: [&str; 2] = ["current", "retiring"];

/// An event a step raises: its kind, its cause (from which its id comes)
/// and its data, in the Python runtime's key order.
#[derive(Clone, PartialEq)]
pub struct Event {
    /// `listing_published` and the rest.
    pub kind: &'static str,
    /// What caused it, unique to this occurrence.
    pub cause: String,
    /// Its data.
    pub data: Json,
}

crate::redact::redacting_debug!(Event {
    shown: [kind, cause],
    hidden: [data],
});

/// What a step does to the listing: the columns of its row to set (none
/// when it only raises events), the doors whose state changes, and the
/// events it raises.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Plan {
    /// Column and value, each once; set in one update of the row.
    pub fields: Vec<(&'static str, SqlValue)>,
    /// Door id and its new state, in order.
    pub doors: Vec<(String, &'static str)>,
    /// The events, in order.
    pub events: Vec<Event>,
}

impl Plan {
    /// Set `column` to `value`, replacing what an earlier step of this plan
    /// set it to, as a later key replaces an earlier one in a Python dict.
    fn set(&mut self, column: &'static str, value: SqlValue) {
        match self.fields.iter_mut().find(|(c, _)| *c == column) {
            Some(slot) => slot.1 = value,
            None => self.fields.push((column, value)),
        }
    }

    fn event(&mut self, kind: &'static str, cause: String, data: Json) {
        self.events.push(Event { kind, cause, data });
    }
}

fn int(n: i64) -> SqlValue {
    SqlValue::Integer(n)
}

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.to_owned())
}

fn opt_int(n: Option<i64>) -> SqlValue {
    n.map_or(SqlValue::Null, SqlValue::Integer)
}

fn j_int(n: i64) -> Json {
    Json::Number(Number::from(n))
}

fn j_opt(n: Option<i64>) -> Json {
    n.map_or(Json::Null, j_int)
}

fn j_str(s: &str) -> Json {
    Json::String(s.to_owned())
}

fn object(members: Vec<(&str, Json)>) -> Json {
    Json::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

/// Whether a time, if any, has come: no time is always due.
#[must_use]
pub fn due(at: Option<i64>, now: i64) -> bool {
    at.is_none_or(|at| at <= now)
}

/// The `last_error` column: `{"code": ..., "at": ...}` as the Python
/// runtime's `json.dumps` writes it.
#[must_use]
pub fn error_json(code: &str, at: i64) -> String {
    crate::pyjson::dumps(&object(vec![("code", j_str(code)), ("at", j_int(at))]))
}

/// How long until a failed attempt (the `attempts`th) is tried again: 60 s
/// doubling to an hour.
#[must_use]
pub fn retry_delay(attempts: i64) -> i64 {
    let doublings = u32::try_from((attempts - 1).clamp(0, 16)).unwrap_or(0);
    (RETRY_BASE_SECS << doublings).min(RETRY_CAP_SECS)
}

/// How long until a door the relay hasn't confirmed closed is tried again,
/// after `attempts` failed tries: 5 minutes doubling to an hour.
#[must_use]
pub fn close_delay(attempts: i64) -> i64 {
    let doublings = u32::try_from(attempts.clamp(0, 16)).unwrap_or(0);
    (CLOSE_RETRY_SECS << doublings).min(RETRY_CAP_SECS)
}

/// The expiry of the listing's current door (the last one), if it has one.
#[must_use]
pub fn current_expiry(doors: &[DoorRow]) -> Option<i64> {
    doors
        .iter()
        .rev()
        .find(|d| d.state == "current")
        .map(|d| d.expires_at)
}

/// No answer, or not now: the same request goes again after a backoff. A
/// renewal failing for an hour (or at once, with `report`, for a refusal)
/// makes the listing `stale`; the old door keeps working until it expires.
/// A withdrawal failing for an hour is reported, and after 7 days it is
/// given up (`withdraw_failed`). `doors` are the listing's own.
#[must_use]
pub fn retry_later(
    row: &ListingRow,
    doors: &[DoorRow],
    code: &str,
    report: bool,
    now: i64,
) -> Plan {
    let (host, name) = (&row.directory, &row.name);
    let attempts = row.attempts + 1;
    let failing_since = row.failing_since.unwrap_or(now);
    let mut plan = Plan::default();
    plan.set("retry_at", int(now + retry_delay(attempts)));
    plan.set("attempts", int(attempts));
    plan.set("failing_since", int(failing_since));
    plan.set("last_error", text(&error_json(code, now)));
    plan.set("updated_at", int(now));
    let failing = now - failing_since;
    if matches!(row.state.as_str(), "published" | "stale")
        && (report || failing >= STALE_AFTER_SECS)
    {
        let since = row.stale_since.unwrap_or(now);
        plan.set("state", text("stale"));
        plan.set("stale_since", int(since));
        plan.event(
            "listing_stale",
            format!("listing_stale/{host}/{name}/publish_failed/{failing_since}"),
            object(vec![
                ("directory", j_str(host)),
                ("name", j_str(name)),
                ("reason", j_str("publish_failed")),
                ("code", j_str(code)),
                ("since", j_int(since)),
                ("door_expires_at", j_opt(current_expiry(doors))),
            ]),
        );
    }
    if row.state == "withdrawing" && failing >= STALE_AFTER_SECS {
        let data = object(vec![
            ("directory", j_str(host)),
            ("name", j_str(name)),
            ("code", j_str(code)),
            ("since", j_int(failing_since)),
        ]);
        if failing >= WITHDRAW_GIVE_UP_SECS {
            plan.set("state", text("withdraw_failed"));
            plan.set("retry_at", SqlValue::Null);
            let cause = format!("listing_withdraw_failed/{host}/{name}/{failing_since}");
            plan.event("listing_withdraw_failed", cause, data);
        } else {
            let cause = format!("listing_withdraw_pending/{host}/{name}/{failing_since}");
            plan.event("listing_withdraw_pending", cause, data);
        }
    }
    plan
}

/// The listing as it was before this publish began (`restore_state`): a
/// refused publish never lists anything the human didn't publish again,
/// and a withdrawn, expired or stale listing stays so. With a listing
/// published before, its text, token, owner domain and `seq` come back.
///
/// # Errors
///
/// The core's refusal of the row's published listing, which this runtime
/// verified when it stored it.
pub fn restored(row: &ListingRow) -> Result<Plan, agentconnect_core::Error> {
    let state = row.restore_state.as_deref().unwrap_or("refused");
    let mut plan = Plan::default();
    plan.set("state", text(state));
    let renewal = if LIVE.contains(&state) {
        row.restore_renewal_at
    } else {
        None
    };
    plan.set("next_renewal_at", opt_int(renewal));
    plan.set("restore_state", SqlValue::Null);
    plan.set("restore_renewal_at", SqlValue::Null);
    if let Some(published) = &row.published {
        let previous = SignedListing::from_bytes(published)?;
        let content = previous.card().content().to_json()?;
        plan.set("content", text(&String::from_utf8_lossy(&content)));
        plan.set("token", text(&published_token(previous.bytes())));
        plan.set(
            "token_expires_at",
            int(i64::try_from(previous.token().grant.expires_at).unwrap_or(i64::MAX)),
        );
        plan.set(
            "owner_domain",
            previous
                .params()
                .owner_domain
                .as_deref()
                .map_or(SqlValue::Null, text),
        );
        plan.set(
            "seq",
            int(i64::try_from(previous.params().seq).unwrap_or(i64::MAX)),
        );
    }
    Ok(plan)
}

/// The token a published listing carries (its `e2e` extension's
/// `params.token`), as the Python runtime's `canonical` writes it.
fn published_token(listing: &[u8]) -> String {
    let card: Value = serde_json::from_slice(listing).unwrap_or(Value::Null);
    let token = &card["capabilities"]["extensions"][0]["params"]["token"];
    serde_json::to_string(token).unwrap_or_default()
}

/// A publish refused or not registered: the listing goes back as it was
/// ([`restored`]), with nothing pending and the error kept.
///
/// # Errors
///
/// As [`restored`].
pub fn restore(row: &ListingRow, code: &str, now: i64) -> Result<Plan, agentconnect_core::Error> {
    let mut plan = restored(row)?;
    plan.set("pending", SqlValue::Null);
    plan.set("pending_door", SqlValue::Null);
    plan.set("retry_at", SqlValue::Null);
    plan.set("attempts", int(0));
    plan.set("failing_since", SqlValue::Null);
    plan.set("last_error", text(&error_json(code, now)));
    plan.set("updated_at", int(now));
    Ok(plan)
}

/// A renewal refused for good: the current door keeps working until it
/// expires, and the human is told.
#[must_use]
pub fn stop_renewing(row: &ListingRow, doors: &[DoorRow], code: &str, now: i64) -> Plan {
    let (host, name) = (&row.directory, &row.name);
    let since = row.stale_since.unwrap_or(now);
    let mut plan = Plan::default();
    plan.set("state", text("stale"));
    for column in ["pending", "pending_door", "next_renewal_at", "retry_at"] {
        plan.set(column, SqlValue::Null);
    }
    plan.set("attempts", int(0));
    plan.set("failing_since", SqlValue::Null);
    plan.set("stale_since", int(since));
    plan.set("last_error", text(&error_json(code, now)));
    plan.set("updated_at", int(now));
    plan.event(
        "listing_stale",
        format!("listing_stale/{host}/{name}/refused/{since}"),
        object(vec![
            ("directory", j_str(host)),
            ("name", j_str(name)),
            ("reason", j_str("refused")),
            ("code", j_str(code)),
            ("since", j_int(since)),
            ("door_expires_at", j_opt(current_expiry(doors))),
        ]),
    );
    plan
}

/// The directory took the listing pending on the row, for `door` (one of
/// `doors`, the listing's own): the door becomes current (the one before
/// retires), the listing `published` with its renewal halfway through the
/// door's life, and the human is told (`listing_published`, or
/// `listing_renewed` for a renewal). `answer` is the directory's; its owner
/// state, if it gave one, is kept as information.
///
/// # Errors
///
/// The core's refusal of the pending listing, which this runtime signed.
pub fn published(
    row: &ListingRow,
    door: &DoorRow,
    doors: &[DoorRow],
    answer: &Map<String, Value>,
    now: i64,
) -> Result<Plan, agentconnect_core::Error> {
    let pending = row.pending.as_deref().unwrap_or_default();
    let listing = SignedListing::from_bytes(pending)?;
    let (host, name) = (&row.directory, &row.name);
    let issued_at = i64::try_from(listing.params().issued_at).unwrap_or(i64::MAX);
    let seq = i64::try_from(listing.params().seq).unwrap_or(i64::MAX);
    let renews_at = issued_at + (door.expires_at - issued_at).div_euclid(2);
    let renewal = row.state != "publishing";
    let mut plan = Plan::default();
    for d in doors {
        if d.state == "current" && d.door_id != door.door_id {
            plan.doors.push((d.door_id.clone(), "retiring"));
        }
    }
    plan.doors.push((door.door_id.clone(), "current"));
    plan.set("state", text("published"));
    plan.set("published", SqlValue::Blob(listing.bytes().to_vec()));
    plan.set("published_sha256", text(&hex(&listing.sha256())));
    plan.set("published_at", int(now));
    plan.set("seq", int(seq));
    plan.set("pending", SqlValue::Null);
    plan.set("pending_door", SqlValue::Null);
    plan.set("next_renewal_at", int(renews_at));
    let reported = directory::owner_state(answer).map(str::to_owned);
    let owner = reported.or_else(|| row.owner_state.clone());
    plan.set("owner_state", owner.as_deref().map_or(SqlValue::Null, text));
    plan.set("retry_at", SqlValue::Null);
    plan.set("attempts", int(0));
    for column in [
        "failing_since",
        "stale_since",
        "last_error",
        "restore_state",
        "restore_renewal_at",
    ] {
        plan.set(column, SqlValue::Null);
    }
    plan.set("updated_at", int(now));
    let kind = if renewal {
        "listing_renewed"
    } else {
        "listing_published"
    };
    let mut data = vec![
        ("directory", j_str(host)),
        ("name", j_str(name)),
        ("seq", j_int(seq)),
        ("door_expires_at", j_int(door.expires_at)),
    ];
    if !renewal {
        let token_expires_at = i64::try_from(listing.token().grant.expires_at).unwrap_or(i64::MAX);
        data.push(("url", j_str(&listing.url())));
        data.push(("token_expires_at", j_int(token_expires_at)));
    }
    plan.event(kind, format!("{kind}/{host}/{name}/{seq}"), object(data));
    Ok(plan)
}

/// The token expired: the listing counts as withdrawn everywhere (SPEC
/// §13.2.1). Its doors are closed by the caller, their keys deleted; a new
/// token is a new publish.
#[must_use]
pub fn expire(row: &ListingRow, now: i64) -> Plan {
    let (host, name) = (&row.directory, &row.name);
    let mut plan = Plan::default();
    plan.set("state", text("expired"));
    for column in ["pending", "pending_door", "next_renewal_at", "retry_at"] {
        plan.set(column, SqlValue::Null);
    }
    plan.set("attempts", int(0));
    for column in ["failing_since", "restore_state", "restore_renewal_at"] {
        plan.set(column, SqlValue::Null);
    }
    plan.set("updated_at", int(now));
    plan.event(
        "listing_token_expired",
        format!(
            "listing_token_expired/{host}/{name}/{}",
            row.token_expires_at
        ),
        object(vec![("directory", j_str(host)), ("name", j_str(name))]),
    );
    plan
}

/// Once, 14 days before the token expires: the human is told to ask for a
/// new one.
#[must_use]
pub fn token_warning(row: &ListingRow, now: i64) -> Option<Plan> {
    let expires_at = row.token_expires_at;
    let window = i64::try_from(TOKEN_WARNING_SECS).unwrap_or(i64::MAX);
    if row.token_warned != 0 || now < expires_at - window {
        return None;
    }
    let (host, name) = (&row.directory, &row.name);
    let mut plan = Plan::default();
    plan.set("token_warned", int(1));
    plan.event(
        "listing_token_expiring",
        format!("listing_token_expiring/{host}/{name}/{expires_at}"),
        object(vec![
            ("directory", j_str(host)),
            ("name", j_str(name)),
            ("token_expires_at", j_int(expires_at)),
        ]),
    );
    Some(plan)
}

/// The human is told when the listed door expired before a renewal landed
/// (a published listing goes `stale`; a republish that waits stays
/// `publishing`), and when it is about to while a republish waits. `doors`
/// are the listing's own.
#[must_use]
pub fn door_checks(row: &ListingRow, doors: &[DoorRow], now: i64) -> Option<Plan> {
    let door = doors.iter().rev().find(|d| d.state == "current")?;
    let (host, name) = (&row.directory, &row.name);
    let publishing = row.state == "publishing";
    let since = row.stale_since.unwrap_or(now);
    let data = |reason: &str| {
        object(vec![
            ("directory", j_str(host)),
            ("name", j_str(name)),
            ("since", j_int(since)),
            ("door_expires_at", j_int(door.expires_at)),
            ("reason", j_str(reason)),
        ])
    };
    let mut plan = Plan::default();
    if door.expires_at <= now {
        plan.set("updated_at", int(now));
        if !publishing {
            plan.set("state", text("stale"));
            plan.set("stale_since", int(since));
        }
        let cause = format!("listing_stale/{host}/{name}/door_expired/{}", door.door_id);
        plan.event("listing_stale", cause, data("door_expired"));
        return Some(plan);
    }
    if publishing && door.expires_at - now < DOOR_WARNING_SECS {
        let cause = format!("listing_stale/{host}/{name}/door_expiring/{}", door.door_id);
        plan.event("listing_stale", cause, data("door_expiring"));
        return Some(plan);
    }
    None
}

/// The listing a withdrawal would take back, if any: one in a
/// [`WITHDRAWABLE`] state, or a refused publish that signed something (it
/// may be listed).
#[must_use]
pub fn withdrawable(listings: &[ListingRow]) -> Option<&ListingRow> {
    listings.iter().find(|row| can_withdraw(row))
}

/// Whether a withdrawal has something to take back in `row`
/// ([`withdrawable`]).
#[must_use]
pub fn can_withdraw(row: &ListingRow) -> bool {
    WITHDRAWABLE.contains(&row.state.as_str()) || (row.state == "refused" && row.max_signed_seq > 0)
}

/// The key a withdrawal that was asked for is stored under.
fn withdrawal_key(row: &ListingRow) -> String {
    format!("listing_withdraw/{}/{}", row.directory, row.name)
}

/// Store that `row`'s listing is to be withdrawn, before anything waits
/// (`request_withdrawal`). Whoever has the manager's lock next takes it up
/// ([`take_withdrawals`]): the row can't say so itself, because a publish
/// that is running writes it when it ends.
///
/// # Errors
///
/// The store's.
pub fn request_withdrawal(tx: &mut dyn Tx, row: &ListingRow) -> Result<(), StorageError> {
    kv::set(tx, &withdrawal_key(row), "1")
}

/// Turn the stored requests into rows `withdrawing` (`_take_withdrawals`).
///
/// # Errors
///
/// The store's.
pub fn take_withdrawals(tx: &mut dyn Tx, now: i64) -> Result<(), StorageError> {
    for row in listings::all(tx)? {
        if kv::get(tx, &withdrawal_key(&row))?.is_some() {
            begin_withdrawal(tx, &row, now)?;
        }
    }
    Ok(())
}

/// The row is `withdrawing` from here on, and its request is taken
/// (`_withdrawing`).
///
/// # Errors
///
/// The store's.
pub fn begin_withdrawal(tx: &mut dyn Tx, row: &ListingRow, now: i64) -> Result<(), StorageError> {
    kv::delete(tx, &withdrawal_key(row))?;
    match withdrawing(row, now) {
        Some(start) if can_withdraw(row) => {
            listings::update(tx, &row.directory, &row.name, &start.fields)
        }
        _ => Ok(()),
    }
}

/// The listing a withdrawal takes back. Either token may withdraw (it only
/// reduces exposure, SPEC §13.2.3); forcing one (`force`), which ends it
/// here only, is the human's, and only for a withdrawal the directory
/// hasn't taken.
///
/// # Errors
///
/// `human_only`, `not_found` or `not_withdrawing`.
pub fn withdraw_target(
    listings: &[ListingRow],
    force: bool,
    human: bool,
) -> Result<&ListingRow, ApiError> {
    if force && !human {
        return Err(ApiError::new(
            403,
            "human_only",
            "forcing a withdrawal needs the human token",
        ));
    }
    let row = withdrawable(listings)
        .ok_or_else(|| ApiError::new(404, "not_found", "there is no listing to withdraw"))?;
    if force && !FORCEABLE.contains(&row.state.as_str()) {
        return Err(ApiError::new(
            409,
            "not_withdrawing",
            "force only ends a withdrawal the directory hasn't taken; withdraw first",
        ));
    }
    Ok(row)
}

/// A withdrawal begins: nothing pending or scheduled, and nothing to go
/// back to. `None` for one already `withdrawing`.
#[must_use]
pub fn withdrawing(row: &ListingRow, now: i64) -> Option<Plan> {
    if row.state == "withdrawing" {
        return None;
    }
    let mut plan = Plan::default();
    plan.set("state", text("withdrawing"));
    for column in ["pending", "pending_door", "next_renewal_at", "retry_at"] {
        plan.set(column, SqlValue::Null);
    }
    plan.set("attempts", int(0));
    for column in ["failing_since", "restore_state", "restore_renewal_at"] {
        plan.set(column, SqlValue::Null);
    }
    plan.set("updated_at", int(now));
    Some(plan)
}

/// What the API says when a withdrawal closed the doors but its directory
/// is no longer configured.
pub const UNKNOWN_DIRECTORY: &str = "the doors are closed, but the directory is no longer \
     configured, so the withdrawal can't be sent: add its [[directory]] table back, or force it";

/// A withdrawal ends (`withdrawn`, or `withdrawn_locally` when forced) at
/// `seq`, with `pending` doors still to close at the relay; `error` is kept
/// when the directory refused it, or `forced`.
#[must_use]
pub fn withdrawn(
    row: &ListingRow,
    seq: i64,
    forced: bool,
    error: Option<&str>,
    pending: usize,
    now: i64,
) -> Plan {
    let (host, name) = (&row.directory, &row.name);
    let state = if forced {
        "withdrawn_locally"
    } else {
        "withdrawn"
    };
    let mut plan = Plan::default();
    plan.set("state", text(state));
    plan.set("retry_at", SqlValue::Null);
    plan.set("attempts", int(0));
    plan.set("failing_since", SqlValue::Null);
    plan.set("updated_at", int(now));
    if let Some(code) = error {
        plan.set("last_error", text(&error_json(code, now)));
    }
    plan.event(
        "listing_withdrawn",
        format!("listing_withdrawn/{host}/{name}/{seq}/{state}"),
        object(vec![
            ("directory", j_str(host)),
            ("name", j_str(name)),
            ("seq", j_int(seq)),
            (
                "doors_close_pending",
                j_int(i64::try_from(pending).unwrap_or(i64::MAX)),
            ),
            ("forced", Json::Bool(forced)),
        ]),
    );
    plan
}

/// The listing's address at its directory.
#[must_use]
pub fn url(row: &ListingRow) -> String {
    format!("https://{}/a/{}.json", row.directory, row.name)
}

/// The runtime's listing as it stands, as `ListingManager.status` answers:
/// the one it holds, else the latest one in any state, with its doors
/// (`doors_of`). No door key is read.
#[must_use]
pub fn status(
    listings: &[ListingRow],
    doors_of: impl Fn(&ListingRow) -> Vec<DoorRow>,
    me: &str,
    fingerprint: &str,
    now: i64,
) -> Value {
    let Some(row) = listings
        .iter()
        .find(|r| HOLDING.contains(&r.state.as_str()))
        .or_else(|| listings.first())
    else {
        return json!({"listing": null});
    };
    let doors = doors_of(row);
    let door = doors.iter().rev().find(|d| d.state == "current").map(|d| {
        json!({
            "expires_at": d.expires_at,
            "renews_at": row.next_renewal_at,
            "expiring": d.expires_at - now < DOOR_WARNING_SECS,
        })
    });
    let error: Option<Value> = row
        .last_error
        .as_deref()
        // An empty error (none, to the Python) reads as null here too.
        .map(|e| serde_json::from_str(e).unwrap_or(Value::Null));
    let retrying = (matches!(row.state.as_str(), "publishing" | "withdrawing"))
        .then_some(row.failing_since)
        .flatten()
        .map(|since| json!({"since": since, "code": error.as_ref().map(|e| e["code"].clone())}));
    let open = doors
        .iter()
        .filter(|d| OPEN_DOOR.contains(&d.state.as_str()) && d.expires_at > now)
        .count();
    let window = i64::try_from(TOKEN_WARNING_SECS).unwrap_or(i64::MAX);
    json!({
        "listing": {
            "directory": row.directory,
            "name": row.name,
            "url": url(row),
            "state": row.state,
            "seq": row.seq,
            "published_at": row.published_at,
            "identity": me,
            "fingerprint": fingerprint,
            "door": door,
            "doors_open": open,
            "token": {
                "expires_at": row.token_expires_at,
                "warn_at": row.token_expires_at - window,
            },
            "owner_domain": row.owner_domain,
            "owner_state": row.owner_state,
            "last_error": error,
            "retrying": retrying,
        }
    })
}

/// When the next thing is due (Unix seconds; at or before now when it is
/// overdue), or `None` when nothing is scheduled: a closing door's next
/// try or expiry, a door key's deletion an hour past its door, the current
/// door's warning and expiry, a withdrawal's retry, a live listing's token
/// expiry and warning, and its next round. `close_retry` gives a closing
/// door's next try, by id; a door with none is tried at once.
#[must_use]
pub fn next_due(
    doors: &[DoorRow],
    close_retry: impl Fn(&str) -> Option<i64>,
    listings: &[ListingRow],
    now: i64,
) -> Option<i64> {
    let grace = i64::try_from(DOOR_GRACE_SECS).unwrap_or(i64::MAX);
    let window = i64::try_from(TOKEN_WARNING_SECS).unwrap_or(i64::MAX);
    let mut times = Vec::new();
    for door in doors {
        if door.state == "closing" {
            times.push(
                close_retry(&door.door_id)
                    .unwrap_or(now)
                    .min(door.expires_at),
            );
        } else {
            times.push(door.expires_at + grace);
        }
        if door.state == "current" {
            for t in [door.expires_at - DOOR_WARNING_SECS, door.expires_at] {
                if t > now {
                    times.push(t);
                }
            }
        }
    }
    for row in listings {
        if row.state == "withdrawing" {
            // `retry_at or now + 60`: a 0 is none, as the Python reads it.
            let retry_at = row.retry_at.filter(|&at| at != 0);
            times.push(retry_at.unwrap_or(now + RETRY_BASE_SECS));
        }
        if !LIVE.contains(&row.state.as_str()) {
            continue;
        }
        times.push(row.token_expires_at);
        if row.token_warned == 0 {
            times.push(row.token_expires_at - window);
        }
        if row.state == "publishing" || row.next_renewal_at.is_some() {
            times.push(
                row.retry_at
                    .unwrap_or(0)
                    .max(row.next_renewal_at.unwrap_or(0)),
            );
        }
    }
    times.into_iter().min()
}

/// Whether this runtime still pins the key the listing's token is under.
/// Then the directory's `unknown_key` is it lagging behind, and a renewal
/// is tried again; once this runtime drops the key too, the operator
/// rotated it and a new token is needed.
#[must_use]
pub fn key_still_pinned(row: &ListingRow, directories: &[DirectoryConfig]) -> bool {
    let Some(entry) = super::directory(directories, &row.directory) else {
        return false;
    };
    let Ok(Value::Object(token)) = serde_json::from_str::<Value>(&row.token) else {
        return false;
    };
    let Some(Value::String(key_id)) = token.get("key_id") else {
        return false;
    };
    entry.keys.iter().any(|k| {
        use sha2::Digest as _;
        b64(&sha2::Sha256::digest(k)[..16]) == *key_id
    })
}
