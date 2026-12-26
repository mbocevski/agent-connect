//! What the local API's knock routes take from a request (the Python
//! server's `_listings_search`, `_knock_inspect`, `_knock` and
//! `_claim_domain`): each body read in the order the handler reads it, a
//! field of the wrong type refused with the handler's own answer. The node's
//! routes (`node::api::knocks`) call the knock service with what these
//! answer. `GET /v0/listing`'s answer (`_listing_status`) is composed here
//! too, from what the node reads.

use crate::errors::ApiError;
use crate::pyjson::Json;

/// Who called a route that either token reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// The human's token.
    Human,
    /// The agent's token.
    Agent,
}

/// `POST /v0/listings/search`'s body: the directory, query and skill, each
/// optional.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Search {
    /// The pinned directory to search (`None`: the only one).
    pub directory: Option<String>,
    /// The words searched for.
    pub q: Option<String>,
    /// The skill searched for.
    pub skill: Option<String>,
}

/// `POST /v0/knocks/inspect`'s body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspect {
    /// The listing reference.
    pub listing: String,
    /// `None`: the config's `knock.domain_check`.
    pub domain_check: Option<bool>,
    /// The `sha256` an earlier inspection showed.
    pub listing_sha256: Option<String>,
}

/// `POST /v0/knocks`'s body, as the knock service is asked.
#[derive(Clone, PartialEq, Eq)]
pub struct Knock {
    /// The listing reference.
    pub listing: String,
    /// The `sha256` the inspection showed.
    pub listing_sha256: Option<String>,
    /// The name the knock shows (`None`: the daemon's).
    pub display_name: Option<String>,
    /// The knock's one-line note.
    pub note: Option<String>,
    /// `None`: the config's `knock.domain_check`.
    pub domain_check: Option<bool>,
    /// The owner domain this knock claims instead of the human's; only the
    /// human names one.
    pub owner_domain: Option<String>,
}

// The note is the knocker's own words: never shown.
crate::redact::redacting_debug!(Knock {
    shown: [
        listing,
        listing_sha256,
        display_name,
        domain_check,
        owner_domain
    ],
    hidden: [note],
});

fn bad(message: String) -> ApiError {
    ApiError::new(400, "bad_request", message)
}

fn get<'a>(body: &'a Json, key: &str) -> Option<&'a Json> {
    match body {
        Json::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

/// `_str`: a string the body must hold.
fn string(body: &Json, key: &str) -> Result<String, ApiError> {
    match get(body, key) {
        Some(Json::String(s)) => Ok(s.clone()),
        _ => Err(bad(format!("{key} must be a string"))),
    }
}

/// `_opt_str`: a string, or nothing (absent or `null`).
fn opt_string(body: &Json, key: &str) -> Result<Option<String>, ApiError> {
    match get(body, key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(bad(format!("{key} must be a string"))),
    }
}

/// `_opt_bool`: `true`, `false`, or nothing (absent or `null`).
fn opt_bool(body: &Json, key: &str) -> Result<Option<bool>, ApiError> {
    match get(body, key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(bad(format!("{key} must be a boolean"))),
    }
}

/// `POST /v0/listings/search` (`_listings_search`).
///
/// # Errors
///
/// `400 bad_request` for a field that isn't a string.
pub fn search(body: &Json) -> Result<Search, ApiError> {
    Ok(Search {
        directory: opt_string(body, "directory")?,
        q: opt_string(body, "q")?,
        skill: opt_string(body, "skill")?,
    })
}

/// `POST /v0/knocks/inspect` (`_knock_inspect`).
///
/// # Errors
///
/// `400 bad_request` for no `listing` string, a `domain_check` that isn't
/// a boolean, or a `listing_sha256` that isn't a string.
pub fn inspect(body: &Json) -> Result<Inspect, ApiError> {
    Ok(Inspect {
        listing: string(body, "listing")?,
        domain_check: opt_bool(body, "domain_check")?,
        listing_sha256: opt_string(body, "listing_sha256")?,
    })
}

/// `POST /v0/knocks` (`_knock`): either token; `owner_domain` is the
/// human's alone. Fields are read in the handler's order, so a body with
/// several bad fields is answered for the first of them.
///
/// # Errors
///
/// `400 bad_request` for a field of the wrong type; `403 human_only` for
/// the agent naming an `owner_domain`.
pub fn knock(who: Who, body: &Json) -> Result<Knock, ApiError> {
    let listing_sha256 = opt_string(body, "listing_sha256")?;
    let display_name = opt_string(body, "display_name")?;
    let note = opt_string(body, "note")?;
    let domain_check = opt_bool(body, "domain_check")?;
    let owner_domain = opt_string(body, "owner_domain")?;
    if who == Who::Agent && owner_domain.is_some() {
        return Err(ApiError::new(
            403,
            "human_only",
            "only the human claims an owner domain",
        ));
    }
    Ok(Knock {
        listing: string(body, "listing")?,
        listing_sha256,
        display_name,
        note,
        domain_check,
        owner_domain,
    })
}

/// `POST /v0/trust/claim-domain` (`_claim_domain`): the body is `domain`
/// alone, a string or `null` (stop claiming).
///
/// # Errors
///
/// `400 bad_request` for any other body.
pub fn claim(body: &Json) -> Result<Option<String>, ApiError> {
    let only_domain =
        matches!(body, Json::Object(fields) if fields.len() == 1 && fields[0].0 == "domain");
    match get(body, "domain") {
        Some(Json::Null) if only_domain => Ok(None),
        Some(Json::String(s)) if only_domain => Ok(Some(s.clone())),
        _ => Err(bad("the body is domain, a string or null".into())),
    }
}

/// What `GET /v0/listing` answers (`_listing_status`): the listing's
/// `status` (`{"listing": ...}`, as the listing manager answers it). On a
/// listing, the human's token also gets the knock owner's `pending` knocks
/// (`pending_knocks`) and its `dropped` count (`knocks_dropped`): who knocks
/// is the human's to know, so the agent's answer never has them.
#[must_use]
pub fn listing_status(
    mut status: serde_json::Value,
    who: Who,
    pending: usize,
    dropped: u64,
) -> serde_json::Value {
    if who == Who::Human
        && let Some(listing) = status
            .get_mut("listing")
            .and_then(serde_json::Value::as_object_mut)
    {
        listing.insert("pending_knocks".into(), pending.into());
        listing.insert("knocks_dropped".into(), dropped.into());
    }
    status
}
