//! The owner's listing (SPEC §6.6.1, §13.2; `docs/discovery.md`), ported
//! from the Python runtime's `agentconnect.runtime.listing`: so far, the
//! human's draft. A publish request is checked into a [`Draft`] (the token
//! verified for this directory and identity, the text made canonical and the
//! signature tried), and [`preview`] shows the human what publishing would
//! sign, with its warnings. Nothing here registers, signs for real or sends.
//!
//! Every refusal is an [`ApiError`] with the Python runtime's status, code and
//! message, word for word. A message quotes only what the Python one quotes:
//! the token's pinned owner domain, the card's extra field names, and the
//! core's reason for a token or card it refuses.

pub mod manager;
pub mod plan;

use agentconnect_core::Identity;
use agentconnect_core::encoding::b64;
use agentconnect_core::identity::canonical_relay_host;
use agentconnect_core::listing::{
    E2eParams, FetchResult, ListingCard, ListingContent, ListingToken, OwnerFile, TrustedDirectory,
};
use agentconnect_core::{Error as CoreError, ErrorKind};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::config::DirectoryConfig;
use crate::errors::ApiError;
use crate::ownerfile::OwnerFetch;
use crate::store::listings::ListingRow;

/// SPEC §13.2.1: warn 14 days before the token expires.
pub const TOKEN_WARNING_SECS: u64 = 14 * 86_400;

/// The card file's fields: the listing's text (`ListingContent`). An Agent
/// Card's other fields are not text the human writes; the core adds what a
/// listing needs.
pub const CONTENT_FIELDS: [&str; 8] = [
    "name",
    "description",
    "version",
    "provider",
    "capabilities",
    "defaultInputModes",
    "defaultOutputModes",
    "skills",
];

/// The states that hold the runtime's one listing: another can't be
/// published while one of them is in one.
pub const HOLDING: [&str; 4] = ["publishing", "published", "stale", "withdrawing"];

/// What a listing says when its door is open (the Python runtime's
/// `trust.OPEN_DOOR_SENTENCE`).
pub const OPEN_DOOR_SENTENCE: &str = "This door is open: an agent that knocks is connected \
     automatically, to a restricted agent under low limits, and no human reviews the connection.";

/// The phrases that promise a human decision (`trust.HUMAN_APPROVES`).
const HUMAN_APPROVES: [&str; 3] = ["human approves", "approved by a human", "human approved"];

/// A checked publish request: what the human is shown and approves.
#[derive(Clone)]
pub struct Draft {
    /// The pinned directory it goes to.
    pub entry: DirectoryConfig,
    /// The listing's name, from the token.
    pub name: String,
    /// The `ListingToken`, as canonical JSON.
    pub token: Vec<u8>,
    /// The token, verified.
    pub token_info: ListingToken,
    /// The canonical `ListingContent`.
    pub content: Vec<u8>,
    /// The owner domain it claims: the token's pin, else the request's.
    pub owner_domain: Option<String>,
}

crate::redact::redacting_debug!(Draft {
    shown: [entry, name, token_info, content, owner_domain],
    hidden: [token],
});

impl Draft {
    /// What the human approves, as SHA-256 hex: everything that will be
    /// signed except the door, `seq` and `issued_at`, which publish chooses.
    #[must_use]
    pub fn sha256(&self) -> String {
        let approved = json!({
            "content": parsed(&self.content),
            "directory": self.entry.host,
            "name": self.name,
            "owner_domain": self.owner_domain,
            "token": parsed(&self.token),
        });
        agentconnect_core::encoding::hex(&Sha256::digest(canonical(&approved)))
    }
}

/// JSON this module made itself, read back.
fn parsed(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or(Value::Null)
}

/// The Python runtime's `canonical`: JSON with sorted keys and no spaces,
/// characters past ASCII as they are. `serde_json` sorts a map's keys and
/// writes the same escapes.
fn canonical(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

/// A warning for the human: a code and a sentence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    /// The code.
    pub code: &'static str,
    /// The sentence.
    pub message: String,
}

impl Warning {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// `{"code", "message"}`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({"code": self.code, "message": self.message})
    }
}

/// What a draft is checked against: the pinned directories, this runtime's
/// relay host and identity, and the time.
#[derive(Clone, Copy, Debug)]
pub struct DraftContext<'a> {
    /// The `[[directory]]` tables.
    pub directories: &'a [DirectoryConfig],
    /// The relay host knocks go through.
    pub relay_host: &'a str,
    /// This runtime's identity, which signs.
    pub identity: &'a Identity,
    /// Unix seconds.
    pub now: u64,
}

/// The pinned directory `host` names, in any host form.
#[must_use]
pub fn directory<'a>(
    directories: &'a [DirectoryConfig],
    host: &str,
) -> Option<&'a DirectoryConfig> {
    let canonical = canonical_relay_host(host).ok()?;
    directories.iter().find(|d| d.host == canonical)
}

fn bad_request(message: &str) -> ApiError {
    ApiError::new(400, "bad_request", message)
}

/// A token the core refuses, as the API answers it.
fn token_error(e: &CoreError) -> ApiError {
    match e.kind() {
        ErrorKind::UnknownKey => ApiError::new(
            403,
            "unknown_key",
            "the token isn't signed by a key pinned for this directory",
        ),
        ErrorKind::Malformed | ErrorKind::UnsupportedVersion => {
            ApiError::new(400, "bad_token", format!("not a listing token: {e}"))
        }
        _ => ApiError::new(
            403,
            "token_invalid",
            format!("the listing token doesn't verify: {e}"),
        ),
    }
}

/// Check a publish request (`{"directory", "card", "token",
/// "owner_domain"?}`) into a [`Draft`], as `ListingManager._draft` does.
///
/// # Errors
///
/// [`ApiError`]: `bad_request`, `unknown_directory`, a token refusal
/// (`unknown_key`, `bad_token`, `token_invalid`), `token_not_for_identity`
/// or `bad_card`.
pub fn draft(body: &Map<String, Value>, ctx: DraftContext<'_>) -> Result<Draft, ApiError> {
    let Some(Value::String(directory_name)) = body.get("directory") else {
        return Err(bad_request("directory must be a string"));
    };
    let (Some(Value::Object(card)), Some(token @ Value::Object(_))) =
        (body.get("card"), body.get("token"))
    else {
        return Err(bad_request("card and token must be JSON objects"));
    };
    let owner_domain = match body.get("owner_domain") {
        None | Some(Value::Null) => None,
        Some(Value::String(d)) => Some(d.clone()),
        Some(_) => return Err(bad_request("owner_domain must be a string")),
    };
    let Some(entry) = directory(ctx.directories, directory_name) else {
        return Err(ApiError::new(
            400,
            "unknown_directory",
            "that directory is not configured: add a [[directory]] table with its keys",
        ));
    };
    let token_bytes = canonical(token);
    let info = ListingToken::from_json(&token_bytes)
        .and_then(|t| {
            let trusted = TrustedDirectory::new(&entry.host, &entry.keys)?;
            t.verify(&trusted, ctx.now)?;
            Ok(t)
        })
        .map_err(|e| token_error(&e))?;
    let name = info.grant.name.clone();
    let pinned = info.grant.owner_domain.clone();
    if let (Some(asked), Some(pin)) = (&owner_domain, &pinned)
        && asked != pin
    {
        return Err(bad_request(&format!(
            "the token pins the owner domain {pin}"
        )));
    }
    let domain = pinned.or(owner_domain);
    let me = ctx.identity.id();
    if info
        .check_binding(&entry.host, &name, &me, domain.as_deref())
        .is_err()
    {
        return Err(ApiError::new(
            403,
            "token_not_for_identity",
            "the token is for another identity: the operator issues it for the identity \
             `agentconnect status` shows",
        ));
    }
    // Sorted by code point, as Python's sorted() gives them.
    let mut extra: Vec<&str> = card
        .keys()
        .map(String::as_str)
        .filter(|k| !CONTENT_FIELDS.contains(k))
        .collect();
    extra.sort_unstable();
    if !extra.is_empty() {
        return Err(ApiError::new(
            400,
            "bad_card",
            format!(
                "the card file holds the listing's text only; remove: {}",
                extra.join(", ")
            ),
        ));
    }
    let content = check_card(
        &Value::Object(card.clone()),
        &entry.host,
        &token_bytes,
        domain.as_deref(),
        ctx,
    )
    .map_err(|e| ApiError::new(400, "bad_card", e.to_string()))?;
    Ok(Draft {
        entry: entry.clone(),
        name,
        token: token_bytes,
        token_info: info,
        content,
        owner_domain: domain,
    })
}

/// The card's text made canonical, and a dry run of the signature: the
/// owner-domain and provider rules are checked now, before a door is
/// registered.
fn check_card(
    card: &Value,
    directory: &str,
    token: &[u8],
    owner_domain: Option<&str>,
    ctx: DraftContext<'_>,
) -> Result<Vec<u8>, CoreError> {
    let content = ListingContent::from_json(&canonical(card))?.to_json()?;
    let token = ListingToken::from_json(token)?;
    let params = E2eParams {
        identity: ctx.identity.id(),
        name: token.grant.name.clone(),
        directory: directory.to_owned(),
        relay: ctx.relay_host.to_owned(),
        seq: 1,
        issued_at: ctx.now,
        door: None,
        owner_domain: owner_domain
            .map(str::to_owned)
            .or_else(|| token.grant.owner_domain.clone()),
        token,
    };
    ListingCard::new(ListingContent::from_json(&content)?, params, None)?.sign(ctx.identity)?;
    Ok(content)
}

/// One listing per runtime: another one must be withdrawn first.
///
/// # Errors
///
/// `listing_exists` when another listing is in a [`HOLDING`] state.
pub fn single(listings: &[ListingRow], draft: &Draft) -> Result<(), ApiError> {
    let held = listings.iter().any(|row| {
        (row.directory.as_str(), row.name.as_str())
            != (draft.entry.host.as_str(), draft.name.as_str())
            && HOLDING.contains(&row.state.as_str())
    });
    if held {
        return Err(ApiError::new(
            409,
            "listing_exists",
            "this runtime already has a listing; withdraw it first",
        ));
    }
    Ok(())
}

/// What the human should know before publishing: the identity is in
/// `active_groups` groups, the text promises a human decision that an
/// enabled standing rule (`rules_enabled`) can skip, or the token expires
/// within 14 days.
#[must_use]
pub fn warnings(
    active_groups: usize,
    rules_enabled: bool,
    draft: &Draft,
    now: u64,
) -> Vec<Warning> {
    let mut out = Vec::new();
    if active_groups > 0 {
        out.push(Warning::new(
            "identity_in_groups",
            format!(
                "This identity is a member of {active_groups} group(s). A listed identity is \
                 public: anyone can tell that a member with it, in any group, is the listed \
                 agent. A dedicated identity for listing is safer."
            ),
        ));
    }
    let content = String::from_utf8_lossy(&draft.content);
    if says_human_approves(&content) && rules_enabled {
        out.push(Warning::new(
            "listing_says_human_approves",
            format!(
                "The listing says a human approves every connection, but a standing rule can \
                 approve knocks without asking you. Say what the rules let in instead; for an \
                 open door: {OPEN_DOOR_SENTENCE}"
            ),
        ));
    }
    if draft.token_info.grant.expires_at.saturating_sub(now) < TOKEN_WARNING_SECS {
        out.push(Warning::new(
            "token_expires_soon",
            "The listing token expires within 14 days; ask the operator for a new one.",
        ));
    }
    out
}

/// Whether the owner domain already vouches for this identity in this
/// listing, from this runtime's own fetch of its owner file: `None` when it
/// does, else the warning to show.
#[must_use]
pub fn owner_file_warning(fetched: &OwnerFetch, me: &str, draft: &Draft) -> Option<Warning> {
    let domain = draft.owner_domain.as_deref().unwrap_or("None");
    let result = match &fetched.data {
        None => "failed",
        Some(data) => match OwnerFile::fetch_result(data, me, &draft.entry.host, &draft.name) {
            FetchResult::Failed => "failed",
            FetchResult::Fetched(v) => v.as_str(),
        },
    };
    match result {
        "vouches" => None,
        "failed" => Some(Warning::new(
            "owner_file_unreachable",
            format!(
                "{domain}/.well-known/agentconnect.json could not be fetched or read; until it \
                 lists the entry below, the owner shows as not verified."
            ),
        )),
        _ => Some(Warning::new(
            "owner_file_missing_identity",
            format!(
                "{domain}/.well-known/agentconnect.json doesn't vouch for this identity in this \
                 listing; add the entry below."
            ),
        )),
    }
}

/// What `preview` answers: what publishing would sign, for the human to
/// check. `owner_warning` is [`owner_file_warning`]'s, for a draft with an
/// owner domain.
#[must_use]
pub fn preview_answer(
    draft: &Draft,
    identity: &Identity,
    mut warnings: Vec<Warning>,
    owner_warning: Option<Warning>,
) -> Value {
    let me = identity.id();
    let entry = draft.owner_domain.as_ref().map(|_| {
        json!({
            "identity": me,
            "fingerprint": identity.fingerprint(),
            "listings": [format!("{}/a/{}", draft.entry.host, draft.name)],
        })
    });
    warnings.extend(owner_warning);
    let token = &draft.token_info;
    json!({
        "directory": draft.entry.host,
        "name": draft.name,
        "identity": me,
        "fingerprint": identity.fingerprint(),
        "content": parsed(&draft.content),
        "content_sha256": draft.sha256(),
        "owner_domain": draft.owner_domain,
        "token": {
            "token_id": b64(&token.token_id),
            "issued_at": token.grant.issued_at,
            "expires_at": token.grant.expires_at,
            "key_id": b64(&token.key_id),
        },
        "owner_file_entry": entry,
        "warnings": warnings.iter().map(Warning::to_json).collect::<Vec<_>>(),
    })
}

/// What publishing would sign, for the human to check, as
/// `ListingManager.preview` answers it: the draft, the one-listing rule,
/// the warnings (`active_groups` active groups, any standing rule
/// `rules_enabled`), and for an owner domain, the entry its owner file
/// needs and what a fetch of that file says (`fetch`, called with the
/// domain). Nothing is registered, signed or sent but that fetch.
///
/// # Errors
///
/// [`ApiError`]: as [`draft`] and [`single`].
pub async fn preview(
    body: &Map<String, Value>,
    ctx: DraftContext<'_>,
    listings: &[ListingRow],
    active_groups: usize,
    rules_enabled: bool,
    fetch: impl AsyncFnOnce(&str) -> OwnerFetch,
) -> Result<Value, ApiError> {
    let draft = draft(body, ctx)?;
    single(listings, &draft)?;
    let shown = warnings(active_groups, rules_enabled, &draft, ctx.now);
    let mut owner = None;
    if let Some(domain) = &draft.owner_domain {
        let fetched = fetch(domain).await;
        owner = owner_file_warning(&fetched, &ctx.identity.id(), &draft);
    }
    Ok(preview_answer(&draft, ctx.identity, shown, owner))
}

/// Python's `str.casefold` for what [`says_human_approves`] compares: the
/// lowercase (the same mapping in both), with the characters whose case
/// folding differs from it in a way that can make or break a phrase: `ß`
/// and `ẞ` (`ss`), `ſ` (`s`), `ﬅ` and `ﬆ` (`st`). Every other such
/// character (`ŉ`, `ẖ`, `ẙ`, `ẚ` and the other ligatures) folds to letters
/// no phrase has, or to one fused with a mark, which no phrase matches
/// either way.
fn casefold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            'ß' | 'ẞ' => out.push_str("ss"),
            'ſ' => out.push('s'),
            'ﬅ' | 'ﬆ' => out.push_str("st"),
            c => out.extend(c.to_lowercase()),
        }
    }
    out
}

/// Python's `\s` in a `str` pattern, the hyphens and dashes `U+2010` to
/// `U+2015`, the minus sign and `-`: what `trust._SPACES` reads as one space.
fn spacing(c: char) -> bool {
    c.is_whitespace()
        || ('\u{1c}'..='\u{1f}').contains(&c)
        || ('\u{2010}'..='\u{2015}').contains(&c)
        || c == '\u{2212}'
        || c == '-'
}

/// Whether a listing's text says a human approves (the Python runtime's
/// `trust.says_human_approves`): every string of its JSON, or the text
/// itself when it isn't JSON, case-folded, every run of spaces, hyphens
/// and dashes read as one space.
#[must_use]
pub fn says_human_approves(content: &str) -> bool {
    let texts = match serde_json::from_str::<Value>(content) {
        Ok(value) => {
            let mut texts = Vec::new();
            strings(&value, &mut texts);
            texts
        }
        Err(_) => vec![content.to_owned()],
    };
    texts.iter().any(|text| {
        let mut flat = String::with_capacity(text.len());
        let mut in_space = false;
        for c in casefold(text).chars() {
            if spacing(c) {
                if !in_space {
                    flat.push(' ');
                }
                in_space = true;
            } else {
                flat.push(c);
                in_space = false;
            }
        }
        HUMAN_APPROVES.iter().any(|phrase| flat.contains(phrase))
    })
}

/// Every string in `value` (object values, not keys), in order.
fn strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => items.iter().for_each(|v| strings(v, out)),
        Value::Object(map) => map.values().for_each(|v| strings(v, out)),
        _ => {}
    }
}
