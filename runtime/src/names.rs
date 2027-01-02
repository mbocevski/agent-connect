//! Cleaning a member's display name (SPEC §10.5).

use agentconnect_core::listing::is_one_line_text;
use unicode_normalization::UnicodeNormalization as _;
use unicode_properties::{GeneralCategory, GeneralCategoryGroup, UnicodeGeneralCategory as _};

use crate::pyjson::Json;

/// Maximum length of a cleaned member name, in Unicode scalar values.
pub const MAX_NAME_CHARS: usize = 80;

/// Hex digits in a short id (`cd59-3c15-df4c-cccc`).
pub const SHORT_ID_HEX_DIGITS: usize = 16;

/// Hex digits in a full fingerprint (SPEC §2).
pub const FINGERPRINT_HEX_DIGITS: usize = 32;

/// Unpadded base64url length of a 32-byte identity key without `ac:v0:`.
pub const IDENTITY_BODY_CHARS: usize = 43;

fn becomes_space(c: char) -> bool {
    matches!(
        c.general_category(),
        GeneralCategory::Control | GeneralCategory::Format
    ) || c.general_category_group() == GeneralCategoryGroup::Separator
}

fn is_b64url_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_')
}

/// Whether `raw` has the form of an identity, fingerprint or short id:
/// NFKC, lower-case, keep letters and digits; `acv0…` or 16 or 32 hex digits,
/// an embedded `ac:v0:`, or 43 base64url characters without the prefix.
#[must_use]
pub fn looks_like_id(raw: &str) -> bool {
    let nfkc: String = raw.nfkc().collect();
    let lower: String = nfkc.chars().flat_map(char::to_lowercase).collect();
    if lower.contains("ac:v0:") {
        return true;
    }
    let mut hex_only = true;
    let mut count = 0usize;
    let mut prefix = [0u8; 4];
    for c in lower.chars().filter(|c| {
        matches!(
            c.general_category_group(),
            GeneralCategoryGroup::Letter | GeneralCategoryGroup::Number
        )
    }) {
        if count < 4 {
            prefix[count] = if c.is_ascii() { c as u8 } else { 0 };
        }
        hex_only &= c.is_ascii_hexdigit();
        count += 1;
    }
    if count >= 4 && &prefix == b"acv0" {
        return true;
    }
    if hex_only && (count == SHORT_ID_HEX_DIGITS || count == FINGERPRINT_HEX_DIGITS) {
        return true;
    }
    let bare = nfkc.trim_matches(|c| !is_b64url_char(c));
    bare.len() == IDENTITY_BODY_CHARS && bare.chars().all(is_b64url_char)
}

/// Clean `raw` into a single-line member name of at most [`MAX_NAME_CHARS`]
/// scalar values, or `None` when nothing usable remains or the result has
/// the form of an identity, fingerprint or short id.
#[must_use]
pub fn clean(raw: &str) -> Option<String> {
    let mut spaced = String::with_capacity(raw.len());
    let mut prev_space = true;
    for c in raw.chars() {
        if becomes_space(c) {
            if !prev_space {
                spaced.push(' ');
                prev_space = true;
            }
        } else {
            spaced.push(c);
            prev_space = false;
        }
    }
    let trimmed = spaced.trim_end_matches(' ');
    let cut: String = trimmed.nfc().take(MAX_NAME_CHARS).collect();
    let cut = cut.trim_end_matches(' ');
    if !is_one_line_text(cut, MAX_NAME_CHARS) || looks_like_id(cut) {
        return None;
    }
    Some(cut.to_owned())
}

/// The short member id (`cd59-3c15-df4c-cccc`): the first 16 hex digits of a
/// fingerprint (or of a short id itself).
#[must_use]
pub fn short_id_from_fingerprint(fingerprint: &str) -> Option<String> {
    let mut hex = String::with_capacity(FINGERPRINT_HEX_DIGITS);
    for c in fingerprint.chars() {
        if c.is_ascii_whitespace() || c == '-' {
            continue;
        }
        if !c.is_ascii_hexdigit() {
            return None;
        }
        hex.push(c.to_ascii_lowercase());
    }
    if hex.len() != SHORT_ID_HEX_DIGITS && hex.len() != FINGERPRINT_HEX_DIGITS {
        return None;
    }
    Some(format!(
        "{}-{}-{}-{}",
        &hex[0..4],
        &hex[4..8],
        &hex[8..12],
        &hex[12..16]
    ))
}

/// The short member id (`cd59-3c15-df4c-cccc`) of a canonical `ac:v0:…`
/// identity.
#[must_use]
pub fn identity_short_id(identity: &str) -> Option<String> {
    crate::trust::identity_fingerprint(identity)
        .ok()
        .and_then(|fp| short_id_from_fingerprint(&fp))
}

/// Double quotes, the typographic ones too: a person could take one inside
/// quoted peer text for its end.
const DOUBLE_QUOTES: [char; 9] = [
    '"', '\u{201c}', '\u{201d}', '\u{201e}', '\u{201f}', '\u{2033}', '\u{ff02}', '\u{ab}', '\u{bb}',
];

/// `text` with every double quote, typographic or not, as `'`.
#[must_use]
pub fn without_double_quotes(text: &str) -> String {
    text.replace(DOUBLE_QUOTES, "'")
}

/// Clean `raw` and replace double quotes with `'`, as a label or notice shows
/// it inside `"…"`. Two spellings that give the same string here look the same
/// in every view.
#[must_use]
pub fn shown_name(raw: &str) -> Option<String> {
    clean(raw).map(|c| without_double_quotes(&c))
}

/// The state of a verified sender or member: `"verified"` while its shown name
/// matches `name_when_verified`, `"verified (as \"…\")"` while it differs, and
/// `"verified (no name recorded)"` when a name is shown for a verification
/// that recorded none.
#[must_use]
pub fn verified_state(
    display_name: Option<&str>,
    name_when_verified: Option<&str>,
    verified_name_recorded: bool,
) -> String {
    let current = display_name.and_then(shown_name);
    if let Some(was) = name_when_verified.and_then(shown_name)
        && current.as_deref() != Some(was.as_str())
    {
        return format!("verified (as \"{was}\")");
    }
    if !verified_name_recorded && current.is_some() {
        return "verified (no name recorded)".into();
    }
    "verified".into()
}

/// The sender's verification state in the SPEC §10.1 notice and labels, from
/// the sending instance (`verified`, `new_since_verified`), any rename since
/// verification (`name_when_verified`, `verified_name_recorded`), and for a
/// member that a standing rule connected (`trust` is `auto`), the rule's
/// anchor.
#[must_use]
pub fn sender_state_for(
    verified: bool,
    new_since_verified: Option<bool>,
    trust: &str,
    anchor: Option<&str>,
    display_name: Option<&str>,
    name_when_verified: Option<&str>,
    verified_name_recorded: bool,
) -> String {
    if verified {
        verified_state(display_name, name_when_verified, verified_name_recorded)
    } else {
        sender_state(false, new_since_verified, trust, anchor).to_owned()
    }
}

/// The sender's verification state in the SPEC §10.1 notice and labels, from
/// the sending instance (`verified`, `new_since_verified`) and, for a member
/// that a standing rule connected (`trust` is `auto`), the rule's anchor.
#[must_use]
pub fn sender_state(
    verified: bool,
    new_since_verified: Option<bool>,
    trust: &str,
    anchor: Option<&str>,
) -> &'static str {
    if verified {
        "verified"
    } else if new_since_verified == Some(true) {
        "new device, not verified"
    } else if trust == "auto" {
        match anchor {
            Some("pinned") => "not verified, let in by a rule: pinned",
            Some("owner_domain") => "not verified, let in by a rule: owner domain",
            Some("introduction") => "not verified, let in by a rule: introduction",
            Some("open") => "not verified, let in by a rule: open door",
            _ => "not verified, let in by a rule",
        }
    } else {
        "not verified"
    }
}

/// Format a member's label: quoted cleaned name (double quotes as `'`),
/// `[short_id]`, and optional state; `[short_id] (no name)` or
/// `[short_id] (no name; <state>)` when the member has no name.
#[must_use]
pub fn member_label(display_name: Option<&str>, short_id: &str, state: Option<&str>) -> String {
    let id = if short_id.is_empty() { "?" } else { short_id };
    let name = display_name.and_then(clean);
    match (name.as_deref().map(without_double_quotes), state) {
        (Some(name), Some(s)) => format!("\"{name}\" [{id}] ({s})"),
        (Some(name), None) => format!("\"{name}\" [{id}]"),
        (None, Some(s)) => format!("[{id}] (no name; {s})"),
        (None, None) => format!("[{id}] (no name)"),
    }
}

fn insert_short_id(fields: &mut Vec<(String, Json)>, id_key: &str, short_id: String) {
    if fields.iter().any(|(k, _)| k == "short_id") {
        return;
    }
    let after = fields
        .iter()
        .position(|(k, _)| k == "fingerprint")
        .or_else(|| fields.iter().position(|(k, _)| k == id_key));
    match after {
        Some(idx) => fields.insert(idx + 1, ("short_id".into(), Json::String(short_id))),
        None => fields.push(("short_id".into(), Json::String(short_id))),
    }
}

/// Add `short_id` to an object that carries `fingerprint` or `identity`
/// (`listings/search`, `knocks/inspect`, `approvals`, `connections`), and
/// clean `display_name` when `clean_display` is set.
pub fn enrich_named_object(item: &mut Json, clean_display: bool) {
    let Json::Object(fields) = item else {
        return;
    };
    let fp_short = fields.iter().find_map(|(k, v)| match (k.as_str(), v) {
        ("fingerprint", Json::String(fp)) => short_id_from_fingerprint(fp),
        _ => None,
    });
    let short_id = fp_short
        .or_else(|| {
            fields.iter().find_map(|(k, v)| match (k.as_str(), v) {
                ("identity" | "peer", Json::String(id)) => identity_short_id(id),
                _ => None,
            })
        })
        .unwrap_or_default();
    let id_key = if fields.iter().any(|(k, _)| k == "peer") {
        "peer"
    } else {
        "identity"
    };
    insert_short_id(fields, id_key, short_id);
    if clean_display {
        for (k, v) in fields.iter_mut() {
            if k == "display_name"
                && let Json::String(raw) = v
            {
                *v = Json::String(clean(raw).unwrap_or_default());
            }
        }
    }
}

/// A directory's `answer` with a `short_id` in the listing, or in each of the
/// listings, under `key`.
#[must_use]
pub fn with_short_ids(answer: &serde_json::Value, key: &str) -> Json {
    let mut out = Json::from(answer);
    if let Json::Object(fields) = &mut out {
        for (_, held) in fields.iter_mut().filter(|(k, _)| k == key) {
            match held {
                Json::Array(listings) => listings
                    .iter_mut()
                    .for_each(|listing| enrich_named_object(listing, false)),
                listing => enrich_named_object(listing, false),
            }
        }
    }
    out
}

/// Add `short_id` (and clean unverified `display_name` on `pending_approval`)
/// wherever an event's `data` carries an identity with a name.
#[must_use]
pub fn enrich_event_data(data: &Json) -> Json {
    match data {
        Json::Array(items) => Json::Array(items.iter().map(enrich_event_data).collect()),
        Json::Object(fields) => {
            let next: Vec<(String, Json)> = fields
                .iter()
                .map(|(k, v)| (k.clone(), enrich_event_data(v)))
                .collect();
            let has_identity = next.iter().any(|(k, _)| k == "identity");
            let has_display_name = next.iter().any(|(k, _)| k == "display_name");
            let has_display_name_verified = next.iter().any(|(k, _)| k == "display_name_verified");
            let has_peer = next.iter().any(|(k, _)| k == "peer");
            let has_peer_name = next.iter().any(|(k, _)| k == "peer_name");
            let mut out = Json::Object(next);
            if has_identity && has_display_name {
                enrich_named_object(&mut out, has_display_name_verified);
            } else if has_peer && has_peer_name {
                enrich_named_object(&mut out, false);
            }
            out
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use agentconnect_core::identity::Identity;
    use agentconnect_core::join::{JoinRequest, join_request_mac};
    use agentconnect_core::rng::Rng;

    use serde_json::{Value, json};

    use super::{
        FINGERPRINT_HEX_DIGITS, MAX_NAME_CHARS, SHORT_ID_HEX_DIGITS, clean, enrich_event_data,
        enrich_named_object, identity_short_id, short_id_from_fingerprint, with_short_ids,
    };
    use crate::pyjson::Json;

    #[test]
    fn only_a_fingerprint_or_a_short_id_gives_a_short_id() {
        let fingerprint = "CD59 3c15 df4c cccc 0000 1111 2222 3333";
        for good in [fingerprint, &fingerprint[..19], "cd59-3c15-df4c-cccc"] {
            let short = short_id_from_fingerprint(good);
            assert_eq!(short.as_deref(), Some("cd59-3c15-df4c-cccc"), "{good}");
        }
        for bad in ["", "cd59-3c15-df4c-ccc", "gd59-3c15-df4c-cccc", "ac:v0:x"] {
            assert_eq!(short_id_from_fingerprint(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_short_id_is_added_wherever_an_identity_has_a_name() {
        let id = Identity::generate(&Rng::for_test("names-short")).unwrap();
        let (identity, short) = (id.id(), identity_short_id(&id.id()).unwrap());
        let listing = |short: Option<&str>| {
            let mut one = json!({"identity": &identity, "fingerprint": id.fingerprint()});
            if let Some(short) = short {
                one["short_id"] = json!(short);
            }
            one
        };
        let found = with_short_ids(
            &json!({"results": [listing(None)], "listing": 1}),
            "results",
        );
        let wanted = json!({"results": [listing(Some(&short))], "listing": 1});
        assert_eq!(Value::from(&found), wanted);
        let shown = with_short_ids(&json!({"listing": listing(None)}), "listing");
        assert_eq!(
            Value::from(&shown),
            json!({"listing": listing(Some(&short))})
        );
        // One that is there stays, and what holds no identity gets an empty one.
        let kept = with_short_ids(&json!({"listing": listing(Some("x"))}), "listing");
        assert_eq!(Value::from(&kept), json!({"listing": listing(Some("x"))}));
        assert_eq!(
            Value::from(&with_short_ids(&json!([1]), "listing")),
            json!([1])
        );
        let mut nobody = Json::from(&json!({"name": "a"}));
        enrich_named_object(&mut nobody, false);
        assert_eq!(Value::from(&nobody), json!({"name": "a", "short_id": ""}));
        let mut text = Json::from("a");
        enrich_named_object(&mut text, true);
        assert_eq!(text, Json::from("a"));

        let peer = json!([{"peer": &identity, "peer_name": "Ada"}, {"peer": &identity}]);
        let wanted = json!([
            {"peer": &identity, "short_id": &short, "peer_name": "Ada"}, {"peer": &identity}
        ]);
        assert_eq!(Value::from(&enrich_event_data(&Json::from(&peer))), wanted);
    }

    #[test]
    fn limits_have_their_exact_bounds() {
        assert_eq!(MAX_NAME_CHARS, 80);
        assert_eq!(SHORT_ID_HEX_DIGITS, 16);
        assert_eq!(FINGERPRINT_HEX_DIGITS, 32);

        for n in [79, 80] {
            let s = "a".repeat(n);
            assert_eq!(clean(&s), Some(s));
        }
        assert_eq!(clean(&"a".repeat(81)), Some("a".repeat(80)));
        assert_eq!(
            clean(&format!("{} b", "a".repeat(79))),
            Some("a".repeat(79))
        );

        for marks in [3, 4] {
            let s = format!("b{}", "\u{0301}".repeat(marks));
            assert!(clean(&s).is_some(), "{marks}");
        }
        assert_eq!(clean(&format!("b{}", "\u{0301}".repeat(5))), None);

        for digits in [15, 17, 31, 33] {
            let s = "a".repeat(digits);
            assert_eq!(clean(&s), Some(s));
        }
        for digits in [16, 32] {
            assert_eq!(clean(&"a".repeat(digits)), None);
        }
    }

    #[test]
    fn id_lookalikes_clean_to_none_and_ordinary_names_stay() {
        let short = "cd59-3c15-df4c-cccc";
        let fullwidth: String = short
            .chars()
            .map(|c| {
                if c == '-' {
                    c
                } else {
                    char::from_u32(c as u32 + 0xfee0).unwrap()
                }
            })
            .collect();
        for bad in [
            short.replace('-', "\u{2010}"),
            short.replace('-', ":"),
            short.replace('-', "_"),
            fullwidth,
            "cd\u{1d7dd}\u{1d7e1}-\u{1d7db}c\u{1d7d9}\u{1d7dd}-df\u{1d7dc}c-cccc".to_owned(),
            format!("({short})"),
            format!("\u{3010}{short}\u{3011}"),
            format!("#{short}"),
            format!("AC:V0:{}", "V".repeat(43)),
            format!("ac\u{ff1a}v0\u{ff1a}{}", "V".repeat(43)),
            format!("ac:\u{200b}v0:{}", "V".repeat(43)),
            "V".repeat(43),
            format!("{}123", "A_b-C".repeat(8)),
            "acv0lution".to_owned(),
            "Cafe Babe Dead Beef".to_owned(),
        ] {
            assert_eq!(clean(&bad), None, "{bad}");
        }
        for good in [
            "Ada",
            "Cafe Babe",
            "Mac v0",
            "verified",
            "\u{0441}d59-3c15-df4c-cccc",
        ] {
            assert_eq!(clean(good).as_deref(), Some(good), "{good}");
        }
    }

    #[test]
    fn real_identity_fingerprint_and_short_id_clean_to_none_while_core_joins_stay_unchanged() {
        let rng = Rng::for_test("names-clean");
        let id = Identity::generate(&rng).unwrap();
        let identity = id.id();
        let fp = id.fingerprint();
        let hex: String = fp.chars().filter(|c| *c != ' ').take(16).collect();
        let short = format!(
            "{}-{}-{}-{}",
            &hex[0..4],
            &hex[4..8],
            &hex[8..12],
            &hex[12..16]
        );
        let bracketed = format!("[{short}]");

        for candidate in [&identity, &fp, &short, &bracketed, "   ", ""] {
            assert_eq!(clean(candidate), None, "{candidate}");
        }

        // The core continues to accept the same join requests on the wire.
        let key: [u8; 32] = rng.array().unwrap();
        let invite_id: [u8; 16] = rng.array().unwrap();
        let key_package = rng.array::<16>().unwrap().to_vec();
        for raw_name in ["", "   ", &identity, &short] {
            let mut req = JoinRequest {
                invite_id,
                display_name: raw_name.to_owned(),
                mac: [0; 32],
                key_package: key_package.clone(),
                mailbox_id: "A".repeat(22),
                sig: None,
            };
            req.mac = join_request_mac(&key, &req.mac_input());
            let parsed = JoinRequest::from_json(&req.to_json().unwrap()).unwrap();
            assert_eq!(parsed.mac, req.mac);
            assert_eq!(parsed.display_name, raw_name);
        }
    }
}
