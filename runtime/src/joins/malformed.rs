//! A malformed join request or Welcome, told to the human, as the Python
//! runtime's engine tells it (`_malformed_join`, `_malformed_invite`):
//! `relay_misbehaviour` with no group, naming the invite only when it is
//! this instance's. The relay picks every field of such an envelope, so the
//! event's cause is built from what this instance knows: at most one event
//! per kind, invite and [`MALFORMED_JOIN_WINDOW_SECS`].
//!
//! The envelope is never processed: its `ct` is read leniently
//! ([`lenient_b64`]) only to find the invite.

use serde_json::Value;
use zeroize::Zeroizing;

use agentconnect_core::invite::InviteLink;

use super::receive::request_invite;
use crate::pyjson::Json;

/// The window a malformed join request's or Welcome's notice is told once
/// in, per kind and invite (`MALFORMED_JOIN_WINDOW`).
pub const MALFORMED_JOIN_WINDOW_SECS: i64 = 3600;

/// A lookup [`malformed_invite`] couldn't make: the invite is then not
/// named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unread;

/// What finding a malformed envelope's invite reads of this instance.
pub trait MalformedHost {
    /// Whether this instance created the invite (any status).
    ///
    /// # Errors
    ///
    /// [`Unread`]: the store's failure.
    fn invite_known(&self, invite_id: &str) -> Result<bool, Unread>;

    /// The invite ids of the joins this instance has pending.
    ///
    /// # Errors
    ///
    /// [`Unread`]: the store's failure.
    fn pending_joins(&self) -> Result<Vec<String>, Unread>;

    /// The invite URL a pending join keeps (`join/<invite_id>`), if kept.
    ///
    /// # Errors
    ///
    /// [`Unread`]: the keystore's failure.
    fn join_url(&self, invite_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Unread>;
}

/// The URL-safe base64 alphabet's value of an ASCII character.
fn sextet(c: u8) -> Option<u32> {
    let v = match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => return None,
    };
    Some(u32::from(v))
}

/// `value` decoded as base64url however it is spelled (padding,
/// whitespace, stray characters), or `None` (`_lenient_b64`): only
/// letters, digits, `-` and `_` count; a letter or digit outside ASCII, or
/// a length no base64 has, is `None`. Spare bits are ignored. Only to tell
/// the human which invite a malformed envelope was for, never to process
/// it.
#[must_use]
pub fn lenient_b64(value: Option<&Value>) -> Option<Vec<u8>> {
    let Some(Value::String(s)) = value else {
        return None;
    };
    let mut kept = Vec::with_capacity(s.len());
    for c in s.chars() {
        if !(c.is_alphanumeric() || c == '-' || c == '_') {
            continue;
        }
        // Python's decoder refuses text that isn't ASCII.
        kept.push(u8::try_from(c).ok().filter(u8::is_ascii)?);
    }
    if kept.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(kept.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in kept {
        acc = (acc << 6) | sextet(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// The invite a malformed join request or Welcome was for, if it is this
/// instance's (`_malformed_invite`): a join request names it (an invite
/// this instance created); a Welcome opens with a pending join's secret,
/// as a Welcome is matched, without joining. A lookup that fails, or a
/// pending join's URL that doesn't parse, names none.
pub fn malformed_invite<H: MalformedHost + ?Sized>(
    host: &H,
    kind: &str,
    raw: Option<&[u8]>,
) -> Option<String> {
    let raw = raw?;
    if kind == "join_request" {
        let invite_id = request_invite(raw)?;
        return host.invite_known(&invite_id).ok()?.then_some(invite_id);
    }
    for invite_id in host.pending_joins().ok()? {
        let Some(url) = host.join_url(&invite_id).ok()? else {
            continue;
        };
        let link = InviteLink::parse(std::str::from_utf8(&url).ok()?).ok()?;
        if link.secret().unwrap_welcome(raw).is_ok() {
            return Some(invite_id);
        }
    }
    None
}

/// The notice of a malformed `kind` (`join_request` or `welcome_wrapped`)
/// at `now` (`_malformed_join`): its cause and data, for
/// `relay_misbehaviour` with no group.
#[must_use]
pub fn notice(kind: &str, problem: &str, invite_id: Option<&str>, now: i64) -> (String, Json) {
    let text = |s: &str| Json::String(s.to_owned());
    let window = now.div_euclid(MALFORMED_JOIN_WINDOW_SECS);
    let mut data = vec![
        ("reason".into(), text("malformed_envelope")),
        ("problem".into(), text(problem)),
        ("message_kind".into(), text(kind)),
    ];
    if let Some(invite_id) = invite_id {
        data.push(("invite_id".into(), text(invite_id)));
    }
    let cause = format!("malformed/{kind}/{}/{window}", invite_id.unwrap_or("-"));
    (cause, Json::Object(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(s: &str) -> Option<Vec<u8>> {
        lenient_b64(Some(&Value::String(s.into())))
    }

    #[test]
    fn base64_is_read_however_it_is_spelled() {
        assert_eq!(decoded("aGk"), Some(b"hi".to_vec()));
        assert_eq!(decoded("a G\nk=="), Some(b"hi".to_vec()));
        assert_eq!(decoded(""), Some(Vec::new()));
        // Spare bits set: ignored.
        assert_eq!(decoded("aGl"), Some(b"hi".to_vec()));
        // One character too many, or a letter outside ASCII.
        assert_eq!(decoded("aGk_a"), None);
        assert_eq!(decoded("aGké"), None);
        // A character that isn't a letter or digit is skipped.
        assert_eq!(decoded("a\u{2603}Gk"), Some(b"hi".to_vec()));
        assert_eq!(lenient_b64(Some(&Value::from(3))), None);
        assert_eq!(lenient_b64(None), None);
    }

    #[test]
    fn a_notice_names_the_invite_only_when_matched() {
        let (cause, data) = notice("join_request", "ct", Some("inv1"), 7199);
        assert_eq!(cause, "malformed/join_request/inv1/1");
        assert_eq!(
            crate::pyjson::dumps(&data),
            r#"{"reason": "malformed_envelope", "problem": "ct", "message_kind": "join_request", "invite_id": "inv1"}"#
        );
        let (cause, _) = notice("welcome_wrapped", "ct", None, 7200);
        assert_eq!(cause, "malformed/welcome_wrapped/-/2");
    }
}
