//! A message that fails alone (SPEC 7.2): what it is reported with
//! (`_failure_labels`, `_failure_sender`) and when the human hears of it
//! (`Engine._failed_report`, `Engine._failed_counted`).
//!
//! A report never fails on the input that failed the message: a field that
//! can't be read, or isn't of the expected type, gets a placeholder. A
//! `message_failed` event is raised at most once per group, sender and
//! violation window, with the failures since the last one; the ones in
//! between are counted toward the next. The delivery path shares the same
//! window for a delivery that can't be written out.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

use crate::envelope;
use crate::limits::{self, KNOWN_KINDS};

/// Who a failure is reported against when the core never checked the
/// message's sender: the envelope's is only what the relay said.
pub const UNVERIFIED: &str = "unverified";

/// How many (group, sender) pairs the report window keeps; the oldest
/// beyond it are forgotten (`MAX_FAILED_TRACKED`).
pub const MAX_FAILED_TRACKED: usize = 10_000;

/// The longest sender a failure records as it came: the envelope's bound
/// ([`envelope::MAX_ID_LEN`]), in characters.
pub const MAX_ID_LEN_CHARS: usize = envelope::MAX_ID_LEN;

/// Whether a peer's `sender` may be recorded as it came: within the
/// envelope's bound, with no control character, no line or paragraph
/// separator and no format character (bidirectional overrides and
/// isolates, zero-width characters, the byte order mark), so no record or
/// report it reaches holds a peer's line break, terminal escape or text
/// that displays as something it isn't.
fn bounded(sender: &str) -> bool {
    !sender.is_empty()
        && sender.chars().count() <= MAX_ID_LEN_CHARS
        && !sender.chars().any(|c| {
            c.is_control()
                || c == '\u{2028}'
                || c == '\u{2029}'
                || c.general_category() == GeneralCategory::Format
        })
}

/// `env` as a failure records it: a string `sender` that isn't within the
/// envelope's bound, or holds a control character or a line or paragraph
/// separator, is replaced by `invalid:<hex>`, the first 16 bytes of its
/// SHA-256, so the same text gets the same record (its redelivery is still
/// recognised) and nothing of it is kept. Anything else is left as it came.
#[must_use]
pub fn sanitized(env: &Value) -> Cow<'_, Value> {
    match env.get("sender") {
        Some(Value::String(sender)) if !bounded(sender) => {
            let digest = Sha256::digest(sender.as_bytes());
            let hex = digest[..16].iter().fold(String::new(), |mut hex, b| {
                let _ = write!(hex, "{b:02x}");
                hex
            });
            let mut clean = env.clone();
            clean["sender"] = Value::String(format!("invalid:{hex}"));
            Cow::Owned(clean)
        }
        _ => Cow::Borrowed(env),
    }
}

/// What a failed message is reported with (`_failure_labels`). Its
/// `Debug` never shows the inner message, which is decrypted content: only
/// how many members it has.
#[derive(Clone, PartialEq, Eq)]
pub struct Labels {
    /// The sender's identity: the core's, else its mailbox
    /// (`mailbox:<mailbox>`), else `unknown`.
    pub identity: String,
    /// The message's kind: the inner kind of an application, else the
    /// envelope's, `unknown` when it isn't one.
    pub kind: String,
    /// Its size: the plaintext's, else the ciphertext's, else 0.
    pub size: usize,
    /// Its inner message, if it has a sound one.
    pub inner: Option<Map<String, Value>>,
}

impl std::fmt::Debug for Labels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self
            .inner
            .as_ref()
            .map(|inner| format!("{} members", inner.len()));
        f.debug_struct("Labels")
            .field("identity", &self.identity)
            .field("kind", &self.kind)
            .field("size", &self.size)
            .field("inner", &inner)
            .finish()
    }
}

/// What a failed message is reported with: `env` the envelope, `event` the
/// core's result for it, if it has one (its plaintext base64, as the node
/// gives it). Never fails, whatever either holds.
#[must_use]
pub fn labels(env: &Value, event: Option<&Value>) -> Labels {
    let mut identity = match env.get("sender") {
        Some(Value::String(sender)) if bounded(sender) => format!("mailbox:{sender}"),
        // A sender no record keeps (`sanitized`) is named by nothing of it.
        Some(Value::String(_)) => "invalid".to_owned(),
        _ => "unknown".to_owned(),
    };
    let mut kind = match env.get("kind") {
        Some(Value::String(k)) if envelope::KINDS.contains(&k.as_str()) => k.clone(),
        _ => "unknown".to_owned(),
    };
    // Python's `len()` of a str: its characters.
    let mut size = match env.get("ct") {
        Some(Value::String(ct)) => ct.chars().count(),
        _ => 0,
    };
    let mut inner = None;
    if let Some(event) =
        event.filter(|e| e.get("type") == Some(&Value::String("application".into())))
    {
        if let Some(Value::String(named)) = event.get("sender").and_then(|s| s.get("identity")) {
            identity.clone_from(named);
        }
        if let Some(plaintext) = event
            .get("plaintext")
            .and_then(Value::as_str)
            .and_then(|p| agentconnect_core::encoding::b64_decode(p, "plaintext").ok())
        {
            size = plaintext.len();
            inner = limits::parse_inner(&plaintext);
        }
        kind = match inner.as_ref().and_then(|i| i.get("kind")) {
            Some(Value::String(k)) if KNOWN_KINDS.contains(&k.as_str()) => k.clone(),
            _ => "unknown".to_owned(),
        };
    }
    Labels {
        identity,
        kind,
        size,
        inner,
    }
}

/// Who a failed message is reported against (`_failure_sender`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reported {
    /// The identity its events and report window name.
    pub identity: String,
    /// The audit log's sender label.
    pub audited: String,
    /// The sender the envelope claimed, when the core never checked it: a
    /// detail of its events, never evidence of who sent it.
    pub claimed: Option<String>,
}

/// Who a failed message is reported against: `identity` is [`labels`]'s.
/// Unless the core `checked` the sender, no member is named.
#[must_use]
pub fn sender(identity: &str, checked: bool) -> Reported {
    if checked {
        return Reported {
            identity: identity.to_owned(),
            audited: identity.to_owned(),
            claimed: None,
        };
    }
    Reported {
        identity: UNVERIFIED.to_owned(),
        audited: format!("{UNVERIFIED}:{identity}"),
        claimed: Some(identity.to_owned()),
    }
}

/// A (group, sender) pair's report window: when its last `message_failed`
/// event was raised, and the failures counted since.
#[derive(Debug, Clone, Copy)]
struct Window {
    last: Option<i64>,
    since: u64,
    /// Its place in the order of use, oldest first.
    stamp: u64,
}

/// The report windows of the (group, sender) pairs that failed lately
/// (`Engine._failed`), at most a cap of them: the oldest used are
/// forgotten first. Its `Debug` names no group or sender, only how many.
pub struct Reports {
    cap: usize,
    windows: HashMap<(String, String), Window>,
    order: BTreeMap<u64, (String, String)>,
    next: u64,
}

impl std::fmt::Debug for Reports {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reports")
            .field("cap", &self.cap)
            .field("tracked", &self.windows.len())
            .finish_non_exhaustive()
    }
}

impl Default for Reports {
    fn default() -> Self {
        Self::with_cap(MAX_FAILED_TRACKED)
    }
}

impl Reports {
    /// Report windows for at most `cap` pairs.
    #[must_use]
    pub fn with_cap(cap: usize) -> Self {
        Self {
            cap,
            windows: HashMap::new(),
            order: BTreeMap::new(),
            next: 0,
        }
    }

    /// The `count` of a `message_failed` event for one more failure from
    /// `identity` in `group` at `now` (`_failed_report`): the failures
    /// since the last event, this one included; `None` while the last event
    /// is within the group's violation `window`.
    #[must_use]
    pub fn report(&self, group: &str, identity: &str, now: i64, window: i64) -> Option<u64> {
        let key = (group.to_owned(), identity.to_owned());
        let (last, since) = self
            .windows
            .get(&key)
            .map_or((None, 0), |w| (w.last, w.since));
        if last.is_some_and(|last| now.saturating_sub(last) < window) {
            return None;
        }
        Some(since + 1)
    }

    /// After the failure committed (`_failed_counted`): one failure more,
    /// or one `reported` now. The pair becomes the newest used. An event later
    /// than now was raised while the clock was ahead, and counts as now.
    pub fn counted(&mut self, group: &str, identity: &str, now: i64, reported: bool) {
        let key = (group.to_owned(), identity.to_owned());
        let old = self.windows.remove(&key);
        if let Some(old) = old {
            self.order.remove(&old.stamp);
        }
        let (last, since) = match old {
            Some(Window {
                last: Some(last),
                since,
                ..
            }) if !reported => (Some(last.min(now)), since + 1),
            _ => (Some(now), 0),
        };
        let stamp = self.next;
        self.next += 1;
        self.order.insert(stamp, key.clone());
        self.windows.insert(key, Window { last, since, stamp });
        while self.windows.len() > self.cap
            && let Some((_, oldest)) = self.order.pop_first()
        {
            self.windows.remove(&oldest);
        }
    }

    /// The pairs tracked, oldest used first: group, sender, when the last
    /// event was raised and the failures counted since.
    #[must_use]
    pub fn tracked(&self) -> Vec<(String, String, Option<i64>, u64)> {
        self.order
            .values()
            .filter_map(|key| {
                self.windows
                    .get(key)
                    .map(|w| (key.0.clone(), key.1.clone(), w.last, w.since))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An event raised while the clock was an hour ahead holds the next one back
    /// for a window from when the clock was put right, not for the hour.
    #[test]
    fn a_clock_put_back_holds_a_report_back_for_a_window() {
        let mut reports = Reports::default();
        let mut fail = |now| {
            let told = reports.report("g", "s", now, 60);
            reports.counted("g", "s", now, told.is_some());
            told
        };
        assert_eq!(fail(3_700), Some(1));
        assert_eq!(fail(100), None);
        assert_eq!(fail(159), None);
        assert_eq!(fail(160), Some(3));
    }

    /// Neither the labels nor the report windows print what they hold in
    /// full: the inner message is decrypted content (only whether there is
    /// one, and how many members it has, are shown), and the windows' groups
    /// and senders are named only by how many there are.
    #[test]
    fn debug_shows_no_body_group_or_sender() {
        let inner = serde_json::json!({"v": 1, "kind": "a2a.message",
            "body": {"text": "SECRET-BODY-TEXT"}});
        let plaintext = agentconnect_core::encoding::b64(inner.to_string().as_bytes());
        let event = serde_json::json!({"type": "application",
            "sender": {"identity": "ac:v0:x"}, "plaintext": plaintext});
        let env = serde_json::json!({"msg_id": "m", "sender": "mbox"});
        let labelled = labels(&env, Some(&event));
        assert!(labelled.inner.is_some());
        let shown = format!("{labelled:?}");
        assert!(!shown.contains("SECRET-BODY-TEXT"), "{shown}");
        assert!(
            shown.contains("a2a.message") && shown.contains("3 members"),
            "{shown}"
        );
        let mut reports = Reports::with_cap(4);
        reports.counted("fIdXQ_h9VnIUKzSKeIp6xw", "ac:v0:secret-member", 0, true);
        let shown = format!("{reports:?}");
        assert!(
            !shown.contains("fIdXQ") && !shown.contains("secret-member"),
            "{shown}"
        );
        assert!(shown.contains("tracked: 1"), "{shown}");
    }

    /// A sender within the envelope's bound is recorded as it came; any
    /// other string a peer sent (empty, too long, a control character or a
    /// line or paragraph separator) is never recorded: its record names a
    /// digest of it (`invalid:<hex>`, the same for the same text, so its
    /// redelivery is still recognised), and its reports name `invalid`. A
    /// sender that isn't a string is left as it is.
    #[test]
    fn a_hostile_sender_is_never_recorded_as_it_came() {
        let env = |sender: &Value| serde_json::json!({"msg_id": "m", "sender": sender});
        let valid = env(&Value::String("mbox-1".into()));
        assert_eq!(*sanitized(&valid), valid);
        assert_eq!(labels(&valid, None).identity, "mailbox:mbox-1");
        let hostile = [
            String::new(),
            "x".repeat(MAX_ID_LEN_CHARS + 1),
            "x".repeat(5000),
            "mbox\nforged: line".into(),
            "mbox\u{0}".into(),
            "mbox\u{2028}".into(),
            "mbox\u{7f}".into(),
            "mbox\u{85}".into(),
            "mb\u{202e}cod.exe".into(),
            "mbox\u{2067}".into(),
            "mbox\u{200b}".into(),
            "mbox\u{feff}".into(),
            "mbox\u{2066}x\u{2069}".into(),
        ];
        for sender in hostile {
            let raw = env(&Value::String(sender.clone()));
            let clean = sanitized(&raw);
            let recorded = clean["sender"].as_str().unwrap();
            assert!(recorded.starts_with("invalid:"), "{recorded}");
            assert_eq!(recorded.len(), "invalid:".len() + 32, "{recorded}");
            assert!(
                recorded["invalid:".len()..]
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit())
            );
            assert_eq!(*sanitized(&raw), *clean, "the same text, the same record");
            assert_eq!(clean["msg_id"], "m", "nothing else changes");
            assert_eq!(labels(&raw, None).identity, "invalid");
        }
        let (one, two) = (
            env(&Value::String("mbox\u{1}".into())),
            env(&Value::String("mbox\u{2}".into())),
        );
        assert_ne!(
            sanitized(&one)["sender"],
            sanitized(&two)["sender"],
            "different texts, different records"
        );
        let number = env(&Value::from(9));
        assert_eq!(*sanitized(&number), number);
        assert_eq!(labels(&number, None).identity, "unknown");
    }

    /// The node's windows keep as many pairs as the Python runtime's, and a
    /// pair seen for the first time is reported at once.
    #[test]
    fn the_default_windows_keep_the_pythons_number_of_pairs() {
        let mut reports = Reports::default();
        assert_eq!(reports.cap, MAX_FAILED_TRACKED);
        assert_eq!(reports.report("g", "ac:v0:a", 0, 60), Some(1));
        reports.counted("g", "ac:v0:a", 0, true);
        assert_eq!(reports.report("g", "ac:v0:a", 59, 60), None);
        assert_eq!(
            reports.tracked(),
            [("g".into(), "ac:v0:a".into(), Some(0), 0)]
        );
    }
}
