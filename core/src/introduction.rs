//! Introductions (ADR-007 Decision 5, SPEC §7.3): a peer B tells A, in
//! their group of two, that it vouches for a third identity C. A's daemon
//! may then let C in under an `introductions` rule.
//!
//! The object travels in a `control.introduction` inner message. MLS already
//! authenticates the sender; the signature binds the introduction to both
//! endpoints and the group as one object, so a stored record can be checked
//! after the epoch's keys are gone. It is made with the sending instance's
//! key `SK`, never the identity key (§3.5).
//!
//! This module does the stateless checks 2 to 6 of the ADR. Check 1 (the
//! group has exactly two identities) and checks 7 to 10 (rules, the
//! introducer's anchor, the ledger, the per-introducer limit) need the
//! daemon's state.

use std::fmt;

use serde::Deserialize;

use crate::encoding::{MAX_SAFE_INTEGER, b64, b64_decode_array, jcs_string};
use crate::error::{Error, Result};
use crate::group::Client;
use crate::identity::parse_identity;

const INTRODUCTION_LABEL: &[u8] = b"agentconnect/v0/introduction";

/// The longest an introduction may be valid: `expires_at − issued_at`.
pub const MAX_INTRODUCTION_SECS: u64 = 3600;
/// How far ahead of the recipient's clock `issued_at` may be.
pub const INTRODUCTION_FUTURE_SECS: u64 = 300;

const fn bad(what: &'static str) -> Error {
    Error::InvalidIntroduction(what)
}

/// Who asked for the introduction: the introducer's human, or its agent
/// (the inner message's `origin`, SPEC §7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The human token asked for it.
    Human,
    /// The agent asked for it, where its human allowed that.
    Agent,
}

impl Origin {
    /// `"human"` or `"agent"`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
        }
    }

    /// Parses `"human"` or `"agent"`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidIntroduction`] for anything else.
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "human" => Ok(Self::Human),
            "agent" => Ok(Self::Agent),
            _ => Err(bad("origin")),
        }
    }
}

/// A signed introduction.
#[derive(Clone, PartialEq, Eq)]
pub struct Introduction {
    /// Random id: the recipient's ledger key.
    pub intro_id: [u8; 16],
    /// The group of two it is sent in.
    pub group_id: [u8; 16],
    /// B, the introducer.
    pub introducer: String,
    /// B's sending instance, 16 lowercase hex characters.
    pub instance_id: String,
    /// A, the recipient.
    pub recipient: String,
    /// C, the introduced identity.
    pub introduced: String,
    /// B's clock, Unix seconds.
    pub issued_at: u64,
    /// At most [`MAX_INTRODUCTION_SECS`] after `issued_at`.
    pub expires_at: u64,
    /// Who asked for it.
    pub origin: Origin,
    /// Ed25519 by B's instance key `SK`.
    pub sig: [u8; 64],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IntroductionIn<'a> {
    v: u64,
    intro_id: &'a str,
    group_id: &'a str,
    introducer: &'a str,
    instance_id: &'a str,
    recipient: &'a str,
    introduced: &'a str,
    issued_at: u64,
    expires_at: u64,
    origin: &'a str,
    sig: &'a str,
}

/// What the recipient knows independently of the object: the group, and
/// what MLS authenticated about the inner message (SPEC §7.2).
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    /// This group's id.
    pub group_id: &'a [u8],
    /// The inner message's `sender`.
    pub sender: &'a str,
    /// The inner message's `instance_id`.
    pub instance_id: &'a str,
    /// The inner message's `origin`.
    pub origin: Origin,
    /// This daemon's identity.
    pub me: &'a str,
    /// The sender leaf's `signature_key`.
    pub sig_key: &'a [u8; 32],
    /// This daemon's clock, Unix seconds.
    pub now: u64,
}

fn check_instance_id(id: &str) -> Result<()> {
    if id.len() == 16 && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(())
    } else {
        Err(bad("instance_id"))
    }
}

fn check_identity(id: &str, what: &'static str) -> Result<()> {
    parse_identity(id).map(|_| ()).map_err(|_| bad(what))
}

/// `issued_at` and `expires_at` in range, with a lifetime of 1 to 3600 s.
fn check_times(issued_at: u64, expires_at: u64) -> Result<()> {
    if issued_at > MAX_SAFE_INTEGER || expires_at > MAX_SAFE_INTEGER {
        return Err(bad("time out of range"));
    }
    if expires_at <= issued_at || expires_at - issued_at > MAX_INTRODUCTION_SECS {
        return Err(bad("lifetime"));
    }
    Ok(())
}

impl Introduction {
    /// The JCS form, with or without `sig`. The keys are ASCII, so their
    /// sort order is the RFC 8785 order.
    fn write(&self, with_sig: bool) -> Vec<u8> {
        let sig = if with_sig {
            format!(",\"sig\":\"{}\"", b64(&self.sig))
        } else {
            String::new()
        };
        format!(
            "{{\"expires_at\":{},\"group_id\":\"{}\",\"instance_id\":{},\"intro_id\":\"{}\",\
             \"introduced\":{},\"introducer\":{},\"issued_at\":{},\"origin\":\"{}\",\
             \"recipient\":{}{sig},\"v\":0}}",
            self.expires_at,
            b64(&self.group_id),
            jcs_string(&self.instance_id),
            b64(&self.intro_id),
            jcs_string(&self.introduced),
            jcs_string(&self.introducer),
            self.issued_at,
            self.origin.as_str(),
            jcs_string(&self.recipient),
        )
        .into_bytes()
    }

    /// The canonical JCS form, the `introduction` member of the
    /// `control.introduction` body.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        self.write(true)
    }

    /// `"agentconnect/v0/introduction" ‖ JCS(introduction without "sig")`.
    #[must_use]
    pub fn signing_input(&self) -> Vec<u8> {
        [INTRODUCTION_LABEL, &self.write(false)].concat()
    }

    /// Parses an introduction: canonical JCS with exactly its fields, each
    /// in its form (ADR-007 Decision 5, check 2 without the group). Doesn't
    /// verify the signature or anything about the context.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidIntroduction`] or [`Error::UnsupportedVersion`].
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let raw: IntroductionIn<'_> = serde_json::from_slice(bytes).map_err(|_| bad("fields"))?;
        if raw.v != 0 {
            return Err(Error::UnsupportedVersion);
        }
        check_identity(raw.introducer, "introducer")?;
        check_identity(raw.recipient, "recipient")?;
        check_identity(raw.introduced, "introduced")?;
        check_instance_id(raw.instance_id)?;
        check_times(raw.issued_at, raw.expires_at)?;
        let intro = Self {
            intro_id: b64_decode_array(raw.intro_id, "intro_id").map_err(|_| bad("intro_id"))?,
            group_id: b64_decode_array(raw.group_id, "group_id").map_err(|_| bad("group_id"))?,
            introducer: raw.introducer.to_owned(),
            instance_id: raw.instance_id.to_owned(),
            recipient: raw.recipient.to_owned(),
            introduced: raw.introduced.to_owned(),
            issued_at: raw.issued_at,
            expires_at: raw.expires_at,
            origin: Origin::parse(raw.origin)?,
            sig: b64_decode_array(raw.sig, "sig").map_err(|_| bad("sig"))?,
        };
        if intro.write(true) != bytes {
            return Err(bad("not canonical"));
        }
        Ok(intro)
    }

    /// Strict Ed25519 verification of `sig` under `sig_key`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidIntroduction`] if it doesn't verify.
    pub fn verify_signature(&self, sig_key: &[u8; 32]) -> Result<()> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(sig_key).map_err(|_| bad("signature"))?;
        key.verify_strict(
            &self.signing_input(),
            &ed25519_dalek::Signature::from_bytes(&self.sig),
        )
        .map_err(|_| bad("signature"))
    }

    /// Checks 2 to 6 of ADR-007 Decision 5, in order, against what the
    /// recipient knows: the group, the authenticated sender, this
    /// identity, the sender leaf's key and the time. The first failure is
    /// the error.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidIntroduction`]: `group_id`, `introducer`,
    /// `instance_id`, `origin`, `recipient`, `introduced`, `signature`,
    /// `issued_at is in the future` or `expired`.
    pub fn check(&self, ctx: &Context<'_>) -> Result<()> {
        if self.group_id.as_slice() != ctx.group_id {
            return Err(bad("group_id"));
        }
        if self.introducer != ctx.sender {
            return Err(bad("introducer"));
        }
        if self.instance_id != ctx.instance_id {
            return Err(bad("instance_id"));
        }
        if self.origin != ctx.origin {
            return Err(bad("origin"));
        }
        if self.recipient != ctx.me {
            return Err(bad("recipient"));
        }
        if self.introduced == ctx.me || self.introduced == self.introducer {
            return Err(bad("introduced"));
        }
        self.verify_signature(ctx.sig_key)?;
        if self.issued_at > ctx.now.saturating_add(INTRODUCTION_FUTURE_SECS) {
            return Err(bad("issued_at is in the future"));
        }
        if self.expires_at <= ctx.now {
            return Err(bad("expired"));
        }
        Ok(())
    }

    /// Parses and checks in one step ([`Self::from_json`], then
    /// [`Self::check`]).
    ///
    /// # Errors
    ///
    /// As those two.
    pub fn verify(bytes: &[u8], ctx: &Context<'_>) -> Result<Self> {
        let intro = Self::from_json(bytes)?;
        intro.check(ctx)?;
        Ok(intro)
    }
}

impl fmt::Debug for Introduction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Introduction")
            .field("intro_id", &b64(&self.intro_id))
            .field("introducer", &self.introducer)
            .field("introduced", &self.introduced)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl<S: crate::provider::Store> Client<S> {
    /// An introduction of `introduced` to `recipient` in the group
    /// `group_id`, signed by this instance, valid from `issued_at` for
    /// `lifetime_secs` (1 to 3600).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidIntroduction`] for a bad identity or time, or
    /// [`Error::Rng`].
    pub fn create_introduction(
        &self,
        group_id: &[u8; 16],
        recipient: &str,
        introduced: &str,
        issued_at: u64,
        lifetime_secs: u64,
        origin: Origin,
    ) -> Result<Introduction> {
        let instance = self.instance();
        let me = instance.identity().to_owned();
        check_identity(recipient, "recipient")?;
        check_identity(introduced, "introduced")?;
        if introduced == recipient || introduced == me || recipient == me {
            return Err(bad("introduced"));
        }
        check_times(issued_at, issued_at.saturating_add(lifetime_secs))?;
        let mut intro = Introduction {
            intro_id: self.rng().array()?,
            group_id: *group_id,
            introducer: me,
            instance_id: crate::encoding::hex(&instance.instance_id().to_be_bytes()),
            recipient: recipient.to_owned(),
            introduced: introduced.to_owned(),
            issued_at,
            expires_at: issued_at + lifetime_secs,
            origin,
            sig: [0; 64],
        };
        intro.sig = instance.sign(&intro.signing_input());
        Ok(intro)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::clock::{Clock as _, FakeClock};
    use crate::knock::tests::client;
    use crate::provider::MemoryStore;

    type C = Client<MemoryStore>;

    struct Setup {
        b: C,
        a: C,
        c: C,
        group_id: [u8; 16],
        now: u64,
    }

    fn setup(label: &str) -> Setup {
        let clock = Arc::new(FakeClock::default());
        let now = clock.unix_millis() / 1000;
        let b = client(&format!("{label}-b"), &clock);
        let group_id = b.rng().array().unwrap();
        Setup {
            a: client(&format!("{label}-a"), &clock),
            c: client(&format!("{label}-c"), &clock),
            b,
            group_id,
            now,
        }
    }

    fn intro(s: &Setup) -> Introduction {
        s.b.create_introduction(
            &s.group_id,
            s.a.instance().identity(),
            s.c.instance().identity(),
            s.now,
            MAX_INTRODUCTION_SECS,
            Origin::Human,
        )
        .unwrap()
    }

    fn ctx<'a>(s: &'a Setup, intro: &'a Introduction, key: &'a [u8; 32]) -> Context<'a> {
        Context {
            group_id: &s.group_id,
            sender: &intro.introducer,
            instance_id: &intro.instance_id,
            origin: Origin::Human,
            me: s.a.instance().identity(),
            sig_key: key,
            now: s.now,
        }
    }

    #[test]
    fn an_introduction_round_trips_and_verifies() {
        let s = setup("round");
        let i = intro(&s);
        let key = s.b.instance().public_key();
        let json = i.to_json();
        let back = Introduction::verify(&json, &ctx(&s, &i, &key)).unwrap();
        assert_eq!(back, i);
        assert_eq!(back.introducer, s.b.instance().identity());
        assert_eq!(back.introduced, s.c.instance().identity());
        assert!(json.starts_with(b"{\"expires_at\":"));
        let shown = format!("{i:?}");
        assert!(!shown.contains(&b64(&i.sig)));
        assert!(shown.starts_with("Introduction {"), "{shown}");
        assert!(shown.contains(&b64(&i.intro_id)), "{shown}");
        assert!(shown.contains(&i.introducer), "{shown}");
    }

    #[test]
    fn the_times_are_checked_at_the_edge_of_the_safe_integers() {
        let max = MAX_SAFE_INTEGER;
        assert!(check_times(max - 1, max).is_ok());
        assert!(check_times(max - MAX_INTRODUCTION_SECS, max).is_ok());
        // One past the last safe integer, whichever field it is in.
        for (issued, expires) in [(max, max + 1), (max + 1, max + 2), (max - 1, max + 1)] {
            assert!(
                matches!(
                    check_times(issued, expires),
                    Err(Error::InvalidIntroduction("time out of range"))
                ),
                "{issued} {expires}"
            );
        }
        // In range, but no lifetime.
        assert!(matches!(
            check_times(max, max),
            Err(Error::InvalidIntroduction("lifetime"))
        ));
        assert!(matches!(
            check_times(10, 10),
            Err(Error::InvalidIntroduction("lifetime"))
        ));
        assert!(matches!(
            check_times(10, 10 + MAX_INTRODUCTION_SECS + 1),
            Err(Error::InvalidIntroduction("lifetime"))
        ));
        assert!(check_times(10, 10 + MAX_INTRODUCTION_SECS).is_ok());
    }

    #[test]
    fn the_signature_covers_every_field() {
        let s = setup("sig");
        let i = intro(&s);
        let key = s.b.instance().public_key();
        let mut other = i.clone();
        other.introduced = s.a.instance().identity().to_owned();
        other.recipient = s.c.instance().identity().to_owned();
        assert!(other.verify_signature(&key).is_err());
        let mut later = i.clone();
        later.expires_at += 1;
        assert!(later.verify_signature(&key).is_err());
        let mut agent = i.clone();
        agent.origin = Origin::Agent;
        assert!(agent.verify_signature(&key).is_err());
        assert!(i.verify_signature(&s.a.instance().public_key()).is_err());
        i.verify_signature(&key).unwrap();
    }

    #[test]
    fn checks_fail_in_order_on_the_context() {
        let s = setup("ctx");
        let i = intro(&s);
        let key = s.b.instance().public_key();
        let other_key = s.c.instance().public_key();
        let base = ctx(&s, &i, &key);
        let other_group = [9u8; 16];
        let cases: Vec<(Context<'_>, &str)> = vec![
            (
                Context {
                    group_id: &other_group,
                    ..base
                },
                "group_id",
            ),
            (
                Context {
                    sender: s.c.instance().identity(),
                    ..base
                },
                "introducer",
            ),
            (
                Context {
                    instance_id: "0000000000000000",
                    ..base
                },
                "instance_id",
            ),
            (
                Context {
                    origin: Origin::Agent,
                    ..base
                },
                "origin",
            ),
            (
                Context {
                    me: s.c.instance().identity(),
                    ..base
                },
                "recipient",
            ),
            (
                Context {
                    sig_key: &other_key,
                    ..base
                },
                "signature",
            ),
            (
                Context {
                    now: s.now - INTRODUCTION_FUTURE_SECS - 1,
                    ..base
                },
                "issued_at is in the future",
            ),
            (
                Context {
                    now: i.expires_at,
                    ..base
                },
                "expired",
            ),
        ];
        for (c, want) in cases {
            assert_eq!(
                i.check(&c).unwrap_err(),
                Error::InvalidIntroduction(want),
                "{want}"
            );
        }
        i.check(&Context {
            now: s.now - INTRODUCTION_FUTURE_SECS,
            ..base
        })
        .unwrap();
        i.check(&Context {
            now: i.expires_at - 1,
            ..base
        })
        .unwrap();
    }

    #[test]
    fn introduced_is_neither_end() {
        let s = setup("ends");
        let (a, b) = (s.a.instance().identity(), s.b.instance().identity());
        for (to, who) in [(a, a), (a, b), (b, s.c.instance().identity())] {
            let e =
                s.b.create_introduction(&s.group_id, to, who, s.now, 60, Origin::Human);
            assert_eq!(e.unwrap_err(), Error::InvalidIntroduction("introduced"));
        }
    }

    #[test]
    fn a_lifetime_is_one_second_to_an_hour() {
        let s = setup("life");
        let (a, c) = (s.a.instance().identity(), s.c.instance().identity());
        for secs in [0, MAX_INTRODUCTION_SECS + 1] {
            let e =
                s.b.create_introduction(&s.group_id, a, c, s.now, secs, Origin::Human);
            assert_eq!(e.unwrap_err(), Error::InvalidIntroduction("lifetime"));
        }
        let e =
            s.b.create_introduction(&s.group_id, a, c, MAX_SAFE_INTEGER, 1, Origin::Human);
        assert_eq!(
            e.unwrap_err(),
            Error::InvalidIntroduction("time out of range")
        );
    }

    #[test]
    fn only_the_canonical_form_with_exactly_its_fields_parses() {
        let s = setup("form");
        let i = intro(&s);
        let json = String::from_utf8(i.to_json()).unwrap();
        let cases = [
            (json.replacen('{', "{ ", 1), "not canonical"),
            (json.replacen("\"v\":0", "\"v\":0,\"x\":1", 1), "fields"),
            (
                json.replacen("\"origin\":\"human\"", "\"origin\":\"robot\"", 1),
                "origin",
            ),
            // Not the id's own capitals: one in some 1900 is all digits.
            (
                json.replacen(&i.instance_id, "000000000000000A", 1),
                "instance_id",
            ),
            (json.replacen(&i.introduced, "ac:v0:nope", 1), "introduced"),
        ];
        for (text, want) in cases {
            assert_eq!(
                Introduction::from_json(text.as_bytes()).unwrap_err(),
                Error::InvalidIntroduction(want),
                "{want}"
            );
        }
        let v1 = json.replacen("\"v\":0", "\"v\":1", 1);
        assert_eq!(
            Introduction::from_json(v1.as_bytes()).unwrap_err(),
            Error::UnsupportedVersion
        );
    }

    #[test]
    fn origin_names() {
        assert_eq!(Origin::parse("agent").unwrap().as_str(), "agent");
        assert_eq!(Origin::parse("human").unwrap().as_str(), "human");
        assert!(Origin::parse("Human").is_err());
    }
}
