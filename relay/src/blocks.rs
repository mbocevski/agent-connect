//! What the operator blocked: mailboxes and address prefixes, each until an
//! end time or for good. The relay's own commands store them, from another
//! process; the running relay checks every client against its copy.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::proto::is_mailbox_id;
use crate::quota::Cidr;

/// What a block applies to.
#[derive(Clone, PartialEq, Eq)]
pub enum Target {
    /// A mailbox, by its id.
    Mailbox(String),
    /// Every address of a prefix.
    Address(Cidr),
}

impl Target {
    /// Read the target of a block of `kind` (`mailbox` or `address`).
    ///
    /// # Errors
    ///
    /// What is wrong with it.
    pub fn parse(kind: &str, value: &str) -> Result<Self, String> {
        match kind {
            "mailbox" if is_mailbox_id(value) => Ok(Self::Mailbox(value.to_owned())),
            "mailbox" => Err(format!("not a mailbox id: {value}")),
            "address" => {
                let prefix = Cidr::parse(value)?;
                // It would match nobody: clients are compared as IPv4.
                if prefix.is_mapped_v4() {
                    return Err(format!("write it as an IPv4 address: {value}"));
                }
                Ok(Self::Address(prefix))
            }
            _ => Err(format!("neither a mailbox nor an address: {kind}")),
        }
    }

    /// `mailbox` or `address`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Mailbox(_) => "mailbox",
            Self::Address(_) => "address",
        }
    }

    /// The mailbox or the prefix, always written the same way.
    #[must_use]
    pub fn value(&self) -> String {
        match self {
            Self::Mailbox(mailbox) => mailbox.clone(),
            Self::Address(prefix) => prefix.to_string(),
        }
    }
}

/// A block as the operator sets it.
#[derive(Debug, Clone)]
pub struct Block {
    /// What it applies to.
    pub target: Target,
    /// When it ends, in unix seconds; `None` for good.
    pub until: Option<u64>,
    /// The operator's own words.
    pub note: Option<String>,
}

/// As stored: two ways to write one prefix are the same block.
impl PartialEq for Block {
    fn eq(&self, other: &Self) -> bool {
        let of = |b: &Self| (b.target.kind(), b.target.value(), b.until, b.note.clone());
        of(self) == of(other)
    }
}

/// The kind alone: what is blocked never gets into a log.
impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Mailbox(_) => "Mailbox(..)",
            Self::Address(_) => "Address(..)",
        })
    }
}

/// Why a prefix can't be blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// It covers so many addresses that the operator has to insist.
    Wide,
    /// It covers a trusted proxy, and so everyone who comes through it.
    TrustedProxy,
}

/// Whether the operator may block `prefix`: one wider than /16 for IPv4 or
/// /32 for IPv6 only if they `insist`, and never one that has an address in
/// common with one of the `trusted` proxies.
///
/// # Errors
///
/// Why not.
pub fn may_block(prefix: &Cidr, trusted: &[Cidr], insist: bool) -> Result<(), Refused> {
    if trusted.iter().any(|proxy| proxy.overlaps(prefix)) {
        return Err(Refused::TrustedProxy);
    }
    if prefix.wider_than(16, 32) && !insist {
        return Err(Refused::Wide);
    }
    Ok(())
}

/// The blocks as the relay holds them to check against.
#[derive(Default)]
pub struct Blocks {
    /// By mailbox: when the block ends, in unix seconds.
    mailboxes: HashMap<String, Option<u64>>,
    addresses: Vec<(Cidr, Option<u64>)>,
}

fn lasts(until: Option<u64>, now: u64) -> bool {
    until.is_none_or(|until| now < until)
}

impl Blocks {
    /// These blocks, each with its end time in unix seconds.
    #[must_use]
    pub fn new(blocks: impl IntoIterator<Item = (Target, Option<u64>)>) -> Self {
        let mut all = Self::default();
        for (target, until) in blocks {
            match target {
                Target::Mailbox(mailbox) => {
                    all.mailboxes.insert(mailbox, until);
                }
                Target::Address(prefix) => all.addresses.push((prefix, until)),
            }
        }
        all
    }

    /// Whether `mailbox` is blocked at `now`, in unix seconds.
    #[must_use]
    pub fn mailbox(&self, mailbox: &str, now: u64) -> bool {
        let until = self.mailboxes.get(mailbox);
        until.is_some_and(|until| lasts(*until, now))
    }

    /// Whether `ip` is in a prefix blocked at `now`, in unix seconds.
    #[must_use]
    pub fn address(&self, ip: IpAddr, now: u64) -> bool {
        let mut all = self.addresses.iter();
        all.any(|(prefix, until)| lasts(*until, now) && prefix.contains(ip))
    }

    /// How many mailboxes and how many prefixes are blocked at `now`.
    #[must_use]
    pub fn count(&self, now: u64) -> (usize, usize) {
        let mailboxes = self.mailboxes.values();
        let addresses = self.addresses.iter().map(|(_, until)| until);
        (
            mailboxes.filter(|until| lasts(**until, now)).count(),
            addresses.filter(|until| lasts(**until, now)).count(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(s: &str) -> Cidr {
        Cidr::parse(s).unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_block_lasts_until_its_end() {
        let all = Blocks::new([
            (Target::Mailbox("a".into()), None),
            (Target::Mailbox("b".into()), Some(100)),
            (Target::Address(prefix("192.0.2.0/24")), Some(100)),
            (Target::Address(prefix("2001:db8::/48")), None),
        ]);
        for (now, still) in [(99, true), (100, false)] {
            assert!(all.mailbox("a", now));
            assert_eq!(all.mailbox("b", now), still);
            assert_eq!(all.address(ip("192.0.2.7"), now), still);
            // As a dual-stack listener reports an IPv4 client.
            assert_eq!(all.address(ip("::ffff:192.0.2.7"), now), still);
            assert!(all.address(ip("2001:db8:0:1::7"), now));
            assert!(!all.mailbox("c", now) && !all.address(ip("192.0.3.7"), now));
            assert!(!all.address(ip("2001:db8:1::7"), now));
            let ending = usize::from(still);
            assert_eq!(all.count(now), (1 + ending, 1 + ending));
        }
    }

    #[test]
    fn a_wide_prefix_needs_force_and_a_proxy_is_never_blocked() {
        let trusted = [prefix("10.1.2.0/24"), prefix("2001:db8:5::1")];
        for (block, plain, forced) in [
            ("192.0.2.1", Ok(()), Ok(())),
            ("198.51.0.0/16", Ok(()), Ok(())),
            ("198.50.0.0/15", Err(Refused::Wide), Ok(())),
            ("2001:db9::/32", Ok(()), Ok(())),
            ("2001:da8::/31", Err(Refused::Wide), Ok(())),
            // Around the proxies, inside their block, and everything.
            (
                "10.1.0.0/16",
                Err(Refused::TrustedProxy),
                Err(Refused::TrustedProxy),
            ),
            (
                "10.1.2.9",
                Err(Refused::TrustedProxy),
                Err(Refused::TrustedProxy),
            ),
            (
                "2001:db8:5::/48",
                Err(Refused::TrustedProxy),
                Err(Refused::TrustedProxy),
            ),
            (
                "0.0.0.0/0",
                Err(Refused::TrustedProxy),
                Err(Refused::TrustedProxy),
            ),
        ] {
            assert_eq!(may_block(&prefix(block), &trusted, false), plain, "{block}");
            assert_eq!(may_block(&prefix(block), &trusted, true), forced, "{block}");
        }
    }

    #[test]
    fn what_is_blocked_isnt_in_the_debug_output() {
        for target in [
            Target::Mailbox("abc".into()),
            Target::Address(prefix("192.0.2.0/24")),
        ] {
            let text = format!("{target:?}");
            assert!(!text.contains("abc") && !text.contains("192"), "{text}");
        }
    }
}
