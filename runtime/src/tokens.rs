//! The local API's bearer tokens, as `agentconnect.tokens.TokenDigest` checks
//! them, and the proof that a call comes from the human.
//!
//! A token's value is never kept: only its SHA-256, compared in constant
//! time. The tokens are 256 random bits, not passwords people choose, so a
//! plain hash is enough (no stretching); it only keeps the value out of
//! memory.
//!
//! The human's token and an agent's are distinct types. A [`Human`] proof
//! comes only from [`HumanDigest::admit`] with the human's token, and
//! nothing turns an [`AgentDigest`], or any agent principal, into one. The
//! runtime's human-only operations (comparing a SAS code, [`crate::sas`])
//! take `&Human`, so an agent's request can't reach them.
//!
//! ```compile_fail
//! // A `Human` can't be built outside this module.
//! let human = agentconnect_runtime::tokens::Human { _private: () };
//! ```
//!
//! ```compile_fail
//! // An agent's token admits no `Human`.
//! use agentconnect_runtime::tokens::AgentDigest;
//! let agent = AgentDigest::new("agent token");
//! let human = agent.admit("agent token");
//! ```

use std::fmt;

use sha2::{Digest, Sha256};

/// The SHA-256 of a token.
type Hash = [u8; 32];

fn hash(token: &str) -> Hash {
    Sha256::digest(token.as_bytes()).into()
}

/// Whether `a` and `b` are equal, in time that doesn't depend on where they
/// differ (`hmac.compare_digest`).
fn same(a: &Hash, b: &Hash) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Proof that the current call comes from the human (the human token, or
/// a later host's reviewed equivalent). It can't be built outside this
/// module, cloned or kept beyond the call that admitted it.
#[derive(Debug)]
pub struct Human {
    _private: (),
}

/// The human token's digest.
pub struct HumanDigest(Hash);

impl HumanDigest {
    /// The digest of the human token `token`.
    #[must_use]
    pub fn new(token: &str) -> Self {
        Self(hash(token))
    }

    /// The proof that `presented` is the human's token, else `None`.
    #[must_use]
    pub fn admit(&self, presented: &str) -> Option<Human> {
        same(&hash(presented), &self.0).then_some(Human { _private: () })
    }
}

impl fmt::Debug for HumanDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HumanDigest(<redacted>)")
    }
}

/// An agent token's digest: it admits an agent, never the human.
pub struct AgentDigest(Hash);

impl AgentDigest {
    /// The digest of the agent token `token`.
    #[must_use]
    pub fn new(token: &str) -> Self {
        Self(hash(token))
    }

    /// Whether `presented` is this agent token.
    #[must_use]
    pub fn matches(&self, presented: &str) -> bool {
        same(&hash(presented), &self.0)
    }
}

impl fmt::Debug for AgentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgentDigest(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use agentconnect_core::encoding::b64;
    use agentconnect_core::rng::Rng;

    use super::*;

    /// A token as `secrets.token_urlsafe(32)` makes one, from the run's seed.
    fn token(label: &str) -> String {
        b64(&Rng::for_test(label).array::<32>().unwrap())
    }

    #[test]
    fn only_the_human_token_admits_the_human() {
        let (h, a) = (token("tokens/human"), token("tokens/agent"));
        let human = HumanDigest::new(&h);
        let agent = AgentDigest::new(&a);
        assert!(human.admit(&h).is_some());
        assert!(human.admit(&a).is_none());
        assert!(human.admit("").is_none());
        assert!(human.admit(&format!("{h} ")).is_none());
        assert!(human.admit(&h[..h.len() - 1]).is_none());
        assert!(agent.matches(&a));
        assert!(!agent.matches(&h));
    }

    #[test]
    fn a_digest_never_prints_its_token_or_hash() {
        let human = HumanDigest::new(&token("tokens/print-human"));
        let agent = AgentDigest::new(&token("tokens/print-agent"));
        assert_eq!(format!("{human:?}"), "HumanDigest(<redacted>)");
        assert_eq!(format!("{agent:?}"), "AgentDigest(<redacted>)");
    }

    #[test]
    fn the_compare_is_sha256_of_the_token_and_sees_every_byte() {
        // TokenDigest: hashlib.sha256(token.encode()).digest().
        let t = token("tokens/sha");
        let digest = HumanDigest::new(&t);
        let expected: Hash = Sha256::digest(t.as_bytes()).into();
        assert_eq!(digest.0, expected);
        for i in 0..32 {
            let mut other = expected;
            other[i] ^= 1 << (i % 8);
            assert!(!same(&digest.0, &other), "byte {i}");
        }
    }
}
