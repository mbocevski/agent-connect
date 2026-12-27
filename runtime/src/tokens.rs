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
//! Only this crate makes a [`HumanDigest`], from the configured human token
//! (tests have `HumanDigest::for_tests`, behind the `testing` feature), so
//! code outside it can't pick a token of its own and admit it. A `Human`
//! borrows the token presented with the request, so it can't outlive the
//! call that admitted it.
//!
//! ```compile_fail
//! // A `Human` can't be built outside this module.
//! let human = agentconnect_runtime::tokens::Human { _private: std::marker::PhantomData };
//! ```
//!
//! ```compile_fail
//! // Nor a `HumanDigest` from a token of the caller's choosing.
//! let digest = agentconnect_runtime::tokens::HumanDigest::new("any token");
//! ```
//!
//! ```compile_fail
//! // A `Human` can't be kept beyond the request whose token admitted it.
//! use agentconnect_runtime::tokens::{Human, HumanDigest};
//! struct Kept {
//!     human: Human<'static>,
//! }
//! fn keep(digest: &HumanDigest, presented: String) -> Kept {
//!     Kept { human: digest.admit(&presented).unwrap() }
//! }
//! ```
//!
//! ```compile_fail
//! // An agent's token admits no `Human`.
//! use agentconnect_runtime::tokens::AgentDigest;
//! let agent = AgentDigest::new("agent token");
//! let human = agent.admit("agent token");
//! ```

use std::fmt;
use std::marker::PhantomData;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The agent token's file in the data directory (scope `agent`).
pub const API_TOKEN_FILE: &str = "api-token";
/// The human token's file (scope `human`).
pub const HUMAN_TOKEN_FILE: &str = "human-token";
/// The restricted tier's token's file (ADR-007 Decision 6): its groups and
/// nothing else.
pub const RESTRICTED_TOKEN_FILE: &str = "restricted-token";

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
/// module or cloned, and it borrows the token presented (`'req`), so it
/// can't be kept beyond the call that admitted it.
#[derive(Debug)]
pub struct Human<'req> {
    _private: PhantomData<&'req ()>,
}

/// The human token's digest.
pub struct HumanDigest(Hash);

impl HumanDigest {
    /// The digest of the configured human token `token`: only this crate
    /// makes one, where the daemon loads its token.
    #[must_use]
    #[allow(dead_code, reason = "the node loads the configured human token here")]
    pub(crate) fn new(token: &str) -> Self {
        Self(hash(token))
    }

    /// A digest of `token`, for tests (the `testing` feature): never in a
    /// production build.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn for_tests(token: &str) -> Self {
        Self::new(token)
    }

    /// The proof that `presented` is the human's token, else `None`; it
    /// lives no longer than `presented`.
    #[must_use]
    pub fn admit<'req>(&self, presented: &'req str) -> Option<Human<'req>> {
        same(&hash(presented), &self.0).then_some(Human {
            _private: PhantomData,
        })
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

/// The bearer token a request presented, as a host's API hands it over: held
/// only for the call that admits it, zeroized when dropped, and never shown
/// (its `Debug` is redacted, and no error carries it).
#[cfg_attr(
    not(feature = "sqlite"),
    allow(dead_code, reason = "only the node admits callers")
)]
pub struct Presented(Zeroizing<String>);

impl Presented {
    /// The token the request presented, taken over by value so no other
    /// copy is kept here.
    #[must_use]
    pub fn new(token: String) -> Self {
        Self(Zeroizing::new(token))
    }

    /// The token, for the digests' comparisons only.
    #[cfg_attr(
        not(feature = "sqlite"),
        allow(dead_code, reason = "only the node admits callers")
    )]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

// Its one field is a `Zeroizing<String>`, which wipes the token when it drops.
impl zeroize::ZeroizeOnDrop for Presented {}

impl fmt::Debug for Presented {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Presented(<redacted>)")
    }
}

/// The digests of the three tokens a node admits callers with: the human's,
/// the agent's and the restricted tier's. Only their SHA-256s are kept.
#[cfg_attr(
    not(feature = "sqlite"),
    allow(dead_code, reason = "only the node admits callers")
)]
pub struct Tokens {
    /// `None` where nobody can prove to be the human: no token is taken for
    /// theirs.
    pub(crate) human: Option<HumanDigest>,
    pub(crate) agent: AgentDigest,
    /// `None` where there is no restricted tier.
    pub(crate) restricted: Option<AgentDigest>,
}

#[cfg(all(feature = "sqlite", any(test, not(feature = "native"))))]
impl Tokens {
    /// The agent's token alone: every caller is the agent or nobody.
    pub(crate) fn agent_only(agent: &Presented) -> Self {
        Self {
            human: None,
            agent: AgentDigest::new(agent.as_str()),
            restricted: None,
        }
    }

    /// These, with the token of the human's handle (or of a test's human).
    #[cfg(not(feature = "native"))]
    pub(crate) fn with_human(self, human: &Presented) -> Self {
        Self {
            human: Some(HumanDigest::new(human.as_str())),
            ..self
        }
    }
}

impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tokens(<redacted>)")
    }
}

/// Why the tokens couldn't be loaded.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// A token file another user owns, or that its group or others can read
    /// or write.
    #[error("{0} must be owned by this user with mode 0600")]
    NotPrivate(String),
    /// The file system's, with the file it failed on, or the randomness for
    /// a new token's.
    #[error("{0}")]
    Io(String),
}

#[cfg(feature = "native")]
impl Tokens {
    /// Read the three token files in `dir`, making any that is missing (as
    /// `agentconnect.tokens.load_token` does), and keep their digests.
    ///
    /// # Errors
    ///
    /// [`TokenError::NotPrivate`] for a token file that isn't this user's
    /// alone, else [`TokenError::Io`].
    pub(crate) fn load(dir: &std::path::Path) -> Result<Self, TokenError> {
        use std::os::unix::fs::MetadataExt as _;

        // The data directory is this user's: the node's lock made it 0700,
        // which only its owner could.
        let me = std::fs::metadata(dir)
            .map_err(|e| TokenError::Io(format!("{}: {e}", dir.display())))?
            .uid();
        let human = load_token(&dir.join(HUMAN_TOKEN_FILE), me, os_bytes)?;
        let agent = load_token(&dir.join(API_TOKEN_FILE), me, os_bytes)?;
        let restricted = load_token(&dir.join(RESTRICTED_TOKEN_FILE), me, os_bytes)?;
        Ok(Self {
            human: Some(HumanDigest::new(&human)),
            agent: AgentDigest::new(&agent),
            restricted: Some(AgentDigest::new(&restricted)),
        })
    }
}

/// 256 bits from the OS's randomness, for a new token.
#[cfg(feature = "native")]
fn os_bytes() -> agentconnect_core::Result<Zeroizing<[u8; 32]>> {
    agentconnect_core::rng::Rng::os()?
        .array()
        .map(Zeroizing::new)
}

/// The token at `path`, made (0600, 256 bits from `fresh`, base64url) if
/// missing: randomness that fails is an error, never a weaker token. An
/// existing file must be this user's (`me`), with no group or other bits.
#[cfg(feature = "native")]
fn load_token(
    path: &std::path::Path,
    me: u32,
    fresh: fn() -> agentconnect_core::Result<Zeroizing<[u8; 32]>>,
) -> Result<Zeroizing<String>, TokenError> {
    use std::os::unix::fs::MetadataExt as _;

    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let io = |e: std::io::Error| TokenError::Io(format!("{name}: {e}"));
    match std::fs::metadata(path) {
        Ok(meta) => {
            if meta.mode() & 0o077 != 0 || meta.uid() != me {
                return Err(TokenError::NotPrivate(name));
            }
            let raw = Zeroizing::new(std::fs::read(path).map_err(io)?);
            let text = std::str::from_utf8(&raw)
                .map_err(|_| TokenError::Io(format!("{name} is not text")))?;
            Ok(Zeroizing::new(text.trim().to_owned()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let bytes = fresh().map_err(|e| TokenError::Io(e.to_string()))?;
            let token = Zeroizing::new(agentconnect_core::encoding::b64(&*bytes));
            write_private(path, token.as_bytes()).map_err(io)?;
            Ok(token)
        }
        Err(e) => Err(io(e)),
    }
}

/// Remove from the data directory `dir` what a crash left while
/// [`write_private`] wrote a token or a file of the local API's certificate,
/// or the Python adapters a secret of theirs (`keystore.write_private`): the
/// temporary files, whatever process wrote them. What can't be removed is logged by its kind and tried again at the next start.
///
/// Call it holding the data directory's lock, before anything is written.
#[cfg(feature = "native")]
pub(crate) fn remove_leftovers(dir: &std::path::Path) {
    use crate::api_server::tls::{CERT_FILE, FINGERPRINT_FILE, KEY_FILE};
    use crate::leftovers;

    const WRITTEN: [&str; 6] = [
        API_TOKEN_FILE,
        HUMAN_TOKEN_FILE,
        RESTRICTED_TOKEN_FILE,
        CERT_FILE,
        KEY_FILE,
        FINGERPRINT_FILE,
    ];
    // The Python's `webhook.SECRET_FILE`, `webhook.RESTRICTED_SECRET_FILE` and
    // `a2a_adapter.adapter.FACADE_TOKEN_FILE`, written once the adapters
    // start: under the lock as well.
    const BY_ADAPTERS: [&str; 3] = [
        "webhook-secret",
        "restricted-webhook-secret",
        "a2a-facade-token",
    ];
    let ours = |file: &str| {
        leftovers::parts(file).is_some_and(|(name, run)| {
            (WRITTEN.contains(&name) && leftovers::is_pid(run))
                || (BY_ADAPTERS.contains(&name) && leftovers::is_random(run))
        })
    };
    leftovers::remove(dir, ours, |e| {
        tracing::warn!(error = ?e.kind(), "token_leftovers_not_removed");
    });
}

/// Write `data` to `path` atomically, mode 0600: a fresh file beside it,
/// synced, then renamed into place (`keystore.write_private`).
#[cfg(feature = "native")]
pub(crate) fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    // One a crash left under this pid (in a container the daemon is the
    // same small pid at every start) would block every write. Under the
    // data directory's lock nothing else writes it, so it goes; a symlink
    // is removed, not followed.
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    let written = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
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

    /// Both digests compare the whole SHA-256, with no early exit: a token
    /// one character off at its start or at its end is refused alike
    /// (`same`, as `hmac.compare_digest`).
    #[test]
    fn a_token_off_by_one_character_anywhere_is_refused() {
        let t = token("tokens/off-by-one");
        let human = HumanDigest::new(&t);
        let agent = AgentDigest::new(&t);
        let flip = |c: char| if c == 'A' { 'B' } else { 'A' };
        let first: String = std::iter::once(flip(t.chars().next().unwrap()))
            .chain(t.chars().skip(1))
            .collect();
        let mut last: String = t.chars().take(t.len() - 1).collect();
        last.push(flip(t.chars().last().unwrap()));
        for other in [&first, &last] {
            assert!(human.admit(other).is_none());
            assert!(!agent.matches(other));
        }
        assert!(human.admit(&t).is_some());
        assert!(agent.matches(&t));
        // And `same` on digests that differ in their first or last byte.
        let a = hash(&t);
        let (mut b, mut c) = (a, a);
        b[0] ^= 1;
        c[31] ^= 1;
        assert!(same(&a, &a) && !same(&a, &b) && !same(&a, &c));
    }

    #[test]
    fn the_tokens_digests_are_never_shown() {
        let t = token("tokens/debug");
        let tokens = Tokens {
            human: Some(HumanDigest::new(&t)),
            agent: AgentDigest::new(&t),
            restricted: Some(AgentDigest::new(&t)),
        };
        assert_eq!(format!("{tokens:?}"), "Tokens(<redacted>)");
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

    /// A token file that can't be read is an I/O error naming why, never a
    /// token: the data directory missing, a token that isn't text, a token
    /// path that is a directory, and a path through a file.
    #[cfg(feature = "native")]
    #[test]
    fn a_token_that_cant_be_read_is_an_io_error() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("gone");
        assert!(matches!(Tokens::load(&gone), Err(TokenError::Io(_))));

        let me = std::fs::metadata(dir.path()).unwrap().uid();
        let private = |path: &std::path::Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let binary = dir.path().join("binary");
        std::fs::write(&binary, [0xff, 0xfe]).unwrap();
        private(&binary, 0o600);
        let got = load_token(&binary, me, os_bytes).map(|_| ());
        assert!(
            matches!(&got, Err(TokenError::Io(why)) if why == "binary is not text"),
            "{got:?}"
        );

        let folder = dir.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        private(&folder, 0o700);
        let got = load_token(&folder, me, os_bytes).map(|_| ());
        assert!(
            matches!(&got, Err(TokenError::Io(why)) if why.starts_with("folder: ")),
            "{got:?}"
        );

        let through = binary.join("token");
        assert!(matches!(
            load_token(&through, me, os_bytes),
            Err(TokenError::Io(_))
        ));
    }

    /// A token file any other user may read, write or run is refused by name,
    /// and private again it is the same token.
    #[cfg(feature = "native")]
    #[test]
    fn a_token_file_others_can_read_is_refused() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = tempfile::tempdir().unwrap();
        let me = std::fs::metadata(dir.path()).unwrap().uid();
        let path = dir.path().join("api-token");
        let made = load_token(&path, me, os_bytes).unwrap();
        for bit in [0o040, 0o020, 0o010, 0o004, 0o002, 0o001] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600 | bit)).unwrap();
            let got = load_token(&path, me, os_bytes).map(|_| ());
            assert!(
                matches!(&got, Err(TokenError::NotPrivate(name)) if name == "api-token"),
                "{bit:o}: {got:?}"
            );
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        // Compared first, so a failure never prints a token.
        let same = *load_token(&path, me, os_bytes).unwrap() == *made;
        assert!(same, "another token");
    }

    /// A token that can't be put in place leaves no stray file beside it.
    #[cfg(feature = "native")]
    #[test]
    fn a_token_that_cant_be_put_in_place_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        // A directory that isn't empty can't be renamed over.
        let taken = dir.path().join("taken");
        std::fs::create_dir(&taken).unwrap();
        std::fs::write(taken.join("inside"), b"x").unwrap();
        assert!(write_private(&taken, b"token").is_err());
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["taken"]);
    }

    /// A crash before the rename leaves the temporary file, and in a container
    /// the daemon has the same small pid at every start: the next write goes
    /// ahead. A symlink at that name is removed, never followed. Regression:
    /// the node never started again.
    #[cfg(feature = "native")]
    #[test]
    fn a_temporary_file_a_crash_left_doesnt_stop_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, b"untouched").unwrap();
        let tmp = |name: &str| {
            dir.path()
                .join(format!(".{name}.{}.tmp", std::process::id()))
        };
        std::fs::write(tmp(HUMAN_TOKEN_FILE), b"left by a crash").unwrap();
        std::fs::write(tmp(API_TOKEN_FILE), b"").unwrap();
        std::os::unix::fs::symlink(&elsewhere, tmp(RESTRICTED_TOKEN_FILE)).unwrap();

        assert!(Tokens::load(dir.path()).is_ok());
        for name in [HUMAN_TOKEN_FILE, API_TOKEN_FILE, RESTRICTED_TOKEN_FILE] {
            // Its length only: a failure never prints a token.
            let made = std::fs::read(dir.path().join(name)).unwrap();
            assert_eq!(made.len(), 43, "{name}");
            assert!(std::fs::symlink_metadata(tmp(name)).is_err(), "{name}");
        }
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"untouched");
    }

    /// The names in `dir`.
    #[cfg(feature = "native")]
    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Only what this module makes goes: not a name that differs from the
    /// pattern in anything, nor a symlink, what it points to, or a directory
    /// at a name that matches.
    #[cfg(feature = "native")]
    #[test]
    fn only_the_secret_files_own_temporary_files_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let others = [
            "api-token",
            "api-token.12.tmp",
            ".api-token.12",
            ".api-token.12.tmp.bak",
            ".api-token.tmp",
            ".api-token..tmp",
            ".api-token.012.tmp",
            ".api-token.+12.tmp",
            ".api-token.-12.tmp",
            ".api-token.12-0.tmp",
            ".api-token.4294967296.tmp",
            ".api-token.a1b2c3d4.tmp",
            ".Api-token.12.tmp",
            ".api-token.old.12.tmp",
            ".api-token2.12.tmp",
            ".notes.12.tmp",
            ".12.tmp",
            "..12.tmp",
            "webhook-secret",
            ".webhook-secret.12.tmp",
            ".webhook-secret.a1b2c3d.tmp",
            ".webhook-secret.a1b2c3d4e.tmp",
            ".webhook-secret.A1b2c3d4.tmp",
            ".webhook-secret.a1b2-3d4.tmp",
            ".webhook-secret.a1b2c3d4",
            ".webhook-secret2.a1b2c3d4.tmp",
            ".a2a-facade-token.old.a1b2c3d4.tmp",
        ];
        for name in others {
            std::fs::write(dir.path().join(name), b"x").unwrap();
        }
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, b"untouched").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.path().join(".api-token.1.tmp")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.path().join(".webhook-secret.link_1_2.tmp"))
            .unwrap();
        std::fs::create_dir(dir.path().join(".api-token.2.tmp")).unwrap();
        let kept = names(dir.path());
        let all = [
            ".api-token.3.tmp",
            ".api-token.4294967295.tmp",
            ".human-token.3.tmp",
            ".restricted-token.3.tmp",
            ".api-tls.crt.3.tmp",
            ".api-tls.key.3.tmp",
            ".api-tls.sha256.3.tmp",
            ".webhook-secret.a1b2c3d4.tmp",
            ".webhook-secret.12345678.tmp",
            ".restricted-webhook-secret.________.tmp",
            ".a2a-facade-token.abcdefgh.tmp",
        ];
        for name in all {
            std::fs::write(dir.path().join(name), b"left by a crash").unwrap();
        }

        remove_leftovers(dir.path());
        assert_eq!(names(dir.path()), kept);
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"untouched");
    }

    /// A new token whose randomness fails is an error, and no token file is
    /// made: never a weaker token, a zeroed one or a panic.
    #[cfg(feature = "native")]
    #[test]
    fn a_new_token_whose_randomness_fails_is_an_error_and_makes_no_file() {
        use std::os::unix::fs::MetadataExt as _;

        fn failing() -> agentconnect_core::Result<Zeroizing<[u8; 32]>> {
            Err(agentconnect_core::Error::Rng)
        }
        let dir = tempfile::tempdir().unwrap();
        let me = std::fs::metadata(dir.path()).unwrap().uid();
        let path = dir.path().join(HUMAN_TOKEN_FILE);
        let got = load_token(&path, me, failing).map(|_| ());
        assert!(
            matches!(&got, Err(TokenError::Io(why)) if *why == agentconnect_core::Error::Rng.to_string()),
            "{got:?}"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
