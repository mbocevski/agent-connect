//! OpenMLS glue: the v0 profile (ciphersuite, extensions, capabilities,
//! configs) and the validation `core` performs before and after handing
//! objects to OpenMLS.

use std::panic::{AssertUnwindSafe, catch_unwind};

use openmls::group::LeafNodeLifetimePolicy;
use openmls::messages::group_info::GroupInfo;
use openmls::prelude::tls_codec::{Deserialize as _, VLBytes};
use openmls::prelude::{
    BasicCredential, Capabilities, Ciphersuite, CredentialType, Extension, ExtensionType,
    Extensions, GroupContext, KeyPackage, KeyPackageIn, LeafNode, MlsGroupJoinConfig,
    PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProtocolVersion, RequiredCapabilitiesExtension,
    SenderRatchetConfiguration, UnknownExtension,
};
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::SignatureScheme;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::identity::{InstanceCert, mailbox_id, parse_identity};
use crate::leaf_keys::public_of;
use crate::policy::{GroupMeta, GroupPolicy};

/// The only v0 ciphersuite (SPEC §3.1), OpenMLS provisional codepoint 0x004F.
pub(crate) const CS: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
/// The codepoint of [`CS`] on the wire.
pub(crate) const CS_CODEPOINT: u16 = 0x004F;

/// HPKE public key length of the v0 suite: ML-KEM-768 (1184) + X25519 (32).
pub const HPKE_PUBLIC_KEY_LEN: usize = 1216;
/// KEM ciphertext (`kem_output`) length of the v0 suite: ML-KEM-768 (1088)
/// + X25519 (32).
pub const KEM_CIPHERTEXT_LEN: usize = 1120;
/// Ed25519 public key length.
pub(crate) const SIGNATURE_KEY_LEN: usize = 32;

/// `ac_group_policy` (SPEC §3.2).
pub const EXT_GROUP_POLICY: u16 = 0xF0A1;
/// `ac_group_meta` (SPEC §3.2).
pub const EXT_GROUP_META: u16 = 0xF0A2;
/// `ac_instance_cert` (SPEC §3.2).
pub const EXT_INSTANCE_CERT: u16 = 0xF0A3;
/// `ac_succession_votes` (SPEC §3.2), in a commit's `authenticated_data`.
pub const EXT_SUCCESSION_VOTES: u16 = 0xF0A4;
/// `ac_sealed_votes` (SPEC §3.2): the votes sealed, in a commit's
/// `authenticated_data`. A leaf lists it if its instance can open them.
pub const EXT_SEALED_VOTES: u16 = 0xF0A6;
/// `ac_resync` (SPEC §9.6): a sealed request to come back, in the
/// `authenticated_data` of the commit that answers it. A leaf lists it if its
/// instance takes such a commit. None does yet.
pub const EXT_RESYNC: u16 = 0xF0A5;

/// `ac_browser` (SPEC §3.2): the instance runs in a browser. Only ever listed
/// among a leaf's capabilities. It says what the member is, so it isn't one of
/// [`KEPT_CAPABILITIES`], and no commit is judged by it.
pub const EXT_BROWSER: u16 = 0xF0A7;

/// What a leaf may list beside the required extensions. Once every leaf of a
/// group lists one, no update may drop it (SPEC §9.2).
pub(crate) const KEPT_CAPABILITIES: [u16; 1] = [EXT_SEALED_VOTES];

/// How many past epochs keep their application secrets, matching the
/// relay's one-epoch grace window for application messages (SPEC §8.3). The
/// runtime counts on it too (`floor::PAST_EPOCHS`): change both together.
pub(crate) const MAX_PAST_EPOCHS: usize = 1;

pub(crate) fn ac_extension_types() -> Vec<ExtensionType> {
    vec![
        ExtensionType::Unknown(EXT_GROUP_POLICY),
        ExtensionType::Unknown(EXT_GROUP_META),
        ExtensionType::Unknown(EXT_INSTANCE_CERT),
    ]
}

/// Leaf capabilities: the v0 suite only, the AgentConnect extensions with
/// those of [`KEPT_CAPABILITIES`], and basic credentials.
pub(crate) fn capabilities() -> Capabilities {
    capabilities_with(own_types())
}

/// [`capabilities`] of an instance that runs in a browser.
pub(crate) fn capabilities_in_a_browser() -> Capabilities {
    let mut types = own_types();
    types.push(ExtensionType::Unknown(EXT_BROWSER));
    capabilities_with(types)
}

fn own_types() -> Vec<ExtensionType> {
    let mut types = ac_extension_types();
    types.extend(KEPT_CAPABILITIES.map(ExtensionType::Unknown));
    types
}

/// `listed` with `ac_resync`, which no release lists yet.
#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn capabilities_with_resync(listed: &Capabilities) -> Capabilities {
    let mut types = listed.extensions().to_vec();
    if !names(listed, EXT_RESYNC) {
        types.push(ExtensionType::Unknown(EXT_RESYNC));
    }
    capabilities_with(types)
}

/// [`capabilities`] as 0.2.0 has them.
#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn capabilities_of_0_2_0() -> Capabilities {
    capabilities_with(ac_extension_types())
}

fn capabilities_with(extensions: Vec<ExtensionType>) -> Capabilities {
    Capabilities::builder()
        .ciphersuites(vec![CS])
        .extensions(extensions)
        .credentials(vec![CredentialType::Basic])
        .build()
}

/// Whether the leaf's capabilities list the extension type `ext`.
pub(crate) fn lists(leaf: &LeafNode, ext: u16) -> bool {
    names(leaf.capabilities(), ext)
}

/// Whether `capabilities` list the extension type `ext`.
pub(crate) fn names(capabilities: &Capabilities, ext: u16) -> bool {
    capabilities
        .extensions()
        .contains(&ExtensionType::Unknown(ext))
}

pub(crate) fn required_capabilities() -> RequiredCapabilitiesExtension {
    let mut types = ac_extension_types();
    types.push(ExtensionType::RatchetTree);
    RequiredCapabilitiesExtension::new(&types, &[], &[])
}

/// The full GroupContext extension set (SPEC §5, §9.2).
pub(crate) fn group_context_extensions(
    meta: &[u8],
    policy: &[u8],
) -> Result<Extensions<GroupContext>> {
    Extensions::from_vec(vec![
        Extension::Unknown(EXT_GROUP_META, UnknownExtension(meta.to_vec())),
        Extension::Unknown(EXT_GROUP_POLICY, UnknownExtension(policy.to_vec())),
        Extension::RequiredCapabilities(required_capabilities()),
    ])
    .map_err(|_| Error::Internal("group context extensions"))
}

pub(crate) fn leaf_extensions(cert: &InstanceCert) -> Result<Extensions<LeafNode>> {
    Extensions::single(Extension::Unknown(
        EXT_INSTANCE_CERT,
        UnknownExtension(cert.to_json()?),
    ))
    .map_err(|_| Error::Internal("leaf extensions"))
}

/// What a commit's `authenticated_data` holds (SPEC §9.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CommitAad {
    /// `ac_succession_votes`: the votes' JCS, readable.
    Votes(Vec<u8>),
    /// `ac_sealed_votes`: the votes' JCS, sealed for the commit's epoch.
    SealedVotes(Vec<u8>),
}

/// A commit's `authenticated_data` (SPEC §9.2): one MLS `Extension`
/// (RFC 9420 §13).
pub(crate) fn commit_aad(aad: &CommitAad) -> Result<Vec<u8>> {
    let (ext, data) = match aad {
        CommitAad::Votes(data) => (EXT_SUCCESSION_VOTES, data),
        CommitAad::SealedVotes(data) => (EXT_SEALED_VOTES, data),
    };
    extension_aad(ext, data)
}

/// The `authenticated_data` of a commit that answers a request to come back
/// (SPEC §9.6): `ac_resync` with the request, sealed for the commit's epoch.
pub(crate) fn resync_aad(sealed: &[u8]) -> Result<Vec<u8>> {
    extension_aad(EXT_RESYNC, sealed)
}

fn extension_aad(ext: u16, data: &[u8]) -> Result<Vec<u8>> {
    use openmls::prelude::tls_codec::Serialize as _;
    let mut out = ext.to_be_bytes().to_vec();
    out.extend(
        VLBytes::new(data.to_vec())
            .tls_serialize_detached()
            .map_err(|_| Error::Internal("commit aad"))?,
    );
    Ok(out)
}

/// The sealed request in a commit's `authenticated_data` (SPEC §9.6), or
/// `None` if that is empty or begins with another type.
///
/// # Errors
///
/// [`Error::Unauthorized`] for `ac_resync` in another form.
pub(crate) fn parse_resync_aad(aad: &[u8]) -> Result<Option<Vec<u8>>> {
    if !aad.starts_with(&EXT_RESYNC.to_be_bytes()) {
        return Ok(None);
    }
    Ok(parse_extension_aad(aad)?.map(|(_, data)| data))
}

/// Reads the votes in a commit's `authenticated_data`: `None` when empty,
/// else exactly one extension of a type known here. No commit carries two.
///
/// # Errors
///
/// [`Error::Unauthorized`] for anything else on a commit.
pub(crate) fn parse_commit_aad(aad: &[u8]) -> Result<Option<CommitAad>> {
    let Some((ext, data)) = parse_extension_aad(aad)? else {
        return Ok(None);
    };
    match ext {
        EXT_SUCCESSION_VOTES => Ok(Some(CommitAad::Votes(data))),
        EXT_SEALED_VOTES => Ok(Some(CommitAad::SealedVotes(data))),
        _ => Err(Error::Unauthorized("authenticated_data")),
    }
}

/// The type and the data of the one extension in `aad`.
fn parse_extension_aad(aad: &[u8]) -> Result<Option<(u16, Vec<u8>)>> {
    let refused = || Error::Unauthorized("authenticated_data");
    if aad.is_empty() {
        return Ok(None);
    }
    let (ext, mut cursor) = aad.split_first_chunk().ok_or_else(refused)?;
    let data = VLBytes::tls_deserialize(&mut cursor).map_err(|_| refused())?;
    if !cursor.is_empty() {
        return Err(refused());
    }
    Ok(Some((u16::from_be_bytes(*ext), data.as_slice().to_vec())))
}

pub(crate) fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(SenderRatchetConfiguration::default())
        .build()
}

pub(crate) fn join_config_with_padding(padding: usize) -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .padding_size(padding)
        .build()
}

/// Validated contents of the AgentConnect GroupContext extensions.
#[derive(Clone, Debug)]
pub(crate) struct GroupContextInfo {
    pub meta: GroupMeta,
    pub meta_bytes: Vec<u8>,
    pub policy: GroupPolicy,
    /// The policy exactly as carried, which may be an older encoding.
    pub policy_bytes: Vec<u8>,
}

/// Checks a full GroupContext extension set: exactly `ac_group_meta`,
/// `ac_group_policy` and `RequiredCapabilities` (with our exact value), no
/// others, all well-formed (SPEC §3.1, §9.2).
pub(crate) fn check_group_context(exts: &Extensions<GroupContext>) -> Result<GroupContextInfo> {
    let mut meta = None;
    let mut policy = None;
    let mut req = None;
    for ext in exts.iter() {
        match ext {
            Extension::Unknown(EXT_GROUP_META, UnknownExtension(b)) => meta = Some(b),
            Extension::Unknown(EXT_GROUP_POLICY, UnknownExtension(b)) => policy = Some(b),
            Extension::RequiredCapabilities(r) => req = Some(r),
            _ => return Err(Error::InvalidGroupContext("unexpected extension")),
        }
    }
    let (Some(meta), Some(policy), Some(req)) = (meta, policy, req) else {
        return Err(Error::InvalidGroupContext("missing required extension"));
    };
    if *req != required_capabilities() {
        return Err(Error::InvalidGroupContext("RequiredCapabilities"));
    }
    Ok(GroupContextInfo {
        meta: GroupMeta::from_json(meta)?,
        meta_bytes: meta.clone(),
        policy: GroupPolicy::from_json(policy)?,
        policy_bytes: policy.clone(),
    })
}

/// Length of the first variable-length vector in a TLS encoding.
fn first_vl_len(bytes: &[u8]) -> Result<usize> {
    let mut rest = bytes;
    Ok(VLBytes::tls_deserialize(&mut rest)
        .map_err(|_| Error::Malformed("tls vector"))?
        .as_slice()
        .len())
}

/// Length of the HPKE key inside an OpenMLS `EncryptionKey` (its bytes are
/// not exposed, but its TLS encoding is just the vector).
pub(crate) fn encryption_key_len(
    key: &impl openmls::prelude::tls_codec::Serialize,
) -> Result<usize> {
    first_vl_len(
        &key.tls_serialize_detached()
            .map_err(|_| Error::Malformed("key"))?,
    )
}

/// Every HPKE key a commit could later encrypt to, in a ratchet tree:
/// leaf and parent encryption keys (SPEC §3.1, extended to parent nodes).
pub(crate) fn check_tree_keys(
    leaves: impl Iterator<Item = Vec<u8>>,
    parents: impl Iterator<Item = Vec<u8>>,
) -> Result<()> {
    for leaf in leaves {
        // LeafNode = encryption_key<V> ‖ signature_key<V> ‖ ...
        let mut rest = leaf.as_slice();
        let enc = VLBytes::tls_deserialize(&mut rest).map_err(|_| Error::Malformed("leaf"))?;
        let sig = VLBytes::tls_deserialize(&mut rest).map_err(|_| Error::Malformed("leaf"))?;
        if enc.as_slice().len() != HPKE_PUBLIC_KEY_LEN {
            return Err(Error::HpkeKeyLength);
        }
        if sig.as_slice().len() != SIGNATURE_KEY_LEN {
            return Err(Error::CredentialMismatch("leaf signature key length"));
        }
    }
    for parent in parents {
        // ParentNode = encryption_key<V> ‖ parent_hash<V> ‖ unmerged_leaves<V>
        if first_vl_len(&parent)? != HPKE_PUBLIC_KEY_LEN {
            return Err(Error::HpkeKeyLength);
        }
    }
    Ok(())
}

/// Checks the `kem_output` of every `EncryptedGroupSecrets` of a Welcome,
/// given in its TLS encoding, before OpenMLS decapsulates any of them
/// (SPEC §3.1). Entries for other joiners are checked too: an honest
/// inviter writes them all at the suite's length.
pub(crate) fn check_welcome_kem_outputs(secrets: impl Iterator<Item = Vec<u8>>) -> Result<()> {
    for entry in secrets {
        // EncryptedGroupSecrets = new_member<V> ‖ kem_output<V> ‖ ciphertext<V>
        let mut rest = entry.as_slice();
        VLBytes::tls_deserialize(&mut rest).map_err(|_| Error::Malformed("group secrets"))?;
        let kem_output =
            VLBytes::tls_deserialize(&mut rest).map_err(|_| Error::Malformed("group secrets"))?;
        if kem_output.as_slice().len() != KEM_CIPHERTEXT_LEN {
            return Err(Error::KemOutputLength);
        }
    }
    Ok(())
}

/// Checks that a Welcome's `GroupInfo` carries no extension but
/// `ratchet_tree` (SPEC §6.3).
pub(crate) fn check_group_info_extensions(exts: &Extensions<GroupInfo>) -> Result<()> {
    if exts
        .iter()
        .any(|e| e.extension_type() != ExtensionType::RatchetTree)
    {
        return Err(Error::InvalidGroupContext("unexpected GroupInfo extension"));
    }
    Ok(())
}

/// Raw pre-check of a serialised KeyPackage, before OpenMLS parses it:
/// protocol version, ciphersuite and the HPKE/signature key lengths
/// (SPEC §3.1, §6.2 step 3; mitigates RUSTSEC-2026-0331).
pub(crate) fn precheck_key_package(bytes: &[u8]) -> Result<()> {
    // KeyPackage = version(2) ‖ cipher_suite(2) ‖ init_key<V> ‖ LeafNode ‖ ...
    if bytes.len() < 4 {
        return Err(Error::InvalidKeyPackage("truncated"));
    }
    if bytes[..2] != [0, 1] {
        return Err(Error::InvalidKeyPackage("protocol version"));
    }
    if u16::from_be_bytes([bytes[2], bytes[3]]) != CS_CODEPOINT {
        return Err(Error::WrongCiphersuite);
    }
    let mut rest = &bytes[4..];
    let init =
        VLBytes::tls_deserialize(&mut rest).map_err(|_| Error::InvalidKeyPackage("init_key"))?;
    if init.as_slice().len() != HPKE_PUBLIC_KEY_LEN {
        return Err(Error::HpkeKeyLength);
    }
    check_tree_keys(std::iter::once(rest.to_vec()), std::iter::empty())
}

/// The leaf `signature_key` of a serialised KeyPackage, read from the raw
/// bytes after [`precheck_key_package`]. It validates nothing else (no
/// signature, certificate or lifetime): only for a KeyPackage that passed
/// [`validate_key_package`] before, or for test vectors whose KeyPackages
/// expire.
pub(crate) fn key_package_signature_key(bytes: &[u8]) -> Result<[u8; 32]> {
    precheck_key_package(bytes)?;
    // version(2) ‖ suite(2) ‖ init_key<V> ‖ encryption_key<V> ‖ signature_key<V>
    let mut rest = &bytes[4..];
    for _ in 0..2 {
        VLBytes::tls_deserialize(&mut rest).map_err(|_| Error::InvalidKeyPackage("encoding"))?;
    }
    let sig =
        VLBytes::tls_deserialize(&mut rest).map_err(|_| Error::InvalidKeyPackage("encoding"))?;
    sig.as_slice()
        .try_into()
        .map_err(|_| Error::CredentialMismatch("leaf signature key length"))
}

/// What a validated leaf tells us about its instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LeafInfo {
    pub identity: String,
    pub instance_id: u64,
    pub sig_key: Vec<u8>,
}

/// The leaf's `ac_instance_cert` extension, as the bytes it carries.
pub(crate) fn instance_cert_bytes(leaf: &LeafNode) -> Option<&[u8]> {
    leaf.extensions().iter().find_map(|ext| match ext {
        Extension::Unknown(EXT_INSTANCE_CERT, UnknownExtension(b)) => Some(b.as_slice()),
        _ => None,
    })
}

/// The SHA-256 of the leaf's `encryption_key`, which names the leaf in a
/// request to be let back into the group (ADR-014).
pub(crate) fn leaf_key_hash(leaf: &LeafNode) -> Result<[u8; 32]> {
    Ok(Sha256::digest(public_of(leaf)?).into())
}

/// Validates a leaf against SPEC §3.1/§3.3: key lengths, basic credential
/// with an `ac:v0:` identity, capabilities, exactly one leaf extension
/// (`ac_instance_cert`), and the certificate binding.
pub(crate) fn validate_leaf(leaf: &LeafNode) -> Result<LeafInfo> {
    if encryption_key_len(leaf.encryption_key())? != HPKE_PUBLIC_KEY_LEN {
        return Err(Error::HpkeKeyLength);
    }
    let sig_key = leaf.signature_key().as_slice();
    if sig_key.len() != SIGNATURE_KEY_LEN {
        return Err(Error::CredentialMismatch("leaf signature key length"));
    }
    let credential = BasicCredential::try_from(leaf.credential().clone())
        .map_err(|_| Error::CredentialMismatch("not a basic credential"))?;
    let identity = std::str::from_utf8(credential.identity())
        .map_err(|_| Error::CredentialMismatch("credential identity"))?
        .to_owned();
    parse_identity(&identity).map_err(|_| Error::CredentialMismatch("credential identity"))?;

    let caps = leaf.capabilities();
    if !caps.ciphersuites().contains(&CS.into()) {
        return Err(Error::InvalidKeyPackage("capabilities: ciphersuite"));
    }
    if !ac_extension_types()
        .iter()
        .all(|t| caps.extensions().contains(t))
    {
        return Err(Error::InvalidKeyPackage("capabilities: extensions"));
    }

    let mut cert = None;
    for ext in leaf.extensions().iter() {
        match ext {
            Extension::Unknown(EXT_INSTANCE_CERT, UnknownExtension(b)) => cert = Some(b),
            _ => return Err(Error::InvalidKeyPackage("unexpected leaf extension")),
        }
    }
    let cert = InstanceCert::from_json(cert.ok_or(Error::InvalidCert("missing"))?)?;
    cert.verify_binding(identity.as_bytes(), sig_key)?;
    Ok(LeafInfo {
        identity,
        instance_id: cert.instance_id,
        sig_key: sig_key.to_vec(),
    })
}

/// The KeyPackage decoder, compiled in this crate alone. Its callers are
/// generic, so without this every crate that uses one compiles its own copy,
/// and in such a copy LLVM (of rustc 1.100.1) ordered one merge point either
/// way from build to build, so two builds of the aarch64 wheel differed. It
/// can go once two builds agree without it, under a compiler where that is so
/// (`repro` compares them).
#[inline(never)]
fn decode_key_package(bytes: &[u8]) -> Result<KeyPackageIn> {
    KeyPackageIn::tls_deserialize_exact(bytes).map_err(|_| Error::InvalidKeyPackage("encoding"))
}

/// SPEC §6.2 step 3: everything about a peer's KeyPackage, checked
/// before it is used for anything.
pub(crate) fn validate_key_package(
    crypto: &impl OpenMlsCrypto,
    bytes: &[u8],
) -> Result<(KeyPackage, LeafInfo)> {
    validate_key_package_with(crypto, bytes, LeafNodeLifetimePolicy::Verify)
}

/// [`validate_key_package`], with the KeyPackage's lifetime checked under
/// `lifetime`.
pub(crate) fn validate_key_package_with(
    crypto: &impl OpenMlsCrypto,
    bytes: &[u8],
    lifetime: LeafNodeLifetimePolicy,
) -> Result<(KeyPackage, LeafInfo)> {
    precheck_key_package(bytes)?;
    let kp = guard(|| {
        decode_key_package(bytes)?
            .validate_with_lifetime_policy(crypto, ProtocolVersion::Mls10, lifetime)
            .map_err(|_| Error::InvalidKeyPackage("signature or lifetime"))
    })?;
    // `precheck_key_package` already checked the ciphersuite and the init key
    // length on the raw bytes that `kp` was parsed from.
    if kp.ciphersuite() != CS {
        return Err(Error::WrongCiphersuite);
    }
    if kp.extensions().iter().next().is_some() || kp.last_resort() {
        return Err(Error::InvalidKeyPackage("unexpected key package extension"));
    }
    let info = validate_leaf(kp.leaf_node())?;
    Ok((kp, info))
}

/// Mailbox id of a leaf.
pub(crate) fn leaf_mailbox(info: &LeafInfo) -> String {
    mailbox_id(&info.sig_key)
}

/// Runs OpenMLS code, turning a panic into an error. Defence in depth: the
/// key-length checks should prevent the known panics (SPEC §3.1), but a
/// panic must not take the daemon down. Storage may be partially written
/// when this triggers, so the affected group should be treated as broken.
pub(crate) fn guard<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(Err(Error::Internal("MLS library panicked")))
}

/// Adapts an [`crate::identity::Instance`] to OpenMLS's signer trait.
pub(crate) struct InstanceSigner<'a>(pub &'a crate::identity::Instance);

impl Signer for InstanceSigner<'_> {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        Ok(self.0.sign(payload).to_vec())
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls::prelude::tls_codec::Serialize as _;

    #[test]
    fn precheck_rejects_garbage_and_wrong_suite() {
        assert_eq!(
            precheck_key_package(&[0, 1]),
            Err(Error::InvalidKeyPackage("truncated"))
        );
        assert_eq!(
            precheck_key_package(&[0, 2, 0, 0x4f]),
            Err(Error::InvalidKeyPackage("protocol version"))
        );
        assert_eq!(
            precheck_key_package(&[0, 1, 0, 0x4d]),
            Err(Error::WrongCiphersuite)
        );
        assert_eq!(
            precheck_key_package(&[0, 1, 0, 0x4f]),
            Err(Error::InvalidKeyPackage("init_key"))
        );
        let mut short = vec![0, 1, 0, 0x4f];
        let short_key = crate::rng::Rng::for_test("short-key")
            .array::<32>()
            .unwrap();
        short.extend(
            VLBytes::new(short_key.to_vec())
                .tls_serialize_detached()
                .unwrap(),
        );
        assert_eq!(precheck_key_package(&short), Err(Error::HpkeKeyLength));
    }

    #[test]
    fn tree_key_checks() {
        // Random bytes of the given length (TESTING.md: no literal key bytes).
        let rng = crate::rng::Rng::for_test("tree-key-checks");
        let vl = |n: usize| {
            let mut key = vec![0u8; n];
            rng.fill(&mut key).unwrap();
            VLBytes::new(key).tls_serialize_detached().unwrap()
        };
        let leaf = |e: usize, s: usize| [vl(e), vl(s)].concat();
        check_tree_keys([leaf(1216, 32)].into_iter(), [vl(1216)].into_iter()).unwrap();
        assert_eq!(
            check_tree_keys([leaf(32, 32)].into_iter(), std::iter::empty()),
            Err(Error::HpkeKeyLength)
        );
        assert_eq!(
            check_tree_keys([leaf(1216, 33)].into_iter(), std::iter::empty()),
            Err(Error::CredentialMismatch("leaf signature key length"))
        );
        assert_eq!(
            check_tree_keys(std::iter::empty(), [vl(1215)].into_iter()),
            Err(Error::HpkeKeyLength)
        );
        assert_eq!(
            check_tree_keys([vec![0xff]].into_iter(), std::iter::empty()),
            Err(Error::Malformed("leaf"))
        );
        assert_eq!(
            check_tree_keys(std::iter::empty(), [vec![0xff]].into_iter()),
            Err(Error::Malformed("tls vector"))
        );
    }

    #[test]
    fn welcome_kem_output_checks() {
        let rng = crate::rng::Rng::for_test("kem-output-checks");
        let vl = |n: usize| {
            let mut b = vec![0u8; n];
            rng.fill(&mut b).unwrap();
            VLBytes::new(b).tls_serialize_detached().unwrap()
        };
        let entry = |kem: usize| [vl(32), vl(kem), vl(64)].concat();
        check_welcome_kem_outputs([entry(1120), entry(1120)].into_iter()).unwrap();
        check_welcome_kem_outputs(std::iter::empty()).unwrap();
        for len in [0, 32, 1088, 1119, 1121] {
            assert_eq!(
                check_welcome_kem_outputs([entry(1120), entry(len)].into_iter()),
                Err(Error::KemOutputLength),
                "{len}"
            );
        }
        for bad in [vec![0xff], vl(32)] {
            assert_eq!(
                check_welcome_kem_outputs([bad].into_iter()),
                Err(Error::Malformed("group secrets"))
            );
        }
    }

    /// KEM ciphertexts inside an encrypted commit (`UpdatePath`) only exist
    /// after OpenMLS decrypts the commit, inside `process_message`, so the
    /// core can't check them first (SPEC §3.1). This pins what that path
    /// relies on: the provider's decapsulation rejects a `kem_output` of any
    /// other length with an error, not a panic.
    #[test]
    fn provider_rejects_wrong_length_kem_outputs_without_panicking() {
        use openmls_traits::OpenMlsProvider as _;
        let rng = crate::rng::Rng::for_test("provider-kem-output");
        let provider = crate::provider::Provider::new(
            crate::provider::MemoryStore::new(),
            crate::rng::Rng::for_test("provider-kem-output-provider"),
        )
        .unwrap();
        let crypto = provider.crypto();
        let config = || CS.hpke_config();
        let keys = crypto
            .derive_hpke_keypair(config(), &rng.array::<32>().unwrap())
            .unwrap();
        assert_eq!(keys.public.len(), HPKE_PUBLIC_KEY_LEN);
        let ct = crypto
            .hpke_seal(config(), &keys.public, b"info", b"aad", b"msg")
            .unwrap();
        assert_eq!(ct.kem_output.as_slice().len(), KEM_CIPHERTEXT_LEN);
        let open = |ct: &openmls_traits::types::HpkeCiphertext| {
            guard(|| Ok(crypto.hpke_open(config(), ct, &keys.private, b"info", b"aad")))
        };
        assert_eq!(open(&ct).unwrap().unwrap(), b"msg");
        for len in [0, 32, 1088, 1119, 1121] {
            let mut bad = ct.clone();
            let mut kem = ct.kem_output.as_slice().to_vec();
            kem.resize(len, 1);
            bad.kem_output = kem.into();
            assert!(open(&bad).unwrap().is_err(), "{len}");
        }
    }

    /// Known answer for the suite's `DeriveKeyPair` (SPEC §3.1): the
    /// `MLKEM768-X25519` entries of the draft-ietf-hpke-pq test vectors
    /// (`testdata/hpke-pq-test-vectors.json`, vendored byte-for-byte; source
    /// in `testdata/MANIFEST.json`). Fails if the provider's derivation
    /// changes, for instance back to the unlabeled `SHAKE256(ikm, 32)`.
    #[test]
    fn derive_hpke_keypair_matches_the_hpke_pq_known_answer() {
        use crate::encoding::hex_decode;
        use openmls_traits::OpenMlsProvider as _;
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/hpke-pq-test-vectors.json"
        );
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let provider = crate::provider::Provider::new(
            crate::provider::MemoryStore::new(),
            crate::rng::Rng::for_test("hpke-pq-kat"),
        )
        .unwrap();
        let field =
            |v: &serde_json::Value, k: &str| hex_decode(v[k].as_str().unwrap(), "kat").unwrap();
        let mut checked = 0;
        for v in vectors.iter().filter(|v| v["kem_id"] == 25722) {
            let keys = provider
                .crypto()
                .derive_hpke_keypair(CS.hpke_config(), &field(v, "ikmR"))
                .unwrap();
            assert_eq!(&keys.private[..], field(v, "skRm").as_slice());
            assert_eq!(keys.public, field(v, "pkRm"));
            assert_eq!(keys.public.len(), HPKE_PUBLIC_KEY_LEN);
            checked += 1;
        }
        assert_eq!(checked, 2);
    }

    #[test]
    fn guard_turns_panics_into_errors() {
        let r: Result<()> = guard(|| panic!("boom"));
        assert_eq!(r, Err(Error::Internal("MLS library panicked")));
        assert_eq!(guard(|| Ok(1)), Ok(1));
    }

    #[test]
    fn a_re_sync_aad_is_one_extension_of_its_type() {
        let aad = resync_aad(&[9; 300]).unwrap();
        assert_eq!(aad[..2], [0xF0, 0xA5]);
        assert_eq!(parse_resync_aad(&aad).unwrap(), Some(vec![9; 300]));
        let votes = commit_aad(&CommitAad::Votes(vec![9; 300])).unwrap();
        for other in [&votes, &vec![], &vec![0xF0]] {
            assert_eq!(parse_resync_aad(other).unwrap(), None);
        }
        let refused = Err(Error::Unauthorized("authenticated_data"));
        let longer = [aad.clone(), vec![0]].concat();
        let two = [aad.clone(), votes].concat();
        for bad in [&aad[..2], &aad[..aad.len() - 1], &longer, &two] {
            assert_eq!(parse_resync_aad(bad), refused);
        }
    }

    #[test]
    fn a_commit_aad_is_empty_or_one_known_extension() {
        let votes = CommitAad::Votes(br#"{"votes":[]}"#.to_vec());
        let sealed = CommitAad::SealedVotes(vec![7; 300]);
        assert_eq!(parse_commit_aad(&[]).unwrap(), None);
        assert_eq!(&commit_aad(&votes).unwrap()[..2], &[0xF0, 0xA4]);
        assert_eq!(&commit_aad(&sealed).unwrap()[..2], &[0xF0, 0xA6]);
        let refused = Err(Error::Unauthorized("authenticated_data"));
        for one in [&votes, &sealed] {
            let aad = commit_aad(one).unwrap();
            assert_eq!(parse_commit_aad(&aad).unwrap().as_ref(), Some(one));
            // Another extension type, the re-sync request's among them, a
            // byte too many, a length that runs over, half a type.
            for ext in [0xA1, 0xA5, 0xA7] {
                let mut other = aad.clone();
                other[1] = ext;
                assert_eq!(parse_commit_aad(&other), refused);
            }
            let mut longer = aad.clone();
            longer.push(0);
            assert_eq!(parse_commit_aad(&longer), refused);
            assert_eq!(parse_commit_aad(&aad[..aad.len() - 1]), refused);
            assert_eq!(parse_commit_aad(&aad[..1]), refused);
            // Two of them, one after the other.
            for two in [&votes, &sealed] {
                let both = [aad.clone(), commit_aad(two).unwrap()].concat();
                assert_eq!(parse_commit_aad(&both), refused);
            }
        }
    }
}
