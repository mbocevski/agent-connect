use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::{BasicCredential, CredentialWithKey, KeyPackage, Lifetime};

use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::SignatureScheme;

use super::*;
use crate::identity::{Identity, InstanceCert};
use crate::mls::{CS, HPKE_PUBLIC_KEY_LEN, InstanceSigner, capabilities, leaf_extensions};
use crate::provider::{MemoryStore, Provider};
use crate::rng::Rng;

const DAY: u64 = 24 * 3600;
const NOW: u64 = 1_800_000_000;

/// A KeyPackage of `instance` that ends at `not_after`, and the hash of its
/// leaf's `encryption_key`. All of it comes from `rng`.
pub(crate) fn key_package(instance: &Instance, rng: &Rng, not_after: u64) -> (Vec<u8>, [u8; 32]) {
    key_package_from(instance, rng, 0, not_after)
}

/// [`key_package`] whose lifetime starts at `not_before`.
pub(crate) fn key_package_from(
    instance: &Instance,
    rng: &Rng,
    not_before: u64,
    not_after: u64,
) -> (Vec<u8>, [u8; 32]) {
    let lifetime = Lifetime::init(not_before, not_after);
    key_package_by(&InstanceSigner(instance), instance.cert(), rng, lifetime)
}

/// [`key_package`] of the instance that `cert` names, signed by `signer`.
fn key_package_by(
    signer: &impl Signer,
    cert: &InstanceCert,
    rng: &Rng,
    lifetime: Lifetime,
) -> (Vec<u8>, [u8; 32]) {
    let provider = Provider::new(MemoryStore::new(), Rng::seeded(rng.array().unwrap())).unwrap();
    let credential = CredentialWithKey {
        credential: BasicCredential::new(cert.identity.as_bytes().to_vec()).into(),
        signature_key: cert.sig_key.to_vec().into(),
    };
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(capabilities())
        .leaf_node_extensions(leaf_extensions(cert).unwrap())
        .key_package_lifetime(lifetime)
        .build(CS, &provider, signer, credential)
        .unwrap();
    let key_package = bundle.key_package();
    (
        key_package.tls_serialize_detached().unwrap(),
        leaf_key_hash(key_package.leaf_node()).unwrap(),
    )
}

/// Signs as whoever holds a small-order key can, and so can anyone else: with
/// the curve's neutral point as the key, `R` = that point and `s` = 0 is a
/// signature of every message to a verifier that isn't strict.
struct AnySigner;

impl AnySigner {
    fn key() -> [u8; 32] {
        ed25519_dalek::VerifyingKey::default().to_bytes()
    }

    fn signature() -> [u8; 64] {
        let mut sig = [0; 64];
        sig[..32].copy_from_slice(&Self::key());
        sig
    }
}

impl Signer for AnySigner {
    fn sign(&self, _payload: &[u8]) -> std::result::Result<Vec<u8>, SignerError> {
        Ok(Self::signature().to_vec())
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// A request that nobody's key signed, and the certificate of the leaf it is
/// for: `identity` certified an instance whose key is a small-order point.
/// All but the last check pass.
pub(crate) fn anyones_request(
    identity: &Identity,
    rng: &Rng,
    fields: &RequestFields,
) -> (ResyncRequest, InstanceCert) {
    let clock = crate::clock::FakeClock::default();
    let mut cert = identity
        .create_instance(rng, &clock)
        .unwrap()
        .cert()
        .clone();
    cert.sig_key = AnySigner::key();
    cert.sig = identity.sign(&cert.signing_input().unwrap());
    let expires_at = fields.issued_at + fields.lifetime_secs;
    let end = expires_at + KEY_PACKAGE_SECS_AFTER;
    let mut leaves = fields.leaves.clone();
    leaves.sort_unstable();
    let request = ResyncRequest {
        group_id: fields.group_id,
        epoch: fields.epoch,
        last_sent: fields.last_sent,
        leaves,
        key_package: key_package_by(&AnySigner, &cert, rng, Lifetime::init(0, end)).0,
        issued_at: fields.issued_at,
        expires_at,
        sig: AnySigner::signature(),
    };
    (request, cert)
}

/// A change to a request.
type Edit<'a> = &'a dyn Fn(&mut ResyncRequest);

/// An instance out of sync, the leaf its group holds, and what it asks.
pub(crate) struct Setup {
    pub(crate) rng: Rng,
    pub(crate) identity: Identity,
    pub(crate) instance: Instance,
    cert: Vec<u8>,
    pub(crate) sig_key: [u8; 32],
    /// The hash of the leaf's key in the group's tree.
    held: [u8; 32],
    fields: RequestFields,
}

/// The epoch of the commit that would answer.
const COMMIT_EPOCH: u64 = 9;

pub(crate) fn setup(label: &str) -> Setup {
    let rng = Rng::for_test(label);
    let clock = crate::clock::FakeClock::default();
    let identity = Identity::from_secret_bytes(&rng.array().unwrap());
    let instance = identity.create_instance(&rng, &clock).unwrap();
    let (_, held) = key_package(&instance, &rng, NOW);
    let (kp, _) = key_package(&instance, &rng, NOW + 84 * DAY);
    Setup {
        fields: RequestFields {
            group_id: rng.array().unwrap(),
            epoch: 7,
            last_sent: 5,
            leaves: vec![held, rng.array().unwrap(), rng.array().unwrap()],
            key_package: kp,
            issued_at: NOW,
            lifetime_secs: 7 * DAY,
        },
        cert: instance.cert().to_json().unwrap(),
        sig_key: instance.public_key(),
        rng,
        identity,
        instance,
        held,
    }
}

impl Setup {
    fn leaf(&self) -> ReplacedLeaf<'_> {
        ReplacedLeaf {
            cert: &self.cert,
            sig_key: &self.sig_key,
            key_hash: &self.held,
        }
    }

    pub(crate) fn request(&self) -> ResyncRequest {
        self.with(|_| ())
    }

    /// The setup's request, its fields changed by `edit` before it is signed.
    pub(crate) fn with(&self, edit: impl FnOnce(&mut RequestFields)) -> ResyncRequest {
        self.try_with(edit).unwrap()
    }

    fn try_with(&self, edit: impl FnOnce(&mut RequestFields)) -> Result<ResyncRequest> {
        let mut fields = self.fields.clone();
        edit(&mut fields);
        ResyncRequest::sign(&self.instance, fields)
    }

    /// The request with its fields changed by `edit`, then signed again with
    /// the instance's key, whatever they are.
    fn resigned(&self, edit: impl FnOnce(&mut ResyncRequest)) -> ResyncRequest {
        let mut request = self.request();
        edit(&mut request);
        request.sig = self.instance.sign(&request.signing_input());
        request
    }

    fn check(&self, request: &ResyncRequest) -> Result<()> {
        request.check(&self.fields.group_id, COMMIT_EPOCH, &self.leaf())
    }
}

#[track_caller]
pub(crate) fn refused<T: std::fmt::Debug>(result: Result<T>, reason: &str) {
    match result {
        Err(Error::InvalidResyncRequest(r)) => assert_eq!(r, reason),
        other => panic!("expected {reason}, got {other:?}"),
    }
}

#[test]
fn a_request_reads_back_and_passes_each_check() {
    let s = setup("resync-round-trip");
    let request = s.request();
    let read = ResyncRequest::from_json(&request.to_json()).unwrap();
    assert_eq!(read, request);
    s.check(&read).unwrap();
    // Any of the leaves it names may be the one the group holds.
    for hash in &read.leaves {
        let leaf = ReplacedLeaf {
            key_hash: hash,
            ..s.leaf()
        };
        read.check(&s.fields.group_id, COMMIT_EPOCH, &leaf).unwrap();
    }
}

#[test]
fn the_form_is_jcs() {
    let s = setup("resync-jcs");
    let request = s.request();
    let json = request.to_json();
    let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(crate::encoding::jcs(&value).unwrap(), json);
    let mut unsigned = value;
    unsigned.as_object_mut().unwrap().remove("sig").unwrap();
    let input = [REQUEST_LABEL, &crate::encoding::jcs(&unsigned).unwrap()].concat();
    assert_eq!(request.signing_input(), input);
    assert_eq!(request.digest().as_slice(), &*Sha256::digest(&json));
}

#[test]
fn each_changed_field_breaks_the_signature() {
    let s = setup("resync-changed");
    let (other_kp, _) = key_package(&s.instance, &s.rng, NOW + 84 * DAY);
    let extra: [u8; 32] = s.rng.array().unwrap();
    let edits: [(&str, Edit<'_>); 7] = [
        ("epoch", &|r| r.epoch -= 1),
        ("last_sent", &|r| r.last_sent += 1),
        ("a leaf more", &|r| {
            r.leaves.push(extra);
            r.leaves.sort_unstable();
        }),
        ("a leaf less", &|r| {
            let other = r.leaves.iter().position(|l| *l != s.held).unwrap();
            r.leaves.remove(other);
        }),
        ("key_package", &|r| r.key_package.clone_from(&other_kp)),
        ("issued_at", &|r| r.issued_at += 1),
        ("expires_at", &|r| r.expires_at -= 1),
    ];
    for (what, edit) in edits {
        let mut request = s.request();
        edit(&mut request);
        // The form is still right: only the signature is not.
        let read = ResyncRequest::from_json(&request.to_json()).expect(what);
        refused(s.check(&read), "signature");
    }
    let mut request = s.request();
    request.sig[0] ^= 1;
    refused(s.check(&request), "signature");
    // The group is compared first. Checked for the group it now names, a
    // changed request fails for its signature too.
    let mut request = s.request();
    request.group_id = s.rng.array().unwrap();
    refused(s.check(&request), "group_id");
    refused(
        request.check(&request.group_id, COMMIT_EPOCH, &s.leaf()),
        "signature",
    );
}

#[test]
fn only_the_key_of_the_replaced_leaf_signs() {
    let s = setup("resync-signer");
    let clock = crate::clock::FakeClock::default();
    // Another instance of the same identity, and one of another.
    let sibling = s.identity.create_instance(&s.rng, &clock).unwrap();
    let stranger = Identity::from_secret_bytes(&s.rng.array().unwrap())
        .create_instance(&s.rng, &clock)
        .unwrap();
    for other in [&sibling, &stranger] {
        let mut request = s.request();
        request.sig = other.sign(&request.signing_input());
        refused(s.check(&request), "signature");
        // Its own request, for the leaf of this one.
        let (kp, _) = key_package(other, &s.rng, NOW + 84 * DAY);
        let mut fields = s.fields.clone();
        fields.key_package = kp;
        let theirs = ResyncRequest::sign(other, fields.clone()).unwrap();
        refused(s.check(&theirs), "signature");
        // This one's signature over the other's KeyPackage.
        let mixed = s.resigned(|r| r.key_package.clone_from(&fields.key_package));
        refused(s.check(&mixed), "certificate");
        // An instance can't sign for another's KeyPackage.
        refused(ResyncRequest::sign(&s.instance, fields), "certificate");
    }
    // The same bytes without the label, or signed under another one.
    for prefix in [&b""[..], b"agentconnect/v0/succession-vote"] {
        let mut request = s.request();
        request.sig = s.instance.sign(&[prefix, &request.write(false)].concat());
        refused(s.check(&request), "signature");
    }
}

/// Only strict verification refuses it: a plain one takes the signature, as
/// the MLS library does for the KeyPackage's.
#[test]
fn a_small_order_key_signs_nothing() {
    use ed25519_dalek::Verifier as _;
    let s = setup("resync-small-order");
    let (request, cert) = anyones_request(&s.identity, &s.rng, &s.fields);
    let read = ResyncRequest::from_json(&request.to_json()).unwrap();
    let cert_json = cert.to_json().unwrap();
    let key = ed25519_dalek::VerifyingKey::from_bytes(&cert.sig_key).unwrap();
    key.verify(&read.signing_input(), &read.sig.into()).unwrap();
    read.check_key_package(&cert_json).unwrap();
    let leaf = ReplacedLeaf {
        cert: &cert_json,
        sig_key: &cert.sig_key,
        key_hash: &s.held,
    };
    refused(
        read.check(&s.fields.group_id, COMMIT_EPOCH, &leaf),
        "signature",
    );
}

#[test]
fn another_group_epoch_or_leaf_is_refused() {
    let s = setup("resync-target");
    let request = s.request();
    let other: [u8; 16] = s.rng.array().unwrap();
    refused(request.check(&other, COMMIT_EPOCH, &s.leaf()), "group_id");
    let at = |epoch| request.check(&s.fields.group_id, epoch, &s.leaf());
    refused(at(request.epoch - 1), "epoch");
    refused(at(request.epoch), "epoch");
    at(request.epoch + 1).unwrap();
    let not_named = ReplacedLeaf {
        key_hash: &s.rng.array().unwrap(),
        ..s.leaf()
    };
    refused(
        request.check(&s.fields.group_id, COMMIT_EPOCH, &not_named),
        "leaf not named",
    );
}

/// A replay after the answer: the group holds the request's own leaf then,
/// which the request can't name.
#[test]
fn a_replay_doesnt_replace_the_leaf_it_brought() {
    let s = setup("resync-replay");
    let (kp, own) = key_package(&s.instance, &s.rng, NOW + 84 * DAY);
    let request = s.with(|f| f.key_package.clone_from(&kp));
    s.check(&request).unwrap();
    let now_held = ReplacedLeaf {
        key_hash: &own,
        ..s.leaf()
    };
    refused(
        request.check(&s.fields.group_id, COMMIT_EPOCH + 1, &now_held),
        "leaf not named",
    );
    let naming_it = |leaves: &mut Vec<[u8; 32]>| {
        leaves.push(own);
        leaves.sort_unstable();
    };
    refused(
        s.try_with(|f| {
            f.key_package.clone_from(&kp);
            naming_it(&mut f.leaves);
        }),
        "names its own key package",
    );
    let forced = s.resigned(|r| {
        r.key_package.clone_from(&kp);
        naming_it(&mut r.leaves);
    });
    refused(s.check(&forced), "names its own key package");
}

/// The end counts from the request's own, whatever the time is: the
/// KeyPackages here ended long ago by the system's clock, or will in years.
#[test]
fn the_key_package_outlasts_the_request_by_28_days() {
    let s = setup("resync-kp-end");
    for start in [NOW, 1_000_000, 100 * NOW] {
        let expires_at = start + 7 * DAY;
        let ending = |not_after| key_package(&s.instance, &s.rng, not_after).0;
        let (enough, short) = (
            ending(expires_at + KEY_PACKAGE_SECS_AFTER),
            ending(expires_at + KEY_PACKAGE_SECS_AFTER - 1),
        );
        let request = s.with(|f| {
            f.issued_at = start;
            f.key_package = enough;
        });
        s.check(&request).unwrap();
        refused(
            s.try_with(|f| {
                f.issued_at = start;
                f.key_package.clone_from(&short);
            }),
            "key package ends too soon",
        );
        let forced = s.resigned(|r| {
            r.issued_at = start;
            r.expires_at = expires_at;
            r.key_package = short;
        });
        refused(s.check(&forced), "key package ends too soon");
    }
}

/// A member could only add it later: the MLS library refuses it until then.
#[test]
fn the_key_package_starts_no_later_than_the_request() {
    let s = setup("resync-kp-start");
    let starting = |at| key_package_from(&s.instance, &s.rng, at, NOW + 84 * DAY).0;
    s.check(&s.with(|f| f.key_package = starting(NOW))).unwrap();
    let late = starting(NOW + 1);
    refused(
        s.try_with(|f| f.key_package.clone_from(&late)),
        "key package starts too late",
    );
    refused(
        s.check(&s.resigned(|r| r.key_package = late)),
        "key package starts too late",
    );
}

/// Unsigned bytes don't reach the KeyPackage's parser.
#[test]
fn the_signature_comes_before_the_key_package() {
    let s = setup("resync-sig-first");
    let mut request = s.request();
    request.key_package.truncate(10);
    refused(s.check(&request), "signature");
}

#[test]
fn a_bad_key_package_is_refused() {
    let s = setup("resync-kp-bad");
    let cut = s.fields.key_package.len() - 1;
    let truncated = s.resigned(|r| r.key_package.truncate(cut));
    let tampered = s.resigned(|r| r.key_package[cut] ^= 1);
    let longer = s.resigned(|r| r.key_package.push(0));
    let empty = s.resigned(|r| r.key_package.clear());
    for request in [truncated, tampered, longer, empty] {
        let e = s.check(&request).unwrap_err();
        assert!(matches!(e, Error::InvalidKeyPackage(_)));
    }
}

#[test]
fn leaves_are_1_to_256_in_ascending_order() {
    let s = setup("resync-leaves");
    let mut many: Vec<[u8; 32]> = (0..MAX_LEAVES).map(|_| s.rng.array().unwrap()).collect();
    many[0] = s.held;
    // The longest request, with a real KeyPackage, still fits.
    let full = s.with(|f| f.leaves.clone_from(&many));
    assert!(full.leaves.is_sorted());
    let json = full.to_json();
    assert!(json.len() <= MAX_REQUEST_LEN, "{}", json.len());
    s.check(&ResyncRequest::from_json(&json).unwrap()).unwrap();

    many.push(s.rng.array().unwrap());
    refused(s.try_with(|f| f.leaves = many.clone()), "number of leaves");
    refused(s.try_with(|f| f.leaves.clear()), "number of leaves");
    let read = |r: &ResyncRequest| ResyncRequest::from_json(&r.to_json());
    refused(read(&s.resigned(|r| r.leaves = many)), "number of leaves");
    refused(read(&s.resigned(|r| r.leaves.clear())), "number of leaves");
    refused(read(&s.resigned(|r| r.leaves.reverse())), "order of leaves");
    refused(
        read(&s.resigned(|r| r.leaves.insert(1, r.leaves[0]))),
        "order of leaves",
    );
}

/// The caller's order would show the relay which leaf is the newest.
#[test]
fn signing_sorts_the_leaves_and_drops_repeats() {
    let s = setup("resync-sorts");
    let request = s.request();
    let again = s.with(|f| {
        f.leaves.reverse();
        f.leaves.push(s.held);
    });
    assert_eq!(again.leaves.len(), 3);
    assert_eq!(again, request);
}

/// The hash is of the key's bytes, without the length that precedes them.
#[test]
fn a_leaf_is_named_by_the_hash_of_its_raw_key() {
    let s = setup("resync-leaf-hash");
    let (kp, hash) = key_package(&s.instance, &s.rng, NOW);
    // version(2) ‖ suite(2) ‖ init_key<V> ‖ encryption_key<V>, and a length
    // of 1216 takes two bytes.
    let at = 4 + 2 + HPKE_PUBLIC_KEY_LEN + 2;
    let key = &kp[at..at + HPKE_PUBLIC_KEY_LEN];
    assert_eq!(hash.as_slice(), &*Sha256::digest(key));
}

#[test]
fn the_lifetime_is_1_s_to_7_days() {
    let s = setup("resync-lifetime");
    for secs in [1, MAX_REQUEST_SECS] {
        s.check(&s.with(|f| f.lifetime_secs = secs)).unwrap();
    }
    for secs in [0, MAX_REQUEST_SECS + 1] {
        refused(s.try_with(|f| f.lifetime_secs = secs), "lifetime");
        let request = s.resigned(|r| r.expires_at = r.issued_at + secs);
        refused(ResyncRequest::from_json(&request.to_json()), "lifetime");
    }
    let backwards = s.resigned(|r| r.expires_at = r.issued_at - 1);
    refused(ResyncRequest::from_json(&backwards.to_json()), "lifetime");
}

#[test]
fn numbers_stay_in_range() {
    let s = setup("resync-numbers");
    let edits: [Edit<'_>; 4] = [
        &|r| r.epoch = MAX_SAFE_INTEGER + 1,
        &|r| r.last_sent = MAX_SAFE_INTEGER + 1,
        &|r| r.issued_at = MAX_SAFE_INTEGER + 1,
        &|r| r.expires_at = MAX_SAFE_INTEGER + 1,
    ];
    for edit in edits {
        let request = s.resigned(edit);
        refused(
            ResyncRequest::from_json(&request.to_json()),
            "number out of range",
        );
    }
    refused(
        s.try_with(|f| f.issued_at = u64::MAX),
        "number out of range",
    );
    // The largest number itself is in range.
    let last = s.resigned(|r| {
        (r.epoch, r.last_sent) = (MAX_SAFE_INTEGER, MAX_SAFE_INTEGER);
        (r.issued_at, r.expires_at) = (MAX_SAFE_INTEGER - 1, MAX_SAFE_INTEGER);
    });
    ResyncRequest::from_json(&last.to_json()).unwrap();
}

#[test]
fn a_second_encoding_is_refused() {
    let s = setup("resync-encoding");
    let text = String::from_utf8(s.request().to_json()).unwrap();
    let hash = b64(&s.fields.key_package);
    // The last character of 16 bytes holds 4 unused bits.
    let group = b64(&s.fields.group_id);
    let last = group.chars().last().unwrap();
    let next = char::from(u8::try_from(last).unwrap() + 1);
    let loose = format!("{}{next}", &group[..group.len() - 1]);
    let cases = [
        (text.replacen('{', "{ ", 1), "not canonical"),
        (format!("{text}\n"), "not canonical"),
        (text.replacen("\"v\":0", "\"v\":0.0", 1), "fields"),
        (text.replacen("\"v\":0", "\"v\":0,\"x\":1", 1), "fields"),
        (text.replacen("\"v\":0", "\"v\":0,\"v\":0", 1), "fields"),
        (text.replacen("\"last_sent\":5,", "", 1), "fields"),
        (text.replacen(&group, &loose, 1), "group_id"),
        (text.replacen(&hash, &format!("{hash}="), 1), "key_package"),
    ];
    for (changed, reason) in cases {
        assert_ne!(changed, text);
        refused(ResyncRequest::from_json(changed.as_bytes()), reason);
    }
    // `epoch` and `expires_at` swapped: the keys in another order.
    let (epoch, expiry) = ("\"epoch\":7,", format!("\"expires_at\":{},", NOW + 7 * DAY));
    let swapped = text.replacen(&format!("{epoch}{expiry}"), &format!("{expiry}{epoch}"), 1);
    assert_ne!(swapped, text);
    refused(
        ResyncRequest::from_json(swapped.as_bytes()),
        "not canonical",
    );
    let version = text.replacen("\"v\":0", "\"v\":1", 1);
    let e = ResyncRequest::from_json(version.as_bytes()).unwrap_err();
    assert!(matches!(e, Error::UnsupportedVersion));
}

#[test]
fn a_request_over_32_kib_isnt_read() {
    let s = setup("resync-long");
    let fit = |len: usize| {
        // Three bytes are four characters, and a digit more is one.
        let json = [1, 10, 100, 1000].into_iter().find_map(|last_sent| {
            let with = |bytes: usize| {
                let request = s.resigned(|r| {
                    r.last_sent = last_sent;
                    r.key_package = vec![0; bytes];
                });
                request.to_json()
            };
            Some(with((len - with(0).len()) / 4 * 3)).filter(|json| json.len() == len)
        });
        json.unwrap()
    };
    let long = fit(MAX_REQUEST_LEN + 1);
    refused(ResyncRequest::from_json(&long), "too long");
    ResyncRequest::from_json(&fit(MAX_REQUEST_LEN)).unwrap();
}

#[test]
fn debug_shows_no_key_package_or_signature() {
    let s = setup("resync-debug");
    let mut request = s.request();
    // A group id may spell anything, also the name of a field.
    let group_id = "sigsigsigsigsigsigsigA";
    request.group_id = b64_decode_array(group_id, "group_id").unwrap();
    let shown = format!("{request:?}");
    assert!(shown.contains("ResyncRequest"), "{shown}");
    assert!(shown.contains(group_id), "{shown}");
    for (name, value) in [
        ("sig:", &request.sig[..]),
        ("key_package:", &request.key_package),
    ] {
        assert!(!shown.contains(name), "{shown}");
        // As base64 and as a list of numbers, from its first bytes on.
        assert!(!shown.contains(&b64(&value[..12])), "{shown}");
        let numbers = format!("{:?}", &value[..12]);
        assert!(!shown.contains(numbers.trim_end_matches(']')), "{shown}");
    }
}
