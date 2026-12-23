"""Vectors of the runtime-agent-card-sig.json file: a received Agent Card's
signatures checked as the Python runtime checks them, for
``agent_card::signatures`` (``runtime/tests/agent_card_sig_vectors.rs``).

``keysets``: JWKS documents a user could pin (``a2a.card_keys_file``), and
``loaded`` for each: the ``kid`` of every key ``cards.load_jwks`` keeps, with
the algorithm PyJWK bound it to (a symmetric key, one PyJWK can't build, and
an entry that isn't one are left out).

``cases``: a card body (as received text), the keyset pinned, and what the
Python answers: ``status`` (``cards.signature_status``: verified, unsigned,
unverified or invalid; ``null`` with no keys pinned, when nothing is
checked), ``problem`` (``Engine._card_problem``: ``""``, ``malformed`` or
``bad_signature``), or ``raises`` (the exception a2a's verifier lets out for
a signature header it can't decode). ``rust`` gives the Rust runtime's
answer where it deliberately differs: an Ed448 key, an RSA key under 2048
bits and one whose exponent is over 33 bits are unusable there
(``bad_signature``), and a header the Python raises on is the sender's own
bytes (``bad_signature``).

Every key comes from the seed (EC and EdDSA keys from seeded scalars and
bytes, RSA keys from a seeded prime search), and every signature is
deterministic (RSASSA-PKCS1-v1_5, ECDSA as RFC 6979 makes it, EdDSA, and
RSASSA-PSS from its encoding with a seeded salt), so the file is the same on
every run. No key or signature is written in by hand.

The keyset ``points`` holds Ed25519 keys that no card may verify with: an
``x`` that is no point of the curve, and every encoding of the curve's eight
points of small order, each with a card "signed" without any key.
"""

# ruff: noqa: PLR2004 - key sizes and byte offsets

import base64
import hashlib
import hmac
import json
import logging
import math
import random
from pathlib import Path
from typing import Any, cast

from a2a.utils.signing import _canonicalize_agent_card
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from agentconnect.a2a_adapter import cards, convert
from agentconnect.schemas import MAX_SIGNATURES

FILE = "runtime-agent-card-sig.json"

HASHES = {"256": hashlib.sha256, "384": hashlib.sha384, "512": hashlib.sha512}
CRYPTO_HASHES = {"256": hashes.SHA256(), "384": hashes.SHA384(), "512": hashes.SHA512()}


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_bytes(n: int, length: int | None = None) -> bytes:
    length = length if length is not None else max(1, (n.bit_length() + 7) // 8)
    return n.to_bytes(length, "big")


# -- keys from the seed ----------------------------------------------------------


def _small_primes(below: int) -> list[int]:
    sieve = bytearray([1]) * below
    sieve[0:2] = b"\x00\x00"
    for i in range(2, int(below**0.5) + 1):
        if sieve[i]:
            sieve[i * i :: i] = bytes(len(range(i * i, below, i)))
    return [i for i in range(below) if sieve[i]]


# Trial division drops most candidates before a modular exponentiation,
# which is what the search spends its time on.
SMALL_PRIMES = _small_primes(2000)


def _probable_prime(rng: random.Random, n: int) -> bool:
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    # Keys for test vectors only: 12 rounds are plenty for random candidates.
    for _ in range(12):
        a = rng.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(rng: random.Random, bits: int, e: int) -> int:
    while True:
        p = rng.getrandbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if (p - 1) % e != 0 and _probable_prime(rng, p):
            return p


def rsa_key(rng: random.Random, bits: int) -> rsa.RSAPrivateKey:
    e = 65537
    while True:
        p, q = _prime(rng, bits // 2, e), _prime(rng, bits // 2, e)
        n = p * q
        if p != q and n.bit_length() == bits:
            break
    d = pow(e, -1, (p - 1) * (q - 1))
    numbers = rsa.RSAPrivateNumbers(
        p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p), rsa.RSAPublicNumbers(e, n)
    )
    return numbers.private_key()


def with_exponent(key: rsa.RSAPrivateKey, bits: int) -> rsa.RSAPrivateKey:
    """``key`` with the smallest public exponent of ``bits`` bits it can have."""
    numbers = key.private_numbers()
    p, q, phi = numbers.p, numbers.q, (numbers.p - 1) * (numbers.q - 1)
    e = (1 << (bits - 1)) | 1
    while math.gcd(e, phi) != 1:
        e += 2
    d = pow(e, -1, phi)
    public = rsa.RSAPublicNumbers(e, numbers.public_numbers.n)
    return rsa.RSAPrivateNumbers(
        p, q, d, d % (p - 1), d % (q - 1), numbers.iqmp, public
    ).private_key()


def ec_key(rng: random.Random, curve: ec.EllipticCurve) -> ec.EllipticCurvePrivateKey:
    scalar = rng.getrandbits(curve.key_size - 8) | 1
    return ec.derive_private_key(scalar, curve)


# -- JWKs ------------------------------------------------------------------------


def rsa_jwk(key: rsa.RSAPrivateKey, kid: str, alg: str | None) -> dict[str, Any]:
    pub = key.public_key().public_numbers()
    jwk: dict[str, Any] = {
        "kty": "RSA",
        "kid": kid,
        "n": b64(_int_bytes(pub.n)),
        "e": b64(_int_bytes(pub.e)),
    }
    if alg is not None:
        jwk["alg"] = alg
    return jwk


EC_CRV = {
    "secp256r1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
    "secp256k1": "secp256k1",
}


def ec_jwk(key: ec.EllipticCurvePrivateKey, kid: str) -> dict[str, Any]:
    pub = key.public_key().public_numbers()
    size = (key.curve.key_size + 7) // 8
    return {
        "kty": "EC",
        "kid": kid,
        "crv": EC_CRV[key.curve.name],
        "x": b64(_int_bytes(pub.x, size)),
        "y": b64(_int_bytes(pub.y, size)),
    }


def okp_jwk(public: bytes, crv: str, kid: str, alg: str | None) -> dict[str, Any]:
    jwk: dict[str, Any] = {"kty": "OKP", "kid": kid, "crv": crv, "x": b64(public)}
    if alg is not None:
        jwk["alg"] = alg
    return jwk


# -- Ed25519 keys nobody holds ---------------------------------------------------

P25519 = 2**255 - 19
D25519 = -121665 * pow(121666, -1, P25519) % P25519


def on_curve(y: int) -> bool:
    """Whether a point of edwards25519 has this ``y`` (RFC 8032 §5.1.3)."""
    x2 = (y * y - 1) * pow(D25519 * y * y + 1, -1, P25519) % P25519
    return pow(x2, (P25519 - 1) // 2, P25519) in (0, 1)


def small_order() -> list[bytes]:
    """Every encoding of a point of order 1, 2, 4 or 8: the ``y`` of each,
    with either sign, and also past the field's prime where that fits. The
    order 8 ones double to ``y`` = 0, so d*y^4 + 2*y^2 - 1 = 0."""
    # The square roots of d + 1 give y^2 = (-1 ± root) / d.
    square = (D25519 + 1) % P25519
    minus_one = pow(2, (P25519 - 1) // 4, P25519)  # its square root

    def root(n: int) -> int | None:
        r = pow(n, (P25519 + 3) // 8, P25519)
        for candidate in (r, r * minus_one % P25519):
            if candidate * candidate % P25519 == n % P25519:
                return candidate
        return None

    r = root(square) or 0
    squares = ((s - 1) * pow(D25519, -1, P25519) % P25519 for s in (r, P25519 - r))
    order8 = {y for y in map(root, squares) if y is not None and on_curve(y)}
    ys = {0, 1, P25519 - 1, *order8, *(P25519 - y for y in order8)}
    fits = sorted(n for y in ys for n in (y, y + P25519) if n < 2**255)
    return [(n | sign << 255).to_bytes(32, "little") for n in fits for sign in (0, 1)]


def forge(public: bytes, message: bytes) -> bytes | None:
    """A signature of ``message`` under a small-order key, made without any
    key: S = 0 and R one of the small-order points, or ``None`` when no R
    fits this message."""
    key = ed25519.Ed25519PublicKey.from_public_bytes(public)
    for r in small_order():
        try:
            key.verify(r + bytes(32), message)
        except InvalidSignature:
            continue
        return r + bytes(32)
    return None


# -- signing, deterministically --------------------------------------------------


def _mgf1(seed: bytes, length: int, h: Any) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += h(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:length])


def pss_sign(key: rsa.RSAPrivateKey, message: bytes, bits: str, salt: bytes) -> bytes:
    """RSASSA-PSS (RFC 8017 §8.1) with the salt given, its length the hash's,
    as PyJWT signs and verifies it."""
    h = HASHES[bits]
    numbers = key.private_numbers()
    n, d = numbers.public_numbers.n, numbers.d
    mod_bits = n.bit_length()
    em_bits = mod_bits - 1
    em_len = (em_bits + 7) // 8
    m_hash = h(message).digest()
    h_len = len(m_hash)
    m_prime = b"\x00" * 8 + m_hash + salt
    hh = h(m_prime).digest()
    ps = b"\x00" * (em_len - len(salt) - h_len - 2)
    db = ps + b"\x01" + salt
    mask = _mgf1(hh, em_len - h_len - 1, h)
    masked = bytearray(x ^ y for x, y in zip(db, mask, strict=True))
    masked[0] &= 0xFF >> (8 * em_len - em_bits)
    em = bytes(masked) + hh + b"\xbc"
    k = (mod_bits + 7) // 8
    return _int_bytes(pow(int.from_bytes(em, "big"), d, n), k)


class Signer:
    """A key that signs a JWS signing input as the named algorithm."""

    def __init__(self, alg: str, key: Any, rng: random.Random) -> None:
        self.alg, self.key, self.rng = alg, key, rng

    def sign(self, data: bytes) -> bytes:
        alg, key = self.alg, self.key
        bits = alg[2:]
        if alg.startswith("RS"):
            return bytes(key.sign(data, padding.PKCS1v15(), CRYPTO_HASHES[bits]))
        if alg.startswith("PS"):
            salt = bytes(self.rng.getrandbits(8) for _ in range(HASHES[bits]().digest_size))
            return pss_sign(key, data, bits, salt)
        if alg.startswith("ES"):
            h = CRYPTO_HASHES["256" if alg == "ES256K" else bits]
            der = key.sign(data, ec.ECDSA(h, deterministic_signing=True))
            r, s = decode_dss_signature(der)
            size = (key.curve.key_size + 7) // 8
            return _int_bytes(r, size) + _int_bytes(s, size)
        if alg == "EdDSA":
            return bytes(key.sign(data))
        raise ValueError(alg)

    def der(self, data: bytes) -> bytes:
        """An ECDSA signature as DER, which JWS doesn't take."""
        return bytes(
            self.key.sign(data, ec.ECDSA(CRYPTO_HASHES[self.alg[2:]], deterministic_signing=True))
        )


def signature(card: dict[str, Any], header: dict[str, Any], sign: Any) -> dict[str, str]:
    """A signature over ``card`` with the protected ``header``, its bytes
    from ``sign(signing_input)``."""
    parsed = convert.parse_card(card)
    if parsed is None:
        raise ValueError("not a card")
    canonical = _canonicalize_agent_card(parsed).encode()
    protected = b64(json.dumps(header, separators=(",", ":")).encode())
    signing_input = f"{protected}.{b64(canonical)}".encode("ascii")
    return {"protected": protected, "signature": b64(sign(signing_input))}


# -- what the Python answers -----------------------------------------------------


class _Document:
    """A keys file's text, held in memory: `load_jwks` only reads it, so the
    generator never writes a key to disk."""

    def __init__(self, text: str) -> None:
        self._text = text

    def read_text(self, encoding: str = "utf-8") -> str:
        del encoding
        return self._text


def load(jwks: Any) -> dict[str, Any] | str:
    """`cards.load_jwks` of the document, or the name of what it raises
    (the daemon then doesn't start)."""
    try:
        return cards.load_jwks(cast("Path", _Document(json.dumps(jwks))))
    except Exception as e:
        return type(e).__name__


def answer(text: str, keys: dict[str, Any]) -> dict[str, Any]:
    """``Engine._card_problem`` for the body ``text`` under ``keys``."""
    body = json.loads(text)
    parsed = convert.parse_card(body) if isinstance(body, dict) else None
    if parsed is None:
        return {"status": None, "problem": "malformed"}
    if not keys:
        return {"status": None, "problem": ""}
    try:
        status = cards.signature_status(parsed, keys)
    except Exception as e:
        return {"raises": type(e).__name__}
    return {"status": status, "problem": "bad_signature" if status == "invalid" else ""}


BASE: dict[str, Any] = {
    "name": "Signed agent",
    "description": "grüße, 日本 \U0001f600",
    "version": "1.0",
    "supportedInterfaces": [
        {
            "url": "https://agent.example.org/a2a",
            "protocolBinding": "JSONRPC",
            "protocolVersion": "1.0",
        }
    ],
    "capabilities": {"streaming": True, "extensions": [{"uri": "u", "params": {"n": 1.5, "z": 0}}]},
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [{"id": "s", "name": "Skill", "description": "d", "tags": ["t"]}],
}


def forged_card(kid: str, public: bytes) -> dict[str, Any]:
    """A card with a signature of `forge`, under the small-order key ``kid``."""
    for n in range(1000):
        card = {**BASE, "version": f"1.{n}"}
        header = {"alg": "EdDSA", "kid": kid}
        made = signature(card, header, lambda d: forge(public, d) or b"")
        if made["signature"]:
            return {**card, "signatures": [made]}
    raise ValueError(kid)


def vectors(gen):  # noqa: PLR0915 - one case list, written out
    rng = random.Random(gen.SEED + 8812)  # noqa: S311 - test vectors, not secrets
    signers: dict[str, Signer] = {}
    jwks: list[dict[str, Any]] = []

    def rsa_signer(kid: str, alg: str, bits: int, jwk_alg: str | None) -> None:
        key = rsa_key(rng, bits)
        signers[kid] = Signer(alg, key, rng)
        jwks.append(rsa_jwk(key, kid, jwk_alg))

    rsa_signer("rs256", "RS256", 2048, None)
    rsa_signer("rs384", "RS384", 2048, "RS384")
    rsa_signer("rs512", "RS512", 2048, "RS512")
    rsa_signer("ps256", "PS256", 2048, "PS256")
    rsa_signer("ps384", "PS384", 2048, "PS384")
    rsa_signer("rsa1024", "RS256", 1024, None)
    for kid, alg, curve in (
        ("es256", "ES256", ec.SECP256R1()),
        ("es384", "ES384", ec.SECP384R1()),
        ("es512", "ES512", ec.SECP521R1()),
        ("es256k", "ES256K", ec.SECP256K1()),
    ):
        key = ec_key(rng, curve)
        signers[kid] = Signer(alg, key, rng)
        jwks.append(ec_jwk(key, kid))
    ed = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(rng.getrandbits(8) for _ in range(32)))
    signers["ed25519"] = Signer("EdDSA", ed, rng)
    jwks.append(okp_jwk(ed.public_key().public_bytes_raw(), "Ed25519", "ed25519", None))
    ed4 = ed448.Ed448PrivateKey.from_private_bytes(bytes(rng.getrandbits(8) for _ in range(57)))
    signers["ed448"] = Signer("EdDSA", ed4, rng)
    jwks.append(okp_jwk(ed4.public_key().public_bytes_raw(), "Ed448", "ed448", "EdDSA"))
    secret = bytes(rng.getrandbits(8) for _ in range(32))
    symmetric = {"kty": "oct", "kid": "hs", "k": b64(secret)}

    pinned = {"keys": jwks}

    def private_parts(key: rsa.RSAPrivateKey) -> dict[str, str]:
        n = key.private_numbers()
        return {
            k: b64(_int_bytes(v))
            for k, v in (
                ("d", n.d),
                ("p", n.p),
                ("q", n.q),
                ("dp", n.dmp1),
                ("dq", n.dmq1),
                ("qi", n.iqmp),
            )
        }

    private_rsa = {
        **rsa_jwk(signers["rs256"].key, "private-rsa", "RS256"),
        **private_parts(signers["rs256"].key),
    }
    ec_key_obj = signers["es256"].key
    private_ec = {
        **ec_jwk(ec_key_obj, "private-ec"),
        "d": b64(_int_bytes(ec_key_obj.private_numbers().private_value, 32)),
    }
    ed_obj = signers["ed25519"].key
    private_okp = {
        **okp_jwk(ed_obj.public_key().public_bytes_raw(), "Ed25519", "private-okp", None),
        "d": b64(ed_obj.private_bytes_raw()),
    }
    keysets: dict[str, Any] = {
        "pinned": pinned,
        "none": {"keys": []},
        "odd": {
            "keys": [
                "not a key",
                {"kid": "no-kty"},
                {"kty": "RSA", "kid": 7},
                {"kty": "EC", "kid": "bad-crv", "crv": "P-192", "x": "AA", "y": "AA"},
                {"kty": "OKP", "kid": "ed448-bare", "crv": "Ed448", "x": jwks[-1]["x"]},
                {"kty": "OKP", "kid": "no-crv", "x": "AA"},
                {"kty": "RSA", "kid": "hs-on-rsa", "alg": "HS256", "n": jwks[0]["n"], "e": "AQAB"},
                {"kty": "RSA", "kid": "no-n", "e": "AQAB"},
                {**jwks[0], "kid": "dup"},
                {**jwks[7], "kid": "dup"},
                # PyJWK's other refusals, and what it builds but the
                # allowlist never verifies.
                {**jwks[0], "kid": "alg-int", "alg": 7},
                {**jwks[0], "kid": "alg-true", "alg": True},
                {**jwks[0], "kid": "rsa-as-ec", "alg": "ES256"},
                {**jwks[6], "kid": "ec-as-rsa", "alg": "RS256"},
                {**jwks[-1], "kid": "okp-as-rsa", "alg": "RS256"},
                {**jwks[6], "kid": "ec-bad-crv", "crv": "P-192"},
                {**jwks[6], "kid": "ec-no-crv", "crv": None},
                {**jwks[6], "kid": "ec-crv-int", "crv": 7},
                {"kty": "EC", "kid": "ec-no-x", "crv": "P-256", "y": jwks[6]["y"]},
                {"kty": "OKP", "kid": "okp-no-crv", "x": jwks[10]["x"]},
                {"kty": "OKP", "kid": "okp-bad-crv", "crv": "X25519", "x": jwks[10]["x"]},
                {
                    "kty": "OKP",
                    "kid": "ed448-short",
                    "crv": "Ed448",
                    "x": jwks[10]["x"],
                    "alg": "EdDSA",
                },
                {**jwks[0], "kid": "rsa-e-even", "e": "Ag"},
                {**jwks[0], "kid": "rsa-e-small", "e": "AQ"},
                {**jwks[0], "kid": "rsa-e-big", "e": jwks[0]["n"]},
                {**jwks[0], "kid": "rsa-n-int", "n": 7},
                {"kty": 0, "kid": "kty-zero"},
                {"kty": "XYZ", "kid": "kty-unknown"},
                {**jwks[0], "kid": "ps512", "alg": "PS512"},
                {**jwks[8], "kid": "es521", "alg": "ES521"},
                {**jwks[0], "kid": "hs-on-rsa2", "alg": "HS384"},
                {**jwks[0], "kid": "eddsa-on-rsa", "alg": "EdDSA"},
                {**jwks[6], "kid": "ec-alg-bad-crv", "alg": "ES256", "crv": "P-192"},
                {**jwks[6], "kid": "ec-short-x", "x": jwks[6]["x"][:20]},
                {"kty": {"a": 1}, "kid": "kty-object"},
                {
                    "kty": "RSA",
                    "kid": "unknown-alg",
                    "alg": "RS999",
                    "n": jwks[0]["n"],
                    "e": "AQAB",
                },
            ]
        },
        # A symmetric key: the Python skips it; the Rust runtime refuses a
        # file holding one (its `k` is private material).
        "symmetric": {"keys": [*jwks, symmetric]},
        "not-a-dict": ["keys"],
        "keys-number": {"keys": 5},
        "no-keys": {"other": 1},
        # Keys with their private parts, pinned by mistake.
        "private": {"keys": [private_rsa, private_ec, private_okp]},
        # An EC key whose alg names another curve's.
        "curve-mismatch": {"keys": [{**ec_jwk(signers["es384"].key, "mismatch"), "alg": "ES256"}]},
        "alg-none": {"keys": [{**jwks[0], "kid": "none", "alg": "none"}]},
        "alg-list": {"keys": [{**jwks[0], "kid": "list", "alg": ["RS256"]}]},
        "alg-empty": {"keys": [{**jwks[0], "kid": "empty", "alg": ""}]},
    }
    # One key of each kind the Python builds, for the cards at the end: what
    # `pinned` has, an algorithm outside the allowlist, and RSA exponents at
    # the longest this runtime verifies with and past it.
    kinds = dict(signers)
    base = signers["rs256"].key
    kinds["ps512"] = Signer("PS512", base, rng)
    kinds["rsa-e33"] = Signer("RS256", with_exponent(base, 33), rng)
    kinds["rsa-e34"] = Signer("RS256", with_exponent(base, 34), rng)
    keysets["kinds"] = {
        "keys": [
            *jwks,
            rsa_jwk(kinds["ps512"].key, "ps512", "PS512"),
            rsa_jwk(kinds["rsa-e33"].key, "rsa-e33", None),
            rsa_jwk(kinds["rsa-e34"].key, "rsa-e34", None),
        ]
    }
    point_rng = random.Random(gen.SEED + 8813)  # noqa: S311 - test vectors, not secrets
    # Beside a usable key, so that both runtimes load the file.
    off_curve = next(
        y for y in iter(lambda: point_rng.getrandbits(255) % P25519, None) if not on_curve(y)
    )
    points = {"off-curve": off_curve.to_bytes(32, "little")}
    points |= {f"small-{i}": key for i, key in enumerate(small_order())}
    keysets["points"] = {
        "keys": [jwks[10], *(okp_jwk(x, "Ed25519", kid, None) for kid, x in points.items())]
    }
    loaded_sets = {name: load(doc) for name, doc in keysets.items()}
    started = {name: keys for name, keys in loaded_sets.items() if isinstance(keys, dict)}

    texts: list[tuple[str, str]] = []

    def case(card: dict[str, Any], keyset: str = "pinned") -> None:
        texts.append((json.dumps(card, ensure_ascii=False), keyset))

    def signed(kid: str, header: dict[str, Any] | None = None, card: dict[str, Any] | None = None):
        card = dict(BASE if card is None else card)
        s = signers[kid]
        h = header if header is not None else {"alg": s.alg, "kid": kid, "typ": "JOSE"}
        return {**card, "signatures": [signature(card, h, s.sign)]}

    # Each algorithm, verified; tampered after signing; unpinned; no keys.
    for kid in signers:
        good = signed(kid)
        case(good)
        case(good, "none")
        tampered = {**good, "description": "changed after signing"}
        case(tampered)
        renamed = {**good, "signatures": [dict(good["signatures"][0])]}
        h = json.loads(base64.urlsafe_b64decode(renamed["signatures"][0]["protected"] + "=="))
        h["kid"] = "nobody"
        renamed = signed(kid, h)
        case(renamed)
    # Unsigned; an empty card with a signature (its canonical form is null).
    case(BASE)
    case({}, "pinned")
    case(signed("es256", card={}))
    # The wrong key's signature under a pinned kid; alg swapped against the
    # key; HS256 under an RSA kid and under the symmetric kid.
    wrong = signed("es256")
    other = signed("es384")
    case(
        {
            **wrong,
            "signatures": [
                {**wrong["signatures"][0], "signature": other["signatures"][0]["signature"]}
            ],
        }
    )
    case(signed("es256", {"alg": "RS256", "kid": "es256"}))
    case(signed("rs256", {"alg": "PS256", "kid": "rs256"}))
    case(signed("rs256", {"alg": "HS256", "kid": "rs256"}))
    card = dict(BASE)
    case(
        {
            **card,
            "signatures": [
                signature(
                    card,
                    {"alg": "HS256", "kid": "hs"},
                    lambda d: hmac.new(secret, d, hashlib.sha256).digest(),
                )
            ],
        }
    )
    # alg none, missing, not a string; kid not a string; crit and b64.
    case(signed("rs256", {"alg": "none", "kid": "rs256"}))
    case(signed("rs256", {"kid": "rs256"}))
    case(signed("rs256", {"alg": 1, "kid": "rs256"}))
    case(signed("rs256", {"alg": "RS256", "kid": 7}))
    case(signed("rs256", {"alg": "RS256", "kid": "rs256", "crit": ["exp"], "exp": 1}))
    case(signed("rs256", {"alg": "RS256", "kid": "rs256", "crit": []}))
    case(signed("rs256", {"alg": "RS256", "kid": "rs256", "crit": ["b64"], "b64": False}))
    case(signed("rs256", {"alg": "RS256", "kid": "rs256", "b64": True}))
    case(signed("rs256", {"alg": "RS256", "kid": "rs256", "jku": "https://evil.example.org/k"}))
    # ECDSA as DER, which JWS doesn't take; a signature that isn't base64url.
    der_card = dict(BASE)
    case(
        {
            **der_card,
            "signatures": [
                signature(der_card, {"alg": "ES256", "kid": "es256"}, signers["es256"].der)
            ],
        }
    )
    bad_b64 = signed("es256")
    case({**bad_b64, "signatures": [{**bad_b64["signatures"][0], "signature": "!!not base64!!"}]})
    # As many signatures as are checked, all good; one more, unchecked
    # (invalid, whoever signed); one more under no pinned key (unverified);
    # one more whose first is good.
    cap = MAX_SIGNATURES
    good = signed("es256")
    sig = good["signatures"][0]
    case({**good, "signatures": [sig] * cap})
    case({**good, "signatures": [sig] * (cap + 1)})
    case({**good, "signatures": [sig] * (cap + 1)}, "none")
    forged = {**sig, "signature": signed("es384")["signatures"][0]["signature"]}
    case({**good, "signatures": [sig] + [forged] * cap})
    # Several signatures: a failing one, then one that verifies; an unknown
    # kid, then a pinned one that fails.
    a, b = signed("es384", {"alg": "ES384", "kid": "es384"}), signed("ed25519")
    tampered_sig = {**a["signatures"][0], "signature": b["signatures"][0]["signature"]}
    case({**a, "signatures": [tampered_sig, b["signatures"][0]]})
    case(
        {
            **a,
            "signatures": [
                signed("es256", {"alg": "ES256", "kid": "x"})["signatures"][0],
                tampered_sig,
            ],
        }
    )
    # A protected header that isn't base64url, JSON or an object: unknown
    # kids only (nothing pinned to check), then beside a pinned kid.
    for protected in ("!!", b64(b"not json"), b64(b"[1]"), b64(b'"kid"'), b64(b"\xff\xfe")):
        odd = {"protected": protected, "signature": "AA"}
        case({**BASE, "signatures": [odd]})
        good = signed("rs256")
        case({**good, "signatures": [odd, good["signatures"][0]]})
        case({**good, "signatures": [good["signatures"][0], odd]})
    # Keysets that load nothing, or oddly.
    for keyset in ("odd", "not-a-dict", "no-keys"):
        case(signed("rs256"), keyset)
        case(signed("ed448"), keyset)
    # A kid that isn't a string: a list or an object, beside a pinned one.
    for odd_kid in (["rs256"], {"k": 1}, 7):
        good = signed("rs256")
        bad = signed("rs256", {"alg": "RS256", "kid": odd_kid})["signatures"][0]
        case({**good, "signatures": [bad, good["signatures"][0]]})
        case({**good, "signatures": [good["signatures"][0], bad]})
    # A protected header that isn't ASCII, beside a good signature.
    good = signed("rs256")
    case({**good, "signatures": [{"protected": "été", "signature": "AA"}, good["signatures"][0]]})
    # Keys pinned with their private parts, and one whose alg isn't its curve's.
    for kid, signer in (
        ("private-rsa", "rs256"),
        ("private-ec", "es256"),
        ("private-okp", "ed25519"),
    ):
        s = signers[signer]
        case(signed(signer, {"alg": s.alg, "kid": kid}), "private")
    case(signed("es384", {"alg": "ES256", "kid": "mismatch"}), "curve-mismatch")
    case(signed("es384", {"alg": "ES384", "kid": "mismatch"}), "curve-mismatch")
    case(signed("rs256", {"alg": "RS256", "kid": "empty"}), "alg-empty")
    # A malformed body is malformed, signed or not.
    case({"name": 1, "signatures": signed("rs256")["signatures"]})
    # A card signed with each kind of key, alone: it verifies in the Rust
    # runtime exactly when that runtime counts the key as usable.
    for kid, signer in kinds.items():
        card = dict(BASE)
        header = {"alg": signer.alg, "kid": kid}
        case({**card, "signatures": [signature(card, header, signer.sign)]}, "kinds")
    # A card under each key of `points`: one its real owner signed, and the
    # ones anybody can sign.
    case(signed("ed25519"), "points")
    case(signed("ed25519", {"alg": "EdDSA", "kid": "off-curve"}), "points")
    for kid, x in points.items():
        if kid != "off-curve":
            case(forged_card(kid, x), "points")

    signing_log = logging.getLogger("a2a.utils.signing")
    level = signing_log.level
    signing_log.setLevel(logging.ERROR)
    try:
        cases = []
        for text, keyset in texts:
            got = answer(text, started[keyset])
            entry = {"body": text, "keyset": keyset, **got}
            rust = _rust(text, keyset, got)
            if rust is not None:
                entry["rust"] = rust
            cases.append(entry)
    finally:
        signing_log.setLevel(level)
    return {
        "about": (
            "A received Agent Card's signatures as the Python runtime checks "
            "them: the keys a JWKS document pins, and each card's status and "
            "problem under them, with the Rust runtime's answer where it "
            "deliberately differs."
        ),
        "keysets": keysets,
        # Refused at start in the Rust runtime, where the Python loads it: a
        # file holding private key material (`d`), and one without a key that
        # runtime can verify with, under which the Python checks no signature
        # (or, for `curve-mismatch`, refuses every card the key signed).
        "rust_refused": [
            "private",
            "symmetric",
            "none",
            "not-a-dict",
            "no-keys",
            "curve-mismatch",
        ],
        "loaded": {
            name: (
                {kid: key.algorithm_name for kid, key in sorted(keys.items())}
                if isinstance(keys, dict)
                else {"raises": keys}
            )
            for name, keys in loaded_sets.items()
        },
        "cases": cases,
    }


def _rust(text: str, keyset: str, got: dict[str, Any]) -> dict[str, Any] | None:
    """The Rust runtime's answer where it deliberately differs from the
    Python's: a raise is ``bad_signature``; a card the Python verified only
    with an Ed448 key, or an RSA key under 2048 bits or with an exponent over
    33, is ``bad_signature``."""
    if "raises" in got:
        return {"status": "invalid", "problem": "bad_signature"}
    kids = []
    for sig in json.loads(text).get("signatures") or []:
        try:
            header = json.loads(base64.urlsafe_b64decode(sig["protected"] + "=="))
            kids.append(header.get("kid") if isinstance(header, dict) else None)
        except (ValueError, KeyError, AttributeError, TypeError):
            kids.append(None)
    # A kid that is a list or an object is the sender's bytes failing,
    # whatever the order (the Python raises on it, unless an earlier
    # signature already verified).
    checked = got.get("status") in ("verified", "invalid")
    if checked and any(isinstance(k, (list, dict)) for k in kids):
        return {"status": "invalid", "problem": "bad_signature"}
    if got.get("status") != "verified" or keyset not in ("pinned", "kinds"):
        return None
    weak = {"ed448", "rsa1024", "rsa-e34"}
    if kids and all(k in weak or k is None for k in kids):
        return {"status": "invalid", "problem": "bad_signature"}
    return None
