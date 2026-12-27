"""`testdata/resync-commit.json` (ADR-014, SPEC §9.6), independently of the core
from the bytes the SPEC gives: the `authenticated_data` of the commit that
answers a re-sync request, and the Welcome sealed to the leaf it removed."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, MLKEM768X25519PrivateKey, Suite

import agentconnect_core as ac

TESTDATA = Path(__file__).resolve().parents[2] / "testdata"
VECTORS: dict[str, Any] = json.loads((TESTDATA / "resync-commit.json").read_text("utf-8"))
WELCOME: dict[str, Any] = VECTORS["welcome"]
LABEL = b"agentconnect/v0/resync-welcome"
SUITE = Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM)


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


GROUP = b64d(VECTORS["group_id"])


def ac_resync(aad: bytes) -> bytes:
    """The data of the one MLS Extension that `aad` is (RFC 9420 §2.1.2, §13)."""
    if aad[:2] != b"\xf0\xa5" or len(aad) < 3 or aad[2] >> 6 == 3:
        raise ValueError("no ac_resync")
    width = 1 << (aad[2] >> 6)
    size = int.from_bytes(aad[2 : 2 + width]) & ((1 << (8 * width - 2)) - 1)
    if width > 1 and size < 1 << (4 * width - 2):
        raise ValueError("length not minimal")
    if len(aad) != 2 + width + size:
        raise ValueError("not one extension")
    return aad[2 + width :]


def leaf_key(ikm: str) -> MLKEM768X25519PrivateKey:
    """DeriveKeyPair of MLKEM768-X25519 (SPEC §3.1)."""
    label = b"DeriveKeyPair"
    labeled = bytes.fromhex(ikm) + b"HPKE-v1KEM\x64\x7a" + len(label).to_bytes(2) + label
    seed = hashlib.shake_256(labeled + (32).to_bytes(2)).digest(32)
    both = hashlib.shake_256(seed).digest(96)
    return MLKEM768X25519PrivateKey(
        MLKEM768PrivateKey.from_seed_bytes(both[:64]),
        X25519PrivateKey.from_private_bytes(both[64:]),
    )


def info(group_id: bytes, digest: bytes) -> bytes:
    return LABEL + group_id + digest


@pytest.mark.parametrize("case", VECTORS["commits"], ids=lambda c: c["name"])
def test_a_commit_carries_the_sealed_request(case: dict[str, Any]) -> None:
    sealed = ac_resync(b64d(case["authenticated_data"]))
    assert len(sealed) == {"8 KiB": 8192, "24 KiB": 24576}[case["name"]]
    request = ac.open_resync_commit(
        sealed, group_id=GROUP, commit_epoch=VECTORS["epoch"], key=b64d(VECTORS["key"])
    )
    assert request == case["request"].encode()


@pytest.mark.parametrize("case", VECTORS["authenticated_data_invalid"], ids=lambda c: c["name"])
def test_another_form_is_refused(case: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=r"length not minimal|not one extension|no ac_resync"):
        ac_resync(b64d(case["authenticated_data"]))


def test_the_welcome_opens_with_the_key_of_the_removed_leaf() -> None:
    digest = hashlib.sha256(VECTORS["commits"][0]["request"].encode()).digest()
    assert info(GROUP, digest).hex() == WELCOME["info"]
    opened = SUITE.decrypt(
        b64d(WELCOME["ct"]), leaf_key(WELCOME["leaf_ikm"]), info=info(GROUP, digest)
    )
    assert opened.hex() == WELCOME["welcome"]


@pytest.mark.parametrize("case", WELCOME["invalid"], ids=lambda c: c["name"])
def test_a_welcome_for_something_else_doesnt_open(case: dict[str, Any]) -> None:
    bound = info(b64d(case["group_id"]), b64d(case["request_digest"]))
    with pytest.raises((InvalidTag, ValueError)):
        SUITE.decrypt(b64d(case["ct"]), leaf_key(case["leaf_ikm"]), info=bound)
