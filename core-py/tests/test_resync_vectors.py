"""`testdata/resync.json` through the bindings (ADR-014, SPEC §9.6): the valid
requests pass, every negative fails at its check with the same error and kind
as on the Rust side, the signature and the hashes check independently of the
core, and `testdata/resync-request.schema.json` describes the same object."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator

import agentconnect_core as ac

TESTDATA = Path(__file__).resolve().parents[2] / "testdata"
VECTORS: dict[str, Any] = json.loads((TESTDATA / "resync.json").read_text("utf-8"))
SCHEMA: dict[str, Any] = json.loads((TESTDATA / "resync-request.schema.json").read_text("utf-8"))
LABEL = b"agentconnect/v0/resync-request"


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def verify(request: str, leaf: dict[str, str] = VECTORS["leaf"]) -> dict[str, Any]:
    return ac.verify_resync_request(
        request.encode(),
        group_id=b64d(VECTORS["group_id"]),
        commit_epoch=VECTORS["commit_epoch"],
        cert=leaf["cert"].encode(),
        sig_key=b64d(leaf["sig_key"]),
        key_hash=b64d(leaf["key_hash"]),
    )


def leaf_key(key_package: bytes) -> bytes:
    """The leaf's `encryption_key`: the second of the two keys that follow the
    version and the ciphersuite, each with a two-byte length (RFC 9420 §2.1.2)."""
    rest = key_package[4:]
    keys = []
    for _ in range(2):
        assert rest[0] >> 6 == 1
        size = int.from_bytes(rest[:2]) & 0x3FFF
        assert size == 1216
        keys.append(rest[2 : 2 + size])
        rest = rest[2 + size :]
    return keys[1]


@pytest.mark.parametrize("case", VECTORS["valid"], ids=lambda c: c["name"])
def test_a_valid_request_passes(case: dict[str, Any]) -> None:
    obj = json.loads(case["request"])
    out = verify(case["request"])
    assert out == {
        "group_id": b64d(obj["group_id"]),
        "epoch": obj["epoch"],
        "last_sent": obj["last_sent"],
        "leaves": [b64d(leaf) for leaf in obj["leaves"]],
        "key_package": b64d(obj["key_package"]),
        "issued_at": obj["issued_at"],
        "expires_at": obj["expires_at"],
        "digest": bytes.fromhex(case["digest"]),
    }


@pytest.mark.parametrize("case", VECTORS["valid"], ids=lambda c: c["name"])
def test_the_form_the_hashes_and_the_signature(case: dict[str, Any]) -> None:
    text = case["request"].encode()
    obj = json.loads(text)
    assert canonical(obj) == text
    assert hashlib.sha256(text).hexdigest() == case["digest"]
    leaves = [b64d(leaf) for leaf in obj["leaves"]]
    assert leaves == sorted(set(leaves))
    assert b64d(VECTORS["leaf"]["key_hash"]) in leaves
    own = hashlib.sha256(leaf_key(b64d(obj["key_package"]))).digest()
    assert own not in leaves
    sig = b64d(obj.pop("sig"))
    key = Ed25519PublicKey.from_public_bytes(b64d(VECTORS["leaf"]["sig_key"]))
    key.verify(sig, LABEL + canonical(obj))
    with pytest.raises(InvalidSignature):
        key.verify(sig, canonical(obj))


@pytest.mark.parametrize("case", VECTORS["invalid"], ids=lambda c: c["name"])
def test_every_negative_fails_with_its_error(case: dict[str, Any]) -> None:
    leaf = case.get("leaf", VECTORS["leaf"])
    with pytest.raises(ac.AgentConnectError) as e:
        verify(case["request"], leaf)
    assert str(e.value) == case["error"]
    assert e.value.kind == case["kind"]


def test_a_replay_names_the_old_leaf_and_not_its_own() -> None:
    (case,) = [c for c in VECTORS["invalid"] if c["name"] == "a replay after the answer"]
    obj = json.loads(case["request"])
    own = hashlib.sha256(leaf_key(b64d(obj["key_package"]))).digest()
    assert b64d(case["leaf"]["key_hash"]) == own
    verify(case["request"])  # valid until its leaf is replaced


def test_a_small_order_key_signs_nothing() -> None:
    """Plain Ed25519 verification, as `cryptography` does it, accepts this
    signature for every message. The core refuses it."""
    (case,) = [c for c in VECTORS["invalid"] if c["name"] == "a small-order signature key"]
    obj = json.loads(case["request"])
    sig = b64d(obj.pop("sig"))
    key = Ed25519PublicKey.from_public_bytes(b64d(case["leaf"]["sig_key"]))
    key.verify(sig, LABEL + canonical(obj))
    key.verify(sig, b"anything else")
    with pytest.raises(ac.AgentConnectError, match="invalid resync request: signature"):
        verify(case["request"], case["leaf"])


def test_the_schema_agrees_with_the_parser() -> None:
    Draft202012Validator.check_schema(SCHEMA)
    schema = Draft202012Validator(SCHEMA)
    for case in VECTORS["valid"]:
        schema.validate(json.loads(case["request"]))
    for case in VECTORS["invalid"]:
        # What parses is in the schema; a parse case says whether it is.
        refused = case.get("schema", False)
        assert schema.is_valid(json.loads(case["request"])) is not refused, case["name"]


@pytest.mark.parametrize("field", sorted(SCHEMA["properties"]))
def test_the_schema_and_the_parser_require_every_field(field: str) -> None:
    obj = json.loads(VECTORS["valid"][0]["request"])
    assert sorted(obj) == sorted(SCHEMA["properties"]) == sorted(SCHEMA["required"])
    del obj[field]
    assert not Draft202012Validator(SCHEMA).is_valid(obj)
    with pytest.raises(ac.AgentConnectError):
        verify(canonical(obj).decode())


@pytest.mark.parametrize("field", ["sig_key", "key_hash"])
def test_a_leaf_argument_of_another_length_is_refused(field: str) -> None:
    leaf = {**VECTORS["leaf"], field: VECTORS["group_id"]}
    with pytest.raises(ValueError, match=f"{field} must be 32 bytes"):
        verify(VECTORS["valid"][0]["request"], leaf=leaf)
