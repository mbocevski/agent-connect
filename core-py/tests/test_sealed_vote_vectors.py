"""`testdata/sealed-votes.json` (SPEC §9.2): the votes in a succession commit's
`authenticated_data`, opened here from the bytes the SPEC gives, without the
core."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

TESTDATA = Path(__file__).resolve().parents[2] / "testdata"
VECTORS: dict[str, Any] = json.loads((TESTDATA / "sealed-votes.json").read_text("utf-8"))
READABLE, SEALED = 0xF0A4, 0xF0A6
SIZES = (4096, 24576)


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def extension(aad: bytes) -> tuple[int, bytes]:
    """The one MLS `Extension` in `aad`: its type and its data (RFC 9420 §2.1.2)."""
    kind, rest = int.from_bytes(aad[:2], "big"), aad[2:]
    if not rest:
        raise ValueError("no extension")
    width = 1 << (rest[0] >> 6)
    size = int.from_bytes(rest[:width], "big") & ((1 << (8 * width - 2)) - 1)
    if kind not in (READABLE, SEALED) or len(rest) != width + size:
        raise ValueError("not one known extension")
    return kind, rest[width:]


def open_votes(sealed: bytes, key: bytes, group_id: bytes, epoch: int) -> bytes:
    if not sealed or sealed[0] != 0 or len(sealed) not in SIZES:
        raise ValueError("form")
    aad = b"agentconnect/v0/succession" + group_id + epoch.to_bytes(8, "big")
    padded = ChaCha20Poly1305(key).decrypt(sealed[1:13], sealed[13:], aad)
    size = int.from_bytes(padded[:4], "big")
    votes, zeros = padded[4 : 4 + size], padded[4 + size :]
    if len(votes) != size or any(zeros):
        raise ValueError("padding")
    return votes


def test_the_readable_form_shows_the_votes() -> None:
    case = VECTORS["readable"]
    assert extension(b64d(case["aad"])) == (READABLE, case["votes"].encode())


@pytest.mark.parametrize("case", VECTORS["sealed"], ids=lambda c: c["name"])
def test_the_sealed_form_opens_with_the_epochs_key(case: dict[str, Any]) -> None:
    kind, sealed = extension(b64d(case["aad"]))
    assert kind == SEALED
    key, group_id = b64d(VECTORS["key"]), b64d(VECTORS["group_id"])
    assert open_votes(sealed, key, group_id, VECTORS["epoch"]) == case["votes"].encode()
    assert case["votes"].encode() not in sealed


@pytest.mark.parametrize("case", VECTORS["invalid_seal"], ids=lambda c: c["name"])
def test_another_seal_is_refused(case: dict[str, Any]) -> None:
    with pytest.raises((InvalidTag, ValueError)):
        open_votes(b64d(case["sealed"]), b64d(case["key"]), b64d(case["group_id"]), case["epoch"])
    assert case["error"] == "unauthorized commit: sealed succession votes"
    assert case["kind"] == "unauthorized"


@pytest.mark.parametrize("case", VECTORS["invalid_aad"], ids=lambda c: c["name"])
def test_another_form_is_refused(case: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="extension"):
        extension(b64d(case["aad"]))
    assert case["error"] == "unauthorized commit: authenticated_data"
