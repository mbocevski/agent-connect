"""`testdata/sealed-join-requests.json` (SPEC §6.1): a join request as a link with
`j=1` asks for it, opened here from the bytes the SPEC gives, without the core;
and the links, through the binding."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import agentconnect_core as ac

TESTDATA = Path(__file__).resolve().parents[2] / "testdata"
VECTORS: dict[str, Any] = json.loads((TESTDATA / "sealed-join-requests.json").read_text("utf-8"))
LABEL = b"agentconnect/v0/join-seal"
SIZE = 8192


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def open_request(wire: str, invite_id: str, invite_secret: str) -> str:
    outer = json.loads(wire)
    if set(outer) != {"v", "invite_id", "sealed"} or outer["v"] != 0:
        raise ValueError("form")
    if outer["invite_id"] != invite_id:
        raise ValueError("another invite")
    sealed, iid = b64d(outer["sealed"]), b64d(invite_id)
    if len(sealed) != 32 + SIZE + 16:
        raise ValueError("size")
    salt, ct = sealed[:32], sealed[32:]
    key = HKDF(SHA256(), 32, iid, LABEL + salt).derive(b64d(invite_secret))
    padded = ChaCha20Poly1305(key).decrypt(bytes(12), ct, LABEL + iid)
    end = 4 + int.from_bytes(padded[:4], "big")
    if end > SIZE or any(padded[end:]):
        raise ValueError("padding")
    request = padded[4:end].decode()
    if json.loads(request)["invite_id"] != invite_id:
        raise ValueError("a request for another invite")
    return request


@pytest.mark.parametrize("case", VECTORS["sealed"], ids=lambda c: c["name"])
def test_a_sealed_request_opens_to_the_request(case: dict[str, Any]) -> None:
    wire = case["wire"]
    request = open_request(wire, VECTORS["invite_id"], VECTORS["invite_secret"])
    assert request == case["request"]
    assert len(wire) == len(VECTORS["sealed"][0]["wire"]), "one size for every name"
    # The canonical form: sorted keys, no spaces.
    assert wire == json.dumps(json.loads(wire), sort_keys=True, separators=(",", ":"))


@pytest.mark.parametrize("case", VECTORS["invalid"], ids=lambda c: c["name"])
def test_a_wrong_seal_is_refused(case: dict[str, Any]) -> None:
    with pytest.raises((ValueError, InvalidTag)):
        open_request(case["wire"], case["invite_id"], case["invite_secret"])


@pytest.mark.parametrize("case", VECTORS["links"], ids=lambda c: f"seals={c['seals']}")
def test_a_link_keeps_the_form_it_asks_for(case: dict[str, Any]) -> None:
    link = ac.parse_invite_url(case["url"])
    assert (link.seals, link.url) == (case["seals"], case["url"])


@pytest.mark.parametrize("case", VECTORS["invalid_links"], ids=lambda c: c["error"])
def test_a_link_with_a_wrong_mark_is_refused(case: dict[str, Any]) -> None:
    with pytest.raises(ac.AgentConnectError) as e:
        ac.parse_invite_url(case["url"])
    assert (str(e.value), e.value.kind) == (case["error"], case["kind"])
