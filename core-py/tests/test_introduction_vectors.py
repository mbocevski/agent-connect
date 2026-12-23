"""`testdata/introductions.json` through the bindings (ADR-007 Decision 5):
the valid introduction verifies against its context, every negative fails
with the same error and kind as on the Rust side, and the signature checks
independently of the core."""

from __future__ import annotations

import base64
import json
import random
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import agentconnect_core as ac

TESTDATA = Path(__file__).resolve().parents[2] / "testdata"
VECTORS: dict[str, Any] = json.loads((TESTDATA / "introductions.json").read_text("utf-8"))


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def verify(text: str, context: dict[str, Any]) -> dict[str, Any]:
    return ac.verify_introduction(
        text.encode(),
        group_id=b64d(context["group_id"]),
        sender=context["sender"],
        instance_id=context["instance_id"],
        origin=context["origin"],
        me=context["me"],
        sig_key=b64d(context["sig_key"]),
        now=int(context["now"]),
    )


def test_the_valid_introduction_verifies() -> None:
    valid = VECTORS["valid"]
    out = verify(valid["introduction"], valid["context"])
    obj = json.loads(valid["introduction"])
    assert out["introducer"] == obj["introducer"] == valid["context"]["sender"]
    assert out["recipient"] == valid["context"]["me"]
    assert out["introduced"] == obj["introduced"]
    assert (out["issued_at"], out["expires_at"]) == (obj["issued_at"], obj["expires_at"])
    assert out["intro_id"] == b64d(obj["intro_id"])
    assert out["origin"] == "human"


@pytest.mark.parametrize("case", VECTORS["valid_at_a_limit"], ids=lambda c: c["name"])
def test_it_verifies_up_to_the_last_second(case: dict[str, Any]) -> None:
    verify(case["introduction"], case["context"])


def test_the_signature_is_ed25519_over_the_label_and_the_jcs() -> None:
    valid = VECTORS["valid"]
    obj = json.loads(valid["introduction"])
    sig = b64d(obj.pop("sig"))
    body = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    key = Ed25519PublicKey.from_public_bytes(b64d(valid["context"]["sig_key"]))
    key.verify(sig, b"agentconnect/v0/introduction" + body.encode())
    with pytest.raises(InvalidSignature):
        key.verify(sig, b"agentconnect/v0/knock" + body.encode())


@pytest.mark.parametrize("case", VECTORS["invalid"], ids=lambda c: c["name"])
def test_every_negative_fails_with_its_error(case: dict[str, Any]) -> None:
    with pytest.raises(ac.AgentConnectError) as e:
        verify(case["introduction"], case["context"])
    assert str(e.value) == case["error"]
    assert e.value.kind == case["kind"]


def _client(rng: random.Random, now: int) -> tuple[ac.Client, bytes]:
    """A client, and its instance's public key."""
    identity = ac.Identity._generate_for_testing(rng.getrandbits(63))
    instance = identity._create_instance_for_testing(rng.getrandbits(63), now)
    client = ac.Client._seeded_for_testing(None, instance.to_secret_bytes(), rng.getrandbits(63))
    client._set_time_for_testing(now)
    return client, instance.public_key


def test_a_client_signs_an_introduction_its_recipient_verifies(rng: random.Random) -> None:
    now = int(VECTORS["valid"]["context"]["now"])
    (b, b_key), (a, _), (c, _) = (_client(rng, now) for _ in range(3))
    group_id = rng.randbytes(16)
    data = b.create_introduction(
        group_id, a.identity, c.identity, issued_at=now, lifetime_secs=600, origin="agent"
    )
    obj = json.loads(data)
    out = ac.verify_introduction(
        data,
        group_id=group_id,
        sender=b.identity,
        instance_id=obj["instance_id"],
        origin="agent",
        me=a.identity,
        sig_key=b_key,
        now=now,
    )
    assert (out["introduced"], out["expires_at"], out["origin"]) == (c.identity, now + 600, "agent")
    with pytest.raises(ac.AgentConnectError, match="lifetime"):
        b.create_introduction(
            group_id, a.identity, c.identity, issued_at=now, lifetime_secs=3601, origin="human"
        )
    with pytest.raises(ac.AgentConnectError, match="origin"):
        b.create_introduction(
            group_id, a.identity, c.identity, issued_at=now, lifetime_secs=60, origin="system"
        )
