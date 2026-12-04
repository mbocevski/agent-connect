"""`testdata/succession-votes.json` through the bindings (ADR-008): the valid
votes and the valid commit set pass under the policy, every negative fails at
its check with the same error and kind as on the Rust side, and the signature
checks independently of the core under the key the voter's identity names."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import agentconnect_core as ac

TESTDATA = Path(__file__).resolve().parents[2] / "testdata"
VECTORS: dict[str, Any] = json.loads((TESTDATA / "succession-votes.json").read_text("utf-8"))
POLICY = VECTORS["policy"].encode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


GROUP_ID = b64d(VECTORS["group_id"])


def vote(text: str, now: int | None = None, policy: bytes = POLICY) -> dict[str, Any]:
    return ac.verify_succession_vote(text.encode(), policy=policy, group_id=GROUP_ID, now=now)


def test_the_valid_votes_pass_with_and_without_the_clock() -> None:
    admins = VECTORS["identities"]["admins"]
    for text in VECTORS["valid"]:
        obj = json.loads(text)
        out = vote(text)
        assert out == vote(text, int(VECTORS["now"]))
        assert out["voter"] == obj["voter"]
        assert out["voter"] in admins
        assert out["old_owner"] == VECTORS["identities"]["owner"]
        assert (out["round"], out["seq"]) == (obj["round"], obj["seq"])
        assert out["group_id"] == GROUP_ID


def test_the_policy_carries_the_succession_fields() -> None:
    policy = json.loads(VECTORS["policy"])
    assert policy["succession"]["quorum"] >= 1
    assert policy["succession_round"] == json.loads(VECTORS["valid"][0])["round"]
    assert all(n >= 1 for n in policy["vote_seq"].values())


def test_the_valid_commit_carries_its_pair() -> None:
    commit = VECTORS["commit"]
    pair = ac.verify_succession_votes(commit["votes"].encode(), policy=POLICY, group_id=GROUP_ID)
    assert pair == (commit["old_owner"], commit["new_owner"])


def test_the_signature_is_ed25519_by_the_voters_identity_key() -> None:
    obj = json.loads(VECTORS["valid"][0])
    sig = b64d(obj.pop("sig"))
    body = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    key = Ed25519PublicKey.from_public_bytes(b64d(obj["voter"].removeprefix("ac:v0:")))
    key.verify(sig, b"agentconnect/v0/succession-vote" + body.encode())
    with pytest.raises(InvalidSignature):
        key.verify(sig, b"agentconnect/v0/introduction" + body.encode())


def run(case: dict[str, Any]) -> object:
    """The check `case` names."""
    if case["where"] == "commit":
        return ac.verify_succession_votes(case["votes"].encode(), policy=POLICY, group_id=GROUP_ID)
    now = int(case["now"]) if case["where"] == "received" else None
    return vote(case["vote"], now, case.get("policy", VECTORS["policy"]).encode())


@pytest.mark.parametrize("case", VECTORS["invalid"], ids=lambda c: c["name"])
def test_every_negative_fails_with_its_error(case: dict[str, Any]) -> None:
    with pytest.raises(ac.AgentConnectError) as e:
        run(case)
    assert str(e.value) == case["error"]
    assert e.value.kind == case["kind"]
    if case["where"] == "received":
        vote(case["vote"])  # only the clock refuses it


def test_a_policy_that_writes_a_default_is_refused() -> None:
    text = VECTORS["valid"][0].encode()
    policy = json.loads(VECTORS["policy"])
    policy["succession_round"] = 0
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    with pytest.raises(ac.AgentConnectError, match="policy default written"):
        ac.verify_succession_vote(text, policy=canonical.encode(), group_id=GROUP_ID)


def test_turning_succession_off_and_on_never_revives_a_vote() -> None:
    """The round only goes up: after succession is turned off and on
    again, a vote from the earlier period names a round that is over."""
    later = [c for c in VECTORS["invalid"] if c["name"].startswith("an earlier period")]
    rounds = [json.loads(c["policy"])["succession_round"] for c in later]
    before = json.loads(VECTORS["policy"])["succession_round"]
    assert rounds == [before + 1, before + 2]
    assert "succession" not in json.loads(later[0]["policy"])
    assert [c["error"].rsplit(": ", 1)[1] for c in later] == ["succession is off", "stale round"]
    vote(later[0]["vote"])  # valid in the period it was made in


@pytest.mark.parametrize("case", VECTORS["policy_changes"], ids=lambda c: c["name"])
def test_the_counters_never_go_down_in_a_policy_change(case: dict[str, Any]) -> None:
    try:
        ac._native._authorize_for_testing(
            case["old"].encode(), case["facts"].encode(), case["new"].encode()
        )
    except ac.AgentConnectError as e:
        got = str(e)
    else:
        got = "ok"
    assert got == case["result"]
