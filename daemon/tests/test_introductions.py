"""The `introductions` kind of standing rule (ADR-007 Decision 5): a rule
that lists exact introducers approves a knock, or a join on a
`--pinned-only --or-introduced` invite, from an identity one of them
introduced, while that introducer still holds an eligible connection."""

from __future__ import annotations

import base64
import dataclasses
import random
from typing import Any

import pytest

from agentconnect.runtime.errors import ApiError
from agentconnect.runtime.trust import (
    INTRODUCTIONS,
    KINDS,
    MAX_INTRODUCERS,
    Anchor,
    Caps,
    Introduced,
    Request,
)


def _identity(rng: random.Random) -> str:
    return "ac:v0:" + base64.urlsafe_b64encode(rng.randbytes(32)).rstrip(b"=").decode()


def _intro(introducer: str, **over: Any) -> Introduced:
    return dataclasses.replace(
        Introduced("i1", introducer, "human", verified=True, eligible=True), **over
    )


def test_an_introductions_rule_lists_introducers_and_requires_them_verified(
    rng: random.Random,
) -> None:
    b = _identity(rng)
    fields = INTRODUCTIONS.validate({"from": [b]})
    assert fields == {"from": [b], "require_verified": True, "accept_agent": False}
    loose = INTRODUCTIONS.validate({"from": [b], "require_verified": False})
    assert loose["require_verified"] is False


@pytest.mark.parametrize(
    "make",
    [
        lambda b: {},
        lambda b: {"from": []},
        lambda b: {"from": b},
        lambda b: {"from": ["ac:v0:short"]},
        lambda b: {"from": [b, b]},
        lambda b: {"from": [b], "require_verified": "yes"},
        lambda b: {"from": [b], "accept_agent": 1},
        lambda b: {"from": [b], "more": 1},
    ],
)
def test_a_bad_introductions_rule_is_refused(rng: random.Random, make: Any) -> None:
    with pytest.raises(ValueError, match=r"from|require_verified|accept_agent|fields"):
        INTRODUCTIONS.validate(make(_identity(rng)))


def test_at_most_sixteen_introducers(rng: random.Random) -> None:
    many = [_identity(rng) for _ in range(MAX_INTRODUCERS + 1)]
    with pytest.raises(ValueError, match="from"):
        INTRODUCTIONS.validate({"from": many})
    assert len(INTRODUCTIONS.validate({"from": many[:-1]})["from"]) == MAX_INTRODUCERS


def test_accept_agent_is_refused_until_the_restricted_profile_exists(rng: random.Random) -> None:
    """Fail closed: an introduction an agent asked for never matches."""
    with pytest.raises(ApiError) as e:
        INTRODUCTIONS.validate({"from": [_identity(rng)], "accept_agent": True})
    assert (e.value.status, e.value.code) == (409, "needs_restricted_profile")


def test_narrowing_drops_introducers_or_requires_verification(rng: random.Random) -> None:
    b, c = _identity(rng), _identity(rng)
    both = INTRODUCTIONS.validate({"from": [b, c], "require_verified": False})
    one = INTRODUCTIONS.validate({"from": [b], "require_verified": False})
    strict = INTRODUCTIONS.validate({"from": [b]})
    assert INTRODUCTIONS.narrows(both, one)
    assert not INTRODUCTIONS.narrows(one, both)
    assert INTRODUCTIONS.narrows(one, strict)
    assert not INTRODUCTIONS.narrows(strict, one)


def test_the_kinds_defaults() -> None:
    assert INTRODUCTIONS.default_caps == Caps(2, 5, 10, 7 * 86_400)
    assert INTRODUCTIONS.anchor == "introduction"
    assert KINDS["introductions"] is INTRODUCTIONS


def test_an_introduction_matches_only_its_identity_from_a_listed_eligible_introducer(
    rng: random.Random,
) -> None:
    match = INTRODUCTIONS.match
    assert match is not None
    b, x, c = _identity(rng), _identity(rng), _identity(rng)
    fields = INTRODUCTIONS.validate({"from": [b]})
    knock = Request("knock", c, introductions=(_intro(b),))
    assert match(fields, knock) is Anchor.HOLDS
    assert match(fields, Request("knock", c)) is Anchor.NOT_COVERED
    assert match(fields, Request("knock", c, introductions=(_intro(x),))) is Anchor.NOT_COVERED
    for over in ({"eligible": False}, {"verified": False}, {"origin": "agent"}):
        req = Request("knock", c, introductions=(_intro(b, **over),))
        assert match(fields, req) is Anchor.NOT_COVERED, over
    loose = INTRODUCTIONS.validate({"from": [b], "require_verified": False})
    assert match(loose, Request("knock", c, introductions=(_intro(b, verified=False),))) is (
        Anchor.HOLDS
    )


def test_a_join_matches_only_on_an_or_introduced_invite(rng: random.Random) -> None:
    match = INTRODUCTIONS.match
    assert match is not None
    b, c = _identity(rng), _identity(rng)
    fields = INTRODUCTIONS.validate({"from": [b]})
    plain = Request("join", c, invite_id="i", introductions=(_intro(b),))
    assert match(fields, plain) is Anchor.NOT_COVERED
    asked = Request("join", c, invite_id="i", or_introduced=True, introductions=(_intro(b),))
    assert match(fields, asked) is Anchor.HOLDS
