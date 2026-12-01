"""The `owner_domain` kind of standing rule (ADR-007 Decision 3, SPEC 6.6.4):
a rule that allows exact owner domains approves a knock whose signed claim
names one of them, once a fresh fetch of that domain's file vouches for the
knocker. Until the fetch is done the knock waits, trying no later rule; a
fetch that doesn't vouch sends it to the human.
"""

from __future__ import annotations

import random
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agentconnect.runtime.evaluation import decide
from agentconnect.runtime.trust import (
    KINDS,
    MAX_OWNER_DOMAINS,
    OWNER_DOMAIN,
    Anchor,
    Caps,
    Request,
)
from agentconnect.store import Store

NOW = 1_800_000_000
PEER = "ac:v0:peer"
CAPS = {"new_per_hour": 10, "new_per_day": 20, "open_at_once": 50, "lifetime_secs": None}


@pytest.fixture
def store(tmp_path: Path, rng: random.Random) -> Iterator[Store]:
    s = Store(tmp_path / "d.sqlite3", rng.randbytes(32))
    yield s
    s.close()


def _rule(name: str, kind: str, fields: dict[str, Any], enabled: bool = True) -> dict[str, Any]:
    return {
        "name": name,
        "kind": kind,
        "enabled": enabled,
        "created_at": 0,
        "changed_at": 0,
        "caps": CAPS,
        "profile": "standard",
        "purpose": None,
        "fields": fields,
    }


def _knock(domain: str | None, check: str | None = None) -> Request:
    return Request(
        "knock",
        PEER,
        directory="agents.example",
        name="planner",
        owner_domain=domain,
        owner_check=check,
    )


def test_an_owner_domain_rule_lists_exact_domains_and_what_a_revocation_does() -> None:
    fields = OWNER_DOMAIN.validate({"domains": ["example.com", "example.org"]})
    assert fields == {"domains": ["example.com", "example.org"], "on_revoke": "remove"}
    leave = OWNER_DOMAIN.validate({"domains": ["example.com"], "on_revoke": "leave"})
    assert leave["on_revoke"] == "leave"


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"domains": []},
        {"domains": "example.com"},
        {"domains": ["*.example.com"]},
        {"domains": ["Example.com"]},
        {"domains": ["example.com."]},
        {"domains": ["localhost"]},
        {"domains": [1]},
        {"domains": ["example.com", "example.com"]},
        {"domains": [f"d{i}.example.com" for i in range(MAX_OWNER_DOMAINS + 1)]},
        {"domains": ["example.com"], "on_revoke": "keep"},
        {"domains": ["example.com"], "more": 1},
    ],
)
def test_a_bad_owner_domain_rule_is_refused(fields: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=r"domain|on_revoke|fields"):
        OWNER_DOMAIN.validate(fields)


def test_an_owner_domain_rule_narrows_by_dropping_domains_or_choosing_remove() -> None:
    both = OWNER_DOMAIN.validate({"domains": ["example.com", "example.org"], "on_revoke": "leave"})
    one = OWNER_DOMAIN.validate({"domains": ["example.com"], "on_revoke": "leave"})
    remove = OWNER_DOMAIN.validate({"domains": ["example.com"], "on_revoke": "remove"})
    assert OWNER_DOMAIN.narrows(both, one)
    assert not OWNER_DOMAIN.narrows(one, both)
    assert OWNER_DOMAIN.narrows(one, remove)
    assert not OWNER_DOMAIN.narrows(remove, one)  # leave keeps what remove would end


def test_the_owner_domain_kinds_defaults() -> None:
    assert OWNER_DOMAIN.default_caps == Caps(5, 20, 20, 30 * 86_400)
    assert OWNER_DOMAIN.anchor == "owner_domain"
    assert KINDS["owner_domain"] is OWNER_DOMAIN


def test_a_claim_matches_only_a_listed_domain_and_only_once_checked() -> None:
    match = OWNER_DOMAIN.match
    assert match is not None
    fields = OWNER_DOMAIN.validate({"domains": ["example.com"]})
    assert match(fields, _knock(None)) is Anchor.NOT_COVERED
    assert match(fields, _knock("example.org", "vouches")) is Anchor.NOT_COVERED
    assert match(fields, _knock("example.com")) is Anchor.PENDING
    assert match(fields, _knock("example.com", "vouches")) is Anchor.HOLDS
    for result in ("does_not_vouch", "revoked", "failed"):
        assert match(fields, _knock("example.com", result)) is Anchor.UNPROVEN
    join = Request("join", PEER, invite_id="i", owner_domain="example.com", owner_check="vouches")
    assert match(fields, join) is Anchor.NOT_COVERED


def test_a_pending_check_waits_and_tries_no_later_rule(store: Store) -> None:
    """The knock waits for the fetch; an `open` rule after it isn't tried,
    but a rule before it (a pin) still approves at once."""
    store.put_trust_rule(
        _rule("partners", "owner_domain", {"domains": ["example.com"], "on_revoke": "remove"})
    )
    store.put_trust_rule(_rule("door", "open", {}))
    kinds_before = dict(KINDS)
    try:
        KINDS["open"] = OWNER_DOMAIN.__class__(
            "open",
            Caps(10, 20, 50, None),
            dict,
            lambda _o, _n: True,
            anchor="open",
            match=lambda _f, _r: Anchor.HOLDS,
        )
        waiting = decide(store, _knock("example.com"), active=True, now=NOW)
        assert (waiting.approval, waiting.pending) == (None, True)
        failed = decide(store, _knock("example.com", "failed"), active=True, now=NOW)
        assert (failed.approval, failed.pending, failed.drop) == (None, False, False)
        vouched = decide(store, _knock("example.com", "vouches"), active=True, now=NOW)
        assert vouched.approval is not None
        assert vouched.approval.rule == "partners"
        # No claim: the owner-domain rule doesn't cover it, and `open` does.
        other = decide(store, _knock(None), active=True, now=NOW)
        assert other.approval is not None
        assert other.approval.rule == "door"
    finally:
        KINDS.clear()
        KINDS.update(kinds_before)
