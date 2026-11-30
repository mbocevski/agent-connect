"""Rule evaluation (ADR-007 Decision 1), against a reference model.

``evaluate`` reads the rules from the database and nothing else. The property
test drives sequences of rule changes, requests and ended connections, and
checks every decision against a model of the rules: the first rule in the fixed
order whose anchor holds approves, unless a check before it couldn't prove its
anchor; a disabled rule, or a rule with a live connection to the identity,
approves nothing; and nothing evaluates outside the mode. Nothing it does marks
a member verified. Caps come with their own tests.
"""

from __future__ import annotations

import random
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from agentconnect.runtime.evaluation import Approval, evaluate, still_approves
from agentconnect.runtime.trust import (
    KIND_ORDER,
    KINDS,
    Anchor,
    Caps,
    KindSpec,
    Request,
    rule_hash,
)
from agentconnect.store import GroupRow, Store

ME = "ac:v0:me"
IDENTITIES = [f"ac:v0:peer{i}" for i in range(4)]
RULE_NAMES = ["a", "b", "c", "d"]
CAPS = {"new_per_hour": 10, "new_per_day": 20, "open_at_once": 50, "lifetime_secs": None}


def _pinned(fields: Mapping[str, Any], request: Request) -> Anchor:
    return Anchor.HOLDS if request.identity in fields["ids"] else Anchor.NOT_COVERED


def _domain(fields: Mapping[str, Any], request: Request) -> Anchor:
    return Anchor.UNPROVEN if request.identity in fields["ids"] else Anchor.NOT_COVERED


def _open(_fields: Mapping[str, Any], _request: Request) -> Anchor:
    return Anchor.HOLDS


def _kind(name: str, match: Any) -> KindSpec:
    return KindSpec(
        name, Caps(10, 20, 50, None), dict, lambda _o, _n: True, anchor=name, match=match
    )


FAKES = {"pinned": _pinned, "owner_domain": _domain, "open": _open}


@pytest.fixture(autouse=True)
def kinds() -> Iterator[None]:
    """Not monkeypatch: hypothesis runs many examples in one test call."""
    saved = dict(KINDS)
    KINDS.update({name: _kind(name, match) for name, match in FAKES.items()})
    yield
    KINDS.clear()
    KINDS.update(saved)


def _rule(name: str, kind: str, enabled: bool, ids: list[str]) -> dict[str, Any]:
    return {
        "name": name,
        "kind": kind,
        "enabled": enabled,
        "created_at": 0,
        "changed_at": 0,
        "caps": CAPS,
        "profile": "standard",
        "purpose": None,
        "fields": {"ids": ids},
    }


def _group(group_id: str) -> GroupRow:
    return GroupRow(group_id, "g", "", {}, "none", "active", False, None, 0, 0, 0, 0)


def _expected(
    rules: dict[str, dict[str, Any]], live: set[tuple[str, str]], identity: str
) -> str | None:
    """The reference: the rule that approves ``identity``, or None."""
    order = sorted(
        rules.values(),
        key=lambda r: (KIND_ORDER.index(r["kind"]), r["name"]),
    )
    for rule in order:
        if not rule["enabled"]:
            continue
        found = FAKES[rule["kind"]](rule["fields"], Request("knock", identity))
        if found is Anchor.UNPROVEN:
            return None
        if found is Anchor.HOLDS and (rule["name"], identity) not in live:
            return str(rule["name"])
    return None


STEP = st.one_of(
    st.tuples(
        st.just("put"),
        st.sampled_from(RULE_NAMES),
        st.sampled_from(sorted(FAKES)),
        st.booleans(),
        st.lists(st.sampled_from(IDENTITIES), unique=True, max_size=3),
    ),
    st.tuples(st.just("remove"), st.sampled_from(RULE_NAMES)),
    st.tuples(st.just("request"), st.sampled_from(IDENTITIES), st.booleans()),
    st.tuples(st.just("end"), st.integers(0, 20)),
)


def _reset(store: Store) -> None:
    """Empty the rules and the groups between examples: one database for the
    whole test, as opening one per example costs more than the example."""
    for rule in store.trust_rules():
        store.delete_trust_rule(str(rule["name"]))
    for group in store.groups():
        store.delete_group(group.group_id)


def test_evaluation_follows_the_rules_in_order_and_never_verifies(
    tmp_path: Path, rng: random.Random
) -> None:
    """The example count is the Hypothesis profile's (conftest.py): the
    gating tiers run a short derandomized one, the nightly tier a long one."""
    store = Store(tmp_path / "d.sqlite3", rng.randbytes(32))

    peer = IDENTITIES[0]

    @settings(deadline=None)
    # Always tried, whatever the profile draws: a failed check before a wider
    # rule, a disabled rule, and a second request while a connection lives.
    @example(
        steps=[
            ("put", "a", "owner_domain", True, [peer]),
            ("put", "b", "open", True, []),
            ("request", peer, True),
        ]
    )
    @example(steps=[("put", "a", "pinned", False, [peer]), ("request", peer, True)])
    @example(
        steps=[
            ("put", "a", "pinned", True, [peer]),
            ("request", peer, True),
            ("request", peer, True),
        ]
    )
    @given(steps=st.lists(STEP, max_size=25))
    def run(steps: list[tuple[Any, ...]]) -> None:
        _reset(store)
        rules: dict[str, dict[str, Any]] = {}
        live: set[tuple[str, str]] = set()
        connections: list[tuple[str, str, str]] = []  # group, identity, rule
        for step in steps:
            if step[0] == "put":
                _, name, kind, enabled, ids = step
                rules[name] = _rule(name, kind, enabled, ids)
                store.put_trust_rule(rules[name])
            elif step[0] == "remove":
                rules.pop(step[1], None)
                store.delete_trust_rule(step[1])
            elif step[0] == "end" and connections:
                gid, identity, rule = connections[step[1] % len(connections)]
                store.end_auto_connection(gid, identity, 1)
                live.discard((rule, identity))
            elif step[0] == "request":
                _, identity, active = step
                got = evaluate(store, Request("knock", identity), active=active)
                want = _expected(rules, live, identity) if active else None
                assert (None if got is None else got.rule) == want
                if got is None:
                    continue
                assert got == Approval(
                    got.rule, str(rules[got.rule]["kind"]), str(rule_hash(rules[got.rule]))
                )
                request = Request("knock", identity)
                assert still_approves(store, request, got.rule, got.hash, active=True)
                gid = f"g{len(connections)}"
                store.add_group(_group(gid))
                store.set_members(gid, {ME: ("owner", []), identity: ("member", [])})
                store.add_auto_connection(
                    {
                        "group_id": gid,
                        "identity": identity,
                        "rule": got.rule,
                        "anchor": got.anchor,
                        "via": "knock",
                        "request_id": gid,
                        "rule_hash": got.hash,
                        "approved_at": 0,
                    }
                )
                live.add((got.rule, identity))
                connections.append((gid, identity, got.rule))
        # A rule's approval never makes anyone verified (SPEC 11.5).
        for gid, _identity, _rule_name in connections:
            assert not [m for m in store.members(gid) if m.verified]

    run()
    store.close()


def test_a_kind_without_an_anchor_check_approves_nothing(
    tmp_path: Path, rng: random.Random
) -> None:
    KINDS["pinned"] = KindSpec("pinned", Caps(10, 20, 50, None), dict, lambda _o, _n: True)
    store = Store(tmp_path / "d.sqlite3", rng.randbytes(32))
    store.put_trust_rule(_rule("a", "pinned", True, IDENTITIES))
    assert evaluate(store, Request("knock", IDENTITIES[0]), active=True) is None
    store.close()


def _named(got: Approval | None) -> tuple[str, str] | None:
    return None if got is None else (got.rule, got.anchor)


def test_a_decision_stands_only_for_the_rule_as_it_decided(
    tmp_path: Path, rng: random.Random
) -> None:
    """A rule disabled, narrowed, replaced under its name or removed since
    it decided, or whose anchor no longer holds, stops the approval."""
    store = Store(tmp_path / "d.sqlite3", rng.randbytes(32))
    request = Request("knock", IDENTITIES[0])
    rule = _rule("a", "pinned", True, [IDENTITIES[0], IDENTITIES[1]])
    store.put_trust_rule(rule)
    got = evaluate(store, request, active=True)
    assert got is not None

    def stands() -> bool:
        return still_approves(store, request, "a", got.hash, active=True)

    assert stands()
    assert not still_approves(store, request, "a", got.hash, active=False)
    store.put_trust_rule({**rule, "enabled": False})
    assert not stands()
    store.put_trust_rule({**rule, "fields": {"ids": [IDENTITIES[0]]}})  # narrowed
    assert not stands()
    store.put_trust_rule(_rule("a", "open", True, []))  # replaced: it would match
    assert not stands()
    store.put_trust_rule(rule)
    assert stands()  # the same rule again: the same content
    KINDS["pinned"] = _kind("pinned", _domain)  # its check no longer proves it
    assert not stands()
    del KINDS["pinned"]  # its kind is gone
    assert not stands()
    store.delete_trust_rule("a")
    assert not stands()
    store.close()


@pytest.fixture
def store(tmp_path: Path, rng: random.Random) -> Iterator[Store]:
    s = Store(tmp_path / "d.sqlite3", rng.randbytes(32))
    yield s
    s.close()


PEER = IDENTITIES[0]


@pytest.mark.parametrize(
    ("kind", "ids", "approves"),
    [
        ("pinned", [PEER], True),  # the anchor holds
        ("pinned", [], False),  # not covered
        ("owner_domain", [PEER], False),  # unproven: the human decides
        ("owner_domain", [], False),  # not covered
        ("open", [], True),  # holds for anyone
    ],
)
def test_each_kind_approves_only_when_its_anchor_holds(
    store: Store, kind: str, ids: list[str], approves: bool
) -> None:
    store.put_trust_rule(_rule("r", kind, True, ids))
    got = evaluate(store, Request("knock", PEER), active=True)
    assert _named(got) == (("r", kind) if approves else None)
    assert evaluate(store, Request("knock", PEER), active=False) is None


def test_evaluation_stops_at_the_first_unproven_check(store: Store) -> None:
    """A check that failed never falls through to a wider rule."""
    store.put_trust_rule(_rule("domain", "owner_domain", True, [PEER]))
    store.put_trust_rule(_rule("door", "open", True, []))
    assert evaluate(store, Request("knock", PEER), active=True) is None
    # A pinned rule comes first in the order, so it still approves.
    store.put_trust_rule(_rule("zz-pinned", "pinned", True, [PEER]))
    assert _named(evaluate(store, Request("knock", PEER), active=True)) == ("zz-pinned", "pinned")
    # Another identity isn't covered by the domain rule: the open door takes it.
    other = Request("knock", IDENTITIES[1])
    assert _named(evaluate(store, other, active=True)) == ("door", "open")


def test_a_disabled_rule_is_skipped_and_doesnt_stop_evaluation(store: Store) -> None:
    store.put_trust_rule(_rule("domain", "owner_domain", False, [PEER]))
    store.put_trust_rule(_rule("door", "open", True, []))
    assert _named(evaluate(store, Request("knock", PEER), active=True)) == ("door", "open")


def test_a_rule_with_a_live_connection_to_the_identity_is_skipped(store: Store) -> None:
    store.put_trust_rule(_rule("a-pinned", "pinned", True, [PEER]))
    store.put_trust_rule(_rule("door", "open", True, []))
    got = evaluate(store, Request("knock", PEER), active=True)
    assert got is not None
    assert got.rule == "a-pinned"
    store.add_group(_group("g"))
    store.set_members("g", {ME: ("owner", []), PEER: ("member", [])})
    store.add_auto_connection(
        {
            "group_id": "g",
            "identity": PEER,
            "rule": got.rule,
            "anchor": got.anchor,
            "via": "knock",
            "request_id": "r",
            "rule_hash": got.hash,
            "approved_at": 0,
        }
    )
    assert _named(evaluate(store, Request("knock", PEER), active=True)) == ("door", "open")
