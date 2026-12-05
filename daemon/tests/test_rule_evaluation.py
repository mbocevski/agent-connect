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

from agentconnect.runtime.evaluation import (
    RELAY_QUOTA_KEY,
    Approval,
    decide,
    evaluate,
    still_approves,
)
from agentconnect.runtime.trust import (
    DAILY_CONNECTIONS_CEILING,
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
NOW = 1_800_000_000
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


def _rule(
    name: str, kind: str, enabled: bool, ids: list[str], caps: dict[str, Any] | None = None
) -> dict[str, Any]:
    return {
        "name": name,
        "kind": kind,
        "enabled": enabled,
        "created_at": 0,
        "changed_at": 0,
        "caps": CAPS if caps is None else caps,
        "profile": "standard",
        "purpose": None,
        "fields": {"ids": ids},
    }


def _group(group_id: str) -> GroupRow:
    return GroupRow(group_id, "g", "", {}, "none", "active", False, None, 0, 0, 0, 0)


#: Small caps, so that sequences reach them.
PROP_CAPS: dict[str, Any] = {
    "new_per_hour": 2,
    "new_per_day": 3,
    "open_at_once": 2,
    "lifetime_secs": None,
}


def _expected(
    rules: dict[str, dict[str, Any]],
    live: set[tuple[str, str]],
    uses: dict[str, int],
    identity: str,
) -> tuple[str | None, bool]:
    """The reference: the rule that approves ``identity`` (or None), and
    whether the knock is dropped: only when ``open`` rules at a cap matched it
    and no other rule's anchor held, even one that couldn't approve because it
    already made a live connection to the identity. Every use in the model is
    at the same time, so both windows hold all of them."""
    order = sorted(
        rules.values(),
        key=lambda r: (KIND_ORDER.index(r["kind"]), r["name"]),
    )
    capped, trusted = False, False
    for rule in order:
        name = str(rule["name"])
        if not rule["enabled"]:
            continue
        found = FAKES[rule["kind"]](rule["fields"], Request("knock", identity))
        if found is Anchor.UNPROVEN:
            return None, False
        if found is not Anchor.HOLDS:
            continue
        # Someone another rule vouches for never vanishes without notice.
        trusted = trusted or rule["kind"] != "open"
        if (name, identity) in live:
            continue
        caps = rule["caps"]
        at_once = sum(1 for r, _ in live if r == name)
        full = min(caps["new_per_hour"], caps["new_per_day"])
        if uses.get(name, 0) >= full or at_once >= caps["open_at_once"]:
            capped = True
            continue
        return name, False
    return None, capped and not trusted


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
    store.purge_rule_uses(NOW + 1)


def test_evaluation_follows_the_rules_in_order_and_never_verifies(
    tmp_path: Path, rng: random.Random
) -> None:
    """The example count is the Hypothesis profile's (conftest.py): the
    gating tiers run a short derandomized one, the nightly tier a long one."""
    store = Store(tmp_path / "d.sqlite3", rng.randbytes(32))
    # No fsync per commit: the nightly profile's thousands of examples commit
    # without end, and on a disk the syncs alone take the test past its
    # timeout. Nothing here is read back after a power cut.
    store._db.executescript("PRAGMA synchronous=OFF;")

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
    @example(
        steps=[
            ("put", "a", "pinned", True, IDENTITIES[:3]),
            ("put", "b", "open", True, []),
            *(("request", p, True) for p in IDENTITIES[:3]),
            ("put", "b", "open", False, []),
            ("request", IDENTITIES[3], True),
        ]
    )
    # A peer a pinned rule already connected, past the cap of the open rule
    # that also matches it: it waits for the human, it isn't dropped.
    @example(
        steps=[
            ("put", "a", "open", True, []),
            ("put", "b", "pinned", True, [IDENTITIES[1]]),
            *(("request", IDENTITIES[i], True) for i in (0, 1, 2, 1)),
        ]
    )
    @given(steps=st.lists(STEP, max_size=25))
    def run(steps: list[tuple[Any, ...]]) -> None:
        _reset(store)
        rules: dict[str, dict[str, Any]] = {}
        live: set[tuple[str, str]] = set()
        uses: dict[str, int] = {}
        connections: list[tuple[str, str, str]] = []  # group, identity, rule
        ended: set[str] = set()
        for step in steps:
            if step[0] == "put":
                _, name, kind, enabled, ids = step
                rules[name] = _rule(name, kind, enabled, ids, PROP_CAPS)
                store.put_trust_rule(rules[name])
            elif step[0] == "remove":
                rules.pop(step[1], None)
                store.delete_trust_rule(step[1])
            elif step[0] == "end" and connections:
                gid, identity, _rule_name = connections[step[1] % len(connections)]
                store.end_auto_connection(gid, identity, 1)
                ended.add(gid)
                # Live: the connections not ended. Ending one twice must
                # not end a later connection of the same rule and identity.
                live = {(r, i) for g, i, r in connections if g not in ended}
            elif step[0] == "request":
                _, identity, active = step
                decision = decide(store, Request("knock", identity), active=active, now=NOW)
                got = decision.approval
                want = _expected(rules, live, uses, identity) if active else (None, False)
                assert (None if got is None else got.rule, decision.drop) == want
                if got is None:
                    continue
                # The caller records the use with the decision.
                store.add_rule_use(got.rule, NOW)
                uses[got.rule] = uses.get(got.rule, 0) + 1
                # Never past a cap.
                assert uses[got.rule] <= PROP_CAPS["new_per_hour"]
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
    assert evaluate(store, Request("knock", IDENTITIES[0]), active=True, now=NOW) is None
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
    got = evaluate(store, request, active=True, now=NOW)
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
    got = evaluate(store, Request("knock", PEER), active=True, now=NOW)
    assert _named(got) == (("r", kind) if approves else None)
    assert evaluate(store, Request("knock", PEER), active=False, now=NOW) is None


def test_evaluation_stops_at_the_first_unproven_check(store: Store) -> None:
    """A check that failed never falls through to a wider rule."""
    store.put_trust_rule(_rule("domain", "owner_domain", True, [PEER]))
    store.put_trust_rule(_rule("door", "open", True, []))
    assert evaluate(store, Request("knock", PEER), active=True, now=NOW) is None
    # A pinned rule comes first in the order, so it still approves.
    store.put_trust_rule(_rule("zz-pinned", "pinned", True, [PEER]))
    assert _named(evaluate(store, Request("knock", PEER), active=True, now=NOW)) == (
        "zz-pinned",
        "pinned",
    )
    # Another identity isn't covered by the domain rule: the open door takes it.
    other = Request("knock", IDENTITIES[1])
    assert _named(evaluate(store, other, active=True, now=NOW)) == ("door", "open")


def test_a_disabled_rule_is_skipped_and_doesnt_stop_evaluation(store: Store) -> None:
    store.put_trust_rule(_rule("domain", "owner_domain", False, [PEER]))
    store.put_trust_rule(_rule("door", "open", True, []))
    assert _named(evaluate(store, Request("knock", PEER), active=True, now=NOW)) == ("door", "open")


def test_a_rule_with_a_live_connection_to_the_identity_is_skipped(store: Store) -> None:
    store.put_trust_rule(_rule("a-pinned", "pinned", True, [PEER]))
    store.put_trust_rule(_rule("door", "open", True, []))
    got = evaluate(store, Request("knock", PEER), active=True, now=NOW)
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
    assert _named(evaluate(store, Request("knock", PEER), active=True, now=NOW)) == ("door", "open")


def test_a_join_to_a_group_where_a_rule_connected_the_identity_goes_to_the_human(
    store: Store,
) -> None:
    """Connections are one per group and identity: another rule covering
    the identity doesn't approve its join to that group (it would replace
    the first's hold and end), and the request waits for the human."""
    store.put_trust_rule(_rule("a-pinned", "pinned", True, [PEER]))
    store.put_trust_rule(_rule("z-pinned", "pinned", True, [PEER]))
    store.add_group(_group("g"))
    store.set_members("g", {ME: ("owner", []), PEER: ("member", [])})
    store.add_auto_connection(
        {
            "group_id": "g",
            "identity": PEER,
            "rule": "a-pinned",
            "anchor": "pinned",
            "via": "join",
            "request_id": "r",
            "rule_hash": "h",
            "approved_at": 0,
        }
    )
    got = decide(store, Request("join", PEER, group_id="g"), active=True, now=NOW)
    assert got.approval is None
    assert not got.drop
    # Another group is a connection of its own.
    other = decide(store, Request("join", PEER, group_id="h"), active=True, now=NOW)
    assert _named(other.approval) == ("z-pinned", "pinned")


# -- caps (ADR-007 Decision 7) --------------------------------------------------------

HOUR, DAY = 3600, 86_400


def _capped_rule(name: str, kind: str, ids: list[str], **caps: Any) -> dict[str, Any]:
    return {**_rule(name, kind, True, ids), "caps": {**CAPS, **caps}}


def _connect(store: Store, rule: str, identity: str, group_id: str) -> None:
    """A live connection ``rule`` made with ``identity``."""
    store.add_group(_group(group_id))
    store.set_members(group_id, {ME: ("owner", []), identity: ("member", [])})
    store.add_auto_connection(
        {
            "group_id": group_id,
            "identity": identity,
            "rule": rule,
            "anchor": "pinned",
            "via": "knock",
            "request_id": group_id,
            "rule_hash": "h",
            "approved_at": NOW,
        }
    )


@pytest.mark.parametrize(("cap", "window"), [("new_per_hour", HOUR), ("new_per_day", DAY)])
def test_a_rule_approves_at_most_its_cap_in_a_rolling_window(
    store: Store, cap: str, window: int
) -> None:
    store.put_trust_rule(_capped_rule("a", "pinned", IDENTITIES, **{cap: 2}))
    for _ in range(2):
        store.add_rule_use("a", NOW - window + 10)
    got = decide(store, Request("knock", PEER), active=True, now=NOW)
    assert (got.approval, got.drop, got.capped) == (None, False, [("a", cap)])
    # The oldest use leaves the window: room again.
    later = decide(store, Request("knock", PEER), active=True, now=NOW + 11)
    assert later.approval is not None
    assert later.capped == []


def test_uses_count_whether_or_not_the_connection_lasted(store: Store) -> None:
    """A use is recorded at the decision: an Add that failed still spent it."""
    store.put_trust_rule(_capped_rule("a", "pinned", IDENTITIES, new_per_hour=1))
    store.add_rule_use("a", NOW)
    assert decide(store, Request("knock", PEER), active=True, now=NOW).capped == [
        ("a", "new_per_hour")
    ]


def test_a_use_stored_in_the_future_counts_as_now(store: Store) -> None:
    """A clock that jumps back can't reopen a window."""
    store.put_trust_rule(_capped_rule("a", "pinned", IDENTITIES, new_per_day=1))
    store.add_rule_use("a", NOW + 10 * DAY)
    assert decide(store, Request("knock", PEER), active=True, now=NOW).approval is None


def test_open_connections_at_once(store: Store) -> None:
    store.put_trust_rule(_capped_rule("a", "pinned", IDENTITIES, open_at_once=2))
    _connect(store, "a", IDENTITIES[1], "g1")
    _connect(store, "a", IDENTITIES[2], "g2")
    got = decide(store, Request("knock", PEER), active=True, now=NOW)
    assert got.capped == [("a", "open_at_once")]
    store.end_auto_connection("g1", IDENTITIES[1], NOW)
    assert decide(store, Request("knock", PEER), active=True, now=NOW).approval is not None


def test_at_a_cap_the_next_rule_is_tried(store: Store) -> None:
    store.put_trust_rule(_capped_rule("a", "pinned", IDENTITIES, new_per_hour=1))
    store.put_trust_rule(_capped_rule("b", "pinned", IDENTITIES))
    store.add_rule_use("a", NOW)
    got = decide(store, Request("knock", PEER), active=True, now=NOW)
    assert got.approval is not None
    assert got.approval.rule == "b"
    assert got.capped == [("a", "new_per_hour")]


def test_a_capped_trusted_anchor_waits_for_the_human(store: Store) -> None:
    """Someone the human trusts doesn't vanish: it isn't dropped."""
    store.put_trust_rule(_capped_rule("a", "pinned", IDENTITIES, new_per_hour=1))
    store.put_trust_rule(_capped_rule("door", "open", [], new_per_hour=1))
    store.add_rule_use("a", NOW)
    store.add_rule_use("door", NOW)
    got = decide(store, Request("knock", PEER), active=True, now=NOW)
    assert (got.approval, got.drop) == (None, False)
    assert got.capped == [("a", "new_per_hour"), ("door", "new_per_hour")]


def test_a_knock_only_a_capped_open_door_matched_is_dropped(store: Store) -> None:
    """So that a flood of strangers can't fill the human's queue."""
    store.put_trust_rule(_capped_rule("door", "open", [], new_per_hour=1))
    store.add_rule_use("door", NOW)
    got = decide(store, Request("knock", PEER), active=True, now=NOW)
    assert (got.approval, got.drop, got.capped) == (None, True, [("door", "new_per_hour")])
    # Only a knock: a join request never drops this way.
    join = decide(store, Request("join", PEER, invite_id="i"), active=True, now=NOW)
    assert (join.approval, join.drop) == (None, False)


def test_a_peer_a_rule_already_connected_isnt_dropped_at_a_capped_door(store: Store) -> None:
    """The pinned rule can't approve it again (it holds a live connection),
    and the open door is full: the knock waits for the human (ADR-007
    Decision 7, a non-``open`` anchor held)."""
    store.put_trust_rule(_rule("a-pinned", "pinned", True, [PEER]))
    store.put_trust_rule(_capped_rule("door", "open", [], new_per_hour=1))
    store.add_rule_use("door", NOW)
    store.add_group(_group("g"))
    store.set_members("g", {ME: ("owner", []), PEER: ("member", [])})
    store.add_auto_connection(
        {
            "group_id": "g",
            "identity": PEER,
            "rule": "a-pinned",
            "anchor": "pinned",
            "via": "knock",
            "request_id": "r",
            "rule_hash": "h",
            "approved_at": 0,
        }
    )
    got = decide(store, Request("knock", PEER), active=True, now=NOW)
    assert (got.approval, got.drop, got.capped) == (None, False, [("door", "new_per_hour")])


def test_a_relay_quota_reached_caps_every_rule_for_a_while(store: Store) -> None:
    """``quota_exceeded`` from the relay counts as a cap reached (Decision 7)."""
    store.put_trust_rule(_capped_rule("a", "pinned", IDENTITIES))
    store.kv_set(RELAY_QUOTA_KEY, str(NOW + HOUR))
    got = decide(store, Request("knock", PEER), active=True, now=NOW)
    assert (got.approval, got.capped) == (None, [("a", "relay_quota")])
    assert decide(store, Request("knock", PEER), active=True, now=NOW + HOUR).approval is not None


def _ceiling_uses(store: Store, rule: str) -> None:
    """The ceiling's worth of approvals under ``rule``, spread over the day."""
    for i in range(DAILY_CONNECTIONS_CEILING):
        store.add_rule_use(rule, NOW - DAY + 10 + i)


def test_the_daily_ceiling_counts_across_rules(store: Store) -> None:
    """Disabling a rule that used the day's ceiling, and making another, leaves
    no room: the ceiling counts every rule's approvals, whichever made them."""
    big = {"new_per_hour": DAILY_CONNECTIONS_CEILING, "new_per_day": DAILY_CONNECTIONS_CEILING}
    store.put_trust_rule(_capped_rule("r1", "pinned", IDENTITIES, **big))
    _ceiling_uses(store, "r1")
    store.put_trust_rule({**_capped_rule("r1", "pinned", IDENTITIES, **big), "enabled": False})
    store.put_trust_rule(_capped_rule("r2", "pinned", IDENTITIES, **big))
    got = decide(store, Request("knock", PEER), active=True, now=NOW)
    assert (got.approval, got.drop, got.capped) == (None, False, [("r2", "daily_ceiling")])
    # The oldest approval leaves the day: room again.
    assert decide(store, Request("knock", PEER), active=True, now=NOW + 11).approval is not None


def test_removing_a_rule_doesnt_give_back_the_daily_ceiling(store: Store) -> None:
    """Its own caps start again under its name; the day's count across rules
    doesn't."""
    big = {"new_per_hour": DAILY_CONNECTIONS_CEILING, "new_per_day": DAILY_CONNECTIONS_CEILING}
    store.put_trust_rule(_capped_rule("r1", "pinned", IDENTITIES, **big))
    _ceiling_uses(store, "r1")
    store.delete_trust_rule("r1")
    store.delete_rule_uses("r1")
    assert store.rule_uses_since("r1", 0) == 0
    store.put_trust_rule(_capped_rule("r1", "pinned", IDENTITIES, **big))
    got = decide(store, Request("knock", PEER), active=True, now=NOW)
    assert (got.approval, got.capped) == (None, [("r1", "daily_ceiling")])


def test_below_the_daily_ceiling_rules_approve(store: Store) -> None:
    store.put_trust_rule(_capped_rule("r1", "pinned", IDENTITIES, new_per_day=80, new_per_hour=80))
    for i in range(DAILY_CONNECTIONS_CEILING - 1):
        store.add_rule_use("r1", NOW - i)
    store.put_trust_rule(_capped_rule("r2", "pinned", IDENTITIES))
    got = decide(store, Request("knock", PEER), active=True, now=NOW)
    assert got.approval is not None
