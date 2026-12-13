"""Write the floor control vectors: what the Python runtime's floor rules
(``agentconnect.runtime.floor``, SPEC 9.3) answer for seeded random and edge
inputs, so the Rust runtime (ADR-011, phase 2e) can be checked against them.

* ``testdata/runtime-floor-store.json``: the store's floor tables
  (``agentconnect.store``: ``floor``, ``set_floor``, ``floor_writes``,
  ``add_floor_write``, ``delete_floor_write``, ``drop_floor_writes``), call
  by call on a copy of the data-directory fixture, with the rows as stored
  (``runtime/tests/floor_store_vectors.rs``).
* ``testdata/runtime-floor-register.json``: the register itself
  (``FloorService``): seeded scenarios of grants received and sealed,
  confirmed and taken back, copies, commits that move the epoch, change the
  floor, remove and add instances, and the start-up reconcile, run on the
  real ``FloorService`` over a stand-in engine and the real store's floor
  tables. Each step records what the service asked the engine and the
  core, what it queued and told, its answer and the tables after it
  (``runtime/tests/floor_register_vectors.rs``).
* ``testdata/runtime-floor-grant.json``: ``FloorService.grant``, the
  floor grant the API asks for, over groups that are active or not, each
  floor mode, granters and not, holders that are members or not, either
  origin and a send path that refuses (``runtime/tests/floor_register_vectors.rs``).
* ``testdata/runtime-floor-rules.json``: the rules every member computes the
  same: ``effective_moderator``, ``facts_of``, ``may_grant``, the register
  write a ``control.floor`` makes (``floor_write`` after the schema's
  ``normalize``), ``fold``, the ``floor_changed`` data (``floor_event``) and
  whom a message triggers (``engine.addressed_to_me``)
  (``runtime/tests/floor_rules_vectors.rs``).

``daemon/tests/test_floor_vectors.py`` recomputes every answer, so the file
can't drift from the Python.

usage: gen_floor_vectors.py [--check]
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import asyncio
import hashlib
import json
import random
import shutil
import sys
import tempfile
import types
from pathlib import Path
from typing import Any, cast

from agentconnect.relay import b64
from agentconnect.runtime.engine import MAX_ID_LEN, DaemonError, Engine, addressed_to_me
from agentconnect.runtime.errors import ERROR_STATUS
from agentconnect.runtime.floor import (
    FLOOR_KIND,
    PAST_EPOCHS,
    FloorService,
    effective_moderator,
    facts_of,
    floor_event,
    floor_write,
    fold,
    may_grant,
)
from agentconnect.schemas import MAX_COUNTER, MAX_FLOOR_COUNTER, normalize
from agentconnect.store import MemberRow

ROOT = Path(__file__).resolve().parents[1]
RULES_OUT = ROOT / "testdata" / "runtime-floor-rules.json"
STORE_OUT = ROOT / "testdata" / "runtime-floor-store.json"
REGISTER_OUT = ROOT / "testdata" / "runtime-floor-register.json"
GRANT_OUT = ROOT / "testdata" / "runtime-floor-grant.json"
SEED = 2026_12_05
CASES = 240

# Values a policy field may hold besides the ones that mean something:
# objects with members out of key order among them, which floor_changed
# reports in the policy's order.
ODD_VALUES: tuple[Any, ...] = (
    None,
    7,
    True,
    [],
    {},
    "",
    {"z": 1, "a": [2, {"y": 0, "b": "\u00e9"}]},
    [{"m": None, "c": False}],
)


class Ids:
    """Identities and instance ids from the seeded RNG."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng

    def identity(self) -> str:
        # Short, to keep the file small: the floor checks only the schema's
        # ``ac:v0:`` prefix and length, never the key.
        return f"ac:v0:{self.rng.getrandbits(32):08x}"

    def instance(self) -> str:
        return f"{self.rng.getrandbits(64):016x}"


def _maybe(rng: random.Random, options: list[Any], missing: float = 0.15) -> tuple[bool, Any]:
    """``(present, value)``: absent with probability ``missing``."""
    if rng.random() < missing:
        return False, None
    return True, rng.choice(options)


def _policy(rng: random.Random, pool: list[str], outsider: str) -> dict[str, Any]:
    policy: dict[str, Any] = {"admins": []}
    for key, options in (
        ("floor", ["free", "mention", "moderated", "moderated", "x", *ODD_VALUES]),
        ("floor_moderator", [*pool, outsider, *ODD_VALUES]),
        ("owner", [*pool, pool[0], outsider, *ODD_VALUES]),
    ):
        present, value = _maybe(rng, options)
        if present:
            policy[key] = value
    return policy


def _members(rng: random.Random, pool: list[str]) -> list[str]:
    """Member identities as the core lists them: one per instance, so
    repeated, in any order."""
    chosen = rng.sample(pool, rng.randint(0, len(pool)))
    return [m for m in chosen for _ in range(rng.randint(1, 2))]


def facts_vectors(rng: random.Random, ids: Ids) -> list[dict[str, Any]]:
    out = []
    for _ in range(CASES):
        pool = [ids.identity() for _ in range(rng.randint(1, 4))]
        outsider = ids.identity()
        policy = _policy(rng, pool, outsider)
        members = _members(rng, pool)
        facts = facts_of(policy, members)
        candidates = sorted({*pool, outsider})
        out.append(
            {
                # As text: the order of its members is what floor_changed
                # reports.
                "policy": json.dumps(policy),
                "identities": members,
                "effective": effective_moderator(policy, members),
                "facts": facts,
                "may_grant": {c: may_grant(facts, c) for c in candidates},
            }
        )
    return out


def _copy(rng: random.Random, ids: Ids, pool: list[str], epoch: int) -> Any:
    """Mostly a well-shaped copy key; now and then one field off its shape."""
    shape = rng.random()
    if shape < 0.03:
        return rng.choice(ODD_VALUES)
    sender_kind = rng.random()
    if sender_kind < 0.65:
        sender, instance = rng.choice(pool), ids.instance()
    elif sender_kind < 0.8:
        sender, instance = "", ""
    elif sender_kind < 0.95:
        sender, instance = "", rng.choice(pool)
    else:
        sender, instance = rng.choice([ids.instance(), "", 5]), rng.choice(["xyz", "", 5])
    copy: dict[str, Any] = {
        "epoch": rng.choice([epoch, epoch, max(epoch - 1, 0), 0, epoch + 1, MAX_COUNTER]),
        "sender": sender,
        "instance": instance,
        "join": rng.choice([epoch, epoch + 1, epoch + 1, 0]),
        "seq": rng.choice([1, 1, 2, MAX_FLOOR_COUNTER]),
    }
    if rng.random() < 0.15:
        field = rng.choice(["epoch", "join", "seq"])
        copy[field] = rng.choice([MAX_COUNTER + 1, MAX_FLOOR_COUNTER + 1, -1, "1"])
    for key in list(copy):
        if rng.random() < 0.02:
            del copy[key]
    if rng.random() < 0.1:
        copy["extra"] = 1
    return copy


def _grant_body(rng: random.Random, ids: Ids, pool: list[str], epoch: int) -> dict[str, Any]:
    """Mostly a well-shaped body; now and then one field off its shape."""
    body: dict[str, Any] = {
        "holder": rng.choice([*pool, None]),
        "counter": rng.choice([0, 1, 1, 2, 9, MAX_FLOOR_COUNTER]),
    }
    if rng.random() < 0.1:
        body["holder"] = rng.choice([ids.identity(), "nobody", 3])
    if rng.random() < 0.1:
        body["counter"] = rng.choice([MAX_FLOOR_COUNTER + 1, -1, "2", 1.5])
    if rng.random() < 0.03:
        del body[rng.choice(["holder", "counter"])]
    if rng.random() < 0.4:
        body["copy"] = copy = _copy(rng, ids, pool, epoch)
        # A copy of a reset or a drop carries counter 0, mostly.
        if isinstance(copy, dict) and copy.get("sender") == "" and rng.random() < 0.8:
            body["counter"] = 0
    if rng.random() < 0.03:
        body["parts"] = []
    if rng.random() < 0.1:
        body["note"] = "x"
    return body


def write_vectors(rng: random.Random, ids: Ids) -> list[dict[str, Any]]:
    out = []
    for _ in range(CASES + CASES // 3):
        pool = [ids.identity() for _ in range(rng.randint(1, 4))]
        policy = _policy(rng, pool, ids.identity())
        # Mostly a moderated group whose owner and moderator are members,
        # each case then off by at most a few of the facts.
        if rng.random() < 0.85:
            policy["floor"] = "moderated"
        if rng.random() < 0.8:
            policy["owner"] = pool[0]
        members = pool if rng.random() < 0.8 else _members(rng, pool)
        facts = None if rng.random() < 0.08 else facts_of(policy, members)
        epoch = rng.choice([0, 1, 2, 5, rng.randint(0, 1 << 40), MAX_COUNTER])
        sender = rng.choice([*pool, ids.identity()])
        if facts is not None and rng.random() < 0.8:
            granters = [x for x in (facts["effective"], facts["owner"]) if isinstance(x, str)]
            sender = rng.choice(granters or [sender])
        instance = ids.instance()
        body = _grant_body(rng, ids, pool, epoch)
        shaped = normalize(FLOOR_KIND, body)
        write = None
        if shaped is not None:
            got = floor_write(facts, epoch, sender, instance, shaped)
            write = None if got is None else [list(got[0]), got[1]]
        out.append(
            {
                "facts": facts,
                "epoch": epoch,
                "sender": sender,
                "instance": instance,
                "body": body,
                "shaped": shaped,
                "write": write,
            }
        )
    return out


def fold_vectors(rng: random.Random, ids: Ids) -> list[dict[str, Any]]:
    out = []
    for _ in range(CASES):
        pool = [ids.identity() for _ in range(rng.randint(1, 3))]
        instances = [ids.instance() for _ in range(2)]
        writes = []
        for _ in range(rng.randint(0, 8)):
            epoch, kind = rng.randint(0, 4), rng.choice(["grant", "grant", "reset", "drop"])
            if kind == "grant":
                key = (epoch, rng.randint(1, 4), rng.choice(pool), rng.choice(instances))
                value = rng.choice([*pool, None])
            elif kind == "reset":
                key, value = (epoch, 0, "", ""), None
            else:
                gone = rng.choice(pool)
                key, value = (epoch, 0, "", gone), gone
            writes.append((*key, kind, value))
        writes = sorted({w[:4]: w for w in writes}.values(), key=lambda w: w[:4])
        holder = rng.choice([*pool, None])
        source = None
        if rng.random() < 0.6:
            source = (rng.randint(0, 4), rng.randint(0, 4), rng.choice(["", *pool]), "")
        got = fold(holder, source, writes)
        out.append(
            {
                "holder": holder,
                "source": None if source is None else list(source),
                "writes": [list(w) for w in writes],
                "folded": [got[0], None if got[1] is None else list(got[1])],
            }
        )
    return out


def event_vectors(rng: random.Random, ids: Ids) -> list[dict[str, Any]]:
    out = []
    for _ in range(CASES // 3):
        pool = [ids.identity() for _ in range(rng.randint(1, 3))]
        policy, members = _policy(rng, pool, ids.identity()), _members(rng, pool)
        facts = facts_of(policy, members)
        holder = rng.choice([*pool, None])
        by = rng.choice([*pool, ""])
        reason = rng.choice(["grant", "policy", "reset", "moderator"])
        data = floor_event(facts, holder, by, reason)
        out.append(
            {
                "policy": json.dumps(policy),
                "identities": members,
                "holder": holder,
                "by": by,
                "reason": reason,
                "data": data,
                "text": json.dumps(data),
            }
        )
    return out


def _recipients(rng: random.Random, me: str, pool: list[str]) -> list[str]:
    return rng.sample([me, "*", *pool], rng.randint(0, 2))


def _addressee(rng: random.Random, me: str, pool: list[str]) -> tuple[bool, Any]:
    return _maybe(
        rng,
        [
            [me],
            [rng.choice(pool)],
            [me, rng.choice(pool)],
            [],
            None,
            me,
            [me, 7],
            [""],
            [me, ""],
            ["", me],
            [me, "x" * (MAX_ID_LEN + 1)],
            ["x" * MAX_ID_LEN, me],
            {"a": me},
        ],
        0.5,
    )


def _hinted_body(rng: random.Random, mine: str, ids: Ids) -> tuple[bool, Any]:
    roll = rng.random()
    if roll < 0.3:
        return False, None
    if roll < 0.35:
        return True, rng.choice(["text", 4, None, []])
    body: dict[str, Any] = {"parts": []}
    meta_roll = rng.random()
    if meta_roll < 0.3:
        return True, body
    if meta_roll < 0.4:
        body["metadata"] = rng.choice(["m", 1, None, []])
        return True, body
    metadata: dict[str, Any] = {"k": 1}
    present, hint = _maybe(rng, [mine, mine, ids.instance(), None, 5, "", mine.upper()], 0.2)
    if present:
        metadata["instance"] = hint
    body["metadata"] = metadata
    return True, body


def addressed_vectors(rng: random.Random, ids: Ids) -> list[dict[str, Any]]:
    out = []
    for _ in range(CASES * 2):
        me, mine = ids.identity(), ids.instance()
        pool = [ids.identity() for _ in range(2)]
        inner: dict[str, Any] = {"kind": "a2a.message", "origin": rng.choice(["human", "agent"])}
        if rng.random() < 0.85:
            inner["to"] = _recipients(rng, me, pool)
        present, addressee = _addressee(rng, me, pool)
        if present:
            inner["addressee"] = addressee
        present, body = _hinted_body(rng, mine, ids)
        if present:
            inner["body"] = body
        floor = rng.choice(["free", "mention", "moderated", "x"])
        moderator = rng.choice([me, *pool, None])
        holder = rng.choice([me, *pool, None])
        sender = rng.choice([me, *pool, None])
        out.append(
            {
                "floor": floor,
                "inner": inner,
                "me": me,
                "my_instance": mine,
                "moderator": moderator,
                "holder": holder,
                "sender": sender,
                "addressed": addressed_to_me(floor, inner, me, mine, moderator, holder, sender),
            }
        )
    # A broadcast (`to: ["*"]`, or "*" among others) in every floor, from a
    # human and from an agent: in `mention` only a human's triggers everyone.
    for to in (["*"], ["*", "ac:v0:other"], ["ac:v0:other", "*"]):
        for origin in ("human", "agent"):
            for floor in ("free", "mention", "moderated"):
                me, mine = ids.identity(), ids.instance()
                inner = {"kind": "a2a.message", "origin": origin, "to": to}
                out.append(
                    {
                        "floor": floor,
                        "inner": inner,
                        "me": me,
                        "my_instance": mine,
                        "moderator": None,
                        "holder": None,
                        "sender": "ac:v0:other",
                        "addressed": addressed_to_me(
                            floor, inner, me, mine, None, None, "ac:v0:other"
                        ),
                    }
                )
    # A hint that is a list or an object names no instance (SPEC 9.4): a
    # message that triggers this member plainly (named, holding the floor
    # and moderating it) triggers nobody once it carries one. Fixed ids, so
    # the seeded cases above stay as they are.
    me, mine, theirs = "ac:v0:hinted", "00000000000000a1", "00000000000000b2"
    for hint in (None, [mine], [mine, theirs], {"instance": mine}, {}):
        for floor in ("free", "mention", "moderated"):
            body = {"parts": [], "metadata": {"instance": hint}}
            inner = {"kind": "a2a.message", "origin": "agent", "to": [me], "body": body}
            out.append(
                {
                    "floor": floor,
                    "inner": inner,
                    "me": me,
                    "my_instance": mine,
                    "moderator": me,
                    "holder": me,
                    "sender": "ac:v0:other",
                    "addressed": addressed_to_me(floor, inner, me, mine, me, me, "ac:v0:other"),
                }
            )
    return out


def rules_vectors() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    ids = Ids(rng)
    return {
        "constants": {
            "floor_kind": FLOOR_KIND,
            "past_epochs": PAST_EPOCHS,
            "max_id_len": MAX_ID_LEN,
            "max_floor_counter": MAX_FLOOR_COUNTER,
        },
        "facts": facts_vectors(rng, ids),
        "writes": write_vectors(rng, ids),
        "folds": fold_vectors(rng, ids),
        "events": event_vectors(rng, ids),
        "addressed": addressed_vectors(rng, ids),
    }


# The floor tables, each with the order its rows are listed in.
FLOOR_TABLES = {
    "floor_state": "group_id",
    "floor_writes": "group_id, epoch, counter, sender, instance",
}
GROUPS = ("gFLOORAAAAAAAAAAAAAAAA", "gFLOORBBBBBBBBBBBBBBBB", "gFLOORCCCCCCCCCCCCCCCC")
# Senders and instances that sort differently by bytes and by case, and
# non-ASCII ones that json.dumps escapes.
NAMES = ("", "a", "B", "ac:v0:alice", "ac:v0:bob", "\xe9", "z\u00e9", "\u4e2d")


def _floor_tables(store: Any) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    return {
        t: [list(row) for row in db.execute(f"SELECT * FROM {t} ORDER BY {order}")]  # noqa: S608
        for t, order in FLOOR_TABLES.items()
    }


def _state_value(rng: random.Random, depth: int) -> Any:
    roll = rng.random()
    if depth >= 2 or roll < 0.5:
        return rng.choice([None, True, False, 0, 7, -3, 1 << 40, *NAMES])
    if roll < 0.75:
        return [_state_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    return {rng.choice(NAMES): _state_value(rng, depth + 1) for _ in range(rng.randint(0, 3))}


def _state(rng: random.Random) -> dict[str, Any]:
    """A register state: its usual fields, and now and then others."""
    state: dict[str, Any] = {
        "counters": {str(rng.randint(0, 9)): rng.randint(0, 5) for _ in range(rng.randint(0, 2))},
        "pending": {},
        "joins": {},
        "base": rng.choice([None, {"holder": rng.choice(NAMES), "source": [1, 0, "", ""]}]),
        "bound": rng.choice([None, [2, 1, "ac:v0:alice", "a"]]),
        "source": None,
        "facts": {},
        "reported": {"holder": None, "mode": "moderated"},
    }
    for _ in range(rng.randint(0, 3)):
        state[rng.choice(NAMES)] = _state_value(rng, 0)
    return dict(rng.sample(list(state.items()), len(state)))


def _floor_key(rng: random.Random, store: Any, group: str) -> list[Any]:
    kept = [list(w[:4]) for w in store.floor_writes(group)]
    if kept and rng.random() < 0.4:
        return rng.choice(kept)
    return [rng.randint(0, 4), rng.randint(0, 3), rng.choice(NAMES), rng.choice(NAMES)]


def _floor_op(rng: random.Random, store: Any) -> dict[str, Any]:
    """One store call on the floor tables, with random arguments, and what
    it answered."""
    group = rng.choice(GROUPS)
    op = rng.choice(["add"] * 5 + ["set"] * 2 + ["get", "writes", "delete", "drop"])
    if op == "get":
        row = store.floor(group)
        result = None if row is None else [row[0], row[1]]
        return {"op": op, "args": {"group_id": group}, "result": result}
    if op == "set":
        holder = rng.choice([None, *NAMES])
        state = _state(rng)
        store.set_floor(group, holder, state)
        args = {"group_id": group, "holder": holder, "state": state}
        return {"op": op, "args": args, "result": None}
    if op == "writes":
        result = [list(w) for w in store.floor_writes(group)]
        return {"op": op, "args": {"group_id": group}, "result": result}
    key = _floor_key(rng, store, group)
    if op == "add":
        kind = rng.choice(["grant", "grant", "reset", "drop"])
        holder = rng.choice([None, *NAMES])
        result = store.add_floor_write(group, tuple(key), kind, holder)
        args = {"group_id": group, "key": key, "kind": kind, "holder": holder}
        return {"op": op, "args": args, "result": result}
    if op == "delete":
        store.delete_floor_write(group, tuple(key))
        return {"op": op, "args": {"group_id": group, "key": key}, "result": None}
    before = rng.randint(0, 5)
    store.drop_floor_writes(group, before)
    return {"op": op, "args": {"group_id": group, "before_epoch": before}, "result": None}


def store_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s floor calls on a copy of the data-directory
    fixture, for ``testdata/runtime-floor-store.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 1)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            for i in range(300):
                step = _floor_op(rng, store)
                if i % 20 == 19:
                    step["tables"] = _floor_tables(store)
                steps.append(step)
            steps += _store_story(store)
            steps.append({"op": "end", "args": {}, "result": None, "tables": _floor_tables(store)})
        finally:
            store.close()
    return {"steps": steps}


def _store_story(store: Any) -> list[dict[str, Any]]:
    """Scripted calls the random ones may miss: the same counter, sender and
    instance written in two epochs, and one deleted; the other stays."""
    group, steps = GROUPS[0], []
    for epoch in (7, 8):
        key = [epoch, 3, NAMES[0], NAMES[1]]
        result = store.add_floor_write(group, tuple(key), "grant", NAMES[0])
        args = {"group_id": group, "key": key, "kind": "grant", "holder": NAMES[0]}
        steps.append({"op": "add", "args": args, "result": result})
    key = [7, 3, NAMES[0], NAMES[1]]
    store.delete_floor_write(group, tuple(key))
    steps.append(
        {
            "op": "delete",
            "args": {"group_id": group, "key": key},
            "result": None,
            "tables": _floor_tables(store),
        }
    )
    result = [list(w) for w in store.floor_writes(group)]
    steps.append({"op": "writes", "args": {"group_id": group}, "result": result})
    return steps


# -- the register (FloorService) -------------------------------------------


class World:
    """What the core and the rest of the store say about one group while a
    scenario runs: the epoch, the policy, the core's members (one per
    instance) and the store's (with each instance's ``joined_epoch``), the
    group's status and the outbox rows' states. The stand-in engine answers
    from it, and each step that changes it records it for the Rust side."""

    def __init__(self, rng: random.Random, ids: Ids) -> None:
        self.rng = rng
        self.ids = ids
        self.group = b64(rng.randbytes(16))
        self.me = ids.identity()
        self.my_instance = ids.instance()
        self.mailbox = "mb-" + self.my_instance
        self.epoch = rng.choice([0, 1, 4])
        self.my_join = self.epoch if rng.random() < 0.35 else 0
        # None: the store no longer has the group.
        self.status: str | None = "active"
        self.outbox: dict[str, str | None] = {}
        # The last copy accepted, to send again with the same rank.
        self.last_copy: dict[str, Any] | None = None
        self.leaf = 0
        # identity -> [(instance id, mailbox, leaf index, joined epoch)]
        self.instances: dict[str, list[tuple[str, str, int, int]]] = {}
        # A row from before joined_epoch was kept (-1: none) reads as 0.
        mine = -1 if self.my_join == 0 and rng.random() < 0.3 else self.my_join
        sibling = ids.instance() if rng.random() < 0.4 else None
        if sibling is not None and rng.random() < 0.5:
            self._add(self.me, sibling, "mb-" + sibling, 0)  # below this instance
            sibling = None
        self._add(self.me, self.my_instance, self.mailbox, mine)
        if sibling is not None:
            self._add(self.me, sibling, "mb-" + sibling, 0)
        others = [ids.identity() for _ in range(rng.randint(2, 3))]
        for other in others:
            for _ in range(rng.randint(1, 2)):
                inst = ids.instance()
                self._add(other, inst, "mb-" + inst, rng.randint(0, self.epoch))
        owner = rng.choice([self.me, self.me, *others])
        moderator = rng.choice([None, self.me, *others, ids.identity()])
        self.policy: dict[str, Any] = {
            "owner": owner,
            "admins": [],
            "floor": rng.choice(["moderated"] * 6 + ["free", "mention"]),
            "floor_moderator": moderator,
        }

    def _add(self, identity: str, inst: str, mailbox: str, joined: int) -> None:
        self.instances.setdefault(identity, []).append((inst, mailbox, self.leaf, joined))
        self.leaf += 1

    def identities(self) -> list[str]:
        return sorted(self.instances)

    def client_members(self) -> list[dict[str, Any]]:
        out = [
            {"identity": identity, "mailbox_id": mb, "leaf_index": leaf}
            for identity, insts in self.instances.items()
            for _, mb, leaf, _ in insts
        ]
        return sorted(out, key=lambda m: m["leaf_index"])

    def store_members(self) -> list[MemberRow]:
        return [
            MemberRow(
                identity=identity,
                display_name=None,
                role="member",
                verified=False,
                instances=[
                    {"instance_id": i, "mailbox_id": mb, "joined_epoch": j}
                    if j >= 0
                    else {"instance_id": i, "mailbox_id": mb}
                    for i, mb, _, j in self.instances[identity]
                ],
            )
            for identity in self.identities()
        ]

    def snapshot(self) -> dict[str, Any]:
        return {
            "epoch": self.epoch,
            "policy": json.dumps(self.policy),
            "client_members": self.client_members(),
            "members": [
                {"identity": m.identity, "instances": m.instances} for m in self.store_members()
            ],
            "status": self.status,
        }


class FakeClient:
    def __init__(self, world: World) -> None:
        self.w = world

    def _ours(self, gid: bytes) -> None:
        if b64(gid) != self.w.group:
            msg = "a call about another group"
            raise ValueError(msg)

    def policy(self, gid: bytes) -> str:
        self._ours(gid)
        return json.dumps(self.w.policy)

    def members(self, gid: bytes) -> list[dict[str, Any]]:
        self._ours(gid)
        return self.w.client_members()

    def epoch(self, gid: bytes) -> int:
        self._ours(gid)
        return self.w.epoch


class StandInEngine:
    """The engine as FloorService sees it: identity, core, store; and what
    it queues, records and emits, written to ``calls`` (the data and bodies
    as ``json.dumps`` text: their key order is what goes out)."""

    def __init__(self, world: World, store: Any) -> None:
        self.w = world
        self.me = world.me
        self.mailbox = world.mailbox
        self.instance = types.SimpleNamespace(instance_id_hex=world.my_instance)
        self.client = FakeClient(world)
        self.store = store
        self.calls: list[list[Any]] = []
        self.queued = 0
        # What the send path answers a grant with, if it refuses it.
        self.refuse: DaemonError | None = None
        self._group_or_raise = types.MethodType(Engine._group_or_raise, self)
        store.members = lambda g: world.store_members() if g == world.group else []
        # status None: the store no longer has the group.
        store.group = lambda g: (
            types.SimpleNamespace(group_id=g, status=world.status)
            if g == world.group and world.status is not None
            else None
        )
        store.groups = lambda: (
            []
            if world.status is None
            else [types.SimpleNamespace(group_id=world.group, status=world.status)]
        )
        store.outbox_state_of = world.outbox.get

    async def emit(self, group_id: str, kind: str, **data: Any) -> None:
        self.calls.append(["emit", group_id, kind, json.dumps(data)])

    def _record(self, group_id: str, kind: str, cause: str, data: dict[str, Any]) -> Any:
        self.calls.append(["record", group_id, kind, cause, json.dumps(data)])
        return {"recorded": cause}

    def queue_message(self, group_id: str, body: dict[str, Any], **kw: Any) -> tuple[str, str]:
        self.queued += 1
        msg_id = f"q{self.queued}"
        flags = sorted(k for k, v in kw.items() if v is True)
        to, kind, origin = kw.get("to"), kw.get("kind"), kw.get("origin")
        self.calls.append(["queue", group_id, json.dumps(body), to, kind, origin, flags, msg_id])
        if self.refuse is not None:
            raise self.refuse
        return msg_id, "queued"


def _register_tables(store: Any, group: str) -> dict[str, Any]:
    db = store._db  # the vectors read the rows as stored
    state = db.execute(
        "SELECT holder, state FROM floor_state WHERE group_id = ?", (group,)
    ).fetchall()
    writes = db.execute(
        "SELECT epoch, counter, sender, instance, kind, holder FROM floor_writes "
        "WHERE group_id = ? ORDER BY epoch, counter, sender, instance",
        (group,),
    ).fetchall()
    return {"state": [list(r) for r in state], "writes": [list(r) for r in writes]}


def _grant_inner(rng: random.Random, w: World) -> dict[str, Any]:
    members = w.identities()
    body: dict[str, Any] = {
        "holder": rng.choice([*members, *members, None, w.ids.identity()]),
        "counter": rng.choice([1, 1, 2, 3, 5]),
    }
    if rng.random() < 0.05:
        body["counter"] = "x"
    return {"kind": FLOOR_KIND, "body": body}


def _copy_inner(rng: random.Random, w: World, store: Any) -> dict[str, Any]:
    kept = [list(r[:4]) for r in store.floor_writes(w.group)]
    if kept and rng.random() < 0.6:
        epoch, counter, sender, instance = rng.choice(kept)
    else:
        epoch = rng.randint(max(w.epoch - 2, 0), w.epoch)
        sender = rng.choice(w.identities())
        instance = rng.choice(w.instances[sender])[0]
        counter = rng.randint(1, 3)
        if rng.random() < 0.2:
            sender, instance, counter = "", "", 0
    members = w.identities()
    copy = {
        "epoch": epoch,
        "sender": sender,
        "instance": instance,
        "join": rng.choice([w.my_join, w.my_join, w.epoch, w.my_join + 1]),
        "seq": rng.randint(1, 3),
    }
    body = {"holder": rng.choice([*members, None]), "counter": counter, "copy": copy}
    return {"kind": FLOOR_KIND, "body": body}


def _commit(  # noqa: PLR0912, PLR0915 - one branch per change a commit makes
    rng: random.Random, w: World, *, floor_change: bool = False
) -> tuple[dict[str, Any], list[str]]:
    """Move the world to the next epoch and give the commit's summary and
    the identities it added instances of. ``floor_change``: the commit
    changes the floor mode."""
    previous = json.dumps(w.policy)
    w.epoch += 1
    others = [i for i in w.identities() if i != w.me]
    committer = rng.choice([w.me, *others])
    changed = False
    if floor_change:
        changed = True
        modes = ["moderated", "free", "mention"]
        w.policy["floor"] = rng.choice([m for m in modes if m != w.policy.get("floor")])
    elif rng.random() < 0.3:
        changed = True
        if rng.random() < 0.5:
            w.policy["floor"] = rng.choice(["moderated", "moderated", "free", "mention"])
        else:
            w.policy["floor_moderator"] = rng.choice([None, *w.identities(), w.ids.identity()])
    if rng.random() < 0.1:
        changed = True  # a policy change elsewhere (the admins)
        w.policy["admins"] = rng.sample(w.identities(), 1)
    removed: list[dict[str, Any]] = []
    if others and rng.random() < 0.3:
        gone = rng.choice(others)
        insts = w.instances[gone]
        out = insts if rng.random() < 0.6 or len(insts) == 1 else insts[:1]
        for inst, mb, _, _ in out:
            removed.append({"identity": gone, "instance_id": inst, "mailbox_id": mb})
        rest = [x for x in insts if x not in out]
        if rest:
            w.instances[gone] = rest
        else:
            del w.instances[gone]
    added: list[dict[str, Any]] = []
    joined: list[str] = []
    if not floor_change and rng.random() < 0.1:
        # A new moderator, named and added in one commit: none of its
        # instances was there before, so the owner's copies.
        changed = True
        newcomer = w.ids.identity()
        w.policy["floor_moderator"] = newcomer
        w.policy["floor"] = "moderated"
        inst = w.ids.instance()
        w._add(newcomer, inst, "mb-" + inst, w.epoch)
        added.append({"identity": newcomer, "instance_id": inst, "mailbox_id": "mb-" + inst})
        joined.append(newcomer)
    elif rng.random() < 0.5:
        who = rng.choice([w.ids.identity(), *w.identities()])
        moderator = w.policy.get("floor_moderator")
        if isinstance(moderator, str) and moderator not in w.instances and rng.random() < 0.5:
            who = moderator  # the moderator joins: not the copier yet
        if who == w.me:
            who = w.ids.identity()
        for _ in range(rng.randint(1, 2)):
            inst = w.ids.instance()
            w._add(who, inst, "mb-" + inst, w.epoch)
            added.append({"identity": who, "instance_id": inst, "mailbox_id": "mb-" + inst})
        joined.append(who)
    summary: dict[str, Any] = {
        "epoch": w.epoch,
        "committer": {"identity": committer},
        "policy_changed": changed,
        "removed": removed,
        "added": added,
    }
    if changed and rng.random() < 0.7:
        summary["previous_policy"] = previous
    return summary, joined


def _register_op(  # noqa: PLR0911, PLR0912, PLR0915 - one branch per FloorService call
    rng: random.Random, w: World, e: StandInEngine, floor: FloorService, *, first: bool = False
) -> tuple[str, dict[str, Any], Any]:
    """One FloorService call. ``first`` on a group with no floor row: a
    commit that changes the floor, so its summary's previous policy is all
    that tells the change (no facts of the epoch before are kept)."""
    store = e.store
    if w.status is None or (w.status != "active" and rng.random() < 0.5):
        w.status = "active"  # a gone or left group lasts a step or so
    row = store.floor(w.group)
    pending = sorted((row[1].get("pending") or {}) if row else {})
    op = rng.choice(
        ["accept"] * 5
        + ["seal"] * 4
        + ["commit"] * 3
        + ["copy", "copy", "confirmed", "confirmed", "unsent"]
        + [
            "reconcile",
            "ensure",
            "holder",
            "triggers",
            "view",
            "judge",
            "copy_again",
            "reset_copy",
            "seed_copy",
            "unsent_gone",
        ]
    )
    if op == "unsent_gone":
        if pending:
            # The group is gone: an own grant still pending isn't taken back.
            w.status = None
            msg_id = rng.choice(pending)
            w.outbox[msg_id] = "failed"
            with store.tx():
                got = floor.unsent(w.group, msg_id)
            return "unsent", {"msg_id": msg_id}, got
        op = "seal"
    if op == "seed_copy":
        # A newcomer's first copy (seq 8): someone holds the floor, so a
        # later copy of a reset (seq 9) can clear it.
        granters = [x for x in (w.policy.get("floor_moderator"), w.policy.get("owner")) if x]
        sender = rng.choice(granters or w.identities())
        known = w.instances.get(sender)
        instance = rng.choice(known)[0] if known is not None else w.ids.instance()
        holder = rng.choice(w.identities())
        copy = {
            "epoch": max(w.epoch - 1, 0),
            "sender": sender,
            "instance": instance,
            "join": w.my_join,
            "seq": 8,
        }
        inner = {"kind": FLOOR_KIND, "body": {"holder": holder, "counter": 1, "copy": copy}}
        args = {"epoch": w.epoch, "sender": sender, "instance": instance, "inner": inner}
        asyncio.run(floor.accept(w.group, w.epoch, sender, instance, inner))
        return "accept", args, None
    if op == "reset_copy":
        # A copy of a commit's reset (sender and instance empty, counter
        # 0): taken by an instance that joined in its join epoch, it
        # clears the holder, told as this instance's doing.
        granters = [x for x in (w.policy.get("floor_moderator"), w.policy.get("owner")) if x]
        sender = rng.choice(granters or w.identities())
        known = w.instances.get(sender)
        instance = rng.choice(known)[0] if known is not None else w.ids.instance()
        copy = {"epoch": w.epoch, "sender": "", "instance": "", "join": w.my_join, "seq": 9}
        inner = {"kind": FLOOR_KIND, "body": {"holder": None, "counter": 0, "copy": copy}}
        args = {"epoch": w.epoch, "sender": sender, "instance": instance, "inner": inner}
        asyncio.run(floor.accept(w.group, w.epoch, sender, instance, inner))
        return "accept", args, None
    if first:
        previous = json.dumps(w.policy)
        summary, joined = _commit(rng, w, floor_change=True)
        summary["previous_policy"] = previous
        asyncio.run(floor.after_commit(w.group, summary, joined))
        return "after_commit", {"summary": summary, "joined": joined}, None
    if op == "copy_again":
        if w.last_copy is None:
            op = "copy"
        else:
            # The same copy's rank (seq, sender) with another holder: the
            # first one taken stays the base.
            args = json.loads(json.dumps(w.last_copy))
            args["inner"]["body"]["holder"] = rng.choice([*w.identities(), None])
            inner = args["inner"]
            asyncio.run(
                floor.accept(w.group, args["epoch"], args["sender"], args["instance"], inner)
            )
            return "accept", args, None
    if op in {"accept", "judge", "copy"}:
        members = w.identities()
        granters = [x for x in (w.policy.get("floor_moderator"), w.policy.get("owner")) if x]
        sender = rng.choice([*granters, *granters, *members])
        known = w.instances.get(sender)
        instance = rng.choice(known)[0] if known is not None else w.ids.instance()
        epoch = rng.choice([w.epoch, w.epoch, w.epoch, max(w.epoch - 1, 0), max(w.epoch - 2, 0)])
        inner = _copy_inner(rng, w, store) if op == "copy" else _grant_inner(rng, w)
        args = {"epoch": epoch, "sender": sender, "instance": instance, "inner": inner}
        if op == "copy":
            w.last_copy = json.loads(json.dumps(args))
        if op == "judge":
            got = floor.judge(w.group, epoch, sender, instance, inner)
            return op, args, None if got is None else [list(got[0]), got[1]]
        asyncio.run(floor.accept(w.group, epoch, sender, instance, inner))
        return "accept", args, None
    if op == "seal":
        msg_id = rng.choice([*pending, f"s{rng.randint(0, 99)}"])
        body: dict[str, Any] = {"holder": rng.choice([*w.identities(), None]), "counter": 0}
        if rng.random() < 0.05:
            body["copy"] = {"epoch": 0, "sender": "", "instance": "", "join": 1, "seq": 1}
        payload = {"inner": {"kind": FLOOR_KIND, "body": body}, "msg_id": msg_id, "floor": True}
        epoch = w.epoch if rng.random() < 0.9 else max(w.epoch - 1, 0)
        args = {"payload": json.loads(json.dumps(payload)), "epoch": epoch}
        got = floor.seal(w.group, payload, epoch)
        w.outbox.setdefault(msg_id, "queued")
        return op, args, {"event": got, "counter": body["counter"]}
    if op == "commit":
        summary, joined = _commit(rng, w)
        asyncio.run(floor.after_commit(w.group, summary, joined))
        return "after_commit", {"summary": summary, "joined": joined}, None
    if op in ("confirmed", "unsent"):
        msg_id = rng.choice([*pending, *pending, "s-none"])
        if op == "confirmed":
            w.outbox[msg_id] = "done"
            floor.confirmed(w.group, msg_id)
            return op, {"msg_id": msg_id}, None
        if pending and rng.random() < 0.4:
            w.status = None  # the group is gone: nothing to take back
            msg_id = rng.choice(pending)
        w.outbox[msg_id] = "failed"
        with store.tx():
            got = floor.unsent(w.group, msg_id)
        return op, {"msg_id": msg_id}, got
    if op == "reconcile":
        for m in pending:
            w.outbox[m] = rng.choice(["done", "failed", None, "queued", "sending"])
        if rng.random() < 0.3:
            w.status = rng.choice(["left", "active", None])
        states = {m: w.outbox.get(m) for m in pending}
        return op, {"outbox": states}, floor.reconcile()
    if op == "ensure":
        floor.ensure(w.group)
        return op, {}, None
    if op == "holder":
        return op, {}, floor.holder(w.group)
    if op == "triggers":
        return op, {}, list(floor.triggers(w.group, w.policy))
    active = rng.random() < 0.8
    policy = {**w.policy, "floor_pinned": rng.choice([True, False, None])}
    return op, {"policy": policy, "active": active}, floor.view(w.group, policy, active)


class Recorder:
    """Writes a scenario's steps as the Rust replay reads them: the world
    when it changed, the call, its answer, what was told and queued, and
    the tables when they changed."""

    def __init__(self, w: World, e: StandInEngine) -> None:
        self.w, self.e = w, e
        self.world: dict[str, Any] | None = None
        self.tables = self.first = _register_tables(e.store, w.group)
        self.steps: list[dict[str, Any]] = []

    def add(self, op: str, args: dict[str, Any], result: Any) -> None:
        # What the core and the store answered during the step: an op
        # changes the world before its FloorService call, and no
        # FloorService call changes it.
        now = self.w.snapshot()
        step: dict[str, Any] = {}
        if now != self.world:
            step["world"] = self.world = now
        step.update({"op": op, "args": args, "result": result, "calls": self.e.calls})
        self.e.calls = []
        after = _register_tables(self.e.store, self.w.group)
        if after != self.tables:
            step["tables"] = self.tables = after
        self.steps.append(step)

    def scenario(self) -> dict[str, Any]:
        start = {
            "group_id": self.w.group,
            "me": self.w.me,
            "instance": self.w.my_instance,
            "mailbox": self.w.mailbox,
        }
        return {"start": start, "tables": self.first, "steps": self.steps}


def _story_world(rng: random.Random, ids: Ids, epoch: int, my_join: int) -> World:
    """A world with no members but this instance, to build a story on."""
    w = World.__new__(World)
    w.rng, w.ids = rng, ids
    w.group = b64(rng.randbytes(16))
    w.me, w.my_instance = ids.identity(), ids.instance()
    w.mailbox = "mb-" + w.my_instance
    w.epoch, w.my_join = epoch, my_join
    w.status, w.outbox, w.last_copy = "active", {}, None
    w.leaf, w.instances = 0, {}
    w._add(w.me, w.my_instance, w.mailbox, my_join)
    w.policy = {"owner": w.me, "admins": [], "floor": "moderated", "floor_moderator": None}
    return w


def _member(w: World) -> str:
    identity, inst = w.ids.identity(), w.ids.instance()
    w._add(identity, inst, "mb-" + inst, 0)
    return identity


def _seal(rec: Recorder, floor: FloorService, msg_id: str, holder: str | None) -> None:
    w = rec.w
    body: dict[str, Any] = {"holder": holder, "counter": 0}
    payload = {"inner": {"kind": FLOOR_KIND, "body": body}, "msg_id": msg_id, "floor": True}
    args = {"payload": json.loads(json.dumps(payload)), "epoch": w.epoch}
    got = floor.seal(w.group, payload, w.epoch)
    rec.add("seal", args, {"event": got, "counter": body["counter"]})


def _confirmed(rec: Recorder, floor: FloorService, msg_id: str) -> None:
    rec.w.outbox[msg_id] = "done"
    floor.confirmed(rec.w.group, msg_id)
    rec.add("confirmed", {"msg_id": msg_id}, None)


def _reconcile(rec: Recorder, floor: FloorService, outbox: dict[str, str | None]) -> None:
    rec.w.outbox.update(outbox)
    rec.add("reconcile", {"outbox": outbox}, floor.reconcile())


def _accept_copy(  # noqa: PLR0913, PLR0917
    rec: Recorder,
    floor: FloorService,
    sender: str,
    copy: dict[str, Any],
    holder: str | None,
    counter: int,
) -> None:
    w = rec.w
    instance = w.instances[sender][0][0]
    inner = {"kind": FLOOR_KIND, "body": {"holder": holder, "counter": counter, "copy": copy}}
    args = {"epoch": w.epoch, "sender": sender, "instance": instance, "inner": inner}
    asyncio.run(floor.accept(w.group, w.epoch, sender, instance, inner))
    rec.add("accept", json.loads(json.dumps(args)), None)


def _story_copies(rng: random.Random, ids: Ids, store: Any) -> dict[str, Any]:
    """The owner (this instance, the lowest of its identity's two) copies
    the floor to a newcomer at its join, then again when its own grant from
    before the join is confirmed (seq 2); a grant of the join's epoch isn't
    copied."""
    w = _story_world(rng, ids, 2, 0)
    sibling = ids.instance()
    w._add(w.me, sibling, "mb-" + sibling, 0)  # above this instance
    p, q = _member(w), _member(w)
    e = StandInEngine(w, store)
    floor = FloorService(cast("Engine", e))
    floor.ensure(w.group)
    rec = Recorder(w, e)
    _seal(rec, floor, "m0", p)
    _confirmed(rec, floor, "m0")
    _seal(rec, floor, "m1", q)
    w.epoch += 1
    newcomer, inst = ids.identity(), ids.instance()
    w._add(newcomer, inst, "mb-" + inst, w.epoch)
    summary = {
        "epoch": w.epoch,
        "committer": {"identity": w.me},
        "policy_changed": False,
        "removed": [],
        "added": [{"identity": newcomer, "instance_id": inst, "mailbox_id": "mb-" + inst}],
    }
    asyncio.run(floor.after_commit(w.group, summary, [newcomer]))
    rec.add("after_commit", {"summary": summary, "joined": [newcomer]}, None)
    _confirmed(rec, floor, "m1")
    _seal(rec, floor, "m2", None)
    _confirmed(rec, floor, "m2")
    return rec.scenario()


def _story_reconcile(rng: random.Random, ids: Ids, store: Any) -> dict[str, Any]:
    """At start: a failed own grant is taken back and a done one is final;
    a left group's grants are left alone; a grant whose row is gone is
    taken back."""
    w = _story_world(rng, ids, 1, 0)
    p = _member(w)
    e = StandInEngine(w, store)
    floor = FloorService(cast("Engine", e))
    floor.ensure(w.group)
    rec = Recorder(w, e)
    _seal(rec, floor, "m1", p)
    _seal(rec, floor, "m2", None)
    _reconcile(rec, floor, {"m1": "failed", "m2": "done"})
    _seal(rec, floor, "m3", p)
    w.status = "left"
    _reconcile(rec, floor, {"m3": "failed"})
    w.status = "active"
    _reconcile(rec, floor, {"m3": None})
    return rec.scenario()


def _story_reset_copy(rng: random.Random, ids: Ids, store: Any) -> dict[str, Any]:
    """An instance that joined in epoch 3 takes the owner's copy of a grant
    (seq 8), then its copy of a reset (seq 9): nobody holds the floor, and
    floor_changed names this instance, as a reset has no sender."""
    w = _story_world(rng, ids, 3, 3)
    owner, p = _member(w), _member(w)
    w.policy["owner"] = owner
    e = StandInEngine(w, store)
    floor = FloorService(cast("Engine", e))
    rec = Recorder(w, e)
    o_inst = w.instances[owner][0][0]
    grant = {"epoch": 2, "sender": owner, "instance": o_inst, "join": 3, "seq": 8}
    _accept_copy(rec, floor, owner, grant, p, 1)
    reset = {"epoch": 3, "sender": "", "instance": "", "join": 3, "seq": 9}
    _accept_copy(rec, floor, owner, reset, None, 0)
    return rec.scenario()


def _story_edges(rng: random.Random, ids: Ids, store: Any) -> dict[str, Any]:
    """Calls on a group with no floor row yet (a confirmation and the start's
    reconcile leave it alone; ensure makes one); a newcomer joining when
    nothing is settled (no copy); another member's grant in the current
    epoch, its facts not kept yet; grants enough in one epoch that the older
    ones are pruned; and an own grant sealed with no counter yet."""
    w = _story_world(rng, ids, 2, 0)
    p = _member(w)
    w.policy["owner"] = p
    e = StandInEngine(w, store)
    floor = FloorService(cast("Engine", e))
    rec = Recorder(w, e)
    floor.confirmed(w.group, "m0")
    rec.add("confirmed", {"msg_id": "m0"}, None)
    _reconcile(rec, floor, {})
    floor.ensure(w.group)
    rec.add("ensure", {}, None)
    p_inst = w.instances[p][0][0]
    inner = {"kind": FLOOR_KIND, "body": {"holder": p, "counter": 1}}
    args = {"epoch": w.epoch, "sender": p, "instance": p_inst, "inner": inner}
    asyncio.run(floor.accept(w.group, w.epoch, p, p_inst, inner))
    rec.add("accept", json.loads(json.dumps(args)), None)
    w.policy["owner"] = w.me  # this instance copies to the newcomer
    w.epoch += 1
    newcomer, inst = ids.identity(), ids.instance()
    w._add(newcomer, inst, "mb-" + inst, w.epoch)
    summary = {
        "epoch": w.epoch,
        "committer": {"identity": p},
        "policy_changed": False,
        "removed": [],
        "added": [{"identity": newcomer, "instance_id": inst, "mailbox_id": "mb-" + inst}],
    }
    asyncio.run(floor.after_commit(w.group, summary, [newcomer]))
    rec.add("after_commit", {"summary": summary, "joined": [newcomer]}, None)
    w.policy["owner"] = p
    for counter in range(1, 5):
        inner = {
            "kind": FLOOR_KIND,
            "body": {"holder": rng.choice([p, newcomer]), "counter": counter},
        }
        args = {"epoch": w.epoch, "sender": p, "instance": p_inst, "inner": inner}
        asyncio.run(floor.accept(w.group, w.epoch, p, p_inst, inner))
        rec.add("accept", json.loads(json.dumps(args)), None)
    payload = {
        "inner": {"kind": FLOOR_KIND, "body": {"holder": None}},
        "msg_id": "m1",
        "floor": True,
    }
    args = {"payload": json.loads(json.dumps(payload)), "epoch": w.epoch}
    got = floor.seal(w.group, payload, w.epoch)
    rec.add("seal", args, {"event": got, "counter": payload["inner"]["body"]["counter"]})
    # The core moved on before the commit's bookkeeping: a grant of the new
    # epoch is judged on facts read now, and kept for that epoch.
    w.epoch += 1
    inner = {"kind": FLOOR_KIND, "body": {"holder": p, "counter": 1}}
    args = {"epoch": w.epoch, "sender": p, "instance": p_inst, "inner": inner}
    asyncio.run(floor.accept(w.group, w.epoch, p, p_inst, inner))
    rec.add("accept", json.loads(json.dumps(args)), None)
    # A policy with no owner: nobody's copy is expected by the newcomer.
    w.policy["owner"] = None
    w.epoch += 1
    late, late_inst = ids.identity(), ids.instance()
    w._add(late, late_inst, "mb-" + late_inst, w.epoch)
    summary = {
        "epoch": w.epoch,
        "committer": {"identity": p},
        "policy_changed": True,
        "removed": [],
        "added": [{"identity": late, "instance_id": late_inst, "mailbox_id": "mb-" + late_inst}],
    }
    asyncio.run(floor.after_commit(w.group, summary, [late]))
    rec.add("after_commit", {"summary": summary, "joined": [late]}, None)
    return rec.scenario()


def _story_counter_cap(rng: random.Random, ids: Ids, store: Any) -> dict[str, Any]:
    """The moderator's grant at the counter cap (2^32): this instance's next
    grant in the epoch is sealed at the cap too, never past it, as every
    receiver counts it."""
    w = _story_world(rng, ids, 2, 0)
    p = _member(w)
    w.policy["owner"] = p
    e = StandInEngine(w, store)
    floor = FloorService(cast("Engine", e))
    floor.ensure(w.group)
    rec = Recorder(w, e)
    p_inst = w.instances[p][0][0]
    inner = {"kind": FLOOR_KIND, "body": {"holder": p, "counter": MAX_FLOOR_COUNTER}}
    args = {"epoch": w.epoch, "sender": p, "instance": p_inst, "inner": inner}
    asyncio.run(floor.accept(w.group, w.epoch, p, p_inst, inner))
    rec.add("accept", json.loads(json.dumps(args)), None)
    _seal(rec, floor, "m-cap", None)
    return rec.scenario()


STORIES = (_story_copies, _story_reconcile, _story_reset_copy, _story_edges, _story_counter_cap)


def register_vectors() -> dict[str, Any]:
    """Scenarios on the real FloorService, for
    ``testdata/runtime-floor-register.json``: seeded random ones, then the
    stories, which reach paths random ones seldom do."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 2)  # noqa: S311 - test vectors, not secrets
    ids = Ids(rng)
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    scenarios = []
    for i in range(26 + len(STORIES)):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = Store(path, key)
            try:
                if i >= 26:
                    scenarios.append(STORIES[i - 26](rng, ids, store))
                    continue
                w = World(rng, ids)
                e = StandInEngine(w, store)
                floor = FloorService(cast("Engine", e))
                ensured = rng.random() < 0.7
                if ensured:
                    floor.ensure(w.group)
                rec = Recorder(w, e)
                for n in range(rng.randint(15, 35)):
                    opening = n == 0 and not ensured and rng.random() < 0.6
                    rec.add(*_register_op(rng, w, e, floor, first=opening))
                scenarios.append(rec.scenario())
            finally:
                store.close()
    return {"scenarios": scenarios}


def grant_vectors() -> dict[str, Any]:
    """``FloorService.grant`` over a stand-in engine, for
    ``testdata/runtime-floor-grant.json``."""
    rng = random.Random(SEED + 3)  # noqa: S311 - test vectors, not secrets
    ids = Ids(rng)
    cases = []
    for _ in range(160):
        w = World(rng, ids)
        w.status = rng.choice(["active"] * 6 + ["left", None])
        if rng.random() < 0.3:
            w.policy["floor_moderator"] = w.me
        e = StandInEngine(w, types.SimpleNamespace())
        if rng.random() < 0.1:
            e.refuse = DaemonError("rate_limited", "the agent's send rate is used up")
        floor = FloorService(cast("Engine", e))
        holder = rng.choice([*w.identities(), None, ids.identity()])
        origin = rng.choice(["human", "agent"])
        try:
            result: Any = json.dumps(floor.grant(w.group, holder, origin=origin))
        except DaemonError as err:
            result = {"error": [ERROR_STATUS.get(err.code, 409), err.code, str(err)]}
        start = {"group_id": w.group, "me": w.me, "instance": w.my_instance, "mailbox": w.mailbox}
        cases.append(
            {
                "start": start,
                "world": w.snapshot(),
                "refuse": None if e.refuse is None else [e.refuse.code, str(e.refuse)],
                "holder": holder,
                "origin": origin,
                "result": result,
                "calls": e.calls,
            }
        )
    return {"cases": cases}


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (key, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        if isinstance(value, list):
            lines.append(f"{json.dumps(key)}: [")
            lines.extend(
                _compact(case) + ("," if j < len(value) - 1 else "") for j, case in enumerate(value)
            )
            lines.append("]" + comma)
        else:
            lines.append(f"{json.dumps(key)}: {_compact(value)}{comma}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _compact(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"))


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {
        RULES_OUT: render(rules_vectors()),
        STORE_OUT: render(store_vectors()),
        REGISTER_OUT: render(register_vectors()),
        GRANT_OUT: render(grant_vectors()),
    }


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_floor_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
