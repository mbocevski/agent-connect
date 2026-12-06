"""Write the floor control vectors: what the Python runtime's floor rules
(``agentconnect.runtime.floor``, SPEC 9.3) answer for seeded random and edge
inputs, so the Rust runtime (ADR-011, phase 2e) can be checked against them.

* ``testdata/runtime-floor-store.json``: the store's floor tables
  (``agentconnect.store``: ``floor``, ``set_floor``, ``floor_writes``,
  ``add_floor_write``, ``delete_floor_write``, ``drop_floor_writes``), call
  by call on a copy of the data-directory fixture, with the rows as stored
  (``runtime/tests/floor_store_vectors.rs``).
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

import hashlib
import json
import random
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from agentconnect.runtime.engine import MAX_ID_LEN, addressed_to_me
from agentconnect.runtime.floor import (
    FLOOR_KIND,
    PAST_EPOCHS,
    effective_moderator,
    facts_of,
    floor_event,
    floor_write,
    fold,
    may_grant,
)
from agentconnect.schemas import MAX_COUNTER, MAX_FLOOR_COUNTER, normalize

ROOT = Path(__file__).resolve().parents[1]
RULES_OUT = ROOT / "testdata" / "runtime-floor-rules.json"
STORE_OUT = ROOT / "testdata" / "runtime-floor-store.json"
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
    return {RULES_OUT: render(rules_vectors()), STORE_OUT: render(store_vectors())}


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
