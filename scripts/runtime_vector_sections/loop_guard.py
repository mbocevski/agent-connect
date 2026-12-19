"""Vectors of the runtime-loop-guard.json file: the SPEC 10.3 loop guard's
trip, as the Python engine runs it (``Engine._loop_guard``,
``_guard_failed`` with ``_received_hop``, ``_reset_loop_guard``), for the
node's trip (``runtime/src/node/guard.rs``).

``cases``: seeded worlds on a copy of the data-directory fixture: its group's
``loop_guard`` policy (a limit the core accepts, or none), a
restricted tier's group or not, a connection that is ending (the send path
refuses the pause, ``not_sent``) or not, the guard's keys as stored, and the
hops of messages the group knows. Then steps, each one of:

- ``trip``: a received message's hop past the limit (``_loop_guard``, the
  path a message the core processed takes);
- ``failed``: a message that failed, its inner as it came (``_guard_failed``:
  checked, its hop read against the messages it replies to, and the guard
  tripped only past the limit);
- ``resume``: a human's ``control.resume`` (``_reset_loop_guard``).

After each step: the ``loop_guard`` event raised (its data) or none, the
``control.pause`` queued (its body, kind, ``reply_to`` and ``internal``) or
none, whether the send path refused it, and the guard's keys as stored.
``max_turns`` is the limit the Python reads for the group.
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

import asyncio
import hashlib
import json
import random
import shutil
import tempfile
import types
from pathlib import Path
from typing import Any, cast

from agentconnect.runtime.engine import Engine, _max_turns
from agentconnect.store import Store

FILE = "runtime-loop-guard.json"

PEERS = ["ac:v0:peer", "ac:v0:other"]
KEYS = ["loop_paused", "trigger_hop", "trigger_msg"]
# The limits a group's policy can hold: the core refuses a group context
# whose limit isn't an integer from 0 to 100 (SPEC 9.1).
LIMITS: list[int | None] = [None, 0, 1, 3, 20, 100]


def _limit_policy(rng: random.Random) -> str | None:
    """The `loop_guard` policy to set, as JSON, or `None` to leave none."""
    limit = rng.choice(LIMITS)
    return None if limit is None else json.dumps({"max_agent_turns": limit})


def _hop(rng: random.Random, max_turns: int) -> Any:
    return rng.choice(
        [
            0,
            max_turns,
            max_turns,
            max_turns + 1,
            max_turns + 1,
            max_turns + 7,
            2**32 + 5,
            -1,
            "3",
            True,
            1.5,
            None,
        ]
    )


def _inner(rng: random.Random, known: list[str], max_turns: int) -> dict[str, Any]:
    inner: dict[str, Any] = {"v": 1, "kind": "a2a.message", "body": {}}
    hop = _hop(rng, max_turns)
    if hop is not None:
        inner["hop"] = hop
    if rng.random() < 0.6:
        pool: list[Any] = [*known, "never-seen", 7]
        inner["reply_to"] = [rng.choice(pool) for _ in range(rng.randint(0, 3))]
    elif rng.random() < 0.2:
        inner["reply_to"] = "m-0"
    if rng.random() < 0.05:
        del inner["kind"]
    return inner


def _engine(store: Store, events: list[dict[str, Any]], sent: list[dict[str, Any]]) -> Any:
    engine = types.SimpleNamespace(store=store)

    async def emit(group_id: str, kind: str, **data: Any) -> None:
        events.append({"group_id": group_id, "kind": kind, "data": data})

    def send_message(group_id: str, body: dict[str, Any], **kw: Any) -> str:
        # The send path's own refusal of a group whose connection is ending.
        Engine._refuse_if_ending(cast("Any", engine), group_id)
        sent.append({"group_id": group_id, "body": body, **kw})
        return "m-pause"

    engine.emit = emit
    engine.send_message = send_message
    for name in (
        "_loop_guard",
        "_guard_failed",
        "_received_hop",
        "_reset_loop_guard",
        "_tier_turns",
        "tier_limits",
        "_group_or_raise",
    ):
        setattr(engine, name, types.MethodType(getattr(Engine, name), engine))
    return engine


def _keys(store: Store, group_id: str) -> dict[str, str | None]:
    return {k: store.kv_get(f"{k}/{group_id}") for k in KEYS}


def _seed(rng: random.Random, gid: str, now: int) -> tuple[list[list[Any]], list[str]]:
    """The rows a case writes, as stored, and the messages whose hops it knows."""
    seed: list[list[Any]] = []
    policy = _limit_policy(rng)
    if policy is not None:
        seed.append(
            [
                "UPDATE groups SET policy = json_set(policy, '$.loop_guard', json(?)) "
                "WHERE group_id = ?",
                [policy, gid],
            ]
        )
    if rng.random() < 0.25:
        seed.append(["UPDATE groups SET tier = 1 WHERE group_id = ?", [gid]])
    if rng.random() < 0.2:
        seed.append(
            [
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, "
                "request_id, rule_hash, approved_at, ending) "
                "VALUES (?, ?, 'r-1', 'a', 'v', 'q', 'h', ?, 'revoked')",
                [gid, PEERS[1], now - 60],
            ]
        )
    stored = {
        "loop_paused": rng.choice(["0", "1", "1"]),
        "trigger_hop": str(rng.randint(0, 9)),
        "trigger_msg": rng.choice(["", "m-3"]),
    }
    for k in KEYS:
        if rng.random() < 0.4:
            seed.append(["INSERT INTO kv (key, value) VALUES (?, ?)", [f"{k}/{gid}", stored[k]]])
    known = [f"m-{n}" for n in range(rng.randint(0, 4))]
    for msg_id in known:
        seed.append(
            [
                "INSERT INTO hops (group_id, msg_id, hop, at) VALUES (?, ?, ?, ?)",
                [gid, msg_id, rng.choice([0, 2, 5, 19, 25, 2**32 - 1]), now],
            ]
        )
    return seed, known


def _step(rng: random.Random, world: Any, n: int) -> dict[str, Any]:
    """One step, run on the Python engine over ``world`` (its store, group,
    known messages and limit), and what it did."""
    store, gid, known, max_turns = world.store, world.gid, world.known, world.max_turns
    group = store.group(gid)
    if group is None:
        raise AssertionError(gid)
    events: list[dict[str, Any]] = []
    sent: list[dict[str, Any]] = []
    e = _engine(store, events, sent)
    roll = rng.random()
    msg_id, sender = f"in-{n}", rng.choice(PEERS)
    step: dict[str, Any]
    if roll < 0.35:
        hop = max_turns + rng.choice([1, 1, 3, 2**20])
        step = {"op": "trip", "msg_id": msg_id, "sender": sender, "hop": hop}
        asyncio.run(e._loop_guard(group, msg_id, sender, hop))
    elif roll < 0.85:
        inner = _inner(rng, known, max_turns)
        step = {"op": "failed", "msg_id": msg_id, "sender": sender, "inner": inner}
        asyncio.run(e._guard_failed(group, msg_id, sender, inner))
    else:
        step = {"op": "resume"}
        e._reset_loop_guard(gid)
    (pause,) = sent or [None]
    step["event"] = None if not events else events[0]["data"]
    step["events"] = len(events)
    step["pause"] = pause and {
        "body": pause["body"],
        "kind": pause["kind"],
        "reply_to": pause["reply_to"],
        "internal": pause["internal"],
    }
    step["keys"] = _keys(store, gid)
    return step


def _case(gen: Any, rng: random.Random) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    gid = gen.GROUP
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            seed, known = _seed(rng, gid, gen.START + 90_000)
            with store.tx():
                for sql, params in seed:
                    store._db.execute(sql, params)  # the vectors write the rows as stored
            group = store.group(gid)
            if group is None:
                raise AssertionError(gid)
            tier = Engine._tier_turns(_engine(store, [], []), gid)
            max_turns = _max_turns(group.policy, tier)
            world = types.SimpleNamespace(store=store, gid=gid, known=known, max_turns=max_turns)
            steps = [_step(rng, world, n) for n in range(rng.randint(1, 5))]
            return {"seed_sql": seed, "max_turns": max_turns, "steps": steps}
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 10_303)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "The SPEC 10.3 loop guard's trip as the Python engine runs it (Engine._loop_guard, "
            "_guard_failed, _received_hop, _reset_loop_guard), on a copy of "
            "testdata/data-dir/daemon.sqlite3 seeded with the group's loop_guard policy, a "
            "restricted tier, an ending connection (the pause refused), the guard's keys and "
            "the hops the group knows: for each step, the loop_guard event's data, the "
            "control.pause queued, and the guard's keys after it."
        ),
        "cases": [_case(gen, rng) for _ in range(40)],
    }
