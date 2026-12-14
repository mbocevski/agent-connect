"""Write the held-message vectors: what the Python runtime keeps of the
messages held for the human's approval and of a group's safety settings
(SPEC 10.2), so the Rust runtime (ADR-011, phase 2g) can be checked against
them.

* ``testdata/runtime-held-store.json``: the store's ``held`` and
  ``group_safety`` tables (``agentconnect.store``: ``add_held``, ``held``,
  ``held_items``, ``set_held_status``, ``held_load``, ``safety_overrides``
  and ``set_safety_overrides``), call by call on a copy of the
  data-directory fixture, with the rows as stored
  (``runtime/tests/held_store_vectors.rs``).
* ``testdata/runtime-held-routes.json``: holding a message and the human's
  routes for it (``Engine``: ``_new_hold``, ``_hold_inbound``,
  ``_hold_outbound``, ``held_messages``, ``held_message``,
  ``approve_message``, ``reject_message``, ``_drop_group_holds``, and
  ``expire_held`` with ``_set_aside`` over rows that can't be read), the
  real methods over a stand-in engine and the real store, story by story:
  each answer or refusal, every call outside the store in order, the events
  to notify and the ``held`` rows (``runtime/tests/held_routes_vectors.rs``).
* ``testdata/runtime-held-safety.json``: the safety routes
  (``Engine.safety_settings``, ``update_safety``) over the real
  ``SafetyPolicy`` defaults and store: each answer or refusal and the
  ``group_safety`` rows (``runtime/tests/held_safety_vectors.rs``).

``daemon/tests/test_held_vectors.py`` recomputes every answer, so the files
can't drift from the Python.

usage: gen_held_vectors.py [--check]
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import random
import shutil
import sys
import tempfile
import types
from collections.abc import Generator
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from agentconnect.clock import FakeClock
from agentconnect.policy import SafetyPolicy, Settings
from agentconnect.runtime.engine import DaemonError, Engine

if TYPE_CHECKING:
    from agentconnect.adapter import Delivery
    from agentconnect.store import GroupRow

ROOT = Path(__file__).resolve().parents[1]
STORE_OUT = ROOT / "testdata" / "runtime-held-store.json"
SEED = 2026_12_06
START = 1_735_689_600  # 2025-01-01T00:00:00Z, the fake clocks' start
STEPS = 300

GROUPS = ("gHELDAAAAAAAAAAAAAAAAA", "gHELDBBBBBBBBBBBBBBBBB")
SENDERS = ("ac:v0:alice", "ac:v0:bob", "ac:v0:éve")
INSTANCES = ("", "i-1", "i-2")
STATUSES = ("pending", "approved", "rejected", "expired", "dropped")
KNOBS = ("approve_inbound", "approve_outbound", "max_message_bytes", "approval_ttl_secs")
TABLES = {"held": "hold_id", "group_safety": "group_id"}


def _tables(store: Any) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    return {
        t: [list(row) for row in db.execute(f"SELECT * FROM {t} ORDER BY {order}")]  # noqa: S608
        for t, order in TABLES.items()
    }


def _hold_id(rng: random.Random, store: Any) -> str:
    """A hold id: one already stored, now and then, else a new one."""
    kept = [str(r[0]) for r in store._db.execute("SELECT hold_id FROM held")]
    if kept and rng.random() < 0.5:
        return rng.choice(kept)
    return "h" + rng.randbytes(6).hex()


def _payload(rng: random.Random) -> Any:
    """A queued send, as the outbox keeps one: nested, in key order, with
    text no ASCII escape spells the same."""
    body = {"text": rng.choice(["hi", "héllo ✓", "a\nb", ""]), "n": rng.randint(-3, 9)}
    if rng.random() < 0.3:
        body["parts"] = [{"kind": "text", "x": rng.random() < 0.5}, None, 1.5]
    return {
        "msg_id": "m" + rng.randbytes(4).hex(),
        "inner": {"kind": "a2a.message", "body": body},
        "hop": rng.randint(0, 3),
    }


def _item(rng: random.Random, store: Any, now: int) -> dict[str, Any]:
    direction = rng.choice(["in", "out"])
    item: dict[str, Any] = {
        "hold_id": _hold_id(rng, store),
        "group_id": rng.choice(GROUPS),
        "direction": direction,
        "sender": rng.choice(SENDERS),
        "msg_id": "m" + rng.randbytes(4).hex(),
        "kind": rng.choice(["a2a.message", "a2a.task_update", "a2a.agent_card"]),
        "size": rng.randint(0, 5000),
        "task_id": rng.choice([None, None, "t1", "t2"]),
        "created_at": now,
        "expires_at": now + rng.choice([0, 60, 3600]),
    }
    if rng.random() < 0.8:
        item["instance"] = rng.choice(INSTANCES)
    if direction == "in":
        item["inbox_seq"] = rng.choice([None, rng.randint(1, 50)])
    else:
        item["payload"] = _payload(rng)
    return item


def _overrides(rng: random.Random) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for knob in rng.sample(KNOBS, rng.randint(0, 3)):
        out[knob] = rng.choice([True, False, 0, 4096, 86_400])
    if rng.random() < 0.3:
        out["senders"] = {rng.choice(SENDERS): {"msgs_per_min": rng.randint(1, 60)}}
    return out


def _op(rng: random.Random, store: Any, now: int) -> dict[str, Any]:  # noqa: PLR0911
    """One store call on the held and safety tables, with random arguments,
    and what it answered."""
    op = rng.choice(
        ["add_held"] * 5
        + ["set_held_status"] * 3
        + ["held", "held_items", "held_load", "safety_overrides"] * 2
        + ["set_safety_overrides"] * 2
    )
    if op == "add_held":
        item = _item(rng, store, now)
        store.add_held(item)
        return {"op": op, "args": {"item": item}}
    if op == "set_held_status":
        hold_id = _hold_id(rng, store)
        status = rng.choice(STATUSES[1:])
        result = store.set_held_status(hold_id, status)
        return {"op": op, "args": {"hold_id": hold_id, "status": status}, "result": result}
    if op == "held":
        hold_id = _hold_id(rng, store)
        return {"op": op, "args": {"hold_id": hold_id}, "result": store.held(hold_id)}
    if op == "held_items":
        status = rng.choice(STATUSES)
        return {"op": op, "args": {"status": status}, "result": store.held_items(status)}
    if op == "held_load":
        args = {
            "group_id": rng.choice(GROUPS),
            "direction": rng.choice(["in", "out"]),
            "instance": rng.choice(INSTANCES),
            "identity": rng.choice(SENDERS),
        }
        return {"op": op, "args": args, "result": list(store.held_load(**args))}
    group = rng.choice(GROUPS)
    if op == "safety_overrides":
        return {"op": op, "args": {"group_id": group}, "result": store.safety_overrides(group)}
    overrides = _overrides(rng)
    store.set_safety_overrides(group, overrides)
    return {"op": op, "args": {"group_id": group, "overrides": overrides}}


def store_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s held and safety calls on a copy of the
    data-directory fixture, for ``testdata/runtime-held-store.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            for i in range(STEPS):
                step = _op(rng, store, START + i)
                step.setdefault("result", None)
                if i % 20 == 19:
                    step["tables"] = _tables(store)
                steps.append(step)
            steps.append({"op": "end", "args": {}, "result": None, "tables": _tables(store)})
        finally:
            store.close()
    return {"steps": steps}


# -- the human's routes (Engine: _new_hold ... approve_message) -----------------

ROUTES_OUT = ROOT / "testdata" / "runtime-held-routes.json"
ME, MY_INSTANCE = "ac:v0:me", "i-me"
G1, G2 = GROUPS


def _dumps(value: Any) -> str:
    return json.dumps(value)


class HeldEngine:
    """The engine as its held-message methods see it: the real store, the
    real methods (bound below), and every effect outside the store written
    to ``calls``. The world (now, the approval window, the inbox rows'
    messages, the groups' status) is the scenario's."""

    def __init__(self, store: Any, world: dict[str, Any]) -> None:
        self.store, self.world = store, world
        self.calls: list[list[Any]] = []
        self.notified: list[Any] = []
        self.me = ME
        self.instance = types.SimpleNamespace(instance_id_hex=MY_INSTANCE)
        self._batch = None
        calls = self.calls
        self.safety = types.SimpleNamespace(
            settings=lambda _g: types.SimpleNamespace(approval_ttl_secs=world["ttl"]),
            transcribe=lambda g, d, s, m, inner: calls.append(
                ["transcribe", g, d, s, m, _dumps(inner)]
            ),
            decide_task=lambda g, s, t, *, approved: calls.append(
                ["decide_task", g, s, t, approved]
            ),
            audit=lambda g, d, **kw: calls.append(
                ["audit", g, d, kw["sender"], kw["msg_id"], kw["kind"], kw["size"], kw["decision"]]
            ),
        )
        self._held_wake = types.SimpleNamespace(set=lambda: calls.append(["wake"]))
        self._delivery_wake = types.SimpleNamespace(set=lambda: calls.append(["released"]))
        # The store's reads of what the scenario holds outside these tables.
        store.inbox_row = lambda seq: (
            None
            if str(seq) not in world["inbox"]
            else types.SimpleNamespace(
                seq=seq,
                state=world["inbox"][str(seq)]["state"],
                delivery={"inner": world["inbox"][str(seq)]["inner"]},
            )
        )
        store.set_inbox_state = self._set_inbox_state
        store.inbox_row_state = lambda seq: world["inbox"].get(str(seq), {}).get("state")
        # A decision another call commits between the route's check and its
        # own transaction: applied as the transaction begins, outside it.
        real_set, real_tx = store.set_held_status, store.tx

        @contextlib.contextmanager
        def tx() -> Generator[Any]:
            for hold_id, first in list(world["decided_elsewhere"].items()):
                real_set(hold_id, first)
            world["decided_elsewhere"].clear()
            with real_tx() as db:
                yield db

        store.tx = tx
        store.inbox_seq = lambda _mailbox, msg_id: world["seqs"].get(msg_id)
        store.group = lambda g: (
            None
            if g not in world["groups"]
            else types.SimpleNamespace(group_id=g, status=world["groups"][g])
        )

    def now(self) -> int:
        return int(self.world["now"])

    def _set_inbox_state(self, seq: int, state: str) -> None:
        self.calls.append(["set_inbox_state", seq, state])
        self.world["inbox"][str(seq)]["state"] = state

    def _pulse(self) -> None:
        pass

    def _checkpoint_decided(self) -> None:
        self.calls.append(["checkpoint"])

    def _notify_soon(self, events: list[Any]) -> None:
        self.notified.extend(events)

    async def _notify(self, event: Any) -> None:
        self.notified.append(event)

    def _record(self, group_id: str, kind: str, cause: str, data: dict[str, Any]) -> Any:
        self.calls.append(["record", group_id, kind, cause, _dumps(data)])
        return {"recorded": cause}

    async def emit(self, group_id: str, kind: str, *, cause: str, **data: Any) -> None:
        self.notified.append(self._record(group_id, kind, cause, data))

    def _enqueue(self, _kind: str, group_id: str, payload: dict[str, Any]) -> None:
        self.calls.append(["enqueue", group_id, _dumps(payload)])

    def _release_inbound(self, item: dict[str, Any]) -> None:
        self.calls.append(["release", item["hold_id"]])
        self.safety.transcribe(
            item["group_id"], "in", item["sender"], item["msg_id"], {"released": item["hold_id"]}
        )


for _name in (
    "_hold_id",
    "_held_event",
    "_new_hold",
    "_hold_inbound",
    "_hold_outbound",
    "held_messages",
    "_pending_hold",
    "_held_inner",
    "held_message",
    "approve_message",
    "_task_holds",
    "_audit_hold",
    "_drop_hold",
    "reject_message",
    "_drop_group_holds",
    "_already_decided",
    "expire_held",
    "_set_aside",
):
    setattr(HeldEngine, _name, getattr(Engine, _name))


def _held_rows(store: Any) -> list[list[Any]]:
    return [list(r) for r in store._db.execute("SELECT * FROM held ORDER BY hold_id")]


class RoutesScenario:
    def __init__(self, store: Any) -> None:
        self.world: dict[str, Any] = {
            "now": START,
            "ttl": 3600,
            "inbox": {},
            "seqs": {},
            "groups": {G1: "active", G2: "active"},
            "decided_elsewhere": {},
        }
        self.engine = HeldEngine(store, self.world)
        self.store = store
        self.steps: list[dict[str, Any]] = []
        self.shown: dict[str, Any] | None = None
        self.rows: list[list[Any]] = []

    def _step(self, op: str, args: dict[str, Any], run: Any) -> Any:
        world = json.loads(json.dumps(self.world))
        try:
            result: Any = {"ok": run()}
        except DaemonError as err:
            result = {"error": [err.code, str(err)]}
        step: dict[str, Any] = {"op": op, "args": args, "result": json.loads(json.dumps(result))}
        step["calls"], step["events"] = self.engine.calls[:], self.engine.notified[:]
        self.engine.calls.clear()
        self.engine.notified.clear()
        if world != self.shown:
            step["world"] = self.shown = world
        rows = _held_rows(self.store)
        if rows != self.rows:
            step["held"] = self.rows = rows
        self.steps.append(step)
        return result

    def hold_in(
        self, group: str, sender: str, msg_id: str, inner: dict[str, Any], seq: int
    ) -> None:
        self.world["inbox"][str(seq)] = {"inner": inner, "state": "held"}
        self.world["seqs"][msg_id] = seq
        delivery = types.SimpleNamespace(
            inner=inner,
            msg_id=msg_id,
            sender=types.SimpleNamespace(identity=sender, instance_id="i-" + sender[-3:]),
        )
        size = len(_dumps(inner))
        args = {
            "group_id": group,
            "sender": sender,
            "instance": "i-" + sender[-3:],
            "msg_id": msg_id,
            "inner": inner,
            "size": size,
            "inbox_seq": seq,
        }
        group_row = types.SimpleNamespace(group_id=group)
        self._step(
            "hold_in",
            args,
            lambda: asyncio.run(
                Engine._hold_inbound(
                    cast("Engine", self.engine),
                    cast("GroupRow", group_row),
                    "mb",
                    cast("Delivery", delivery),
                    size,
                )
            ),
        )

    def hold_out(self, group: str, msg_id: str, inner: dict[str, Any]) -> None:
        payload = {"msg_id": msg_id, "inner": inner, "hop": 0}
        size = len(_dumps(inner))
        args = {"group_id": group, "payload": payload, "size": size}
        group_row = types.SimpleNamespace(group_id=group)
        self._step(
            "hold_out",
            args,
            lambda: self.engine.notified.extend(
                Engine._hold_outbound(
                    cast("Engine", self.engine), cast("GroupRow", group_row), payload, size
                )
            ),
        )

    def hold_id(self, group: str, direction: str, msg_id: str) -> str:
        return str(Engine._hold_id(cast("Engine", self.engine), group, direction, msg_id))

    def listing(self, direction: str | None = None) -> None:
        self._step(
            "held_messages",
            {"direction": direction},
            lambda: Engine.held_messages(cast("Engine", self.engine), direction, set_aside=True),
        )

    def corrupt(self, hold_id: str, column: str, value: str) -> None:
        """Write a value no reader can interpret into a held row."""

        def write() -> None:
            self.store._db.execute(
                f"UPDATE held SET {column} = ? WHERE hold_id = ?",  # noqa: S608 - the story's
                (value, hold_id),
            )

        self._step("corrupt", {"hold_id": hold_id, "column": column, "value": value}, write)

    def expire(self) -> None:
        self._step(
            "expire",
            {},
            lambda: asyncio.run(Engine.expire_held(cast("Engine", self.engine))),
        )

    def view(self, hold_id: str) -> None:
        self._step(
            "held_message",
            {"hold_id": hold_id},
            lambda: Engine.held_message(cast("Engine", self.engine), hold_id),
        )

    def approve(self, hold_id: str) -> None:
        self._step(
            "approve",
            {"hold_id": hold_id},
            lambda: Engine.approve_message(cast("Engine", self.engine), hold_id),
        )

    def reject(self, hold_id: str) -> None:
        self._step(
            "reject",
            {"hold_id": hold_id},
            lambda: asyncio.run(Engine.reject_message(cast("Engine", self.engine), hold_id)),
        )

    def drop_group(self, group: str) -> None:
        self._step(
            "drop_group",
            {"group_id": group},
            lambda: asyncio.run(Engine._drop_group_holds(cast("Engine", self.engine), group)),
        )


def _msg(text: str, **extra: Any) -> dict[str, Any]:
    return {"kind": "a2a.message", "body": {"text": text}, **extra}


def _task(task_id: str, state: str) -> dict[str, Any]:
    return {
        "kind": "a2a.task_status",
        "body": {"taskId": task_id, "status": {"state": state}},
    }


def _story_both_ways(s: RoutesScenario) -> None:
    """A peer's message and the agent's own send held, listed, viewed and
    approved; a second approval, and a view once decided, are refused."""
    s.hold_in(G1, "ac:v0:alice", "m-in", _msg("héllo", to=[ME], reply_to="m0"), 1)
    s.hold_out(G1, "m-out", _msg("reply", addressee="ac:v0:alice"))
    s.listing()
    s.listing("in")
    s.listing("out")
    hin, hout = s.hold_id(G1, "in", "m-in"), s.hold_id(G1, "out", "m-out")
    s.view(hin)
    s.view(hout)
    s.view("nope")
    s.approve(hout)
    s.approve(hin)
    s.approve(hin)
    s.view(hin)
    s.listing()
    # Held again (a replayed journal entry): the decided row stays.
    s.hold_in(G1, "ac:v0:alice", "m-in", _msg("héllo"), 1)
    s.listing()


def _story_windows(s: RoutesScenario) -> None:
    """An item past its window isn't listed, viewed or approved, though the
    timer hasn't dropped it; one inside it still is. A held message whose
    inbox row is gone shows an empty body."""
    s.hold_in(G1, "ac:v0:bob", "m-1", _msg("one"), 3)
    s.world["ttl"] = 60
    s.hold_in(G1, "ac:v0:bob", "m-2", _msg("two"), 4)
    s.world["now"] = START + 60
    s.listing()
    h1, h2 = s.hold_id(G1, "in", "m-1"), s.hold_id(G1, "in", "m-2")
    s.view(h2)
    s.approve(h2)
    del s.world["inbox"]["3"]
    s.view(h1)
    s.world["now"] = START + 3599
    s.view(h1)
    s.world["now"] = START + 3600
    s.view(h1)


def _story_tasks(s: RoutesScenario) -> None:
    """Approving a task's first update approves its updates held behind it,
    the same sender's only; rejecting another's first drops its queued
    updates with it. A group no longer active can't approve."""
    s.hold_in(G1, "ac:v0:alice", "t-1", _task("T1", "working"), 10)
    s.hold_in(G1, "ac:v0:alice", "t-2", _task("T1", "input-required"), 11)
    s.hold_in(G1, "ac:v0:bob", "t-3", _task("T1", "working"), 12)
    s.hold_in(G1, "ac:v0:alice", "t-4", _task("T1", "completed"), 13)
    # One of the queued updates is decided meanwhile: it isn't released.
    s.world["decided_elsewhere"][s.hold_id(G1, "in", "t-4")] = "rejected"
    s.approve(s.hold_id(G1, "in", "t-1"))
    s.listing()
    s.hold_in(G1, "ac:v0:bob", "t-5", _task("T1", "completed"), 14)
    s.reject(s.hold_id(G1, "in", "t-3"))
    s.listing()
    # Two tasks of one sender: approving the first's first update leaves
    # the second's updates held.
    s.hold_in(G1, "ac:v0:alice", "u-1", _task("T2", "working"), 16)
    s.hold_in(G1, "ac:v0:alice", "u-2", _task("T3", "working"), 17)
    s.hold_in(G1, "ac:v0:alice", "u-3", _task("T3", "completed"), 18)
    s.hold_in(G1, "ac:v0:alice", "u-4", _task("T2", "completed"), 19)
    s.approve(s.hold_id(G1, "in", "u-1"))
    s.listing()
    s.hold_in(G2, "ac:v0:alice", "g2", _msg("x"), 15)
    s.world["groups"][G2] = "closed"
    s.approve(s.hold_id(G2, "in", "g2"))
    del s.world["groups"][G2]
    s.approve(s.hold_id(G2, "in", "g2"))


def _story_reject_and_group_gone(s: RoutesScenario) -> None:
    """Rejected: an inbound one silently, an outbound one fails its send.
    The group ends: its held messages go, the agent's sends with
    group_gone, the other group's stay. An inner with no kind is held under
    "None"."""
    s.hold_in(G1, "ac:v0:alice", "r-in", _msg("x"), 20)
    s.hold_out(G1, "r-out", _msg("y"))
    s.reject(s.hold_id(G1, "in", "r-in"))
    s.reject(s.hold_id(G1, "out", "r-out"))
    s.reject(s.hold_id(G1, "out", "r-out"))
    # Decided by a concurrent call after the route's check: the answer says
    # what happened to it, never a decision that didn't take place. An
    # approval that lost to a reject; a reject that lost to an approval (the
    # message was released: never "rejected"); a reject that lost to a
    # reject, which is rejected.
    for msg_id, first, decide in (
        ("race-1", "rejected", s.approve),
        ("race-2", "approved", s.reject),
        ("race-3", "rejected", s.reject),
    ):
        s.hold_in(G1, "ac:v0:alice", msg_id, _msg("x"), 22)
        s.world["decided_elsewhere"][s.hold_id(G1, "in", msg_id)] = first
        decide(s.hold_id(G1, "in", msg_id))
    s.hold_in(G1, "ac:v0:bob", "d-in", {"body": {"text": "no kind"}}, 21)
    s.hold_in(G2, "ac:v0:bob", "n-in", {"kind": 5, "body": {}}, 23)
    s.hold_out(G1, "d-out", _msg("z"))
    s.hold_out(G2, "keep", _msg("w"))
    s.drop_group(G1)
    s.listing()


def _story_set_aside(s: RoutesScenario) -> None:
    """Rows that can't be read (a payload that isn't JSON, a size that isn't a
    number) are set aside on the next expiry pass, within their window or
    not: status failed, an inbound one's inbox row dropped, held_set_aside
    for the human. Every other item due still expires. The human's listing
    shows them last, with what could be read and approvable false; reading,
    approving or rejecting one is refused set_aside. A second pass changes
    nothing."""
    s.hold_in(G1, "ac:v0:alice", "a-1", _msg("one"), 30)
    s.hold_out(G1, "a-2", _msg("two"))
    s.hold_in(G2, "ac:v0:bob", "a-3", _msg("three"), 31)
    s.world["ttl"] = 7200
    s.hold_out(G2, "a-4", _msg("four"))
    h1, h2 = s.hold_id(G1, "in", "a-1"), s.hold_id(G1, "out", "a-2")
    h3, h4 = s.hold_id(G2, "in", "a-3"), s.hold_id(G2, "out", "a-4")
    s.corrupt(h2, "payload", "not json")
    s.corrupt(h3, "size", "big")
    s.listing()
    s.world["now"] = START + 3600
    s.expire()
    s.listing()
    s.listing("in")
    s.listing("out")
    s.view(h2)
    s.approve(h3)
    s.reject(h2)
    s.view(h4)
    s.view(h1)
    s.expire()
    s.listing()


ROUTE_STORIES = (
    _story_both_ways,
    _story_windows,
    _story_tasks,
    _story_reject_and_group_gone,
    _story_set_aside,
)


def routes_vectors() -> dict[str, Any]:
    """The real Engine's held-message methods over a stand-in engine and the
    real store, for ``testdata/runtime-held-routes.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    scenarios = []
    for story in ROUTE_STORIES:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = Store(path, key)
            try:
                s = RoutesScenario(store)
                story(s)
                name = story.__name__.removeprefix("_story_")
                scenarios.append({"name": name, "steps": s.steps})
            finally:
                store.close()
    return {"scenarios": scenarios}


# -- the safety settings' routes (Engine.safety_settings, update_safety) ------

SAFETY_OUT = ROOT / "testdata" / "runtime-held-safety.json"


class SafetyEngine:
    """The engine as its safety routes see it: the real ``SafetyPolicy`` (its
    defaults) over the real store, the groups' status from the world."""

    def __init__(self, store: Any, world: dict[str, Any]) -> None:
        self.store = store
        store.group = lambda g: (
            None
            if g not in world["groups"]
            else types.SimpleNamespace(group_id=g, status=world["groups"][g])
        )
        self.safety = SafetyPolicy(Settings(), store, FakeClock())


for _name in ("_group_or_raise", "safety_settings", "update_safety"):
    setattr(SafetyEngine, _name, getattr(Engine, _name))


def safety_vectors() -> dict[str, Any]:
    """The real Engine's safety routes, for ``testdata/runtime-held-safety.json``:
    a scripted run of reads, changes, refusals and clears."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    world: dict[str, Any] = {"groups": {G1: "active", G2: "closed"}}
    alice = "ac:v0:alice"
    calls: list[tuple[str, str, dict[str, Any], str | None]] = [
        ("show", G1, {}, None),
        ("update", G1, {"require_approval": "inbound", "approval_ttl_secs": 600}, None),
        ("update", G1, {"sender_per_minute": 5, "max_message_bytes": 4096}, alice),
        ("update", G1, {"sender_per_minute": 9}, "ac:v0:éve"),
        ("show", G1, {}, None),
        ("update", G1, {"approval_ttl_secs": None}, None),
        ("update", G1, {"sender_per_minute": None}, alice),
        ("update", G1, {"require_approval": "sometimes"}, None),
        ("update", G1, {"approval_ttl_secs": -1}, None),
        ("update", G1, {"approval_ttl_secs": True}, None),
        ("update", G1, {"no_such_knob": 1}, None),
        ("update", G1, {"group_per_minute": 10}, alice),
        ("update", G1, {"frame_text": False, "transcript": True}, None),
        ("update", G2, {"frame_text": False}, None),
        ("show", G2, {}, None),
        ("show", "gNONE", {}, None),
        ("update", G1, {"require_approval": None, "frame_text": None, "transcript": None}, None),
        ("update", G1, {"max_message_bytes": None}, alice),
        ("update", G1, {"sender_per_minute": None}, "ac:v0:éve"),
        ("show", G1, {}, None),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        engine = SafetyEngine(store, world)
        steps = []
        try:
            for op, group, changes, sender in calls:
                try:
                    if op == "show":
                        result: Any = {"ok": Engine.safety_settings(cast("Engine", engine), group)}
                    else:
                        result = {
                            "ok": Engine.update_safety(
                                cast("Engine", engine), group, changes, sender
                            )
                        }
                except DaemonError as err:
                    result = {"error": [err.code, str(err)]}
                rows = [list(r) for r in store._db.execute("SELECT * FROM group_safety")]
                args = {"group_id": group, "changes": changes, "sender": sender}
                steps.append({"op": op, "args": args, "result": result, "rows": rows})
        finally:
            store.close()
    return {"world": [world], "steps": steps}


def _compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (key, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        lines.append(f"{json.dumps(key)}: [")
        lines.extend(
            _compact(case) + ("," if j < len(value) - 1 else "") for j, case in enumerate(value)
        )
        lines.append("]" + comma)
    lines.append("}")
    return "\n".join(lines) + "\n"


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {
        STORE_OUT: render(store_vectors()),
        ROUTES_OUT: render(routes_vectors()),
        SAFETY_OUT: render(safety_vectors()),
    }


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_held_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
