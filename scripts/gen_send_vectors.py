"""Write the send vectors: what the Python runtime's send path answers for a
fixed set of inputs, so the Rust runtime (ADR-011, phase 2b) can be checked
against them.

* ``testdata/runtime-outbox.json``: the store's outbox (``agentconnect.store``),
  call by call on a copy of the data-directory fixture, with the rows as
  stored (``runtime/tests/outbox_vectors.rs``).
* ``testdata/runtime-outbox-schedule.json``: which outbox row goes next and
  when, through the engine's own methods (``Engine._next_row``,
  ``_app_messages_held``, ``_postpone``, ``_refused_for_now``,
  ``_pause_outbox``, ``_outbox_idle``) over a stand-in engine and a real store
  (``runtime/tests/outbox_schedule_vectors.rs``).
* ``testdata/runtime-send-app.json``: sealing and sending an application
  message's row, through the engine's own methods (``Engine._run_app``,
  ``_cadence_update``, ``_sas_unsealable``, ``_refused_for_now``) over a
  recording stand-in engine: every call it makes, in order, with what it
  passed and was answered, and how the run ended
  (``runtime/tests/send_app_vectors.rs``).

``daemon/tests/test_send_vectors.py`` recomputes every answer, so the files
can't drift from the Python.

usage: gen_send_vectors.py [--check]
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import random
import shutil
import sys
import tempfile
import types
from pathlib import Path
from typing import Any, override

ROOT = Path(__file__).resolve().parents[1]
OUTBOX_OUT = ROOT / "testdata" / "runtime-outbox.json"
SCHEDULE_OUT = ROOT / "testdata" / "runtime-outbox-schedule.json"
SEND_APP_OUT = ROOT / "testdata" / "runtime-send-app.json"
SEED = 2026_12_05
START = 1_735_689_600  # 2025-01-01T00:00:00Z, the fake clocks' start
GROUP = "fIdXQ_h9VnIUKzSKeIp6xw"  # the data-directory fixture's group (testdata/data-dir.json)
OTHER_GROUP = "g2AAAAAAAAAAAAAAAAAAAA"
BAD_GROUP = "g4"


# -- the store's outbox ---------------------------------------------------------

OUTBOX_KINDS = ("app", "commit", "proposal", "frame")
OUTBOX_STATES = ("queued", "done", "failed")
FRAME_TYPES = ("group.create", "group.delete", "join", "invite.consume", "knock", "send")
# Weighted: the Adds and removals the store's own queries look for come up more.
INTENTS = (
    *("add", "knock_add", "remove") * 2,
    *("remove_instances", "update", "policy"),
)
IDENTITIES = ("ac:v0:alice", "ac:v0:bob")
REQUESTS = ("r1", "r2", "r3")


def _msg_id(rng: random.Random) -> Any:
    """A message id, now and then one the store must take as it is: empty,
    a number, or missing (``None``)."""
    roll = rng.random()
    if roll < 0.05:
        return ""
    if roll < 0.08:
        return rng.choice([0, 7])
    if roll < 0.12:
        return None
    return f"m{rng.randint(0, 30)}"


def _group_ref(rng: random.Random) -> Any:
    """A group id inside a frame, now and then one of another JSON type, as
    the lanes read it."""
    roll = rng.random()
    if roll < 0.4:
        return rng.choice([5, 1.5, 1e20, True, ["x"], {"g": 1}])
    return rng.choice([GROUP, OTHER_GROUP, "g3"])


def _intent(rng: random.Random) -> dict[str, Any]:
    intent: dict[str, Any] = {"type": rng.choice(INTENTS)}
    if rng.random() < 0.7:
        intent["request_id"] = rng.choice(REQUESTS)
    if rng.random() < 0.9:
        intent["identity"] = rng.choice(IDENTITIES)
    return intent


def _payload(rng: random.Random, kind: str) -> dict[str, Any]:
    """A payload as the engine queues one of ``kind``, with fields left out,
    repeated or of the wrong type now and then."""
    payload: dict[str, Any] = {}
    msg_id = _msg_id(rng)
    if msg_id is not None:
        payload["msg_id"] = msg_id
    if kind == "app":
        payload["inner"] = {"parts": [{"kind": "text", "text": f"hello {rng.randint(0, 9)}"}]}
        if rng.random() < 0.2:
            payload["sas"] = {"run": f"run{rng.randint(0, 3)}"}
        if rng.random() < 0.1:
            payload["floor"] = True
    elif kind == "commit":
        payload["intent"] = _intent(rng)
    elif kind == "frame":
        frame: dict[str, Any] = {}
        if rng.random() < 0.9:
            frame["t"] = rng.choice(FRAME_TYPES)
        if rng.random() < 0.4:
            frame["group_id"] = _group_ref(rng)
        if rng.random() < 0.3:
            frame["env"] = {"group_id": _group_ref(rng), "msg_id": _msg_id(rng)}
        payload["frame"] = frame if rng.random() < 0.95 else "frame"
    if kind != "frame" and rng.random() < 0.4:
        env_msg = _msg_id(rng)
        env: Any = {"ct": "AAAA", "epoch": rng.randint(0, 5)}
        if env_msg is not None:
            env["msg_id"] = env_msg
        payload["env"] = env if rng.random() < 0.9 else "env"
    return payload


def _outbox_tables(store: Any) -> list[list[Any]]:
    db = store._db  # the vectors read the rows as stored
    return [list(row) for row in db.execute("SELECT * FROM outbox ORDER BY seq")]


def _outbox_row(row: Any) -> Any:
    if row is None:
        return None
    return {
        "seq": row.seq,
        "kind": row.kind,
        "group_id": row.group_id,
        "payload": json.dumps(row.payload),
        "state": row.state,
    }


def _outbox_op(rng: random.Random, store: Any, now: int) -> dict[str, Any]:
    """One store call on the outbox, with random arguments, and what it
    answered (or the name of the error it raised)."""
    seqs = [s for (s,) in store._db.execute("SELECT seq FROM outbox")] or [0]
    seq = rng.choice([*seqs, max(seqs) + 1])
    op = rng.choice(
        ["enqueue"] * 6
        + ["update"] * 3
        + ["queued_removals", "knock_add_built", "fail_queued_add", "lanes"]
        + [
            "next",
            "lanes",
            "row",
            "outbox",
            "state_of",
            "fail_queued_add",
            "knock_add_built",
            "drop_queued_sas",
            "queued_removals",
        ]
    )
    args: dict[str, Any]
    if op == "enqueue":
        kind = rng.choice([*OUTBOX_KINDS, "commit", "frame"])
        group = rng.choice([GROUP, OTHER_GROUP, None]) if kind != "frame" else None
        payload = _payload(rng, kind)
        if kind == "commit" and rng.random() < 0.05:
            # A commit with no intent, or one that isn't an object: kept
            # apart, so only the removals asked of its group fail on it.
            group = BAD_GROUP
            payload.pop("intent") if rng.random() < 0.5 else payload.update(intent="x")
        args = {"kind": kind, "group_id": group, "payload": json.dumps(payload), "now": now}
        call: Any = lambda: store.enqueue(kind, group, payload, now)  # noqa: E731
    elif op == "update":
        kinds = [k for (k,) in store._db.execute("SELECT kind FROM outbox WHERE seq = ?", (seq,))]
        new = _payload(rng, (kinds or ["app"])[0]) if rng.random() < 0.5 else None
        state = rng.choice([*OUTBOX_STATES, None]) if new is not None else rng.choice(OUTBOX_STATES)
        args = {"seq": seq, "payload": None if new is None else json.dumps(new), "state": state}
        call = lambda: store.update_outbox(seq, payload=new, state=state)  # noqa: E731
    elif op == "next":
        args, call = {}, lambda: _outbox_row(store.next_outbox())
    elif op == "lanes":
        args, call = {}, lambda: [list(lane) for lane in store.outbox_lanes()]
    elif op == "row":
        args, call = {"seq": seq}, lambda: _outbox_row(store.outbox_row(seq))
    elif op == "outbox":
        state = rng.choice(OUTBOX_STATES)
        args, call = {"state": state}, lambda: [_outbox_row(r) for r in store.outbox(state)]
    elif op == "state_of":
        msg_id = f"m{rng.randint(0, 30)}" if rng.random() < 0.9 else rng.choice(["", "0", "7"])
        args, call = {"msg_id": msg_id}, lambda: store.outbox_state_of(msg_id)
    elif op in ("fail_queued_add", "knock_add_built"):
        request = rng.choice(REQUESTS)
        method = getattr(store, op)
        args, call = {"request_id": request}, lambda: method(request)
    elif op == "drop_queued_sas":
        args, call = {}, store.drop_queued_sas
    else:
        group = rng.choice([GROUP, OTHER_GROUP] * 5 + [BAD_GROUP])
        identity = rng.choice(IDENTITIES)
        args = {"group_id": group, "identity": identity}
        call = lambda: [_outbox_row(r) for r in store.queued_removals(group, identity)]  # noqa: E731
    return _answer(op, args, call)


def _answer(op: str, args: dict[str, Any], call: Any) -> dict[str, Any]:
    try:
        return {"op": op, "args": args, "result": call()}
    except Exception as e:
        return {"op": op, "args": args, "error": type(e).__name__}


def _scripted(store: Any, now: int) -> list[dict[str, Any]]:
    """Calls whose rarer answers the random ones may miss: a built and an
    unbuilt Add of each kind, a ceremony message dropped, a removal found,
    and an answered row's payload scrubbed down to each id it may keep."""
    steps: list[dict[str, Any]] = []

    def enqueue(kind: str, group: str | None, payload: dict[str, Any]) -> None:
        args = {"kind": kind, "group_id": group, "payload": json.dumps(payload), "now": now}
        steps.append(_answer("enqueue", args, lambda: store.enqueue(kind, group, payload, now)))

    def ask(op: str, args: dict[str, Any], call: Any) -> None:
        steps.append(_answer(op, args, call))

    env = {"ct": "AAAA", "epoch": 1, "msg_id": "e1"}
    enqueue("commit", GROUP, {"intent": {"type": "knock_add", "request_id": "k1"}, "env": env})
    enqueue("commit", GROUP, {"intent": {"type": "knock_add", "request_id": "k2"}})
    enqueue("commit", GROUP, {"intent": {"type": "add", "request_id": "k3"}, "env": env})
    enqueue("commit", GROUP, {"intent": {"type": "add", "request_id": "k4"}})
    for request in ("k1", "k2", "k3", "k4"):
        ask("knock_add_built", {"request_id": request}, lambda r=request: store.knock_add_built(r))
        ask("fail_queued_add", {"request_id": request}, lambda r=request: store.fail_queued_add(r))
    enqueue("app", GROUP, {"msg_id": "s1", "sas": {"run": "x"}, "inner": {"parts": []}})
    enqueue("app", GROUP, {"msg_id": "s2", "sas": None})
    enqueue("app", GROUP, {"msg_id": "s3"})
    ask("drop_queued_sas", {}, store.drop_queued_sas)
    enqueue("commit", GROUP, {"intent": {"type": "remove_instances", "identity": IDENTITIES[0]}})
    ask(
        "queued_removals",
        {"group_id": GROUP, "identity": IDENTITIES[0]},
        lambda: [_outbox_row(r) for r in store.queued_removals(GROUP, IDENTITIES[0])],
    )
    odd: list[Any] = [5, 1.5, 1e20, 1e-05, 1e16, 2.5e-300, True, ["x"], {"g": 1}]
    for ref in odd:
        enqueue("frame", None, {"frame": {"t": "group.create", "group_id": ref}})
        enqueue("frame", None, {"frame": {"t": "send", "env": {"group_id": ref}}})
    ask("lanes", {}, lambda: [list(lane) for lane in store.outbox_lanes()])
    kept = [
        {"msg_id": "a", "env": {"msg_id": "b"}, "frame": {"t": "join", "x": 1}},
        {"msg_id": "", "env": {"msg_id": ""}},
        {"msg_id": 0, "env": {"msg_id": None}},
        {"msg_id": [], "env": "e"},
        {"msg_id": {}, "env": {"msg_id": 3}, "frame": {"x": 1}},
        {"env": {"msg_id": False}, "frame": "join"},
        {"msg_id": 0.0, "env": {"msg_id": True}, "frame": {"t": None}},
        {"msg_id": -0.0, "env": {"msg_id": "n"}},
        {"msg_id": False, "env": {}},
        {"msg_id": None, "env": {"msg_id": "c"}},
    ]
    for payload in kept:
        enqueue("frame", None, payload)
        seq = int(store._db.execute("SELECT max(seq) FROM outbox").fetchone()[0])
        state = "done" if len(steps) % 2 else "failed"
        given = payload if len(steps) % 3 else None
        args = {"seq": seq, "payload": None if given is None else json.dumps(given), "state": state}
        ask("update", args, lambda s=seq, p=given, st=state: store.update_outbox(s, p, st))
        ask("row", {"seq": seq}, lambda s=seq: _outbox_row(store.outbox_row(s)))
    return steps


def outbox_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s outbox calls on a copy of the data-directory
    fixture, for ``testdata/runtime-outbox.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            steps.extend(_scripted(store, START))
            for i in range(400):
                step = _outbox_op(rng, store, START + i)
                if i % 50 == 49:
                    step["tables"] = _outbox_tables(store)
                steps.append(step)
            steps.append({"op": "end", "args": {}, "result": None, "tables": _outbox_tables(store)})
        finally:
            store.close()
    return {"steps": steps}


# -- which row goes next ----------------------------------------------------------

SCHEDULE_GROUPS = (GROUP, OTHER_GROUP, "g3")
REFUSALS = ("internal", "internal", "internal", "rate_limited", "storage_full", "over_budget")


class _Units(random.Random):
    """A seeded source whose draws are kept, so the Rust side's jitter
    takes the same ones: the backoffs' ``uniform(a, b)`` is ``a + (b - a)
    * random()``."""

    def __init__(self, seed: int) -> None:
        super().__init__(seed)
        self.drawn: list[float] = []
        self.forced: list[float] = []

    @override
    def random(self) -> float:
        unit = self.forced.pop(0) if self.forced else super().random()
        self.drawn.append(unit)
        return unit


class _Clock:
    def __init__(self, millis: int) -> None:
        self.millis = millis
        self.slept: list[float] = []

    def unix_millis(self) -> int:
        return self.millis

    async def sleep_until(self, unix: float, *, deadline: bool = False) -> None:
        del deadline
        self.slept.append(unix)


class _Wake:
    """``_outbox_wake``: nothing new is queued while the idle wait is asked."""

    def __init__(self) -> None:
        self.waited = False

    async def wait(self) -> None:
        self.waited = True

    def clear(self) -> None:
        pass


def _holds(row: Any) -> bool:
    """The stand-in freshness: a stale group holds its application
    messages, ceremony messages excepted."""
    return bool(row.kind == "app" and row.payload.get("sas") is None)


def _engine(store: Any, clock: _Clock, units: _Units, stale: set[str]) -> Any:
    """A stand-in engine with the state the outbox's scheduling uses, and
    the real methods bound to it."""
    from agentconnect.backoff import Backoff  # noqa: PLC0415
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415

    e = types.SimpleNamespace(
        clock=clock,
        store=store,
        options=types.SimpleNamespace(backoff_rng=units),
        link=types.SimpleNamespace(connections=0),
        freshness=types.SimpleNamespace(
            is_stale=lambda g: g.group_id in stale, holds=lambda row, _g: _holds(row)
        ),
        _caught_up=0,
        _throttled_until=0.0,
        _throttle=Backoff(base=1.0, cap=60.0, rng=units),
        _postponed={},
        _refusals={},
        _app_gate=(0, 0.0),
        _app_gate_ends=0.0,
        _outbox_wake=_Wake(),
        _pulse=lambda: None,
    )
    e._app_messages_held = types.MethodType(Engine._app_messages_held, e)
    return e


def _state(e: Any) -> dict[str, Any]:
    return {
        "postponed": [[seq, w.at] for seq, w in sorted(e._postponed.items())],
        "refusals": [[seq, n] for seq, n in sorted(e._refusals.items())],
        "throttled_until": e._throttled_until,
        "app_gate": list(e._app_gate),
        "app_gate_ends": e._app_gate_ends,
    }


def _pick(rng: random.Random, e: Any, last: list[int]) -> tuple[str, dict[str, Any]]:
    """A random step and its arguments."""
    queued = [r.seq for r in e.store.outbox()]
    op = rng.choice(
        ["enqueue"] * 5
        + ["next"] * 8
        + ["tick"] * 4
        + ["postpone"] * 3
        + ["refused"] * 2
        + ["finish"] * 3
        + ["connect", "caught_up", "stale", "pause", "due"]
    )
    if op == "enqueue":
        kind = rng.choice(["app", "app", "commit", "proposal", "frame"])
        group = None if kind == "frame" else rng.choice(SCHEDULE_GROUPS)
        payload: dict[str, Any] = {"msg_id": f"m{rng.randint(0, 99)}"}
        if kind == "app" and rng.random() < 0.15:
            payload["sas"] = {"run": "r"}
        if kind == "frame":
            payload["frame"] = {"t": "join"}
            if rng.random() < 0.4:
                payload["frame"]["group_id"] = rng.choice(SCHEDULE_GROUPS)
        return op, {"kind": kind, "group_id": group, "payload": payload}
    if op == "tick":
        return op, {"millis": rng.choice([0, 1, 250, 999, 1000, 1500, 4000, 30_000, 61_000])}
    if op in ("postpone", "refused", "finish"):
        pool = (last[-1:] if last and rng.random() < 0.7 else []) or queued
        args: dict[str, Any] = {"seq": rng.choice(pool) if pool else 0}
        if op == "refused":
            args["code"] = rng.choice(REFUSALS)
        if op == "finish":
            args["done"] = rng.random() < 0.6
        return op, args
    if op == "stale":
        return op, {"groups": [g for g in SCHEDULE_GROUPS if rng.random() < 0.3]}
    return op, {}


def _apply(  # noqa: PLR0912 - one branch per step
    e: Any, stale: set[str], last: list[int], op: str, args: dict[str, Any]
) -> dict[str, Any]:
    """Run one step of the outbox's scheduling through the engine's methods,
    and what came of it."""
    from agentconnect.runtime.engine import Engine, RateLimitedError, TransientError  # noqa: PLC0415

    store, clock = e.store, e.clock
    result: Any = None
    if op == "enqueue":
        payload = args["payload"]
        result = store.enqueue(args["kind"], args["group_id"], payload, clock.millis // 1000)
        args = {**args, "payload": json.dumps(payload)}
    elif op == "next":
        row = Engine._next_row(e)
        result = None if row is None else row.seq
        if row is not None:
            last.append(row.seq)
    elif op == "tick":
        clock.millis += args["millis"]
    elif op == "postpone":
        Engine._postpone(e, args["seq"])
    elif op == "refused":
        try:
            Engine._refused_for_now(e, args["seq"], "g", args["code"])
            result = "fail"
        except RateLimitedError:
            result = "pause"
        except TransientError:
            result = "postpone"
    elif op == "finish":
        seq, done = args["seq"], args["done"]
        # The end of a run of row ``seq`` in ``Engine._outbox``.
        e._postponed.pop(seq, None)
        e._refusals.pop(seq, None)
        if done:
            e._throttle.reset()
        store.update_outbox(seq, state="done" if done else "failed")
    elif op == "connect":
        e.link.connections += 1
    elif op == "caught_up":
        e._caught_up = e.link.connections
    elif op == "stale":
        stale.clear()
        stale.update(args["groups"])
    elif op == "pause":
        Engine._pause_outbox(e)
    elif op == "force":
        # The next draws, chosen so a time lands on a whole millisecond.
        e.options.backoff_rng.forced.extend(args["units"])
    else:
        clock.slept.clear()
        asyncio.run(Engine._outbox_idle(e))
        result = clock.slept[0] if clock.slept else None
    known = {g.group_id for g in store.groups()}
    return {
        "op": op,
        "args": args,
        "result": result,
        "now_millis": clock.millis,
        "connections": e.link.connections,
        "caught_up": e._caught_up,
        "stale": sorted(stale & known),
        "state": _state(e),
    }


def _app(group: str, n: int) -> tuple[str, dict[str, Any]]:
    return "enqueue", {"kind": "app", "group_id": group, "payload": {"msg_id": f"s{n}"}}


def _commit(group: str, n: int) -> tuple[str, dict[str, Any]]:
    payload = {"msg_id": f"s{n}", "intent": {"type": "update"}}
    return "enqueue", {"kind": "commit", "group_id": group, "payload": payload}


def _scripted_schedule() -> list[tuple[str, dict[str, Any]]]:
    """The cases where rows could go out of order, each ending with its rows
    finished: interleaved lanes with a postponed head; a stale group whose
    content waits while its commit goes past it; the wait after a reconnect,
    where an application message holds its own lane only and the wait ends
    with the drain or after APP_HOLD_SECS; a row whose last try is used up;
    and the idle wait with nothing to wait for."""
    g1, g2 = GROUP, OTHER_GROUP
    nxt: tuple[str, dict[str, Any]] = ("next", {})
    done: tuple[str, dict[str, Any]] = ("finish", {"seq": -1, "done": True})
    frame = ("enqueue", {"kind": "frame", "group_id": None, "payload": {"frame": {"t": "join"}}})
    return [
        ("due", {}),
        # Interleaved lanes: g1's head waits out its backoff, g2 and a
        # frame go on, g1's second row waits behind its head.
        _app(g1, 1),
        _commit(g2, 2),
        _app(g1, 3),
        _commit(g2, 4),
        frame,
        nxt,
        ("postpone", {"seq": -1}),
        nxt,
        done,
        nxt,
        done,
        nxt,
        done,
        nxt,
        ("due", {}),
        ("tick", {"millis": 499}),
        nxt,
        ("tick", {"millis": 501}),
        nxt,
        done,
        nxt,
        done,
        nxt,
        # A stale group: its content waits in order, its commit goes past.
        ("stale", {"groups": [g1]}),
        _app(g1, 5),
        _app(g1, 6),
        _commit(g1, 7),
        _app(g2, 8),
        nxt,
        done,
        nxt,
        done,
        nxt,
        ("stale", {"groups": []}),
        nxt,
        done,
        nxt,
        done,
        nxt,
        # After a reconnect: g1's application message waits and holds its
        # lane, g2's commit goes; the drain ends the wait.
        ("connect", {}),
        _app(g1, 9),
        _commit(g1, 10),
        _commit(g2, 11),
        nxt,
        ("due", {}),
        done,
        nxt,
        ("caught_up", {}),
        nxt,
        done,
        nxt,
        done,
        nxt,
        # A drain that never completes holds them APP_HOLD_SECS at most.
        ("connect", {}),
        _app(g2, 12),
        nxt,
        ("due", {}),
        ("tick", {"millis": 59_999}),
        nxt,
        ("tick", {"millis": 1}),
        nxt,
        done,
        ("caught_up", {}),
        # A row whose "not now" answers use up its tries; a pause first.
        _commit(g1, 13),
        nxt,
        ("refused", {"seq": -1, "code": "rate_limited"}),
        ("pause", {}),
        nxt,
        ("due", {}),
        ("tick", {"millis": 2000}),
        *[("refused", {"seq": -1, "code": "internal"}) for _ in range(8)],
        ("finish", {"seq": -1, "done": False}),
        ("due", {}),
        # A postponed row runs at its time, not only after it.
        _app(g2, 14),
        nxt,
        ("force", {"units": [0.0]}),
        ("postpone", {"seq": -1}),
        ("tick", {"millis": 499}),
        nxt,
        ("tick", {"millis": 1}),
        nxt,
        done,
    ]


def _resolve(args: dict[str, Any], last: list[int]) -> dict[str, Any]:
    """A scripted step's ``seq``: ``-1`` is the row the last ``next`` gave."""
    return {**args, "seq": last[-1]} if args.get("seq") == -1 else args


def schedule_vectors() -> dict[str, Any]:
    """The engine's scheduling methods over a real store on a copy of the
    data-directory fixture, for ``testdata/runtime-outbox-schedule.json``."""
    from agentconnect.store import GroupRow, Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 1)  # noqa: S311 - test vectors, not secrets
    units = _Units(SEED + 2)
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            for group in SCHEDULE_GROUPS[1:]:
                store.add_group(GroupRow(group, "n", "", {}, "", "active", False, None, 0, 0, 0, 0))
            for row in store.outbox():
                store.update_outbox(row.seq, state="done")  # the fixture's own rows
            clock = _Clock(START * 1000)
            stale: set[str] = set()
            e = _engine(store, clock, units, stale)
            last: list[int] = []
            steps = []
            script = _scripted_schedule()
            for i in range(len(script) + 700):
                units.drawn.clear()
                if i < len(script):
                    op, args = script[i]
                    args = _resolve(args, last)
                else:
                    op, args = _pick(rng, e, last)
                step = _apply(e, stale, last, op, args)
                step["units"] = list(units.drawn)
                steps.append(step)
        finally:
            store.close()
    return {"constants": _schedule_constants(), "steps": steps}


def _schedule_constants() -> dict[str, Any]:
    """The engine's outbox constants, and which relay error codes say "not
    now": every code SPEC 8.4 names, with ``RETRYABLE_RELAY_ERRORS``'s
    answer for each."""
    from agentconnect.runtime import engine  # noqa: PLC0415

    codes = sorted({*engine.RETRYABLE_RELAY_ERRORS, *_RELAY_CODES})
    return {
        "app_hold_secs": engine.APP_HOLD_SECS,
        "rate_window_secs": engine.RATE_WINDOW_SECS,
        "max_commit_attempts": engine.MAX_COMMIT_ATTEMPTS,
        "pause": sorted(engine.PAUSE_RELAY_ERRORS),
        "wait": sorted(engine.WAIT_RELAY_ERRORS),
        "retryable": {code: code in engine.RETRYABLE_RELAY_ERRORS for code in codes},
    }


#: Relay error codes (SPEC 8.4) besides the retryable ones, for the
#: constants' table: each must answer "no".
_RELAY_CODES = (
    "auth_failed",
    "bad_request",
    "door_not_open",
    "epoch_conflict",
    "forbidden",
    "invite_not_open",
    "not_member",
    "quota_exceeded",
    "too_large",
    "unauthorized",
    "unauthorized_commit",
    "unknown_group",
    "",
)


# -- sealing and sending an application message -----------------------------------

APP_GROUP = GROUP
MAILBOX = "mbox-self"
SEND_CODES = (
    "epoch_conflict",
    "epoch_conflict",
    "internal",
    "rate_limited",
    "storage_full",
    "over_budget",
    "unknown_group",
    "not_member",
    "bad_request",
)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class _Script:
    """A case's answers, taken in order, and the calls made, as text both
    runtimes write the same way."""

    def __init__(self, case: dict[str, Any]) -> None:
        self.case = case
        self.calls: list[str] = []
        self.taken: dict[str, int] = {}

    def next(self, key: str) -> Any:
        i = self.taken.get(key, 0)
        self.taken[key] = i + 1
        answers = self.case[key]
        return answers[min(i, len(answers) - 1)]

    def call(self, text: str) -> None:
        self.calls.append(text)


def _app_engine(script: _Script) -> Any:  # noqa: PLR0915 - one stand-in per piece
    """A stand-in engine whose pieces answer from ``script`` and record
    each call, with the real methods of the send path bound to it."""
    from agentconnect.relay import NotConnectedError, RelayError  # noqa: PLC0415
    from agentconnect.runtime.engine import Engine, TransientError  # noqa: PLC0415

    case = script.case
    rows: dict[int, Any] = {}

    class Tx:
        def __enter__(self) -> None:
            script.call("tx")

        def __exit__(self, kind: Any, *_: Any) -> None:
            script.call("tx_end" if kind is None else "tx_rollback")

    def update_outbox(seq: int, payload: Any = None, state: Any = None) -> None:
        text = None if payload is None else json.dumps(payload)
        script.call(f"update_outbox:{seq}:{text}:{state}")

    def enqueue(kind: str, group_id: str, payload: Any, now: int) -> int:
        seq = case["update_seq"]
        script.call(f"enqueue:{kind}:{group_id}:{json.dumps(payload)}:{now}")
        return int(seq)

    def outbox_row(seq: int) -> Any:
        from agentconnect.store import OutboxRow  # noqa: PLC0415

        state = case["update_state"]
        script.call(f"outbox_row:{seq}")
        if state is None:
            return None
        return OutboxRow(seq, "commit", APP_GROUP, {"intent": {"type": "update"}}, state)

    def group(group_id: str) -> Any:
        script.call(f"group:{group_id}")
        return None if case["group_after"] is None else _app_group(case["group_after"])

    def bump(group_id: str) -> None:
        script.call(f"bump_messages:{group_id}")

    store = types.SimpleNamespace(
        tx=Tx,
        update_outbox=update_outbox,
        enqueue=enqueue,
        outbox_row=outbox_row,
        group=group,
        bump_messages=bump,
    )

    def epoch(gid: bytes) -> int:
        e = script.next("epochs")
        script.call(f"epoch:{_b64(gid)}:{e}")
        return int(e)

    def pending(gid: bytes) -> bool:
        p = case["pending"]
        script.call(f"has_pending_proposals:{_b64(gid)}:{p}")
        return bool(p)

    def seal(gid: bytes, inner: bytes) -> bytes:
        script.call(f"seal:{_b64(gid)}:{inner.decode()}")
        if case["seal_fails"]:
            raise TransientError(None, "seal")
        return hashlib.sha256(inner).digest()[:8]

    client = types.SimpleNamespace(epoch=epoch, has_pending_proposals=pending, seal=seal)

    def update_due(g: Any) -> bool:
        due = script.next("update_due")
        script.call(f"update_due:{g.group_id}:{g.epoch}:{due}")
        return bool(due)

    def defer(group_id: str) -> bool:
        d = case["defer"]
        script.call(f"sas_defer:{group_id}:{d}")
        return bool(d)

    def stale(meta: Any, e: int) -> bool:
        st = case["stale"]
        script.call(f"sas_stale:{json.dumps(meta)}:{e}:{st}")
        return bool(st)

    def on_sealed(meta: Any) -> None:
        script.call(f"sas_on_sealed:{json.dumps(meta)}")

    def on_sent(meta: Any) -> None:
        script.call(f"sas_on_sent:{json.dumps(meta)}")

    sas = types.SimpleNamespace(defer=defer, stale=stale, on_sealed=on_sealed, on_sent=on_sent)

    def floor_seal(group_id: str, payload: Any, e: int) -> Any:
        script.call(f"floor_seal:{group_id}:{json.dumps(payload)}:{e}")
        payload["inner"]["body"]["counter"] = e + 1
        return case["floor_event"]

    def confirmed(group_id: str, msg_id: str) -> None:
        script.call(f"floor_confirmed:{group_id}:{msg_id}")

    floor = types.SimpleNamespace(seal=floor_seal, confirmed=confirmed)

    def fresh_seal(inner: Any, e: int) -> None:
        script.call(f"freshness_seal:{json.dumps(inner)}:{e}")
        if inner.get("kind") == "beacon":
            inner["body"] = {"epoch": e, "at": START}

    groups = types.SimpleNamespace(update_due=update_due)

    async def notify(event: Any) -> None:
        script.call(f"notify:{json.dumps(event)}")

    async def request(frame: Any, msg_id: Any) -> Any:
        answer = script.next("answers")
        script.call(f"request:{json.dumps(frame)}:{msg_id}:{answer}")
        if answer == "not_connected":
            raise NotConnectedError
        if answer != "ok":
            raise RelayError(answer)
        return {}

    async def run_commit(row: Any, g: Any) -> str:
        outcome = case["commit"]
        script.call(f"run_commit:{row.seq}:{g.group_id}:{outcome}")
        if outcome == "transient":
            raise TransientError(g.group_id, "commit")
        return str(outcome)

    async def on_group_refused(group_id: str, code: str) -> None:
        script.call(f"on_group_refused:{group_id}:{code}")
        if case["refused_raises"]:
            raise TransientError(group_id, "refused")

    e = types.SimpleNamespace(
        store=store,
        client=client,
        groups=groups,
        sas=sas,
        floor=floor,
        freshness=types.SimpleNamespace(seal=fresh_seal),
        mailbox=MAILBOX,
        now=lambda: START,
        _notify=notify,
        _request=request,
        _run_commit=run_commit,
        on_group_refused=on_group_refused,
        _fail_codes={},
        _refusals=dict(case["refusals"]),
    )
    e._cadence_update = types.MethodType(Engine._cadence_update, e)
    e._sas_unsealable = types.MethodType(Engine._sas_unsealable, e)
    e._refused_for_now = types.MethodType(Engine._refused_for_now, e)
    del rows
    return e


def _app_group(g: dict[str, Any]) -> Any:
    from agentconnect.store import GroupRow  # noqa: PLC0415

    return GroupRow(
        APP_GROUP, "n", "", {}, "", "active", g["out_of_sync"], None, g["epoch"], 0, 0, 0
    )


def _app_case(rng: random.Random) -> dict[str, Any]:
    """A row, a group and every answer the run may need."""
    payload: dict[str, Any] = {"msg_id": rng.choice(["m1", "m2"])}
    kind = rng.choice(["a2a.message", "a2a.message", "beacon", "control.floor"])
    inner: dict[str, Any] = {
        "kind": kind,
        "seq": rng.randint(1, 9),
        "body": {"text": rng.choice(["hi", 'ü\\n"x"' + chr(0x2028), "\U0001f600", "\x01\x1f\x7f"])},
        "a": rng.choice([1, 1.5, True, None, [1, {"z": 0, "b": 1}]]),
    }
    if rng.random() < 0.5:
        inner = dict(reversed(inner.items()))
    payload["inner"] = inner
    if kind == "control.floor" or rng.random() < 0.1:
        payload["floor"] = rng.choice([True, 1, 0, False])
    if rng.random() < 0.25:
        payload["sas"] = rng.choice([{"run": "r", "kind": "commit", "epoch": 3}, None])
    if rng.random() < 0.2:
        payload["update_row"] = rng.choice([7, None])
    if rng.random() < 0.15:
        payload["env"] = {"v": 0, "kind": "application", "msg_id": payload["msg_id"], "ct": "AA"}
    answers = [rng.choice(["ok", "ok", *SEND_CODES]) for _ in range(rng.randint(1, 9))]
    if rng.random() < 0.1:
        answers = ["epoch_conflict"] * 9
    if rng.random() < 0.05:
        answers.insert(rng.randrange(len(answers)), "not_connected")
    return {
        "payload": payload,
        "group": {"out_of_sync": rng.random() < 0.08, "epoch": rng.randint(1, 5)},
        "update_due": [rng.random() < 0.3 for _ in range(rng.randint(1, 3))],
        "defer": rng.random() < 0.2,
        "epochs": [rng.randint(1, 6) for _ in range(rng.randint(1, 3))],
        "stale": rng.random() < 0.2,
        "pending": rng.random() < 0.2,
        "seal_fails": rng.random() < 0.08,
        "floor_event": rng.choice([None, None, {"type": "floor_changed", "n": 1}]),
        "answers": answers,
        # The message's own row's "not now" count, and the cadence Update's.
        "refusals": [[seq, n] for seq in (1, 7) for n in [rng.choice([0, 0, 3, 6, 7])] if n],
        "update_seq": 7,
        "update_state": rng.choice(["queued", "queued", "done", None]),
        "commit": rng.choice(["done", "done", "failed", "transient"]),
        "group_after": rng.choice([None, {"out_of_sync": False, "epoch": rng.randint(1, 6)}]),
    }


def _app_run(case: dict[str, Any]) -> dict[str, Any]:
    """Run ``Engine._run_app`` on ``case``: its calls and how it ended."""
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415
    from agentconnect.store import OutboxRow  # noqa: PLC0415

    script = _Script(case)
    e = _app_engine(script)
    row = OutboxRow(1, "app", APP_GROUP, case["payload"], "queued")
    try:
        state = asyncio.run(Engine._run_app(e, row, _app_group(case["group"])))
        ended = {"state": state, "code": e._fail_codes.get(1)}
    except Exception as exc:
        ended = {"raised": type(exc).__name__}
    return {"calls": script.calls, "ended": ended, "refusals": sorted(e._refusals.items())}


def send_app_vectors() -> dict[str, Any]:
    """``Engine._run_app`` over seeded cases, for ``testdata/runtime-send-app.json``."""
    rng = random.Random(SEED + 3)  # noqa: S311 - test vectors, not secrets
    # Drawn apart, so the cases the other draws make stay as they were.
    refusals = random.Random(SEED + 7)  # noqa: S311 - test vectors, not secrets
    cases = []
    for _ in range(170):
        case = _app_case(rng)
        # Telling the group of a refusal fails for now: the row stays queued.
        case["refused_raises"] = refusals.random() < 0.2
        # Key order matters to what is sealed and stored: the payload and
        # the floor's event are kept as their JSON text too.
        texts = {
            "payload_text": json.dumps(case["payload"]),
            "floor_event_text": json.dumps(case["floor_event"]),
        }
        cases.append({"case": {**case, **texts}, **_app_run(json.loads(json.dumps(case)))})
    return {"cases": cases}


# -- writing the files ----------------------------------------------------------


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
        OUTBOX_OUT: render(outbox_vectors()),
        SCHEDULE_OUT: render(schedule_vectors()),
        SEND_APP_OUT: render(send_app_vectors()),
    }


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_send_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
