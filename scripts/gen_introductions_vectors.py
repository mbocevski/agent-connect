"""Write the introductions vectors: what the Python runtime's introductions
(``agentconnect.runtime.introductions`` and the store's ``introductions``
table, ADR-007 Decision 5, SPEC 7.3) answer and store, so the Rust runtime
(``runtime/src/introductions.rs``, ADR-011 phase 2) can be checked against
them.

* ``testdata/runtime-introductions-store.json``: the store's calls on the
  ``introductions`` table, call by call on a copy of the data-directory
  fixture, with the rows as stored now and then
  (``runtime/tests/introductions_store_vectors.rs``).

``daemon/tests/test_introductions_vectors.py`` recomputes every file, so they
can't drift from the Python.

usage: gen_introductions_vectors.py [--check]
"""

# The probabilities and counts below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import base64
import hashlib
import json
import logging
import random
import shutil
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import agentconnect_core as ac
from agentconnect import log
from agentconnect.runtime import introductions
from agentconnect.runtime.errors import ApiError
from agentconnect.runtime.introductions import AGENT_ALLOWED_KEY, KIND, IntroductionService
from agentconnect.runtime.trust import Introduced
from agentconnect.store import Store

ROOT = Path(__file__).resolve().parents[1]
STORE_OUT = ROOT / "testdata" / "runtime-introductions-store.json"
SEED = 2026_12_08
START = 1_735_689_600


def _identity(rng: random.Random) -> str:
    return "ac:v0:" + base64.urlsafe_b64encode(rng.randbytes(32)).decode().rstrip("=")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _cell(value: Any) -> Any:
    return {"hex": bytes(value).hex()} if isinstance(value, (bytes, memoryview)) else value


def _row(row: dict[str, Any] | None) -> dict[str, Any] | None:
    return None if row is None else {k: _cell(v) for k, v in row.items()}


def _table(store: Store) -> list[list[Any]]:
    db = store._db  # the vectors read the rows as stored
    return [
        [_cell(c) for c in r] for r in db.execute("SELECT * FROM introductions ORDER BY intro_id")
    ]


class StoreRun:
    """Random calls on the store's introductions, and what each answered."""

    def __init__(self, rng: random.Random, store: Store) -> None:
        self.rng, self.store = rng, store
        self.groups = [_b64(rng.randbytes(16)) for _ in range(3)]
        self.people = [_identity(rng) for _ in range(5)]
        self.instances = [rng.randbytes(8).hex() for _ in range(4)]
        self.ids: list[str] = []
        self.now = START

    def new_row(self) -> dict[str, Any]:
        rng = self.rng
        kept = [r[0] for r in self.store._db.execute("SELECT intro_id FROM introductions")]
        if kept and rng.random() < 0.1:
            intro_id = rng.choice(kept)  # one already kept: refused
        else:
            intro_id = _b64(rng.randbytes(16))
            self.ids.append(intro_id)
        issued = self.now - rng.randint(-200, 900)
        return {
            "intro_id": intro_id,
            "group_id": rng.choice(self.groups),
            "introducer": rng.choice(self.people[:3]),
            "instance_id": rng.choice(self.instances),
            "introduced": rng.choice(self.people[2:]),
            "issued_at": issued,
            "expires_at": issued + rng.choice([1, 60, 600, 3600]),
            "origin": rng.choice(["human", "agent"]),
            "object": rng.randbytes(rng.randint(0, 40)),
            "sig_key": rng.randbytes(32),
            "received_at": self.now,
            "status": rng.choice(["unused", "unused", "unused", "used", "void"]),
            "request_id": rng.choice([None, None, "req-1", ""]),
        }

    def call(self) -> dict[str, Any]:  # noqa: PLR0911 - one branch per call
        rng, store = self.rng, self.store
        op = rng.choice(
            ["add"] * 4
            + ["get", "count_kept", "next_purge", "unused_of", "count_from", "unused_from"]
            + ["set_status"] * 3
            + ["void", "void", "tick"]
            + ["purge"] * (1 if rng.random() < 0.4 else 0)
        )
        now = self.now
        kept = [r[0] for r in store._db.execute("SELECT intro_id FROM introductions")]
        some_id = (
            rng.choice(kept)
            if kept and rng.random() < 0.7
            else rng.choice([*self.ids, _b64(rng.randbytes(16))])
        )
        if op == "tick":
            self.now += rng.choice([1, 60, 300, 1800, 4000])
            return {"op": op, "args": {"now": self.now}}
        if op == "add":
            row = self.new_row()
            args = {"row": _row(row)}
            try:
                store.add_introduction(row)
            except Exception as e:  # the vectors keep that it raised
                return {"op": op, "args": args, "error": type(e).__name__}
            return {"op": op, "args": args}
        if op == "get":
            return {
                "op": op,
                "args": {"intro_id": some_id},
                "result": _row(store.introduction(some_id)),
            }
        if op == "count_kept":
            return {"op": op, "args": {"now": now}, "result": store.introductions_count(now)}
        if op == "next_purge":
            return {"op": op, "args": {}, "result": store.next_introduction_purge()}
        if op == "unused_of":
            who = rng.choice(self.people)
            rows = store.unused_introductions(introduced=who, now=now)
            return {
                "op": op,
                "args": {"introduced": who, "now": now},
                "result": [_row(r) for r in rows],
            }
        if op in ("count_from", "unused_from"):
            who = rng.choice(self.people)
            f = store.introductions_from if op == "count_from" else store.unused_from
            return {"op": op, "args": {"introducer": who, "now": now}, "result": f(who, now)}
        if op == "set_status":
            status = rng.choice(["used", "void", "unused"])
            request_id = rng.choice([None, "req-2", "req-3"])
            expect = rng.choice(["unused", "unused", "used"])
            args = {
                "intro_id": some_id,
                "status": status,
                "request_id": request_id,
                "expect": expect,
            }
            result = store.set_introduction_status(some_id, status, request_id, expect=expect)
            return {"op": op, "args": args, "result": result}
        if op == "void":
            which = {
                "group_id": rng.choice([None, *self.groups]),
                "introducer": rng.choice([None, None, *self.people[:3]]),
                "introduced": rng.choice([None, None, *self.people[2:]]),
                "instance_id": rng.choice([None, None, *self.instances]),
            }
            return {"op": op, "args": which, "result": store.void_introductions(**which)}
        before = now - rng.choice([0, 300, 3600])
        return {
            "op": op,
            "args": {"expired_before": before},
            "result": store.purge_introductions(before),
        }


def store_vectors() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            run = StoreRun(rng, store)
            # Before anything is kept: no purge is due.
            steps.append(
                {"op": "next_purge", "args": {}, "result": store.next_introduction_purge()}
            )
            for i in range(400):
                step = run.call()
                step.setdefault("result", None)
                if i % 20 == 19:
                    step["table"] = _table(store)
                steps.append(step)
            steps.append({"op": "end", "args": {}, "result": None, "table": _table(store)})
        finally:
            store.close()
    return {
        "description": (
            "agentconnect.store's calls on the introductions table, call by call on a "
            "copy of testdata/data-dir/daemon.sqlite3, with what each answered (or that "
            "it raised) and the table as stored now and then. Written by "
            "scripts/gen_introductions_vectors.py."
        ),
        "steps": steps,
    }


# -- the service: both sides of an introduction ----------------------------------

SERVICE_OUT = ROOT / "testdata" / "runtime-introductions.json"
SERVICE_STEPS = 260
SERVICE_TABLES = {
    "introductions": "ORDER BY intro_id",
    "kv": "WHERE key LIKE 'introductions/%' ORDER BY key",
}


class Calls:
    """Each call the service made to the rest of the runtime, and what it
    answered."""

    def __init__(self) -> None:
        self.log: list[list[Any]] = []

    def __call__(self, op: str, args: list[Any], result: Any = None) -> Any:
        # As they were at the call: the world changes after.
        self.log.append(json.loads(json.dumps([op, args, result])))
        return result


class Peer:
    """An identity outside the runtime with a client of its own: an
    introducer, or this daemon itself for the sending side."""

    def __init__(self, rng: random.Random, now: int) -> None:
        identity = ac.Identity._generate_for_testing(rng.getrandbits(63))
        instance = identity._create_instance_for_testing(rng.getrandbits(63), now)
        self.client = ac.Client._seeded_for_testing(
            None, instance.to_secret_bytes(), rng.getrandbits(63)
        )
        self.client._set_time_for_testing(now)
        self.identity = self.client.identity
        self.key = bytes(instance.public_key)
        self.instance = instance.instance_id_hex


class RecordingStore:
    """The real store for the introductions, the rules, the connections and
    kv; the world, recorded, for members and groups."""

    def __init__(self, store: Store, world: dict[str, Any], calls: Calls) -> None:
        self._store, self._world, self._calls = store, world, calls

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)

    def members(self, group_id: str) -> list[Any]:
        rows = self._world["members"].get(group_id, [])
        self._calls("members", [group_id], rows)
        return [
            SimpleNamespace(
                identity=m["identity"],
                verified=m["verified"],
                instances=[{"instance_id": i} for i in m["instances"]],
            )
            for m in rows
        ]

    def group(self, group_id: str) -> Any:
        status = self._world["groups"].get(group_id)
        self._calls("group_status", [group_id], status)
        return None if status is None else SimpleNamespace(group_id=group_id, status=status)


def _api(e: ApiError) -> dict[str, Any]:
    return {"status": e.status, "code": e.code}


class StandInEngine:
    """What ``IntroductionService`` asks of the engine, recorded."""

    def __init__(self, store: Store, world: dict[str, Any], calls: Calls, me: Peer) -> None:
        self.store = RecordingStore(store, world, calls)
        self.world, self.calls, self.clock, self.me_peer = world, calls, START, me
        self.me = me.identity
        self.client = SimpleNamespace(create_introduction=self._create)
        self.safety = SimpleNamespace(audit=self._audit)
        self.rules = SimpleNamespace(active=True, require_active=self._require_active)
        self.freshness = SimpleNamespace(is_stale=self._is_stale)

    def now(self) -> int:
        return self.clock

    def _require_active(self) -> None:
        refused = None if self.rules.active else {"status": 409, "code": "needs_isolation"}
        self.calls("require_rules_active", [], refused)
        if refused is not None:
            raise ApiError(409, "needs_isolation", "standing rules need the mode")

    def _audit(self, group_id: str, direction: str, **kw: Any) -> None:
        expected = (direction, kw["msg_id"], kw["size"], kw["kind"], kw["decision"])
        if expected != ("in", "", 0, KIND, "drop"):
            raise ValueError("the service audits only the drops of introductions")
        self.calls("audit_drop", [group_id, kw["sender"], kw["reason"]])

    def _record(
        self, group_id: str | None, kind: str, cause: str | None, data: dict[str, Any]
    ) -> dict[str, Any]:
        event = {"kind": kind, "cause": cause}
        self.calls("told", [kind, cause, data], event)
        return event

    def _notify_soon(self, events: list[Any]) -> None:
        self.calls("notify_soon", [list(events)])

    def _refuse_if_ending(self, group_id: str, *, held: bool = True) -> Any:
        refused = self.world["ending"].get(group_id)
        self.calls("refuse_if_ending", [group_id], refused)
        if refused is not None:
            raise ApiError(refused["status"], refused["code"], "refused")
        return SimpleNamespace(group_id=group_id)

    def _is_stale(self, group: Any) -> bool:
        stale = group.group_id in self.world["stale"]
        self.calls("is_stale", [group.group_id], stale)
        return stale

    def _create(self, group_id: bytes, recipient: str, introduced: str, **kw: Any) -> bytes:
        args = [
            _b64(group_id),
            recipient,
            introduced,
            kw["issued_at"],
            kw["lifetime_secs"],
            kw["origin"],
        ]
        try:
            data = bytes(
                self.me_peer.client.create_introduction(group_id, recipient, introduced, **kw)
            )
        except ac.AgentConnectError as e:
            # The refusal's kind: what the answer may name, never its text.
            self.calls("create_introduction", args, {"error": True, "kind": str(e.kind)})
            raise
        self.calls("create_introduction", args, {"hex": data.hex()})
        return data

    def inner(
        self, kind: str, body: dict[str, Any], to: list[str], *, origin: str, hop: int
    ) -> dict[str, Any]:
        inner = {"kind": kind, "body": body, "to": to, "origin": origin, "hop": hop}
        return self.calls("inner", [kind, body, to, origin, hop], inner)

    def _enqueue(self, kind: str, group_id: str | None, payload: dict[str, Any]) -> int:
        if kind != "app":
            raise ValueError("the service queues only application messages")
        self.calls("enqueue_app", [group_id, payload["inner"], payload["msg_id"]])
        return 1


class MsgIds:
    """``secrets`` for the service's message ids: seeded, and recorded."""

    def __init__(self, rng: random.Random, calls: Calls) -> None:
        self.rng, self.calls = rng, calls

    def token_bytes(self, n: int) -> bytes:
        raw = self.rng.randbytes(n)
        self.calls("msg_id", [], _b64(raw))
        return raw


def _introduced(i: Any) -> dict[str, Any]:
    return {
        "intro_id": i.intro_id,
        "introducer": i.introducer,
        "origin": i.origin,
        "verified": i.verified,
        "eligible": i.eligible,
    }


class ServiceRun:
    def __init__(self, rng: random.Random, store: Store) -> None:
        self.rng, self.store = rng, store
        self.me = Peer(rng, START)
        self.peers = [Peer(rng, START) for _ in range(3)]
        # Real identities: the core refuses a key that isn't one.
        self.others = [Peer(rng, START).identity for _ in range(4)]
        b1, b2, b3 = (p.identity for p in self.peers)
        me = self.me.identity
        self.pairs = {p.identity: _b64(rng.randbytes(16)) for p in self.peers}
        self.trio = _b64(rng.randbytes(16))
        self.gone = _b64(rng.randbytes(16))
        members: dict[str, list[dict[str, Any]]] = {
            g: [
                {"identity": me, "verified": True, "instances": [self.me.instance]},
                {"identity": who, "verified": rng.random() < 0.5, "instances": [peer.instance]},
            ]
            for peer, (who, g) in zip(self.peers, self.pairs.items(), strict=True)
        }
        members[self.trio] = [
            {"identity": x, "verified": False, "instances": [p.instance]}
            for x, p in ((me, self.me), (b1, self.peers[0]), (b2, self.peers[1]))
        ]
        members[self.gone] = members[self.pairs[b3]]
        self.world: dict[str, Any] = {
            "members": members,
            "groups": {
                **dict.fromkeys(self.pairs.values(), "active"),
                self.trio: "active",
                self.gone: "left",
            },
            "ending": {},
            "stale": set(),
        }
        self.calls = Calls()
        self.engine = StandInEngine(store, self.world, self.calls, self.me)
        self.svc = IntroductionService(self.engine)  # ty: ignore[invalid-argument-type]
        introductions.secrets = MsgIds(rng, self.calls)  # ty: ignore[invalid-assignment]
        self.steps: list[dict[str, Any]] = []
        self.sent: list[tuple[str, bytes, str]] = []  # what arrived: group, object, sender
        self.kept: list[str] = []
        self.turn = 0

    def setup(self) -> list[list[Any]]:
        """The rules and connections the run starts from, as SQL both sides
        run."""
        b1, b2, b3 = (p.identity for p in self.peers)
        self.store.put_trust_rule(
            {
                "name": "introductions",
                "kind": "introductions",
                "enabled": True,
                "created_at": START,
                "changed_at": START,
                "caps": {},
                "profile": "standard",
                "purpose": None,
                "fields": {"from": [b1, b2], "require_verified": False, "accept_agent": True},
            }
        )
        sql = [
            [
                "INSERT INTO trust_rules VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                list(r),
            ]
            for r in self.store._db.execute("SELECT * FROM trust_rules")
        ]
        # B2's connection here was made by an open door: not an introducer.
        row: list[Any] = [
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, "
            "rule_hash, approved_at) VALUES (?, ?, 'door', 'open', 'knock', 'r0', 'h', ?)",
            [self.pairs[b2], b2, START],
        ]
        self.exec_sql(row)
        sql.append(row)
        del b3
        return sql

    def exec_sql(self, sql: list[Any]) -> None:
        self.store._db.execute(sql[0], sql[1])

    def run(self, op: str, args: Any, call: Any) -> None:
        self.calls.log = []
        step: dict[str, Any] = {
            "op": op,
            "args": json.loads(json.dumps(args)),
            "now": self.engine.clock,
        }
        try:
            step["result"] = call()
        except ApiError as e:
            step["result"] = None
            step["error"] = "ApiError"
            step |= _api(e)
            if any(c[0] == "create_introduction" and "error" in c[2] for c in self.calls.log):
                # The core refused it: the answer's whole text.
                step["message"] = str(e)
        except Exception as e:  # the vectors keep that it raised
            step["result"] = None
            step["error"] = type(e).__name__
        step["calls"], self.calls.log = self.calls.log, []
        tables = {
            t: [[_cell(c) for c in r] for r in self.store._db.execute(f"SELECT * FROM {t} {rest}")]  # noqa: S608
            for t, rest in SERVICE_TABLES.items()
        }
        step["digest"] = hashlib.sha256(
            json.dumps(tables, separators=(",", ":"), sort_keys=True).encode()
        ).hexdigest()
        self.steps.append(step)

    def in_tx(self, f: Any) -> Any:
        with self.store.tx():
            return f()

    def receive(
        self,
        peer: Peer | None = None,
        introduced: str | None = None,
        how: str | None = None,
        asked_by: str = "human",
    ) -> None:
        """An introduction arrives from a peer: often good, else wrong in
        one of the ways checks 1 to 10 catch. The tail names the peer, the
        identity, how and who asked for it."""
        rng, now = self.rng, self.engine.clock
        scripted = peer is not None
        # B1 mostly: the rule lists B1 and B2, and B2 came in by an open door.
        peer = peer or rng.choice([self.peers[0]] * 4 + self.peers[1:])
        group = (
            self.pairs[peer.identity]
            if scripted
            else rng.choice([self.pairs[peer.identity]] * 6 + [self.trio, self.gone])
        )
        introduced = introduced or rng.choice([*self.others, self.peers[0].identity])
        origin = asked_by if scripted else rng.choice(["human", "human", "agent"])
        how = how or rng.choice(
            ["good"] * 6
            + [
                "replay",
                "tamper",
                "key",
                "origin",
                "body",
                "late",
                "early",
                "short_key",
                "no_key",
                "sender",
            ]
        )
        if how == "replay" and self.sent:
            group, data, who = rng.choice(self.sent)
            peer = next(p for p in self.peers if p.identity == who)
            obj = json.loads(data)
            origin = obj["origin"]
        else:
            issued = now - (4000 if how == "late" else 0) + (900 if how == "early" else 0)
            peer.client._set_time_for_testing(issued)
            try:
                data = bytes(
                    peer.client.create_introduction(
                        bytes(_unb64(group)),
                        self.me.identity,
                        introduced,
                        issued_at=issued,
                        lifetime_secs=rng.choice([60, 600, 3600]),
                        origin=origin,
                    )
                )
            except ac.AgentConnectError:
                return
            obj = json.loads(data)
            self.sent.append((group, data, peer.identity))
        if how == "tamper":
            obj["introduced"] = rng.choice(self.others)
        key = peer.key
        if how == "key":
            key = rng.choice([p for p in self.peers if p is not peer]).key
        elif how == "short_key":
            key = key[:31]
        sender: dict[str, Any] = {"identity": peer.identity, "instance_id_hex": peer.instance}
        if how != "no_key":
            sender["signature_key"] = {"hex": key.hex()}
        if how == "sender":
            sender["instance_id_hex"] = rng.choice(
                [p for p in self.peers if p is not peer]
            ).instance
        inner: dict[str, Any] = {
            "v": 0,
            "kind": KIND,
            "origin": origin,
            "body": {"introduction": obj},
        }
        if how == "origin":
            inner["origin"] = rng.choice(["agent" if origin == "human" else "human", 7, None])
        if how == "body":
            inner["body"] = rng.choice([{}, {"introduction": "x"}, None])
        event = {
            "sender": {
                **sender,
                "signature_key": None
                if "signature_key" not in sender
                else bytes.fromhex(sender["signature_key"]["hex"]),
            }
        }
        if how == "no_key":
            del event["sender"]["signature_key"]
        g = SimpleNamespace(group_id=group)
        self.run(
            "receive",
            [group, sender, inner, how],
            lambda: self.in_tx(lambda: self.svc.on_message(g, event, inner)),  # ty: ignore[invalid-argument-type]
        )

    def step(self) -> None:  # noqa: PLR0912, PLR0915 - one branch per operation
        rng, svc, now = self.rng, self.svc, self.engine.clock
        self.turn += 1
        # For a while the rules count for nothing here; later the rule is
        # disabled for a while.
        if self.turn in {SERVICE_STEPS // 2, SERVICE_STEPS // 2 + 20}:
            self.engine.rules.active = not self.engine.rules.active
            self.run("world", [self.engine.rules.active, sorted(self.world["stale"])], lambda: None)
        if self.turn in {SERVICE_STEPS * 3 // 4, SERVICE_STEPS * 3 // 4 + 15}:
            sql: list[Any] = [
                "UPDATE trust_rules SET enabled = 1 - enabled WHERE name = 'introductions'",
                [],
            ]
            self.run("sql", sql, lambda: self.exec_sql(sql))
        kept = [r[0] for r in self.store._db.execute("SELECT intro_id FROM introductions")]
        op = rng.choice(
            ["receive"] * 8
            + ["candidates", "candidates", "used_by", "pick", "use", "kept", "void_instances"]
            + ["void_from", "purge", "agent_allowed", "allow_agent", "introduce", "introduce"]
            + ["tick", "tick", "world"]
        )
        if op == "receive":
            self.receive()
        elif op == "tick":
            self.engine.clock += rng.choice([1, 20, 61, 300, 900, 3600] * 4 + [86_400])
            self.run("tick", [self.engine.clock], lambda: None)
        elif op == "candidates":
            who = rng.choice([*self.others, self.peers[0].identity])
            since = now + rng.choice([-600, -301, -300, 0, 300])
            args = [who, now, since]
            self.run(
                op,
                args,
                lambda: self.in_tx(
                    lambda: [_introduced(i) for i in svc.candidates(who, now, since)]
                ),
            )
        elif op == "used_by":
            intro_id = rng.choice([*kept, None, "nope"])
            self.run(
                op,
                [intro_id],
                lambda: self.in_tx(lambda: [_introduced(i) for i in svc.used_by(intro_id)]),
            )
        elif op == "pick":
            rule = rng.choice(["introductions", "introductions", "pinned", "gone"])
            intros: list[dict[str, Any]] = [
                {
                    "intro_id": rng.choice([*kept, "x"]),
                    "introducer": rng.choice([p.identity for p in self.peers]),
                    "origin": rng.choice(["human", "agent"]),
                    "verified": rng.random() < 0.5,
                    "eligible": rng.random() < 0.7,
                }
                for _ in range(rng.randint(0, 3))
            ]
            self.run(
                op,
                [rule, intros],
                lambda: self.in_tx(
                    lambda: _maybe(svc.pick(rule, tuple(Introduced(**i) for i in intros)))
                ),
            )
        elif op == "use" and kept:
            intro: dict[str, Any] = {
                "intro_id": rng.choice(kept),
                "introducer": rng.choice([p.identity for p in self.peers]),
                "origin": "human",
                "verified": True,
                "eligible": True,
            }
            request_id = f"req-{rng.randint(1, 99)}"
            self.run(
                op,
                [intro, request_id],
                lambda: self.in_tx(lambda: svc.use(Introduced(**intro), request_id)),
            )
        elif op == "kept":
            intro_id = rng.choice([*kept, None, "nope"])
            self.run(op, [intro_id], lambda: self.in_tx(lambda: svc.kept(intro_id)))
        elif op == "void_instances":
            group = rng.choice([*self.pairs.values(), self.trio])
            leaves: list[Mapping[str, Any]] = [
                {"identity": p.identity, "instance_id_hex": rng.choice([p.instance, "0" * 16])}
                for p in rng.sample(self.peers, rng.randint(0, 2))
            ]
            self.run(
                op, [group, leaves], lambda: self.in_tx(lambda: svc.void_instances(group, leaves))
            )
        elif op == "void_from":
            group = rng.choice([*self.pairs.values(), self.trio])
            who = rng.choice([p.identity for p in self.peers])
            self.run(op, [group, who], lambda: self.in_tx(lambda: svc.void_from(group, who)))
        elif op == "purge":
            self.run(op, [now], lambda: self.in_tx(lambda: svc.purge(now)))
        elif op == "agent_allowed":
            group = rng.choice([*self.pairs.values(), self.trio])
            self.run(op, [group], lambda: svc.agent_allowed(group))
        elif op == "allow_agent":
            group = rng.choice([*self.pairs.values(), self.trio, "nogroup"])
            allow = rng.random() < 0.7
            self.run(op, [group, allow], lambda: svc.allow_agent(group, allow))
        elif op == "introduce":
            group = rng.choice([*self.pairs.values()] * 2 + [self.trio])
            identity = rng.choice([*self.others, self.me.identity, "not an identity"])
            origin = rng.choice(["human", "agent", "agent"])
            confirm = rng.random() < 0.5
            self.me.client._set_time_for_testing(now)
            self.run(
                op,
                [group, identity, origin, confirm],
                lambda: svc.introduce(group, identity, origin=origin, confirm_stale=confirm),
            )
        elif op == "world":
            # The world moves: rules inert, a group stale or ending, a peer's
            # instance gone, the rule disabled, a peer verified.
            change = rng.choice(["stale", "ending", "instance", "verify"])
            if change == "stale":
                self.world["stale"] ^= {rng.choice(list(self.pairs.values()))}
            elif change == "ending":
                g = rng.choice(list(self.pairs.values()))
                self.world["ending"][g] = (
                    None if self.world["ending"].get(g) else {"status": 409, "code": "ending"}
                )
            elif change == "instance":
                g = rng.choice(list(self.pairs.values()))
                m = self.world["members"][g][1]
                m["instances"] = (
                    []
                    if m["instances"]
                    else [next(p.instance for p in self.peers if p.identity == m["identity"])]
                )
            elif change == "verify":
                g = rng.choice(list(self.pairs.values()))
                self.world["members"][g][1]["verified"] ^= True
            self.run("world", [self.engine.rules.active, sorted(self.world["stale"])], lambda: None)

    def sql(self, statement: str, *params: Any) -> None:
        step: list[Any] = [statement, list(params)]
        self.run("sql", step, lambda: self.exec_sql(step))

    def count(self, statement: str, *params: Any) -> int:
        row = self.store._db.execute(statement, params).fetchone()
        return 0 if row is None or row[0] is None else int(row[0])

    def fill(self, prefix: str, n: int, introducer: str, instance: str, status: str) -> None:
        """``n`` introductions kept by SQL, issued now for 600 seconds."""
        if n <= 0:
            return
        now = self.engine.clock
        self.sql(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ?) "
            "INSERT INTO introductions SELECT ? || '-' || i, ?, ?, ?, "
            "'ac:v0:' || ? || i, ?, ?, 'human', x'00', x'00', ?, ?, NULL FROM n",
            n - 1,
            prefix,
            self.pairs[self.peers[0].identity],
            introducer,
            instance,
            prefix,
            now,
            now + 600,
            now,
            status,
        )

    def tail(self) -> None:  # noqa: PLR0915 - one scripted edge after another
        """The edges a random run may miss, at their exact boundaries."""
        svc = self.svc
        b1, b3 = self.peers[0], self.peers[2]
        pair = self.pairs[b1.identity]
        self.engine.rules.active = True
        self.world["members"][pair][1]["instances"] = [b1.instance]
        self.world["members"][pair][1]["verified"] = True
        self.world["ending"].clear()
        self.world["stale"].clear()
        self.sql("UPDATE trust_rules SET enabled = 1 WHERE name = 'introductions'")
        self.run("world", [True, []], lambda: None)
        # A replay of one just kept.
        self.engine.clock += 7200
        self.receive(b1, self.others[0], "good")
        group, data, _ = self.sent[-1]
        sender = {"identity": b1.identity, "instance_id_hex": b1.instance}
        inner = {
            "v": 0,
            "kind": KIND,
            "origin": "human",
            "body": {"introduction": json.loads(data)},
        }
        event = {"sender": {**sender, "signature_key": b1.key}}
        self.run(
            "receive",
            [group, {**sender, "signature_key": {"hex": b1.key.hex()}}, inner, "replay"],
            lambda: self.in_tx(
                lambda: svc.on_message(SimpleNamespace(group_id=group), event, inner)  # ty: ignore[invalid-argument-type]
            ),
        )
        # Ten a minute: the eleventh is rate limited, once audited; the next
        # one exactly a minute after the first ten is taken again.
        self.engine.clock += 120
        flood = self.engine.clock
        for k in range(10):
            self.receive(b1, self.others[k % 4], "good")
        self.receive(b1, self.others[0], "good")
        self.receive(b1, self.others[1], "good")
        # Another introducer flooding in the same window is audited too.
        for k in range(11):
            self.receive(b3, self.others[k % 4], "good")
        self.engine.clock += 60
        self.receive(b1, self.others[2], "good")
        # Exactly an hour after the first audited flood: audited again.
        self.engine.clock = flood + 3600
        for k in range(11):
            self.receive(b1, self.others[k % 4], "good")
        # Waiting from B1: exactly eight then refused; one more of an identity
        # B1 already introduced replaces it, so is kept.
        self.engine.clock += 3600
        waiting = self.count(
            "SELECT COUNT(*) FROM introductions WHERE introducer = ? AND status = 'unused' "
            "AND expires_at > ?",
            b1.identity,
            self.engine.clock,
        )
        self.fill("wait", 8 - waiting, b1.identity, b1.instance, "unused")
        self.receive(b1, self.others[3], "good")
        self.sql(
            "UPDATE introductions SET introduced = ? WHERE intro_id = 'wait-0'", self.others[3]
        )
        self.receive(b1, self.others[3], "good")
        self.sql("DELETE FROM introductions WHERE intro_id LIKE 'wait-%'")
        # B1's share of the ledger: exactly 64 is full.
        self.engine.clock += 3600
        held = self.count(
            "SELECT COUNT(*) FROM introductions WHERE introducer = ? AND expires_at + 300 > ?",
            b1.identity,
            self.engine.clock,
        )
        self.fill("share", 63 - held, b1.identity, b1.instance, "used")
        self.receive(b1, self.others[0], "good")
        self.engine.clock += 61
        self.receive(b1, self.others[1], "good")
        # Another drop of the same kind a minute later: not audited again.
        self.engine.clock += 61
        self.receive(b1, self.others[2], "good")
        self.sql("DELETE FROM introductions WHERE intro_id LIKE 'share-%'")
        # The whole ledger: exactly 2048 is full.
        self.engine.clock += 3600
        kept = self.count(
            "SELECT COUNT(*) FROM introductions WHERE expires_at + 300 > ?", self.engine.clock
        )
        self.fill("all", 2047 - kept, "ac:v0:other", "00", "used")
        self.receive(b1, self.others[2], "good")
        self.engine.clock += 1
        self.receive(b1, self.others[3], "good")
        self.sql("DELETE FROM introductions WHERE intro_id LIKE 'all-%' OR intro_id LIKE 'more-%'")
        # B3 listed too: a newer introduction by B1 replaces only B1's.
        self.sql(
            "UPDATE trust_rules SET fields = ? WHERE name = 'introductions'",
            json.dumps(
                {
                    "accept_agent": True,
                    "from": sorted([b1.identity, self.peers[1].identity, b3.identity]),
                    "require_verified": False,
                },
                sort_keys=True,
            ),
        )
        self.engine.clock += 61
        self.receive(b3, self.others[1], "good")
        self.receive(b1, self.others[1], "good")
        # B1 at eight waiting, none of them of the identity B3 introduced:
        # B3's doesn't make room for B1's.
        self.engine.clock += 61
        fresh = Peer(self.rng, self.engine.clock).identity  # one B1 never introduced
        self.receive(b3, fresh, "good")
        waiting = self.count(
            "SELECT COUNT(*) FROM introductions WHERE introducer = ? AND status = 'unused' "
            "AND expires_at > ?",
            b1.identity,
            self.engine.clock,
        )
        self.fill("wait2", 8 - waiting, b1.identity, b1.instance, "unused")
        self.receive(b1, fresh, "good")
        self.sql("DELETE FROM introductions WHERE intro_id LIKE 'wait2-%'")
        # One hop: B1's connection here revoked (also once ended), ending,
        # ended, by an open door or an introduction; then the rules count
        # for nothing here.
        for ending, ended, anchor in (
            ("revoked", None, "pinned"),
            ("revoked", 1, "pinned"),
            ("lifetime", None, "pinned"),
            (None, 1, "open"),
            (None, None, "open"),
            (None, None, "introduction"),
        ):
            self.engine.clock += 61
            self.sql(
                "INSERT OR REPLACE INTO auto_connections (group_id, identity, rule, anchor, via, "
                "request_id, rule_hash, approved_at, ending, ended_at) "
                "VALUES (?, ?, 'r', ?, 'knock', 'r1', 'h', ?, ?, ?)",
                pair,
                b1.identity,
                anchor,
                self.engine.clock,
                ending,
                ended,
            )
            self.receive(b1, self.others[0], "good")
        self.sql(
            "DELETE FROM auto_connections WHERE group_id = ? AND identity = ?", pair, b1.identity
        )
        self.engine.rules.active = False
        self.run("world", [False, []], lambda: None)
        self.engine.clock += 61
        self.receive(b1, self.others[0], "good")
        self.engine.rules.active = True
        self.run("world", [True, []], lambda: None)
        # Verified only: an unverified B1 isn't listed, and the candidates
        # say it isn't verified.
        self.sql(
            "UPDATE trust_rules SET fields = ? WHERE name = 'introductions'",
            json.dumps(
                {"accept_agent": True, "from": [b1.identity], "require_verified": True},
                sort_keys=True,
            ),
        )
        self.world["members"][pair][1]["verified"] = False
        self.engine.clock += 61
        self.receive(b1, self.others[2], "good")
        self.world["members"][pair][1]["verified"] = True
        self.engine.clock += 1
        self.receive(b1, self.others[2], "good")
        self.world["members"][pair][1]["verified"] = False
        now = self.engine.clock
        issued = self.count(
            "SELECT MAX(issued_at) FROM introductions WHERE introduced = ? AND status = 'unused'",
            self.others[2],
        )
        for since in (issued - 301, issued - 300):
            self.run(
                "candidates",
                [self.others[2], now, since],
                lambda since=since: self.in_tx(
                    lambda: [_introduced(i) for i in svc.candidates(self.others[2], now, since)]
                ),
            )
        # The group no longer active, or not yet: its introductions aren't
        # eligible.
        for status in ("left", "pending"):
            self.world["groups"][pair] = status
            self.run(
                "candidates",
                [self.others[2], now, now],
                lambda: self.in_tx(
                    lambda: [_introduced(i) for i in svc.candidates(self.others[2], now, now)]
                ),
            )
        self.world["groups"][pair] = "active"
        self.world["members"][pair][1]["verified"] = True
        # Kept, then the human revokes the introducer's connection here: while
        # its removal is pending, the introduction isn't eligible, so a knock
        # carrying it gets no approval; once the connection has ended, it is.
        self.engine.clock += 61
        revoked_for = Peer(self.rng, self.engine.clock).identity
        self.receive(b1, revoked_for, "good")
        now = self.engine.clock
        for ending, ended in (("revoked", None), (None, now)):
            self.sql(
                "INSERT OR REPLACE INTO auto_connections (group_id, identity, rule, anchor, via, "
                "request_id, rule_hash, approved_at, ending, ended_at) "
                "VALUES (?, ?, 'r', 'pinned', 'knock', 'r2', 'h', ?, ?, ?)",
                pair,
                b1.identity,
                now,
                ending,
                ended,
            )
            self.run(
                "candidates",
                [revoked_for, now, now],
                lambda: self.in_tx(
                    lambda: [_introduced(i) for i in svc.candidates(revoked_for, now, now)]
                ),
            )
        self.sql(
            "DELETE FROM auto_connections WHERE group_id = ? AND identity = ?", pair, b1.identity
        )
        # Another instance's introductions outlive this one's removal.
        self.fill("inst", 1, b1.identity, "ffffffffffffffff", "unused")
        leaves = [{"identity": b1.identity, "instance_id_hex": b1.instance}]
        self.run(
            "void_instances",
            [pair, leaves],
            lambda: self.in_tx(lambda: svc.void_instances(pair, leaves)),  # ty: ignore[invalid-argument-type]
        )
        # The ledger keeps an entry 300 seconds past its expiry.
        self.engine.clock += 1
        now = self.engine.clock
        for k, expired in enumerate((now - 301, now - 300, now - 299)):
            self.sql(
                "INSERT INTO introductions VALUES (?, ?, ?, '00', 'ac:v0:x', ?, ?, 'human', "
                "x'00', x'00', ?, 'used', NULL)",
                f"old-{k}",
                pair,
                b1.identity,
                expired - 60,
                expired,
                now,
            )
        self.run("purge", [now], lambda: self.in_tx(lambda: svc.purge(now)))
        # A rule of another kind picks nothing.
        self.sql(
            "INSERT INTO trust_rules VALUES "
            "('pinned', 'pinned', 1, 0, 0, '{}', 'standard', NULL, '{\"entries\": []}')"
        )
        intro: dict[str, Any] = {
            "intro_id": "x",
            "introducer": b1.identity,
            "origin": "human",
            "verified": True,
            "eligible": True,
        }
        self.run(
            "pick",
            ["pinned", [intro]],
            lambda: self.in_tx(lambda: _maybe(svc.pick("pinned", (Introduced(**intro),)))),
        )
        # The agent, allowed here: four a day, then refused; a day after the
        # first it may again.
        self.run("allow_agent", [pair, True], lambda: svc.allow_agent(pair, True))
        first = self.engine.clock + 10
        for k in range(5):
            self.engine.clock = first + k
            self.me.client._set_time_for_testing(self.engine.clock)
            self.run(
                "introduce",
                [pair, self.others[1], "agent", False],
                lambda: svc.introduce(pair, self.others[1], origin="agent", confirm_stale=False),
            )
        for at in (first + 86_399, first + 86_400):
            self.engine.clock = at
            self.me.client._set_time_for_testing(at)
            self.run(
                "introduce",
                [pair, self.others[1], "agent", False],
                lambda: svc.introduce(pair, self.others[1], origin="agent", confirm_stale=False),
            )
        # The human in a stale group: refused, then confirmed. A signing
        # refused by the core.
        self.world["stale"].add(pair)
        self.run("world", [True, [pair]], lambda: None)
        for confirm in (False, True):
            self.run(
                "introduce",
                [pair, self.others[2], "human", confirm],
                lambda confirm=confirm: svc.introduce(
                    pair, self.others[2], origin="human", confirm_stale=confirm
                ),
            )
        self.run(
            "introduce",
            [pair, b1.identity, "human", True],
            lambda: svc.introduce(pair, b1.identity, origin="human", confirm_stale=True),
        )
        # Kept lists the store wouldn't write.
        self.sql("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)", AGENT_ALLOWED_KEY, "{}")
        self.sql(
            "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
            f"introductions/agent_sent/{pair}",
            '["x"]',
        )
        self.run("agent_allowed", [pair], lambda: svc.agent_allowed(pair))
        self.sql("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)", AGENT_ALLOWED_KEY, "[1]")
        self.run("allow_agent", [pair, True], lambda: svc.allow_agent(pair, True))
        self.sql(
            "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
            AGENT_ALLOWED_KEY,
            json.dumps([pair]),
        )
        self.run(
            "introduce",
            [pair, self.others[1], "agent", False],
            lambda: svc.introduce(pair, self.others[1], origin="agent", confirm_stale=False),
        )
        # A rule for what humans asked for only: the same introduction isn't
        # listed when an agent asked for it.
        self.sql(
            "UPDATE trust_rules SET fields = ? WHERE name = 'introductions'",
            json.dumps(
                {"accept_agent": False, "from": [b1.identity], "require_verified": False},
                sort_keys=True,
            ),
        )
        self.world["groups"][pair] = "active"
        self.world["members"][pair][1]["instances"] = [b1.instance]
        self.engine.clock += 7200
        self.receive(b1, self.others[0], "good", asked_by="agent")
        self.receive(b1, self.others[0], "good")


def _maybe(i: Any) -> Any:
    return None if i is None else _introduced(i)


def service_vectors() -> dict[str, Any]:
    log.configure(logging.WARNING)  # the service's info lines aren't the vectors'
    rng = random.Random(SEED + 1)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        saved = introductions.secrets
        try:
            run = ServiceRun(rng, store)
            setup = run.setup()
            first = run.pairs[run.peers[0].identity]
            run.run("agent_allowed", [first], lambda: run.svc.agent_allowed(first))
            for _ in range(SERVICE_STEPS):
                run.step()
            run.tail()
            run.run("end", [], lambda: None)
            run.steps[-1]["tables"] = {
                t: [[_cell(c) for c in r] for r in store._db.execute(f"SELECT * FROM {t} {rest}")]  # noqa: S608
                for t, rest in SERVICE_TABLES.items()
            }
        finally:
            introductions.secrets = saved
            store.close()
    return {
        "description": (
            "IntroductionService (agentconnect.runtime.introductions, ADR-007 Decision 5) "
            "in a seeded run on a copy of testdata/data-dir/daemon.sqlite3, with real "
            "signed introductions: each operation's answer or refusal, the calls it made "
            "to the rest of the runtime with what a stand-in answered, and a SHA-256 of "
            "the introductions and introductions/ kv tables after each. Written by "
            "scripts/gen_introductions_vectors.py."
        ),
        "start": START,
        "me": run.me.identity,
        "setup": setup,
        "steps": run.steps,
    }


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (key, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        if isinstance(value, list):
            lines.append(f"{json.dumps(key)}: [")
            lines.extend(
                json.dumps(case, separators=(",", ":"), ensure_ascii=False)
                + ("," if j < len(value) - 1 else "")
                for j, case in enumerate(value)
            )
            lines.append("]" + comma)
        else:
            lines.append(f"{json.dumps(key)}: {json.dumps(value, ensure_ascii=False)}{comma}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {STORE_OUT: render(store_vectors()), SERVICE_OUT: render(service_vectors())}


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_introductions_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
