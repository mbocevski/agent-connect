"""Write the rule connections vectors: what the Python runtime's
``RuleService`` (``agentconnect.runtime.trust``, ADR-007) does with the
connections the standing rules made, so the Rust runtime
(``runtime/src/rules/connections.rs``, ADR-011 phase 2) can be checked
against it.

``testdata/runtime-rule-connections.json`` holds a seeded run of the
service's connection paths (``approved``, ``connection_ended``,
``instances_gone``, ``_end_now``, ``removal_failed``, ``withdraw_join``,
``detail``, ``expiry``, ``ends_at``, ``next_end``, ``end_due`` and
``automatic``) on a copy of the data-directory fixture. The trust tables are
the real store's; what the service asks of the rest of the runtime (members,
approvals, knocks, the outbox, the audit, events, introductions, the tier)
is a stand-in that records each call and what it answered. Each step keeps
the operation, its answer (or that it raised), those calls, and a digest of
the trust tables as stored; the last step keeps the tables themselves. After
the random run, a scripted tail reaches the edges it may miss.
``runtime/tests/rule_connections_vectors.rs`` replays it.

``daemon/tests/test_rule_connections_vectors.py`` recomputes the file, so
it can't drift from the Python.

usage: gen_connections_vectors.py [--check]
"""

# The probabilities and counts below shape random test inputs; naming each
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
from pathlib import Path
from types import SimpleNamespace
from typing import Any, override

from agentconnect.runtime.errors import ApiError
from agentconnect.runtime.owner_domains import OwnerDomainChecks
from agentconnect.runtime.trust import KINDS, Introduced, RuleService
from agentconnect.store import Store

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "testdata" / "runtime-rule-connections.json"
SEED = 2026_12_07
START = 1_735_689_600
STEPS = 500

TABLES = {
    "trust_rules": "ORDER BY name",
    "auto_connections": "ORDER BY group_id, identity",
}


def _identity(rng: random.Random) -> str:
    return "ac:v0:" + base64.urlsafe_b64encode(rng.randbytes(32)).decode().rstrip("=")


def _hex(rng: random.Random, n: int = 8) -> str:
    return rng.randbytes(n // 2).hex()


class World:
    """What the rest of the runtime holds, as the service asks it: members,
    join approvals, knock requests, the outbox's commits and each group's
    restricted tier."""

    def __init__(self, rng: random.Random, groups: list[str], people: list[str]) -> None:
        self.members: dict[str, list[dict[str, Any]]] = {g: [] for g in groups}
        self.approvals: dict[str, dict[str, Any]] = {}
        self.knocks: dict[str, str | None] = {}
        self.commits: list[list[Any]] = []
        # The revokes' outbox (its removals may be built), the invites made
        # --pinned-only, and each identity's unused introductions.
        self.outbox: dict[int, dict[str, Any]] = {}
        self.seq = 0
        self.pinned_only: dict[str, bool] = {}
        self.intros: dict[str, list[dict[str, Any]]] = {}
        self.tiers: dict[str, int | None] = {
            g: rng.choice([None, None, 3600, 86_400]) for g in groups
        }
        for g in groups:
            for p in rng.sample(people, rng.randint(1, 4)):
                instances = [
                    # Now and then a mailbox that is empty: nothing a knock
                    # added, so no connection owns it.
                    {
                        "instance_id": _hex(rng),
                        "mailbox_id": _hex(rng, 12) if rng.random() < 0.9 else "",
                    }
                    for _ in range(rng.randint(1, 3))
                ]
                self.members[g].append(
                    {"identity": p, "verified": rng.random() < 0.3, "instances": instances}
                )


class Calls:
    """Each call the service made to the rest of the runtime, and what it
    answered."""

    def __init__(self) -> None:
        self.log: list[list[Any]] = []

    def __call__(self, op: str, args: list[Any], result: Any = None) -> Any:
        # As they were at the call: the world changes after.
        self.log.append(json.loads(json.dumps([op, args, result])))
        return result


class RecordingStore:
    """The real store for the trust tables; the world, recorded, for the
    rest."""

    def __init__(self, store: Store, world: World, calls: Calls) -> None:
        self._store, self._world, self._calls = store, world, calls

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)

    def members(self, group_id: str) -> list[Any]:
        rows = self._world.members.get(group_id, [])
        self._calls("members", [group_id], rows)
        return [
            SimpleNamespace(
                identity=m["identity"], verified=m["verified"], instances=m["instances"]
            )
            for m in rows
        ]

    def approval(self, request_id: str) -> dict[str, Any] | None:
        row = self._world.approvals.get(request_id)
        answer = None if row is None else dict(row)
        self._calls("approval", [request_id], answer)
        return None if row is None else dict(row)

    def set_approval_status(self, request_id: str, status: str) -> None:
        self._calls("set_approval_status", [request_id, status])
        self._world.approvals[request_id]["status"] = status

    def fail_queued_add(self, request_id: str) -> None:
        self._calls("fail_queued_add", [request_id])

    def knock_request(self, request_id: str) -> dict[str, Any] | None:
        mailbox = self._world.knocks.get(request_id)
        self._calls("knock_mailbox", [request_id], mailbox)
        return None if request_id not in self._world.knocks else {"mailbox_id": mailbox}

    def outbox(self) -> list[Any]:
        self._calls("queued_commits", [], [list(c) for c in self._world.commits])
        return [
            SimpleNamespace(kind="commit", group_id=g, payload={"intent": intent})
            for g, intent in self._world.commits
        ]


class StandInEngine:
    """What ``RuleService``'s connection paths ask of the engine, recorded."""

    def __init__(self, store: Store, world: World, calls: Calls) -> None:
        self.store = RecordingStore(store, world, calls)
        self.world, self.calls, self.clock = world, calls, START
        self._batch = None
        self.safety = SimpleNamespace(audit=self._audit, audit_retention_days=30)
        self.introductions = SimpleNamespace(void_instances=self._void_instances)
        self.knocks = SimpleNamespace(add_failed=self._add_failed)

    def now(self) -> int:
        return self.clock

    def _audit(self, group_id: str, direction: str, **kw: Any) -> None:
        self.calls(
            "audit",
            [
                group_id,
                direction,
                kw["sender"],
                kw["msg_id"],
                kw["kind"],
                kw["size"],
                kw["decision"],
                kw["reason"],
            ],
        )

    def _void_instances(self, group_id: str, leaves: list[dict[str, Any]]) -> None:
        self.calls("void_instances", [group_id, [dict(leaf) for leaf in leaves]])

    def _add_failed(self, request_id: str, reason: str) -> None:
        self.calls("add_failed", [request_id, reason])

    def _record(
        self, group_id: str | None, kind: str, cause: str | None, data: dict[str, Any]
    ) -> dict[str, Any]:
        event = {"kind": kind, "cause": cause}
        self.calls("told", [kind, cause, data], event)
        return event

    def _notify_soon(self, events: list[Any]) -> None:
        self.calls("notify_soon", [list(events)])

    def card_after_hold(self, group_id: str) -> None:
        self.calls("card_after_hold", [group_id])

    def drop_pending_from(self, group_id: str, identity: str, held: Any) -> None:
        self.calls(
            "drop_pending_from", [group_id, identity, None if held is None else sorted(held)]
        )

    def _enqueue(self, kind: str, group_id: str | None, payload: dict[str, Any]) -> int:
        self.calls("enqueue_commit", [group_id, payload["intent"]])
        self.world.commits.append([group_id, payload["intent"]])
        return len(self.world.commits)

    def tier_limits(self, group_id: str) -> dict[str, int] | None:
        lifetime = self.world.tiers.get(group_id)
        self.calls("tier_lifetime", [group_id], lifetime)
        return None if lifetime is None else {"lifetime_secs": lifetime}


def _rules(rng: random.Random, people: list[str]) -> list[dict[str, Any]]:
    from agentconnect.runtime.trust import _fingerprint  # noqa: PLC0415 - one helper

    def caps(name: str) -> dict[str, Any]:
        # The door's rule sets no lifetime: its connections end by the tier
        # or their own expiry only.
        lifetime = None if name == "door" else rng.choice([None, 600, 3600, 86_400])
        return {"new_per_hour": 5, "new_per_day": 20, "open_at_once": 10, "lifetime_secs": lifetime}

    entries = []
    for n, p in enumerate(people[:4]):
        # The first pin is by fingerprint and labelled, the second by
        # identity and labelled with a number; the rest either.
        by_identity = n == 1 or (n > 1 and rng.random() < 0.5)
        entry: dict[str, Any] = {"identity": p} if by_identity else {"fingerprint": _fingerprint(p)}
        if n < 2:
            entry["label"] = ["build bot", 7][n]
        elif rng.random() < 0.7:
            # A number too: str() of it, as the human reads it.
            entry["label"] = rng.choice(["Alice's laptop", "build bot", "ünïcode label", 7])
        entries.append(entry)
    rows = [
        ("pinned", "pinned", {"entries": entries}),
        ("domains", "owner_domain", {"domains": ["example.org"], "on_revoke": "remove"}),
        ("intros", "introductions", {"introducers": people[:2]}),
        ("door", "open", {"doors": ["d1"]}),
    ]
    return [
        {
            "name": name,
            "kind": kind,
            "enabled": rng.random() < 0.85,
            "created_at": START - 100,
            "changed_at": START - 50,
            "caps": caps(name),
            "profile": rng.choice(["standard", "standard", "restricted"]),
            "purpose": None,
            "fields": fields,
        }
        for name, kind, fields in rows
    ]


ANCHORS = {"pinned": "pinned", "domains": "owner_domain", "intros": "introduction", "door": "open"}


def _connection(  # noqa: PLR0913, PLR0917 - the connection's parts
    rng: random.Random, world: World, group: str, identity: str, people: list[str], n: int
) -> dict[str, Any]:
    """A connection a rule made, and the world's records of its request."""
    rule = rng.choice(list(ANCHORS))
    via = "join" if rng.random() < 0.5 else "knock"
    request_id = f"req-{n}"
    member = next((m for m in world.members[group] if m["identity"] == identity), None)
    instances = member["instances"] if member is not None else []
    instance = rng.choice(instances)["instance_id"] if instances else _hex(rng)
    if via == "join":
        world.approvals[request_id] = {
            "status": rng.choice(["pending", "approving", "approved", "approved"]),
            # Or one that is no longer the member's: gone before.
            "instance_id": rng.choice([instance, instance, None, "", _hex(rng)]),
            "invite_id": f"inv-{n}",
        }
    mailbox = None
    if via == "knock":
        known = [i["mailbox_id"] for i in instances] or [_hex(rng, 12)]
        mailbox = rng.choice([*known, None])
        if mailbox is None and rng.random() < 0.7:
            world.knocks[request_id] = rng.choice([*known, None, ""])
    return {
        "group_id": group,
        "identity": identity,
        "rule": rule,
        "anchor": ANCHORS[rule],
        "via": via,
        "request_id": request_id,
        "rule_hash": _hex(rng, 64),
        "approved_at": START - rng.randint(0, 90_000),
        "expires_at": rng.choice([None, None, START + rng.randint(-600, 90_000)]),
        "ended_at": None,
        "display_name": rng.choice([None, "Bob", "ünï"]),
        "note": rng.choice([None, "hello"]),
        "directory": rng.choice([None, "dir.example.org"]),
        "name": rng.choice([None, "bobs-agent"]),
        "ending": None,
        "instances": None,
        "owner_domain": "example.org" if rule == "domains" else None,
        "mailbox_id": mailbox,
        "introducer": rng.choice(people[:2]) if rule == "intros" else None,
        "intro_id": None,
        "intro_group": None,
    }


def _digest(tables: dict[str, list[list[Any]]]) -> str:
    """The tables' SHA-256, over their compact JSON with sorted keys."""
    text = json.dumps(tables, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def _cell(value: Any) -> Any:
    return {"hex": bytes(value).hex()} if isinstance(value, (bytes, memoryview)) else value


def _param(value: Any) -> Any:
    return bytes.fromhex(value["hex"]) if isinstance(value, dict) else value


def _tables(store: Store, tables: dict[str, str] = TABLES) -> dict[str, list[list[Any]]]:
    """Each table's rows as stored: ``tables`` maps a table to the rest of
    its query (a filter and an order)."""
    db = store._db  # the vectors read the rows as stored
    return {
        t: [[_cell(c) for c in row] for row in db.execute(f"SELECT * FROM {t} {rest}")]  # noqa: S608
        for t, rest in tables.items()
    }


class Scenario:
    def __init__(self, rng: random.Random, store: Store) -> None:
        self.rng, self.store = rng, store
        self.groups = [f"g{n}" for n in range(4)]
        self.people = [_identity(rng) for _ in range(6)]
        self.world = World(rng, self.groups, self.people)
        self.calls = Calls()
        self.engine = StandInEngine(store, self.world, self.calls)
        self.svc = RuleService(self.engine)  # ty: ignore[invalid-argument-type]
        self.steps: list[dict[str, Any]] = []
        self.n = 0
        self.turn = 0
        self.tables = TABLES

    def setup(self) -> list[list[Any]]:
        """The rows the run starts from, as SQL both sides run: the groups
        (one the member left, whose connections aren't open), then the trust
        rows."""
        sql: list[list[Any]] = []
        for g, status in zip(self.groups, ("active", "active", "active", "left"), strict=True):
            insert: list[Any] = [
                "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
                "last_own_commit_at) VALUES (?, 'g', 'p', 'a', ?, 0, 0)",
                [g, status],
            ]
            self.exec_sql(insert)
            sql.append(insert)
        for rule in _rules(self.rng, self.people):
            self.store.put_trust_rule(rule)
        for g in self.groups:
            for p in self.rng.sample(self.people, self.rng.randint(1, 4)):
                self.n += 1
                row = _connection(self.rng, self.world, g, p, self.people, self.n)
                self.store.add_auto_connection(row)
        for table in TABLES:
            for row in self.store._db.execute(f"SELECT * FROM {table}"):  # noqa: S608
                marks = ", ".join("?" for _ in row)
                sql.append([f"INSERT INTO {table} VALUES ({marks})", list(row)])  # noqa: S608
        return sql

    def _live(self) -> list[dict[str, Any]]:
        return self.store.open_auto_connections()

    def run(self, op: str, args: list[Any], call: Any) -> None:
        """Run one operation, recording what it answered and called."""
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
            step["status"], step["code"] = e.status, e.code
        except Exception as e:
            step["result"] = None
            step["error"] = type(e).__name__
        step["calls"], self.calls.log = self.calls.log, []  # calls between steps aren't kept
        step["digest"] = _digest(_tables(self.store, self.tables))
        self.steps.append(step)

    def exec_sql(self, sql: list[Any]) -> None:
        self.store._db.execute(sql[0], [_param(v) for v in sql[1]])

    def in_tx(self, f: Any) -> Any:
        with self.store.tx():
            return f()

    def step(self) -> None:  # noqa: PLR0912, PLR0915 - one branch per operation
        rng, svc = self.rng, self.svc
        self.turn += 1
        if self.turn in {STEPS * 3 // 4, STEPS * 7 // 8}:
            # The pins lose their entries, then the pinned rule goes.
            sql: list[Any] = (
                ["UPDATE trust_rules SET fields = '{}' WHERE name = 'pinned'", []]
                if self.turn == STEPS * 3 // 4
                else ["DELETE FROM trust_rules WHERE name = 'pinned'", []]
            )
            self.run("sql", sql, lambda: self.exec_sql(sql))
            args: list[Any] = ["pinned", rng.choice(self.people)]
            self.run("detail", args, lambda: self.svc.detail(*args))
            return
        live = self._live()
        everyone = [c for g in self.groups for c in self.store.auto_connections(g).values()]
        op = rng.choice(
            ["approved", "ended", "gone", "failed", "detail", "expiry", "ends_at"]
            + ["end_now"] * 4
            + ["connect"] * 2
            + ["next_end", "end_due", "tick"]
            + ["automatic"] * (1 if rng.random() < 0.3 else 0)  # it lists every connection
            + ["withdraw"] * (1 if rng.random() < 0.4 else 0)
            + ["corrupt"] * (1 if rng.random() < 0.6 else 0)
        )
        if op == "connect":
            # A new connection a rule made: both sides insert the same row.
            g, who = rng.choice(self.groups), rng.choice(self.people)
            if not self.store.open_auto_connection(g, who):
                self.n += 1
                row = _connection(rng, self.world, g, who, self.people, self.n)
                row["approved_at"] = self.engine.clock - rng.randint(0, 4000)
                if rng.random() < 0.3:
                    # Lapsed before its peer was added: a knock's approval is
                    # withdrawn, a join's is (withdraw_join).
                    row["expires_at"] = self.engine.clock - rng.randint(1, 100)
                    self.world.members[g] = [
                        m for m in self.world.members[g] if m["identity"] != who
                    ]
                self.insert(row)
                if row["expires_at"] is not None and row["expires_at"] < self.engine.clock:
                    self.run("end_due", [], svc.end_due)
        elif op == "tick":
            self.world.commits.clear()  # the outbox sent what was queued
            due = svc.next_end()
            if due is not None and due > self.engine.clock and rng.random() < 0.4:
                self.engine.clock = due  # to the second a connection ends
            else:
                self.engine.clock += rng.choice([1, 60, 3600, 40_000])
            self.run("tick", [self.engine.clock], lambda: None)
        elif op == "approved" and everyone:
            c = rng.choice(everyone)
            args: list[Any] = [c["group_id"], c["via"], rng.choice([c["request_id"], "req-none"])]
            self.run(op, args, lambda: self.in_tx(lambda: svc.approved(*args)))
        elif op == "ended" and everyone:
            c = rng.choice(everyone)
            # Now and then someone the rules never connected.
            who = c["identity"] if rng.random() < 0.8 else rng.choice(self.people)
            args: list[Any] = [c["group_id"], who, rng.choice(["left", "member_gone", "human"])]
            self.run(op, args, lambda: self.in_tx(lambda: svc.connection_ended(*args)))
        elif op == "gone":
            g = rng.choice(self.groups)
            leaves = []
            with_instances = [m for m in self.world.members[g] if m["instances"]]
            for m in rng.sample(with_instances, min(2, len(with_instances))):
                for i in rng.sample(m["instances"], rng.randint(1, len(m["instances"]))):
                    leaves.append(
                        {
                            "identity": m["identity"],
                            "instance_id_hex": i["instance_id"],
                            "mailbox_id": i["mailbox_id"],
                        }
                    )
                    if rng.random() < 0.7:
                        m["instances"] = [x for x in m["instances"] if x is not i]
            args: list[Any] = [g, leaves]
            self.run(op, args, lambda: self.in_tx(lambda: svc.instances_gone(g, leaves)))
        elif op == "end_now" and live:
            c = rng.choice(live)
            args: list[Any] = [
                c["group_id"],
                c["identity"],
                rng.choice(["revoked", "lifetime", "owner_domain_revoked"]),
                rng.random() < 0.2,
            ]

            def end_now() -> None:
                row = self.store.auto_connections(args[0])[args[1]]
                svc._end_now(row, args[2], all_instances=args[3])

            self.run(op, args, lambda: self.in_tx(end_now))
        elif op == "failed" and everyone:
            c = rng.choice(everyone)
            who = c["identity"] if rng.random() < 0.8 else rng.choice(self.people)
            args: list[Any] = [c["group_id"], who, rng.choice(["no_instance", "refused"])]
            self.run(op, args, lambda: self.in_tx(lambda: svc.removal_failed(*args)))
        elif op == "withdraw" and everyone:
            c = rng.choice(everyone)
            args: list[Any] = [c["group_id"], c["identity"], c["request_id"]]
            self.run(op, args, lambda: svc.withdraw_join(*args))
        elif op == "detail":
            who = rng.choice(self.people[:4] if rng.random() < 0.7 else self.people)
            args: list[Any] = [rng.choice(["pinned", "pinned", "door"]), who]
            self.run(op, args, lambda: svc.detail(*args))
        elif op == "expiry":
            args: list[Any] = [rng.choice([*ANCHORS, "gone"]), self.engine.clock]
            self.run(op, args, lambda: svc.expiry(*args))
        elif op == "ends_at" and everyone:
            c = rng.choice(everyone)
            args: list[Any] = [c["group_id"], c["identity"]]
            self.run(op, args, lambda: svc.ends_at(self.store.auto_connections(args[0])[args[1]]))
        elif op == "next_end":
            self.run(op, [], svc.next_end)
        elif op == "end_due":
            self.run(op, [], svc.end_due)
        elif op == "automatic":
            self.run(op, [], svc.automatic)
        elif op == "corrupt" and live:
            # An ending connection's held instances as the store wouldn't
            # write them (it writes a sorted list of strings, or NULL), then
            # the connection ended again, which reads them: refused, nothing
            # changed. Shapes Python would iterate anyway (a list of numbers,
            # an object, a string) the Rust store refuses too, so they aren't
            # here. And rows the store doesn't write but both read the same:
            # held instances that are empty (the whole identity), held
            # instances without an ending (not read), and an empty ending.
            self.corrupt(rng.choice(live), *rng.choice(self.shapes()))

    def shapes(self) -> list[tuple[str | None, str | None]]:
        rng = self.rng
        return [("revoked", bad) for bad in ("not json", "null", "5", "[]", "")] + [
            (None, json.dumps([_hex(rng)])),
            ("", None),
            ("", json.dumps([_hex(rng)])),
        ]

    def corrupt(self, c: dict[str, Any], ending: str | None, instances: str | None) -> None:
        sql: list[Any] = [
            "UPDATE auto_connections SET ending = ?, instances = ? "
            "WHERE group_id = ? AND identity = ?",
            [ending, instances, c["group_id"], c["identity"]],
        ]
        self.run("sql", sql, lambda: self.exec_sql(sql))
        args: list[Any] = [c["group_id"], c["identity"], "revoked", False]

        def again() -> None:
            row = self.store.auto_connections(args[0])[args[1]]
            self.svc._end_now(row, args[2], all_instances=args[3])

        self.run("end_now", args, lambda: self.in_tx(again))

    def insert(self, row: dict[str, Any]) -> None:
        """A connection a rule made: both sides insert the same row."""
        cols = list(row)
        sql: list[Any] = [
            f"INSERT OR REPLACE INTO auto_connections ({', '.join(cols)}) "  # noqa: S608
            f"VALUES ({', '.join('?' for _ in cols)})",
            [row[k] for k in cols],
        ]
        self.run("sql", sql, lambda: self.exec_sql(sql))

    def newcomer(self, via: str, instances: int, **row: Any) -> dict[str, Any]:
        """Someone new in the first group, with a connection a rule made
        that brought in their first instance."""
        rng, group = self.rng, self.groups[0]
        who = _identity(rng)
        held = [{"instance_id": _hex(rng), "mailbox_id": _hex(rng, 12)} for _ in range(instances)]
        self.world.members[group].append({"identity": who, "verified": False, "instances": held})
        self.n += 1
        c = _connection(rng, self.world, group, who, self.people, self.n)
        c.update(via=via, approved_at=self.engine.clock, expires_at=None, mailbox_id=None)
        if via == "join":
            self.world.approvals[c["request_id"]] = {
                "status": "approved",
                "instance_id": held[0]["instance_id"],
                "invite_id": f"inv-{self.n}",
            }
        else:
            c["mailbox_id"] = held[0]["mailbox_id"]
        c.update(row)
        self.insert(c)
        return c

    def tail(self) -> None:
        """The edges a random run may miss: a join's approved instance
        leaving while its identity stays, the second a connection ends, held
        instances on a knock that isn't ending, each shape of a row the
        store wouldn't write, and someone the rules never connected."""
        svc, group = self.svc, self.groups[0]
        c = self.newcomer("join", 2)
        member = self.world.members[group][-1]
        leaf = member["instances"].pop(0)
        leaves = [
            {
                "identity": c["identity"],
                "instance_id_hex": leaf["instance_id"],
                "mailbox_id": leaf["mailbox_id"],
            }
        ]
        self.run(
            "gone", [group, leaves], lambda: self.in_tx(lambda: svc.instances_gone(group, leaves))
        )
        self.newcomer("knock", 1, expires_at=self.engine.clock + 500)
        due = svc.next_end()
        if due is not None and due > self.engine.clock:
            self.engine.clock = due
            self.run("tick", [due], lambda: None)
        self.run("end_due", [], svc.end_due)
        c = self.newcomer("knock", 2)
        self.corrupt(c, None, json.dumps([_hex(self.rng)]))
        for ending, instances in self.shapes():
            live = self._live()
            if live:
                self.corrupt(self.rng.choice(live), ending, instances)
        self.run("automatic", [], svc.automatic)
        # Someone the rules never connected.
        stranger = _identity(self.rng)
        args: list[Any] = [group, stranger, "left"]
        self.run("ended", args, lambda: self.in_tx(lambda: svc.connection_ended(*args)))
        args2: list[Any] = [group, stranger, "no_instance"]
        self.run("failed", args2, lambda: self.in_tx(lambda: svc.removal_failed(*args2)))
        self.lifetimes()

    def lifetimes(self) -> None:
        """A live connection approved with two hours to run, under a rule
        whose lifetime then changes: lowered, it ends sooner at once; raised
        or removed, or the rule deleted, it ends when it would have. Then the
        end comes due, and the peer is removed."""
        svc = self.svc
        rule: list[Any] = [
            "INSERT OR REPLACE INTO trust_rules (name, kind, enabled, created_at, changed_at, "
            "caps, profile, purpose, fields) VALUES ('lifetimes', 'pinned', 1, 0, 0, ?, "
            "'standard', NULL, ?)",
            [None, json.dumps({"identities": []})],
        ]
        c = self.newcomer("knock", 1, rule="lifetimes", expires_at=self.engine.clock + 7200)
        key = [c["group_id"], c["identity"]]
        for lifetime in (600, None, 86_400):
            caps = {"new_per_hour": 5, "new_per_day": 20, "open_at_once": 10}
            rule[1][0] = json.dumps(caps | {"lifetime_secs": lifetime})
            step: list[Any] = [rule[0], list(rule[1])]
            self.run("sql", step, lambda step=step: self.exec_sql(step))
            self.run(
                "ends_at",
                key,
                lambda: svc.ends_at(self.store.auto_connections(key[0])[key[1]]),
            )
        gone: list[Any] = ["DELETE FROM trust_rules WHERE name = 'lifetimes'", []]
        self.run("sql", gone, lambda: self.exec_sql(gone))
        self.run("ends_at", key, lambda: svc.ends_at(self.store.auto_connections(key[0])[key[1]]))
        self.engine.clock += 7200
        self.run("tick", [self.engine.clock], lambda: None)
        self.run("end_due", [], svc.end_due)
        # A labelled pin's approval: the label is the event's detail, the
        # human's to read. (The run may have deleted the pin: it is put back.)
        pin: list[Any] = [
            "INSERT OR REPLACE INTO trust_rules (name, kind, enabled, created_at, changed_at, "
            "caps, profile, purpose, fields) VALUES ('pinned', 'pinned', 1, 0, 0, '{}', "
            "'standard', NULL, ?)",
            [json.dumps({"entries": [{"identity": self.people[0], "label": "bob's laptop"}]})],
        ]
        self.run("sql", pin, lambda: self.exec_sql(pin))
        c = self.newcomer("knock", 1, identity=self.people[0], rule="pinned", anchor="pinned")
        args: list[Any] = [c["group_id"], "knock", c["request_id"]]
        self.run("approved", args, lambda: self.in_tx(lambda: svc.approved(*args)))


def vectors() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            sc = Scenario(rng, store)
            setup = sc.setup()
            for _ in range(STEPS):
                sc.step()
            sc.tail()
            sc.run("end", [], lambda: None)
            sc.steps[-1]["tables"] = _tables(store)
        finally:
            store.close()
    return {
        "description": (
            "RuleService's connection paths (agentconnect.runtime.trust, ADR-007), "
            "in a seeded run on a copy of testdata/data-dir/daemon.sqlite3: each "
            "operation's answer, the calls it made to the rest of the runtime with "
            "what they answered, and a SHA-256 of the trust tables' compact JSON "
            "(keys sorted) after each, with the tables themselves at the end. Written by "
            "scripts/gen_connections_vectors.py."
        ),
        "start": START,
        "retention_days": 30,
        "setup": setup,
        "steps": sc.steps,
    }


# -- the revokes, the owner-domain re-checks and the caps -----------------------

REVOKE_OUT = ROOT / "testdata" / "runtime-rule-revoke.json"
REVOKE_STEPS = 300
REVOKE_TABLES = {
    **TABLES,
    "owner_domain_fetches": "ORDER BY domain",
    "owner_domain_history": "ORDER BY domain, identity, directory, name",
    "kv": "WHERE key LIKE 'rules/%' ORDER BY key",
}
DOMAINS = ("example.org", "example.net")
CAPS = ("new_per_hour", "new_per_day", "open_at_once", "relay_quota", "daily_ceiling")
REVOKE_RULES = ("pinned", "domains", "domains-net", "intros", "door")


def _owner_files() -> tuple[list[bytes], list[tuple[str, str, str]]]:
    """The owner files of ``testdata/owner-files.json`` (vouching, not
    vouching, revoked, malformed), and the listings they speak of."""
    data = json.loads((ROOT / "testdata" / "owner-files.json").read_text(encoding="utf-8"))
    files = [str(f["file"]).encode() for f in data["files"]]
    listings = sorted(
        {
            (str(r["identity"]), str(r["directory"]), str(r["name"]))
            for f in data["files"]
            for r in f["results"]
        }
    )
    return files, listings


class RevokeStore(RecordingStore):
    @override
    def outbox(self) -> list[Any]:
        rows = [[r["group"], r["intent"]] for r in self._world.outbox.values()]
        self._calls("queued_commits", [], rows)
        return [
            SimpleNamespace(kind="commit", group_id=g, payload={"intent": intent})
            for g, intent in rows
        ]

    def queued_removals(self, group_id: str, identity: str) -> list[Any]:
        rows = [
            (seq, r)
            for seq, r in self._world.outbox.items()
            if r["group"] == group_id
            and r["intent"].get("type") in ("remove", "remove_instances")
            and r["intent"].get("identity") == identity
        ]
        self._calls("queued_removals", [group_id, identity], [[q, r["built"]] for q, r in rows])
        return [
            SimpleNamespace(
                seq=q, payload={"intent": r["intent"], **({"env": 1} if r["built"] else {})}
            )
            for q, r in rows
        ]

    def update_outbox(self, seq: int, payload: Any = None, state: str | None = None) -> None:
        if payload is not None or state != "failed":
            raise ValueError("the service only fails a queued removal")
        self._calls("fail_outbox", [seq])
        del self._world.outbox[seq]

    def invite(self, invite_id: str) -> dict[str, Any] | None:
        pinned = self._world.pinned_only.get(invite_id)
        self._calls("pinned_only", [invite_id], bool(pinned))
        return None if pinned is None else {"pinned_only": pinned}

    def void_introductions(self, *, introducer: str | None = None, **_: Any) -> int:
        self._calls("void_introductions", [introducer])
        return 0


class RevokeEngine(StandInEngine):
    """The engine as the revokes and re-checks ask it: the owner-domain
    checks are the real ones, on the real store's tables."""

    def __init__(self, store: Store, world: World, calls: Calls) -> None:
        super().__init__(store, world, calls)
        self.store = RevokeStore(store, world, calls)
        self.introductions = SimpleNamespace(
            void_instances=self._void_instances,
            candidates=self._candidates,
            void_from=self._void_from,
        )
        self.knocks = SimpleNamespace(
            add_failed=self._add_failed,
            owner_domains=OwnerDomainChecks(self, None),  # ty: ignore[invalid-argument-type]
        )
        self.rules = SimpleNamespace(active=True)

    def _candidates(self, identity: str, now: int, since: int) -> tuple[Any, ...]:
        intros = self.world.intros.get(identity, [])
        self.calls("introduction_candidates", [identity, now], intros)
        return tuple(Introduced(**i) for i in intros)

    def _void_from(self, group_id: str, introducer: str) -> int:
        self.calls("void_from", [group_id, introducer])
        return 0

    async def emit(self, group_id: str | None, kind: str, **data: Any) -> None:
        self.calls("emit", [kind, data])

    @override
    def _enqueue(self, kind: str, group_id: str | None, payload: dict[str, Any]) -> int:
        self.calls("enqueue_commit", [group_id, payload["intent"]])
        self.world.seq += 1
        self.world.outbox[self.world.seq] = {
            "group": group_id,
            "intent": payload["intent"],
            "built": False,
        }
        return self.world.seq


def _revoke_rules(people: list[str], listing: tuple[str, str, str]) -> list[dict[str, Any]]:
    rows = [
        ("pinned", "pinned", {"entries": [{"identity": p} for p in people[:3]]}),
        ("domains", "owner_domain", {"domains": ["example.org"], "on_revoke": "remove"}),
        ("domains-net", "owner_domain", {"domains": ["example.net"], "on_revoke": "leave"}),
        (
            "intros",
            "introductions",
            {"from": people[:2], "require_verified": False, "accept_agent": True},
        ),
        ("door", "open", {"directory": listing[1], "name": listing[2]}),
    ]
    return [
        {
            "name": name,
            "kind": kind,
            "enabled": name != "door",
            "created_at": START - 100,
            "changed_at": START - 50,
            "caps": {"new_per_hour": 5, "new_per_day": 20, "open_at_once": 10},
            "profile": "standard",
            "purpose": None,
            # As the human's route keeps them: the kind's own shape.
            "fields": KINDS[kind].validate(fields),
        }
        for name, kind, fields in rows
    ]


class RevokeScenario(Scenario):
    def __init__(self, rng: random.Random, store: Store) -> None:
        self.rng, self.store = rng, store
        self.files, self.listings = _owner_files()
        self.groups = [f"g{n}" for n in range(4)]
        listed = sorted({i for i, _, _ in self.listings})
        self.people = listed + [_identity(rng) for _ in range(5 - len(listed))]
        self.world = World(rng, self.groups, self.people)
        for n, p in enumerate(self.people):
            # Unused introductions by the introducers the intros rule names,
            # or by others, for some.
            self.world.intros[p] = [
                {
                    "intro_id": f"intro-{n}-{k}",
                    "introducer": rng.choice(self.people[:3]),
                    "origin": rng.choice(["human", "agent"]),
                    "verified": rng.random() < 0.5,
                    "eligible": rng.random() < 0.7,
                }
                for k in range(rng.choice([0, 0, 1, 2]))
            ]
        self.calls = Calls()
        self.engine = RevokeEngine(store, self.world, self.calls)
        self.svc = RuleService(self.engine)  # ty: ignore[invalid-argument-type]
        self.steps = []
        self.n = 0
        self.turn = 0
        self.tables = REVOKE_TABLES

    def connection(self, group: str, identity: str) -> dict[str, Any]:
        """A connection one of the rules made, and the world's records of
        its request."""
        rng = self.rng
        self.n += 1
        c = _connection(rng, self.world, group, identity, self.people, self.n)
        listing = rng.choice([x for x in self.listings if x[0] == identity] or [None])
        # A listed identity mostly by an owner domain, the rest by any rule.
        rule = rng.choice(
            ["domains", "domains-net"] * 2 + ["intros"]
            if listing is not None and rng.random() < 0.7
            else [*REVOKE_RULES, "intros"]
        )
        c.update(
            rule=rule,
            anchor={"domains-net": "owner_domain", "intros": "introduction"}.get(
                rule, ANCHORS.get(rule, rule)
            ),
            owner_domain=None,
            introducer=None,
        )
        if rule.startswith("domains") and listing is not None:
            c.update(
                via="knock",
                owner_domain=DOMAINS[rule != "domains"],
                directory=listing[1],
                name=listing[2],
            )
        if rule == "intros":
            c["introducer"] = rng.choice(self.people[:3])
        if c["via"] == "join" and c["request_id"] in self.world.approvals:
            invite = self.world.approvals[c["request_id"]]["invite_id"]
            if rng.random() < 0.7:
                self.world.pinned_only[invite] = rng.random() < 0.5
        self.approved_at(c)
        return c

    def approved_at(self, c: dict[str, Any]) -> None:
        c["approved_at"] = self.engine.clock - self.rng.randint(0, 4000)
        c["expires_at"] = None

    @override
    def setup(self) -> list[list[Any]]:
        sql: list[list[Any]] = []
        for g, status in zip(self.groups, ("active", "active", "active", "left"), strict=True):
            insert: list[Any] = [
                "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
                "last_own_commit_at) VALUES (?, 'g', 'p', 'a', ?, 0, 0)",
                [g, status],
            ]
            self.exec_sql(insert)
            sql.append(insert)
        for rule in _revoke_rules(self.people, self.listings[0]):
            self.store.put_trust_rule(rule)
        for g in self.groups:
            for p in self.rng.sample(self.people, 3):
                self.store.add_auto_connection(self.connection(g, p))
        for table in TABLES:
            for row in self.store._db.execute(f"SELECT * FROM {table}"):  # noqa: S608
                marks = ", ".join("?" for _ in row)
                sql.append([f"INSERT INTO {table} VALUES ({marks})", list(row)])  # noqa: S608
        return sql

    def fetch(self) -> None:
        """A fetch of a domain's owner file, as the knocks write it: its
        bytes, or why there are none."""
        rng = self.rng
        data = rng.choice([*self.files, None])
        sql: list[Any] = [
            "INSERT OR REPLACE INTO owner_domain_fetches (domain, fetched_at, data, failure) "
            "VALUES (?, ?, ?, ?)",
            [
                rng.choice(DOMAINS),
                self.engine.clock - rng.choice([0, 10, 120, 299, 300, 4000]),
                None if data is None else {"hex": data.hex()},
                "timeout" if data is None else None,
            ],
        ]
        self.run("sql", sql, lambda: self.exec_sql(sql))

    def revoke(self, group: str, identity: str | None, all_instances: bool, abandon: bool) -> None:
        args: list[Any] = [group, identity, all_instances, abandon]
        self.run(
            "revoke",
            args,
            lambda: asyncio.run(
                self.svc.revoke(group, identity, all_instances=all_instances, abandon=abandon)
            ),
        )

    def revoke_introduced(self, introducer: str, expect: list[str]) -> None:
        self.run(
            "revoke_introduced",
            [introducer, expect],
            lambda: asyncio.run(self.svc.revoke_introduced(introducer, expect=expect)),
        )

    def recheck(self, fetched: list[str]) -> None:
        self.run(
            "recheck",
            [fetched],
            lambda: asyncio.run(self.svc.recheck_owner_domains(set(fetched))),
        )

    @override
    def step(self) -> None:  # noqa: PLR0912 - one branch per operation
        rng, svc = self.rng, self.svc
        live = self._live()
        op = rng.choice(
            ["revoke"] * 4
            + ["end_now", "build", "fetch", "recheck", "recheck", "recheck", "tick"]
            + ["connect"] * 3
            + ["revoke_introduced", "introduced_by", "quota", "capped", "capped"]
        )
        if op == "revoke":
            group = rng.choice(self.groups)
            here = [c["identity"] for c in live if c["group_id"] == group]
            who = rng.choice([*here, *here, None, rng.choice(self.people)])
            self.revoke(group, who, rng.random() < 0.15, rng.random() < 0.35)
        elif op == "end_now" and live:
            c = rng.choice(live)
            every = rng.random() < 0.2
            args: list[Any] = [c["group_id"], c["identity"], "revoked", every]

            def end_now() -> None:
                row = self.store.auto_connections(args[0])[args[1]]
                svc._end_now(row, "revoked", all_instances=every)

            self.run("end_now", args, lambda: self.in_tx(end_now))
        elif op == "build" and self.world.outbox:
            # The outbox built and sent a removal: the relay may still take it.
            self.world.outbox[rng.choice(list(self.world.outbox))]["built"] = True
        elif op == "fetch":
            self.fetch()
        elif op == "recheck":
            fetched = sorted(rng.sample([*DOMAINS, "example.com"], rng.randint(0, 2)))
            if rng.random() < 0.6:
                self.fetch()
            self.recheck(fetched)
        elif op == "tick":
            self.world.outbox.clear()  # the outbox sent what was queued
            self.engine.clock += rng.choice([1, 60, 400, 3600, 90_000, 8 * 86_400])
            self.run("tick", [self.engine.clock], lambda: None)
        elif op == "connect":
            listed = [i for i, _, _ in self.listings]
            g = rng.choice(self.groups)
            who = rng.choice(listed if rng.random() < 0.5 else self.people)
            if not self.store.open_auto_connection(g, who):
                self.insert(self.connection(g, who))
        elif op == "revoke_introduced":
            introducer = rng.choice(self.people[:3])
            shown = sorted(
                c["group_id"] for c in live if c["introducer"] == introducer and c["ending"] is None
            )
            if rng.random() < 0.25:
                shown = shown[1:] if shown and rng.random() < 0.5 else [*shown, "g0"]
            self.revoke_introduced(introducer, shown)
        elif op == "introduced_by":
            args = [rng.choice(self.people[:3])]
            self.run(op, args, lambda: svc.introduced_by(args[0]))
        elif op == "quota":
            args = [rng.choice(REVOKE_RULES)]
            self.run(op, args, lambda: asyncio.run(svc.relay_quota_reached(args[0])))
        elif op == "capped":
            capped = [
                [rng.choice(REVOKE_RULES), rng.choice(CAPS)] for _ in range(rng.randint(1, 3))
            ]
            self.run(
                op,
                [capped],
                lambda: asyncio.run(svc.tell_capped([(x[0], x[1]) for x in capped])),
            )

    def owned(self, group: str, rule: str, listing: tuple[str, str, str], *, member: bool) -> None:
        """A new connection an owner-domain rule made on ``listing``'s
        identity, a member of ``group`` or not yet."""
        c = self.connection(group, listing[0])
        c.update(
            rule=rule,
            anchor="owner_domain",
            via="knock",
            owner_domain=DOMAINS[rule != "domains"],
            directory=listing[1],
            name=listing[2],
            introducer=None,
        )
        people = self.world.members[group]
        self.world.members[group] = [m for m in people if m["identity"] != listing[0]]
        if member:
            self.world.members[group].append(
                {"identity": listing[0], "verified": False, "instances": []}
            )
        self.insert(c)

    def fetched(self, domain: str, data: bytes | None) -> None:
        sql: list[Any] = [
            "INSERT OR REPLACE INTO owner_domain_fetches (domain, fetched_at, data, failure) "
            "VALUES (?, ?, ?, ?)",
            [
                domain,
                self.engine.clock,
                None if data is None else {"hex": data.hex()},
                "timeout" if data is None else None,
            ],
        ]
        self.run("sql", sql, lambda: self.exec_sql(sql))

    @override
    def tail(self) -> None:  # noqa: PLR0915 - one scripted edge after another
        """The edges a random run may miss."""
        svc = self.svc
        vouches, _, revoked, broken = self.files[0], self.files[1], self.files[2], self.files[3]
        listing = next(x for x in self.listings if x[2] == "release-planner")
        net, org = DOMAINS[1], DOMAINS[0]
        # Revoked under a rule that leaves it: told once, not again, then told
        # nothing more once the file vouches again, and the mark cleared.
        self.engine.clock += 1000
        self.owned("g2", "domains-net", listing, member=True)
        self.fetched(net, revoked)
        self.recheck([net])
        self.recheck([net])
        self.engine.clock += 1
        self.fetched(net, vouches)
        self.recheck([net])
        # Revoked under a rule that removes it: a member is removed; one not
        # added yet has its approval withdrawn.
        self.owned("g1", "domains", listing, member=True)
        self.owned("g2", "domains", listing, member=False)
        self.fetched(org, revoked)
        self.recheck([org])
        # A failed fetch within the grace keeps it; past it, it is revoked.
        self.engine.clock += 1000
        self.owned("g0", "domains-net", listing, member=True)
        self.fetched(net, vouches)
        self.recheck([net])
        self.engine.clock += 1
        self.fetched(net, broken)
        self.recheck([net])
        self.engine.clock += 8 * 86_400
        self.fetched(net, None)
        self.recheck([net])
        # A connection whose rule is gone, or of another kind, or without
        # on_revoke: the first two are skipped, the last is refused.
        self.engine.clock += 1000
        self.owned("g1", "domains-net", listing, member=True)
        self.fetched(net, revoked)
        for sql in (
            ["UPDATE auto_connections SET rule = 'gone' WHERE group_id = 'g1' AND identity = ?"],
            ["UPDATE auto_connections SET rule = 'pinned' WHERE group_id = 'g1' AND identity = ?"],
            [
                "UPDATE auto_connections SET rule = 'domains-net' "
                "WHERE group_id = 'g1' AND identity = ?"
            ],
        ):
            step: list[Any] = [sql[0], [listing[0]]]
            self.run("sql", step, lambda step=step: self.exec_sql(step))
            self.recheck([net])
        bare: list[Any] = [
            "UPDATE trust_rules SET fields = ? WHERE name = 'domains-net'",
            [json.dumps({"domains": [net]})],
        ]
        self.run("sql", bare, lambda: self.exec_sql(bare))
        self.engine.clock += 1
        self.fetched(net, revoked)
        self.owned("g0", "domains-net", listing, member=True)
        self.recheck([net])
        # A rule of a kind no spec knows matches nothing.
        odd: list[Any] = [
            "INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, "
            "profile, purpose, fields) VALUES ('odd', 'no_such_kind', 1, 0, 0, '{}', "
            "'standard', NULL, '{}')",
            [],
        ]
        self.run("sql", odd, lambda: self.exec_sql(odd))
        live = self._live()
        if live:
            self.revoke(live[0]["group_id"], live[0]["identity"], False, False)
        # Introduced connections, ended together as shown.
        for group in ("g0", "g1"):
            self.n += 1
            c = self.connection(group, self.people[4])
            c.update(rule="intros", anchor="introduction", introducer=self.people[0], ending=None)
            self.insert(c)
        shown = sorted(
            c["group_id"]
            for c in self._live()
            if c["introducer"] == self.people[0] and c["ending"] is None
        )
        self.revoke_introduced(self.people[0], shown)
        # A cap told while the clock was ahead, kept counts the store
        # wouldn't write, and a cap no window knows, before and after it is
        # told.
        for raw in (
            json.dumps({"told": self.engine.clock + 500, "dropped": 2}),
            json.dumps({"dropped": 1, "told": None}),
            "not json",
            json.dumps({"told": None}),
            json.dumps({"dropped": 1}),
        ):
            sql2: list[Any] = [
                "INSERT OR REPLACE INTO kv (key, value) "
                "VALUES ('rules/cap_told/door/new_per_hour', ?)",
                [raw],
            ]
            self.run("sql", sql2, lambda sql2=sql2: self.exec_sql(sql2))
            self.run(
                "capped",
                [[["door", "new_per_hour"]]],
                lambda: asyncio.run(svc.tell_capped([("door", "new_per_hour")])),
            )
        for _ in range(2):
            self.run(
                "capped",
                [[["door", "no_such_cap"]]],
                lambda: asyncio.run(svc.tell_capped([("door", "no_such_cap")])),
            )
        # Abandoning an ending connection: refused while its removal is
        # built and sent; else the queued removal fails and it ends.
        self.owned("g0", "domains", listing, member=True)
        args: list[Any] = ["g0", listing[0], "revoked", True]

        def end_all() -> None:
            row = self.store.auto_connections("g0")[listing[0]]
            svc._end_now(row, "revoked", all_instances=True)

        self.run("end_now", args, lambda: self.in_tx(end_all))
        queued = [
            q for q, r in self.world.outbox.items() if r["intent"].get("identity") == listing[0]
        ]
        for q in queued:
            self.world.outbox[q]["built"] = True
        self.revoke("g0", listing[0], False, True)
        for q in queued:
            self.world.outbox[q]["built"] = False
        self.revoke("g0", listing[0], False, True)
        # Revoking a connection whose file still vouches: its rule still
        # matches. In a group of its own, named or not; abandoning it while
        # it isn't ending is refused.
        self.engine.clock += 1000
        lone = "g2"
        for c in self._live():
            if c["group_id"] == lone:
                self.revoke(lone, c["identity"], True, False)
        sql3: list[Any] = [
            "UPDATE auto_connections SET ended_at = ? WHERE group_id = ? AND ended_at IS NULL",
            [self.engine.clock, lone],
        ]
        self.run("sql", sql3, lambda: self.exec_sql(sql3))
        self.owned(lone, "domains", listing, member=True)
        self.fetched(org, vouches)
        self.revoke(lone, listing[0], False, True)
        self.revoke(lone, None, False, False)
        # A connection already ending when its domain revokes it: told, not
        # ended again.
        self.engine.clock += 1000
        self.owned("g1", "domains", listing, member=True)
        ending: list[Any] = [
            "UPDATE auto_connections SET ending = 'revoked' WHERE group_id = 'g1' AND identity = ?",
            [listing[0]],
        ]
        self.run("sql", ending, lambda: self.exec_sql(ending))
        self.fetched(org, revoked)
        self.recheck([org])
        # A cap told again within its window, past an hour, and at its end.
        for advance in (0, 3601, 86_400 - 3601):
            self.engine.clock += advance
            self.run(
                "capped",
                [[["door", "new_per_day"]]],
                lambda: asyncio.run(svc.tell_capped([("door", "new_per_day")])),
            )
        for advance in (0, 3600):
            self.engine.clock += advance
            self.run(
                "capped",
                [[["pinned", "new_per_hour"]]],
                lambda: asyncio.run(svc.tell_capped([("pinned", "new_per_hour")])),
            )
        # Both abandon and all instances; more than one connection unnamed.
        self.revoke(self.groups[0], None, True, True)
        self.revoke(self.groups[0], None, False, False)
        # A revoking fetch a knock's check folded into the history, then a
        # file that can't be fetched: the connection's next re-check still
        # reads it as revoked and ends it.
        self.engine.clock += 1000
        # Another identity's listing, so no earlier step's history is shared.
        listing = next(x for x in self.listings if x[0] != listing[0])
        self.owned("g2", "domains", listing, member=True)
        folded: list[Any] = [
            "INSERT OR REPLACE INTO owner_domain_history (domain, identity, directory, name, "
            "last_vouched_at, last_negative_at, last_negative, latest_at, latest, "
            "revoked_told_at) VALUES (?, ?, ?, ?, ?, ?, 'revoked', ?, 'revoked', NULL)",
            [
                org,
                listing[0],
                listing[1],
                listing[2],
                self.engine.clock - 600,
                self.engine.clock - 300,
                self.engine.clock - 300,
            ],
        ]
        self.run("sql", folded, lambda: self.exec_sql(folded))
        self.fetched(org, None)
        self.recheck([org])
        # One identity connected on two listings by two rules of the same
        # domain; the file then vouches for it on one listing only. The
        # re-check ends the other connection, and only that one, and says
        # so with does_not_vouch.
        self.engine.clock += 1000
        identity, directory, kept = listing
        dropped = f"{kept}-two"
        second: list[Any] = [
            "INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, "
            "profile, purpose, fields) VALUES ('domains-two', 'owner_domain', 1, 0, 0, '{}', "
            "'standard', NULL, ?)",
            [json.dumps({"domains": [org], "on_revoke": "remove"})],
        ]
        self.run("sql", second, lambda: self.exec_sql(second))
        self.owned("g0", "domains", (identity, directory, kept), member=True)
        self.owned("g1", "domains-two", (identity, directory, dropped), member=True)
        moved: list[Any] = [
            "UPDATE auto_connections SET owner_domain = ? "
            "WHERE rule = 'domains-two' AND ended_at IS NULL",
            [org],
        ]
        self.run("sql", moved, lambda: self.exec_sql(moved))
        narrowed = {
            "v": 0,
            "identities": [{"identity": identity, "listings": [f"{directory}/a/{kept}"]}],
        }
        self.fetched(org, json.dumps(narrowed).encode())
        self.recheck([org])
        # A connection from before its mailbox was kept: while its knock row
        # is, a revoke finds the knock's instance by that row's mailbox.
        self.engine.clock += 1000
        person = self.people[-1]
        c = self.connection("g0", person)
        c.update(rule="pinned", anchor=ANCHORS.get("pinned", "pinned"), via="knock")
        c.update(mailbox_id=None, owner_domain=None, introducer=None, ending=None)
        self.world.knocks[str(c["request_id"])] = "mb-knock-row"
        self.world.members["g0"] = [
            m for m in self.world.members["g0"] if m["identity"] != person
        ] + [
            {
                "identity": person,
                "verified": False,
                "instances": [{"instance_id": "a" * 16, "mailbox_id": "mb-knock-row"}],
            }
        ]
        for old in [x for x in self._live() if x["group_id"] == "g0" and x["identity"] == person]:
            gone: list[Any] = [
                "UPDATE auto_connections SET ended_at = ? WHERE group_id = 'g0' AND identity = ?",
                [self.engine.clock, old["identity"]],
            ]
            self.run("sql", gone, lambda gone=gone: self.exec_sql(gone))
        self.insert(c)
        self.revoke("g0", person, False, False)


def revoke_vectors() -> dict[str, Any]:
    rng = random.Random(SEED + 1)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            sc = RevokeScenario(rng, store)
            setup = sc.setup()
            for _ in range(REVOKE_STEPS):
                sc.step()
            sc.tail()
            sc.run("end", [], lambda: None)
            sc.steps[-1]["tables"] = _tables(store, REVOKE_TABLES)
        finally:
            store.close()
    return {
        "description": (
            "RuleService's revokes, owner-domain re-checks and caps "
            "(agentconnect.runtime.trust, ADR-007), in a seeded run on a copy of "
            "testdata/data-dir/daemon.sqlite3: each operation's answer or refusal, the "
            "calls it made to the rest of the runtime with what they answered, and a "
            "SHA-256 of the trust, owner-domain and rules/ kv tables' compact JSON (keys "
            "sorted) after each, with the tables themselves at the end. Written by "
            "scripts/gen_connections_vectors.py."
        ),
        "start": START,
        "retention_days": 30,
        "setup": setup,
        "steps": sc.steps,
    }


def render(data: dict[str, Any]) -> str:
    """One step per line, compact within it."""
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
    return {OUT: render(vectors()), REVOKE_OUT: render(revoke_vectors())}


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_connections_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
