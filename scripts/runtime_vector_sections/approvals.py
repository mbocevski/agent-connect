"""Vectors of the runtime-approvals.json file: the human's decisions on join
requests as the Python engine makes them (SPEC 6.2, ADR-007 Decision 1):
``approve`` and ``reject`` of a join, the checks of ``_approve_join`` in
their order (the request pending, its sender, the hour it waits, the invite
open, room in the group or a removal under way), the use it reserves and the
Add it queues, a revoke forgotten on approval, the re-check of a rule's
approval before its Add (``_check_rule_still_approves``), and the list the
human sees (``join_approvals``), for ``approvals`` (``runtime/tests/approvals_vectors.rs``).

``runs``: seeded runs on a copy of the data-directory fixture, its invites,
approvals, inbox rows, rule connections, rules and outbox seeded first, then
call by call: each with its arguments, the room the group service answers,
what the engine asked of the services it doesn't own (the rule service's
``withdraw_join``, the introductions' ``used_by``, the outbox's wake), its
answer or refusal, and a digest of the tables after it, with the tables'
digest after the last.
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

import base64
import hashlib
import json
import random
import shutil
import tempfile
import types
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agentconnect.runtime.engine import DaemonError, Engine, inbox_sender
from agentconnect.runtime.trust import rule_hash
from agentconnect.store import Store

FILE = "runtime-approvals.json"

TABLES = {
    "invites": "SELECT * FROM invites ORDER BY invite_id",
    "approvals": "SELECT * FROM approvals ORDER BY request_id",
    "auto_connections": "SELECT * FROM auto_connections ORDER BY group_id, identity",
    "outbox": "SELECT * FROM outbox ORDER BY seq",
}
GROUPS = ["gA", "gB"]
INVITES = ["i1", "i2", "i3", "i4"]
REQUESTS = [f"r{n}" for n in range(14)]
MAILBOXES = ["mb-1", "mb-2", "mb-3"]
HOUR = 3600


def _identity(rng: random.Random) -> str:
    return "ac:v0:" + base64.urlsafe_b64encode(rng.randbytes(32)).rstrip(b"=").decode()


def _tables(store: Store) -> dict[str, Any]:
    db = store._db  # the vectors read the rows as stored
    return {t: [list(r) for r in db.execute(q).fetchall()] for t, q in TABLES.items()}


def _digest(tables: dict[str, Any]) -> str:
    text = json.dumps(tables, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def _sql(store: Store, statements: list[list[Any]]) -> None:
    with store.tx():
        for sql, params in statements:
            store._db.execute(sql, params)


def _seed(rng: random.Random, now: int, people: list[str]) -> list[list[Any]]:
    """The rows a run starts from, as SQL with its parameters (Rust runs the
    same statements)."""
    out: list[list[Any]] = []
    for invite in INVITES:
        out.append(
            [
                "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, "
                "status, pinned_only, or_introduced) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    invite,
                    rng.choice(GROUPS),
                    now + rng.choice([-10, 0, 600, 86_400, 86_400, 86_400]),
                    rng.choice([1, 2, 3, 5]),
                    now - 100,
                    rng.choice(["open"] * 7 + ["closed", "revoked"]),
                    int(rng.random() < 0.6),
                    int(rng.random() < 0.3),
                ],
            ]
        )
    for rid in REQUESTS:
        if rng.random() < 0.15:
            continue
        mailbox = rng.choice(MAILBOXES)
        out.append(
            [
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, "
                "display_name, mailbox_id, received_at, status, instance_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    rid,
                    rng.choice([*INVITES, *INVITES, "gone"]),
                    rng.choice(GROUPS),
                    base64.b64encode(rng.randbytes(12)).decode(),
                    rng.choice(people),
                    rng.choice(["", "Ada", "Bo"]),
                    mailbox,
                    now - rng.choice([0, 10, 60, 600, HOUR - 1, HOUR, HOUR + 1]),
                    rng.choice(["pending"] * 10 + ["approving", "rejected", "expired"]),
                    rng.choice([None, "0000000000000001"]),
                ],
            ]
        )
        where = rng.random()
        if where < 0.75:
            sender = inbox_sender({"kind": "join_request", "sender": mailbox})
        elif where < 0.9:
            sender = mailbox
        else:
            sender = None
        if sender is not None:
            out.append(
                [
                    "INSERT INTO inbox (sender, msg_id, state, received_at) VALUES (?, ?, ?, ?)",
                    [sender, rid if rng.random() < 0.9 else f"other-{rid}", "done", now - 5],
                ]
            )
    for group in GROUPS:
        for _ in range(rng.randint(0, 2)):
            intent = rng.choice(
                [
                    {"type": "remove", "identity": rng.choice(people)},
                    {"type": "remove_instances", "identity": rng.choice(people)},
                    {"type": "add", "request_id": rng.choice(REQUESTS)},
                    None,
                    {},
                ]
            )
            payload = {} if intent is None else {"intent": intent}
            out.append(
                [
                    "INSERT INTO outbox (kind, group_id, payload, state, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    [
                        rng.choice(["commit", "commit", "app"]),
                        group,
                        json.dumps(payload),
                        rng.choice(["queued", "queued", "done", "failed"]),
                        now - 50,
                    ],
                ]
            )
    return out


def _rule(rng: random.Random, people: list[str], now: int) -> dict[str, Any]:
    pinned = rng.sample(people, rng.randint(1, len(people)))
    return {
        "name": "pinned",
        "kind": "pinned",
        "enabled": rng.random() < 0.8,
        "created_at": now - 1000,
        "changed_at": now - 1000,
        "caps": {"lifetime_secs": None, "new_per_day": 20, "new_per_hour": 10, "open_at_once": 50},
        "profile": "standard",
        "purpose": None,
        "fields": {"entries": [{"identity": p, "label": None} for p in pinned]},
    }


def _connections(rng: random.Random, store: Store, now: int, digest: str | None) -> list[list[Any]]:
    """Rule connections for some of the approvals: the request's own or
    another's, the rule's hash then or a stale one, live, past its lifetime
    or ended."""
    out = []
    seen = set()
    for a in store.approvals("pending") + store.approvals("approving"):
        key = (a["group_id"], a["identity"])
        if key in seen or rng.random() < 0.4:
            continue
        seen.add(key)
        out.append(
            [
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, "
                "request_id, rule_hash, approved_at, expires_at, ended_at, ending, intro_id) "
                "VALUES (?, ?, 'pinned', 'pinned', 'join', ?, ?, ?, ?, ?, ?, ?)",
                [
                    a["group_id"],
                    a["identity"],
                    a["request_id"] if rng.random() < 0.8 else "r-other",
                    digest if rng.random() < 0.8 else "stale",
                    now - 100,
                    rng.choice([None, None, now - 1, now, now + 600]),
                    *rng.choice(
                        [[None, None], [None, None], [now - 10, None], [now - 10, "revoked"]]
                    ),
                    rng.choice([None, None, "intro-1"]),
                ],
            ]
        )
    return out


class _Engine:
    """The engine's methods under test, over the real store, with the
    services it doesn't own recorded."""

    # The engine's own, bound to this stand-in below.
    approve: Callable[..., Any]
    reject: Callable[..., Any]
    _check_rule_still_approves: Callable[..., Any]
    join_approvals: Callable[..., Any]

    def __init__(self, store: Store, now: int, active: bool) -> None:
        self.store = store
        self.at = now
        self.calls: list[list[Any]] = []
        self.room_answer: int | None = None
        self.groups = types.SimpleNamespace(room=self._room)
        self.rules = types.SimpleNamespace(active=active, withdraw_join=self._withdraw)
        self.introductions = types.SimpleNamespace(used_by=self._used_by)
        self.knocks = types.SimpleNamespace()  # no knock requests in these runs
        self._outbox_wake = types.SimpleNamespace(set=lambda: self.calls.append(["wake"]))
        for name in (
            "approve",
            "reject",
            "_approve_join",
            "_check_approval_sender",
            "_invite_closed",
            "_removal_pending",
            "_check_rule_still_approves",
            "_join_request_of",
            "join_approvals",
            "_identity_requests",
            "_enqueue",
        ):
            setattr(self, name, types.MethodType(getattr(Engine, name), self))

    def now(self) -> int:
        return self.at

    def _room(self, group_id: str) -> int | None:
        self.calls.append(["room", group_id])
        return self.room_answer

    def _withdraw(self, group_id: str, identity: str, request_id: str) -> None:
        self.calls.append(["withdraw_join", group_id, identity, request_id])

    def _used_by(self, intro_id: str | None) -> list[Any]:
        self.calls.append(["used_by", intro_id])
        return []


def _call(rng: random.Random, store: Store) -> tuple[str, dict[str, Any]]:
    pending = [a["request_id"] for a in store.approvals("pending")]
    if pending and rng.random() < 0.75:
        rid = rng.choice(pending)
    else:
        rid = rng.choice([*REQUESTS, "nope"])
    op = rng.choice(["approve"] * 5 + ["reject"] * 2 + ["recheck"] * 3 + ["list"])
    args: dict[str, Any] = {"request_id": rid}
    if op == "approve":
        args["purpose"] = None if rng.random() < 0.95 else "scope"
    if op == "recheck":
        args["group_id"] = rng.choice(GROUPS)
        live = store._db.execute(
            "SELECT request_id, group_id FROM auto_connections WHERE ended_at IS NULL "
            "ORDER BY group_id, identity"
        ).fetchall()
        if live and rng.random() < 0.7:
            args["request_id"], args["group_id"] = (str(v) for v in rng.choice(live))
    if op == "list":
        args = {}
    args["room"] = rng.choice([None, None, 0, 0, 1, 2])
    return op, args


def _run(engine: _Engine, op: str, a: dict[str, Any]) -> Any:
    match op:
        case "approve":
            return engine.approve(a["request_id"], a["purpose"])
        case "reject":
            return engine.reject(a["request_id"])
        case "recheck":
            approval = engine.store.approval(a["request_id"])
            if approval is None:
                return None
            engine._check_rule_still_approves(a["group_id"], approval)
            return None
        case _:
            return engine.join_approvals()


def _story(
    gen: Any, rng: random.Random, n: int, script: dict[str, Any] | None = None
) -> dict[str, Any]:
    """A seeded run of ``n`` calls, or ``script``'s rows and calls."""
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            at = gen.START + 10_000
            people = [_identity(rng) for _ in range(4)]
            seed = _seed(rng, at, people) if script is None else script["seed"](at, people)
            _sql(store, seed)
            rule = _rule(rng, people, at)
            with store.tx():
                store.put_trust_rule(rule)
            active = rng.random() < 0.75
            more = (
                _connections(rng, store, at, rule_hash(store.trust_rule("pinned")))
                if script is None
                else []
            )
            _sql(store, more)
            engine = _Engine(store, at, active)
            steps = []
            calls = None if script is None else script["calls"]
            for k in range(n if calls is None else len(calls)):
                engine.at += rng.choice([0, 0, 0, 1, 30, 600]) if calls is None else 0
                op, args = _call(rng, store) if calls is None else calls[k]
                engine.room_answer = args["room"]
                engine.calls = []
                try:
                    got: Any = {"ok": _run(engine, op, args)}
                except DaemonError as e:
                    got = {"error": e.code, "message": str(e)}
                steps.append(
                    {
                        "op": op,
                        "args": args,
                        "now": engine.at,
                        "calls": engine.calls,
                        "result": got,
                        "digest": _digest(_tables(store)),
                    }
                )
            return {
                "seed_sql": seed + more,
                "rule": [
                    "INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, "
                    "profile, purpose, fields) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        rule["name"],
                        rule["kind"],
                        int(rule["enabled"]),
                        rule["created_at"],
                        rule["changed_at"],
                        json.dumps(rule["caps"], sort_keys=True),
                        rule["profile"],
                        rule["purpose"],
                        json.dumps(rule["fields"], sort_keys=True),
                    ],
                ],
                "rules_active": active,
                "start": at,
                "steps": steps,
            }
        finally:
            store.close()


def _scripted_seed(now: int, people: list[str]) -> list[list[Any]]:
    """Edges a random run seldom reaches: an invite revoked (not merely
    closed), and an app message whose payload names a removal, which isn't
    a removal under way."""
    approval = (
        "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, "
        "display_name, mailbox_id, received_at, status) VALUES (?, ?, 'gA', 'e30=', ?, '', "
        "'mb-1', ?, 'pending')"
    )
    joined = inbox_sender({"kind": "join_request", "sender": "mb-1"})
    return [
        [
            "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, "
            "status) VALUES (?, 'gA', ?, 5, ?, ?)",
            [invite, now + 86_400, now - 100, status],
        ]
        for invite, status in (("i1", "open"), ("i2", "revoked"))
    ] + [
        [approval, ["r0", "i2", people[0], now - 10]],
        [approval, ["r1", "i1", people[1], now - 10]],
        [
            "INSERT INTO inbox (sender, msg_id, state, received_at) VALUES (?, ?, 'done', ?)",
            [joined, "r0", now - 5],
        ],
        [
            "INSERT INTO inbox (sender, msg_id, state, received_at) VALUES (?, ?, 'done', ?)",
            [joined, "r1", now - 5],
        ],
        [
            "INSERT INTO outbox (kind, group_id, payload, state, created_at) "
            "VALUES ('app', 'gA', ?, 'queued', ?)",
            [json.dumps({"intent": {"type": "remove", "identity": people[2]}}), now - 50],
        ],
    ]


SCRIPT = {
    "seed": _scripted_seed,
    "calls": [
        ("approve", {"request_id": "r0", "purpose": None, "room": None}),
        ("approve", {"request_id": "r1", "purpose": None, "room": 0}),
    ],
}


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 7911)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "The human's decisions on join requests as the Python engine makes them: approve, "
            "reject, the re-check of a rule's approval before its Add and the list of requests "
            "waiting, on a copy of testdata/data-dir/daemon.sqlite3 with seeded rows; each call "
            "with the room the group service answered, what the engine asked of the services it "
            "doesn't own, its answer or refusal, and a digest of the tables after it."
        ),
        "runs": [_story(gen, rng, 18) for _ in range(30)] + [_story(gen, rng, 0, SCRIPT)],
    }
