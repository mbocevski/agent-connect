"""Vectors of the runtime-status.json file: the daemon's status as the Python
engine answers it (``GET /v0/status``) for the human (``Engine.status``) and
for the agent (``AgentApi.status``), for ``status`` (``runtime/tests/status_vectors.rs``).

``cases``: seeded worlds on a copy of the data-directory fixture: groups
(some hidden from the agent, some the restricted tier's, some out of sync or
gone), queued and sent outbox rows, pending and settled inbox rows, held
messages both ways in and past their window, join requests in and past
their hour, knocks pending, due and decided, and when this instance was
last online; with whether the relay link is up and the node's own facts.
Each with what the human's status answers, then the agent's. The human's
status runs first, and it expires what is due as it lists the approvals;
the agent's counts the same either way. ``after``: what the two left in
the store (each join request's and knock's status) and what they raised
(the events, the knocks' audit rows), in order.
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

import asyncio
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

from agentconnect.config import Config
from agentconnect.runtime.agent import AgentApi
from agentconnect.runtime.engine import Engine
from agentconnect.runtime.knocks import KnockService
from agentconnect.store import Store

FILE = "runtime-status.json"

DAY = 86_400
HOUR = 3_600
GROUPS = ["gA", "gB", "gC", "gD", "gE", "gF"]


def _identity(rng: random.Random) -> str:
    return "ac:v0:" + base64.urlsafe_b64encode(rng.randbytes(32)).rstrip(b"=").decode()


class _Engine:
    """The engine's status and what it reads, over a real store; the rest
    stands in."""

    status: Callable[..., Any]

    def __init__(
        self, store: Store, at: int, facts: dict[str, Any], connected: bool, store_dir: Path
    ) -> None:
        self.store = store
        self.at = at
        self.me = facts["identity"]
        self.identity = types.SimpleNamespace(fingerprint=facts["fingerprint"])
        self.instance = types.SimpleNamespace(instance_id_hex=facts["instance_id"])
        self.mailbox = facts["mailbox_id"]
        self.keystore = types.SimpleNamespace(kind=facts["keystore"])
        self.link = types.SimpleNamespace(connected=connected)
        self.config = Config(
            relay_url=facts["relay_url"], relay_host="relay.example.org", data_dir=store_dir
        )
        self.options = types.SimpleNamespace(owner_fetcher=object())
        # What the status writes besides the store's rows: the events it
        # raises and the knocks' audit rows, in order.
        self.recorded: list[list[Any]] = []
        self.audited: list[dict[str, Any]] = []
        self._record = lambda group, kind, cause, data: self.recorded.append(
            [group, kind, cause, data]
        )
        self._notify_soon = lambda _events: None
        self.safety = types.SimpleNamespace(
            audit=lambda *_a, **_k: None, audit_knock=lambda **k: self.audited.append(k)
        )
        for name in (
            "status",
            "offline",
            "approvals",
            "join_approvals",
            "held_messages",
            "hidden_from_agent",
            "visible_to_restricted",
            "_identity_requests",
        ):
            setattr(self, name, types.MethodType(getattr(Engine, name), self))
        self.knocks = KnockService(self)  # ty: ignore[invalid-argument-type]

    def now(self) -> int:
        return self.at


def _seed(rng: random.Random, now: int) -> list[list[Any]]:
    """The rows a case starts from, as SQL with its parameters (Rust runs the
    same statements)."""
    out: list[list[Any]] = []
    for g in GROUPS[: rng.randint(1, len(GROUPS))]:
        out.append(
            [
                "INSERT INTO groups (group_id, name, purpose, adapter, status, out_of_sync, "
                "created_at, last_own_commit_at, hidden, tier) "
                "VALUES (?, ?, '', 'none', ?, ?, ?, ?, ?, ?)",
                [
                    g,
                    g.lower(),
                    rng.choice(["active", "active", "active", "left", "removed"]),
                    int(rng.random() < 0.3),
                    now - rng.randint(0, DAY),
                    now - rng.randint(0, DAY),
                    int(rng.random() < 0.3),
                    int(rng.random() < 0.25),
                ],
            ]
        )
    groups = [*GROUPS, None]
    for _ in range(rng.randint(0, 6)):
        out.append(
            [
                "INSERT INTO outbox (kind, group_id, payload, state, created_at) "
                "VALUES (?, ?, '{}', ?, ?)",
                [
                    rng.choice(["app", "daemon"]),
                    rng.choice(groups),
                    rng.choice(["queued", "queued", "sent", "failed"]),
                    now - rng.randint(0, HOUR),
                ],
            ]
        )
    for k in range(rng.randint(0, 6)):
        group = rng.choice(GROUPS)
        out.append(
            [
                "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [
                    "ac:v0:peer/i",
                    f"in-{k}",
                    group,
                    json.dumps({"group_id": group, "msg_id": f"in-{k}"}),
                    rng.choice(["pending", "pending", "done", "held"]),
                    now - rng.randint(0, HOUR),
                ],
            ]
        )
    for k in range(rng.randint(0, 6)):
        out.append(
            [
                "INSERT INTO held (hold_id, group_id, direction, sender, msg_id, kind, size, "
                "created_at, expires_at, status) "
                "VALUES (?, ?, ?, ?, ?, 'a2a.message', 10, ?, ?, ?)",
                [
                    f"h{k}",
                    rng.choice(GROUPS),
                    rng.choice(["in", "out"]),
                    "ac:v0:someone",
                    f"m{k}",
                    now - HOUR,
                    now + rng.choice([-HOUR, -1, 0, 1, HOUR]),
                    rng.choice(["pending", "pending", "pending", "approved"]),
                ],
            ]
        )
    for k in range(rng.randint(0, 5)):
        out.append(
            [
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, "
                "display_name, mailbox_id, received_at, status) "
                "VALUES (?, 'i1', ?, 'e30=', ?, '', 'mb-1', ?, ?)",
                [
                    f"r{k}",
                    rng.choice(GROUPS),
                    _identity(rng),
                    now - rng.choice([0, 60, HOUR - 1, HOUR, HOUR + 1, 2 * HOUR]),
                    rng.choice(["pending", "pending", "pending", "approved"]),
                ],
            ]
        )
    for k in range(rng.randint(0, 5)):
        out.append(
            [
                "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, "
                "identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status) "
                "VALUES (?, ?, 'd1', 'directory.example.org', 'listing', ?, 'mb-2', ?, ?, ?, ?, ?)",
                [
                    f"k{k}",
                    f"kn{k}",
                    _identity(rng),
                    f"kp{k}",
                    now - HOUR,
                    now + rng.choice([-HOUR, -1, 0, 1, DAY]),
                    now - HOUR,
                    rng.choice(["pending", "pending", "pending", "auto", "rejected"]),
                ],
            ]
        )
    if rng.random() < 0.8:
        ago = [0, HOUR, 5 * DAY - 1, 5 * DAY, 6 * DAY, 7 * DAY - 1, 7 * DAY, 9 * DAY]
        last = now - rng.choice(ago)
        out.append(["INSERT INTO kv (key, value) VALUES ('last_online', ?)", [str(last)]])
    return out


def _scripted_seed(now: int, rng: random.Random) -> list[list[Any]]:
    """What the agent must never count: a group hidden from it and one of the
    restricted tier's, with their queues and held messages; a held message
    of a peer's in a group it sees; and an overdue join request and an
    overdue knock, which the human's status expires before it counts."""
    group = (
        "INSERT INTO groups (group_id, name, purpose, adapter, status, out_of_sync, created_at, "
        "last_own_commit_at, hidden, tier) VALUES (?, ?, '', 'none', 'active', ?, ?, ?, ?, ?)"
    )
    held = (
        "INSERT INTO held (hold_id, group_id, direction, sender, msg_id, kind, size, created_at, "
        "expires_at, status) "
        "VALUES (?, ?, ?, 'ac:v0:someone', ?, 'a2a.message', 10, ?, ?, 'pending')"
    )
    approval = (
        "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, display_name, "
        "mailbox_id, received_at, status) VALUES (?, 'i1', ?, 'e30=', ?, '', 'mb-1', ?, 'pending')"
    )
    knock = (
        "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, identity, "
        "mailbox_id, kp_ref, ts, lapses_at, received_at, status) "
        "VALUES (?, ?, 'd1', 'directory.example.org', 'listing', ?, 'mb-2', ?, ?, ?, ?, 'pending')"
    )
    return [
        [group, ["gA", "seen", 0, now - DAY, now - DAY, 0, 0]],
        [group, ["gB", "hidden", 1, now - DAY, now - DAY, 1, 0]],
        [group, ["gC", "tier", 1, now - DAY, now - DAY, 0, 1]],
        [
            "INSERT INTO outbox (kind, group_id, payload, state, created_at) "
            "VALUES ('app', ?, '{}', 'queued', ?)",
            ["gB", now],
        ],
        [
            "INSERT INTO outbox (kind, group_id, payload, state, created_at) "
            "VALUES ('app', ?, '{}', 'queued', ?)",
            ["gC", now],
        ],
        [
            "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) "
            "VALUES ('ac:v0:peer/i', 'm-hidden', 'gB', '{}', 'pending', ?)",
            [now],
        ],
        [held, ["h-peer", "gA", "in", "m-peer", now - HOUR, now + HOUR]],
        [held, ["h-own", "gA", "out", "m-own", now - HOUR, now + HOUR]],
        [held, ["h-hidden", "gB", "out", "m-hidden-out", now - HOUR, now + HOUR]],
        [held, ["h-tier", "gC", "out", "m-tier-out", now - HOUR, now + HOUR]],
        [approval, ["r-due", "gA", _identity(rng), now - HOUR - 1]],
        [approval, ["r-live", "gA", _identity(rng), now - HOUR]],
        [approval, ["r-hidden", "gB", _identity(rng), now - 60]],
        [knock, ["k-due", "kn-due", _identity(rng), "kp-due", now - HOUR, now, now - HOUR]],
        [knock, ["k-live", "kn-live", _identity(rng), "kp-live", now - HOUR, now + 1, now - HOUR]],
        ["INSERT INTO kv (key, value) VALUES ('last_online', ?)", [str(now - 6 * DAY)]],
    ]


def _relay_urls(rng: random.Random) -> list[str]:
    """Relay URLs as configured: plain, and with what the status must never
    show (a password, a token), and ones whose host can't be read."""
    secret = "x" * rng.randint(8, 12)  # a marker: low entropy, so no scanner reads a key
    return [
        "wss://relay.example.org/v0",
        "ws://127.0.0.1:8765",
        "ws://[::1]:8765/v0",
        f"wss://agent:{secret}@relay.example.org/v0",
        f"wss://relay.example.org/v0?token={secret}",
        f"wss://relay.example.org:443/v0#{secret}",
        f"wss://relay example.org/{secret}",
        f"relay.example.org/{secret}",
    ]


def _facts(rng: random.Random) -> dict[str, Any]:
    return {
        "identity": _identity(rng),
        "fingerprint": rng.randbytes(8).hex(),
        "instance_id": rng.randbytes(16).hex(),
        "mailbox_id": base64.urlsafe_b64encode(rng.randbytes(16)).rstrip(b"=").decode(),
        "relay_url": rng.choice(_relay_urls(rng)),
        "keystore": rng.choice(["file", "keyring", "volatile"]),
    }


def _case(gen: Any, rng: random.Random, scripted: bool) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            now = gen.START + 50_000
            seed = _scripted_seed(now, rng) if scripted else _seed(rng, now)
            with store.tx():
                for sql, params in seed:
                    store._db.execute(sql, params)  # the vectors write the rows as stored
            facts = _facts(rng)
            if scripted:
                secret = "y" * 10  # a marker the answers must not hold
                facts["relay_url"] = (
                    f"wss://agent:pw-{secret}@relay.example.org/v0?token=tok-{secret}"
                )
            connected = False if scripted else rng.random() < 0.4
            engine = _Engine(store, now, facts, connected, Path(tmp))
            human = engine.status()
            agent = asyncio.run(AgentApi(engine).status())  # ty: ignore[invalid-argument-type]
            approvals = store._db.execute(
                "SELECT request_id, status FROM approvals ORDER BY request_id"
            ).fetchall()
            knocks = store._db.execute(
                "SELECT request_id, status FROM knock_requests ORDER BY request_id"
            ).fetchall()
            return {
                "seed_sql": seed,
                "now": now,
                "connected": connected,
                "facts": facts,
                "human": human,
                "agent": agent,
                "after": {
                    "approvals": [list(r) for r in approvals],
                    "knocks": [list(r) for r in knocks],
                    "events": engine.recorded,
                    "audit": engine.audited,
                },
            }
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 8123)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "The daemon's status as the Python engine answers it, for the human "
            "(Engine.status) and for the agent (AgentApi.status), on a copy of "
            "testdata/data-dir/daemon.sqlite3 with seeded rows: groups hidden from the agent "
            "or the restricted tier's, queues, held messages, join requests and knocks in and "
            "past their windows, and when this instance was last online; with whether the "
            "relay link is up and the node's own facts."
        ),
        "cases": [_case(gen, rng, False) for _ in range(40)] + [_case(gen, rng, True)],
    }
