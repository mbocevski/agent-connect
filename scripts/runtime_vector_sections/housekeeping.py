"""Vectors of the runtime-housekeeping.json file: what a real Python engine's
housekeeping pass (``Engine.expire``) leaves in the store, for the node's
housekeeping (``runtime/tests/housekeeping_vectors.rs``).

Each case opens the Python runtime, with no relay, on its own copy of the
data-directory fixture (``testdata/data-dir``), on the fake clock's start and
the fixture's seed (``testdata/data-dir.json``). It runs the case's seed
statements, puts its secrets in the keystore (generated from the seed, never
written here: the vector names them only), and makes the keystore refuse
for now to delete the names the case says. Then it runs passes, each at its
own time and after its own statements, and records after each what the
case's queries read and which of its secrets the keystore still holds.

``nothing``: a pass over the fixture as it is writes nothing, in any table.
``full``: open invites before, at and past their expiry; secrets kept for a
later deletion, one the keystore still can't delete; pending joins inside
and past the grace; hop, attempt, event, settled inbox, approval, outbox,
audit, transcript and join-ledger rows on each side of their horizons. A
second pass 30 s later finds the rows at the horizon past it, but the
tables are trimmed at most once a minute, so only the steps that run every
pass (hops, the join ledger, invites and joins) remove theirs; a third, a
minute after the first, trims the rest.
``waiting``: a Welcome waits for a locked keystore, so no pending join
lapses; past the hop memory the mark is stale, cleared, and they lapse.
"""

import asyncio
import hashlib
import json
import random
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, override

from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore, KeystoreError
from agentconnect.runtime import Options, Runtime

FILE = "runtime-housekeeping.json"

DB_KEY_LABEL = b"agentconnect/test/data-dir-db-key"
DAY = 86_400
HOP = 7 * DAY  # HOP_MEMORY_SECS
GRACE = 60  # JOIN_CLOSED_GRACE_SECS


class _Deferring(FileKeystore):
    """A file keystore that can't delete the names in ``deferred`` now."""

    def __init__(self, directory: Path, deferred: set[str]) -> None:
        super().__init__(directory)
        self.deferred = deferred

    @override
    def delete(self, name: str) -> None:
        if name in self.deferred:
            raise KeystoreError("locked")
        super().delete(name)


# An event every adapter has, numbered for the agent: retention may drop it.
_EVENT = (
    "INSERT INTO events (group_id, type, data, at, notified, agent_seq) "
    "VALUES (?, ?, '{}', ?, 1, ?)"
)
_INBOX = "INSERT INTO inbox (sender, msg_id, group_id, state, received_at) VALUES ('s', ?, ?, ?, ?)"
_APPROVAL = (
    "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, display_name, "
    "mailbox_id, received_at, status) VALUES (?, 'hk-inv-past', ?, ?, 'ac:v0:x', 'X', 'mb', ?, ?)"
)
_AUDIT = (
    "INSERT INTO audit (group_id, at, direction, sender, msg_id, kind, size, decision, "
    "reason) VALUES (?, ?, 'in', 's', ?, 'text', 1, 'drop', 'r')"
)
_OUTBOX = (
    "INSERT INTO outbox (kind, group_id, payload, state, created_at) VALUES (?, ?, '{}', ?, ?)"
)
_LEDGER = (
    "INSERT INTO join_ledger (request_id, invite_id, kp_ref, forget_after) "
    "VALUES (?, 'hk-inv-next', 'a2s', ?)"
)


def _queries() -> list[list[str]]:
    """What each pass reads back: the rows the cases seed, by their prefix."""
    return [
        ["invites", "SELECT invite_id, status FROM invites WHERE invite_id LIKE 'hk%' ORDER BY 1"],
        ["joins", "SELECT invite_id, status FROM joins WHERE invite_id LIKE 'hk%' ORDER BY 1"],
        [
            "kv",
            "SELECT key, value FROM kv WHERE key IN "
            "('secrets/kept', 'welcome_waiting', 'last_online', 'events/purged', "
            "'events/purged_agent') ORDER BY 1",
        ],
        ["hops", "SELECT msg_id, at FROM hops WHERE msg_id LIKE 'hk%' ORDER BY 1"],
        ["attempts", "SELECT key, at FROM attempts WHERE key LIKE 'hk%' ORDER BY 1"],
        [
            "events",
            "SELECT group_id, type, data, at FROM events "
            "WHERE type LIKE 'hk%' OR type = 'join_failed' ORDER BY seq",
        ],
        [
            "inbox",
            "SELECT msg_id, state, received_at FROM inbox WHERE msg_id LIKE 'hk%' ORDER BY 1",
        ],
        [
            "approvals",
            "SELECT request_id, status FROM approvals WHERE request_id LIKE 'hk%' ORDER BY 1",
        ],
        ["outbox", "SELECT kind, state, created_at FROM outbox WHERE kind LIKE 'hk%' ORDER BY seq"],
        ["audit", "SELECT msg_id, at FROM audit WHERE msg_id LIKE 'hk%' ORDER BY seq"],
        ["transcript", "SELECT msg_id, at FROM transcript WHERE msg_id LIKE 'hk%' ORDER BY seq"],
        [
            "join_ledger",
            "SELECT request_id, forget_after FROM join_ledger WHERE request_id LIKE 'hk%' "
            "ORDER BY 1",
        ],
    ]


def _invite(invite_id: str, group: str, expires_at: int, status: str = "open") -> list[Any]:
    return [
        "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, status) "
        "VALUES (?, ?, ?, 1, ?, ?)",
        [invite_id, group, expires_at, expires_at - 3600, status],
    ]


def _join(invite_id: str, meta: dict[str, Any], at: int) -> list[Any]:
    return [
        "INSERT INTO joins (invite_id, meta, display_name, created_at) VALUES (?, ?, 'Jo', ?)",
        [invite_id, json.dumps(meta), at],
    ]


def _full(group: str, now: int) -> dict[str, Any]:
    old_event = now - 30 * DAY  # event_retention_days
    old_audit = now - 90 * DAY  # policy.audit_retention_days
    old_transcript = now - 7 * DAY  # transcript_retention_days
    seed = [
        _invite("hk-inv-past", group, now - 1),
        _invite("hk-inv-now", group, now),
        _invite("hk-inv-next", group, now + 1),
        _invite("hk-inv-revoked", group, now - 1, "revoked"),
        _invite("hk-inv-unkept", group, now - 5),
        _join("hk-join-past", {"expires_at": now - GRACE - HOP - 1}, now - DAY),
        _join("hk-join-edge", {"expires_at": now - GRACE - HOP}, now - DAY),
        _join("hk-join-inside", {"expires_at": now - GRACE - HOP + 1}, now - DAY),
        _join("hk-join-nometa", {}, now - DAY),
        _join("hk-join-text", {"expires_at": "soon"}, now - DAY),
        [
            "INSERT INTO kv (key, value) VALUES ('secrets/kept', ?)",
            [json.dumps(["invite/hk-kept-a", "invite/hk-kept-b"])],
        ],
        [
            "INSERT INTO hops (group_id, msg_id, hop, at) VALUES (?, 'hk-hop-old', 1, ?)",
            [group, now - HOP - 1],
        ],
        [
            "INSERT INTO hops (group_id, msg_id, hop, at) VALUES (?, 'hk-hop-edge', 1, ?)",
            [group, now - HOP],
        ],
        ["INSERT INTO attempts (key, n, at) VALUES ('hk-att-old', 1, ?)", [now - HOP - 1]],
        ["INSERT INTO attempts (key, n, at) VALUES ('hk-att-edge', 1, ?)", [now - HOP]],
        [_EVENT, [group, "hk-old", old_event - 1, 1_000_001]],
        [_EVENT, [group, "hk-edge", old_event, 1_000_002]],
        [_EVENT, [group, "hk-new", now, 1_000_003]],
        [_INBOX, ["hk-in-old", group, "done", now - HOP - 1]],
        [_INBOX, ["hk-in-edge", group, "done", now - HOP]],
        [_INBOX, ["hk-in-pending", group, "pending", now - HOP - 1]],
        [_APPROVAL, ["hk-appr-old", group, "", now - HOP - 1, "rejected"]],
        [_APPROVAL, ["hk-appr-pending", group, "r", now - HOP - 1, "pending"]],
        [_OUTBOX, ["hk-sent", group, "sent", now - HOP - 1]],
        [_OUTBOX, ["hk-queued", group, "queued", now - HOP - 1]],
        [_AUDIT, [group, old_audit - 1, "hk-aud-old"]],
        [_AUDIT, [group, old_audit, "hk-aud-edge"]],
        [
            "INSERT INTO transcript (group_id, at, direction, sender, msg_id, kind, inner) "
            "VALUES (?, ?, 'in', 's', 'hk-tr-old', 'text', '{}')",
            [group, old_transcript - 1],
        ],
        [
            "INSERT INTO transcript (group_id, at, direction, sender, msg_id, kind, inner) "
            "VALUES (?, ?, 'in', 's', 'hk-tr-edge', 'text', '{}')",
            [group, old_transcript],
        ],
        [_LEDGER, ["hk-jl-old", now - 1]],
        [_LEDGER, ["hk-jl-edge", now]],
    ]
    return {
        "name": "full",
        "seed": seed,
        "secrets": [
            "invite/hk-inv-past",
            "invite/hk-inv-now",
            "invite/hk-inv-next",
            "invite/hk-inv-revoked",
            "invite/hk-kept-a",
            "invite/hk-kept-b",
            "join/hk-join-past",
            "join/hk-join-edge",
            "join/hk-join-inside",
            "join/hk-join-nometa",
        ],
        "deferred": ["invite/hk-kept-b", "invite/hk-inv-now"],
        "passes": [
            {"at": now, "seed": []},
            {"at": now + 30, "seed": []},
            {"at": now + 60, "seed": []},
        ],
    }


def _waiting(now: int) -> dict[str, Any]:
    return {
        "name": "waiting",
        "seed": [
            _join("hk-join-past", {"expires_at": now - GRACE - HOP - 1}, now - DAY),
            ["INSERT INTO kv (key, value) VALUES ('welcome_waiting', ?)", [str(now - 10)]],
        ],
        "secrets": ["join/hk-join-past"],
        "deferred": [],
        "passes": [{"at": now, "seed": []}, {"at": now - 10 + HOP, "seed": []}],
    }


def _snapshot(store: Any, queries: list[list[str]]) -> dict[str, Any]:
    return {name: [list(r) for r in store._all(sql)] for name, sql in queries}


def _everything(store: Any) -> dict[str, Any]:
    tables = [
        r[0] for r in store._all("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY 1")
    ]
    # The names come from the database's own catalogue.
    return {t: [list(r) for r in store._all(f'SELECT * FROM "{t}"')] for t in tables}  # noqa: S608


async def _run(
    fixture: Path, seed: int, start: int, group: str, case: dict[str, Any]
) -> dict[str, Any]:
    rng = random.Random(seed)  # noqa: S311 - test secrets, from the run's seed
    with tempfile.TemporaryDirectory() as d:
        data = Path(d) / "data"
        data.mkdir()
        for name in ("daemon.sqlite3", "mls.sqlite3"):
            shutil.copyfile(fixture / name, data / name)
        keystore = _Deferring(data / "keys", set())
        keystore.put("db_key", hashlib.sha256(DB_KEY_LABEL).digest())
        config = Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=data,
            keystore="file",
            api_socket=Path(d) / "s.sock",
        )
        clock = FakeClock(datetime.fromtimestamp(start, UTC))
        runtime = Runtime(
            config,
            clock=clock,
            keystore=keystore,
            options=Options(testing=Seeded(seed)),
            serve_api=False,
        )
        async with runtime as rt:
            engine = rt._engine
            store = engine.store
            for name in case.get("secrets", []):
                keystore.put(name, rng.randbytes(32))
            keystore.deferred = set(case.get("deferred", []))
            with store.tx():
                for sql, args in case.get("seed", []):
                    store._db.execute(sql, args)
            queries = _queries()
            passes = []
            for p in case["passes"]:
                clock.set(datetime.fromtimestamp(p["at"], UTC))
                with store.tx():
                    for sql, args in p["seed"]:
                        store._db.execute(sql, args)
                before = _everything(store)
                failed = None
                try:
                    await engine.expire()
                except Exception as e:
                    failed = type(e).__name__
                after = _everything(store)
                passes.append(
                    {
                        "failed": failed,
                        "read": _snapshot(store, queries),
                        "secrets": [
                            n for n in case.get("secrets", []) if keystore.get(n) is not None
                        ],
                        "unchanged": before == after,
                    }
                )
            return {"queries": queries, "passes": passes}


def vectors(gen: Any) -> dict[str, Any]:
    fixture = Path(gen.ROOT) / "testdata" / "data-dir"
    expected = json.loads((Path(gen.ROOT) / "testdata" / "data-dir.json").read_text())
    group, seed = expected["group_id"], expected["seed"]
    now = gen.START + HOP + 1000
    cases: list[dict[str, Any]] = [
        {"name": "nothing", "passes": [{"at": gen.START, "seed": []}]},
        _full(group, now),
        _waiting(now),
    ]
    for case in cases:
        case["recorded"] = asyncio.run(_run(fixture, seed, gen.START, group, case))
    if not cases[0]["recorded"]["passes"][0]["unchanged"]:
        msg = "a pass over nothing wrote something"
        raise RuntimeError(msg)
    return {
        "about": "what the housekeeping pass leaves in the store, recorded by a real engine",
        "group": group,
        "seed": seed,
        "start": gen.START,
        "cases": cases,
    }
