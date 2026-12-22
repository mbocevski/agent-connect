"""Vectors of the runtime-group-rejoin.json file: what joining again a group
this instance has a row for does to its record (``GroupService.rejoined``,
then ``Engine._refresh`` and ``GroupService.tell_rejoined``, as
``Engine._finish_welcome`` calls them), as a real Python engine records it,
for the node's (``runtime/src/node/groups/rejoin_tests.rs``).

Each case opens the Python runtime, with no relay, on its own copy of the
data-directory fixture (``testdata/data-dir``), on the fake clock's start and
the fixture's seed (``testdata/data-dir.json``), runs the case's setup (SQL
both runtimes run the same way: the old membership's members and their
verification, cards, floor, invites, queued rows, per-group keys, the
group's own row), then the three steps. It records what ``rejoined``
answered (the owner and members before), the group's row, its members and
their verification, what is left of the old membership's data, the
invites, the outbox rows, the per-group keys, and the events written (an
event's id is drawn from the OS: only that there is one is recorded).
"""

import asyncio
import hashlib
import json
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Options, Runtime

FILE = "runtime-group-rejoin.json"

DB_KEY_LABEL = b"agentconnect/test/data-dir-db-key"
OTHER = "b3RoZXItZ3JvdXAtaWQtaGVyZQ"
PEER = "ac:v0:peer-before"


def _sql(sql: str, *params: Any) -> list[Any]:
    return [sql, list(params)]


def _old_membership(group: str, start: int) -> list[list[Any]]:
    """Everything of an old membership a rejoin forgets, beside what it
    keeps (another group's, and the inbox)."""
    app = json.dumps({"msg_id": "m-app", "inner": {}})
    sas = json.dumps({"msg_id": "m-sas", "inner": {}, "sas": {"run": "r-1", "step": "reveal"}})
    remove = json.dumps({"msg_id": None, "intent": {"type": "remove", "identity": PEER}})
    update = json.dumps({"msg_id": None, "intent": {"type": "update"}})
    out = [
        _sql(
            "INSERT INTO members (group_id, identity, display_name, role, verified, "
            "instances, verified_epoch) VALUES (?, ?, 'Peer', 'admin', 1, '[]', 0)",
            group,
            PEER,
        ),
        _sql("INSERT INTO agent_cards (group_id, identity, card) VALUES (?, ?, '{}')", group, PEER),
        _sql(
            "INSERT OR REPLACE INTO floor_state (group_id, holder, state) VALUES (?, ?, '{}')",
            group,
            PEER,
        ),
        _sql(
            "INSERT INTO floor_writes (group_id, epoch, counter, sender, instance, kind, holder) "
            "VALUES (?, 0, 1, ?, '0011223344556677', 'grant', ?)",
            group,
            PEER,
            PEER,
        ),
    ]
    for invite_id, status, replica in (
        ("inv-open", "open", 0),
        ("inv-replica", "open", 1),
        ("inv-revoked", "revoked", 0),
        ("inv-other", "open", 0),
    ):
        owner = OTHER if invite_id == "inv-other" else group
        out.append(
            _sql(
                "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, "
                "status, replica) VALUES (?, ?, ?, 1, ?, ?, ?)",
                invite_id,
                owner,
                start + 86400,
                start,
                status,
                replica,
            )
        )
    for kind, owner, payload in (
        ("app", group, app),
        ("app", group, sas),
        ("commit", group, remove),
        ("commit", group, update),
        ("app", OTHER, app),
        ("frame", None, json.dumps({"frame": {"t": "x"}})),
    ):
        out.append(
            _sql(
                "INSERT INTO outbox (kind, group_id, payload, state, created_at) "
                "VALUES (?, ?, ?, 'queued', ?)",
                kind,
                owner,
                payload,
                start,
            )
        )
    for key in (
        "leaving",
        "leaving_since",
        "leave_blocked",
        "leave_seen",
        "close_pending",
        "card_held",
        "trigger_from",
        "trigger_hop",
        "trigger_msg",
    ):
        out.append(_sql("INSERT INTO kv (key, value) VALUES (?, '1')", f"{key}/{group}"))
    out.append(_sql("INSERT INTO kv (key, value) VALUES (?, '1')", f"leaving/{OTHER}"))
    # Introductions received in the group, and one in another group.
    for intro_id, owner in (("intro-old", group), ("intro-other", OTHER)):
        out.append(
            _sql(
                "INSERT INTO introductions (intro_id, group_id, introducer, instance_id, "
                "introduced, issued_at, expires_at, origin, object, sig_key, received_at, status) "
                "VALUES (?, ?, ?, '0011223344556677', 'ac:v0:introduced', ?, ?, 'listed', "
                "zeroblob(8), zeroblob(8), ?, 'unused')",
                intro_id,
                owner,
                PEER,
                start,
                start + 86400,
                start,
            )
        )
    out.append(
        _sql(
            "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) "
            "VALUES ('PeerMailbox-0000000000', 'm-in', ?, NULL, 'done', ?)",
            group,
            start,
        )
    )
    return out


def _cases(group: str, start: int) -> list[dict[str, Any]]:
    verified = [
        _sql("UPDATE members SET verified = 1, verified_epoch = 0 WHERE group_id = ?", group),
        _sql(
            "INSERT INTO members (group_id, identity, display_name, role, verified, "
            "instances, verified_epoch) VALUES (?, ?, 'Peer', 'member', 1, '[]', 0)",
            group,
            PEER,
        ),
    ]
    ended = _sql(
        "UPDATE groups SET status = 'removed', out_of_sync = 1, out_of_sync_reason = 'earlier', "
        "hidden = 1, msgs_since_commit = 9, name = 'old', purpose = 'old purpose' "
        "WHERE group_id = ?",
        group,
    )
    return [
        {
            "name": "verified members are unverified again",
            "setup": verified,
            "meta": {"name": "Again", "purpose": "Back"},
            "inviter_name": "Inviter",
        },
        {
            "name": "the old membership's data goes, the rest stays",
            "setup": [ended, *_old_membership(group, start)],
            "meta": {"name": "Again", "purpose": ""},
            "inviter_name": "",
        },
        {
            "name": "no members kept: the roster says who was in it",
            "setup": [
                ended,
                _sql("DELETE FROM members WHERE group_id = ?", group),
                _sql(
                    "INSERT INTO kv (key, value) VALUES (?, ?)",
                    f"group_roster/{group}",
                    json.dumps(["ac:v0:a", "ac:v0:b"]),
                ),
            ],
            "meta": {"name": "Again", "purpose": "Back"},
            "inviter_name": "Inviter",
        },
        {
            "name": "a mismatch whose hand-over is waited for: the human is told",
            "setup": [
                ended,
                _sql(
                    "INSERT INTO kv (key, value) VALUES (?, ?)",
                    f"sas_mismatch/{group}",
                    json.dumps(
                        {
                            "epoch": 3,
                            "run": "r1",
                            "transfer": {"new_owner": PEER, "confirmed": False},
                        }
                    ),
                ),
            ],
            "meta": {"name": "Again", "purpose": ""},
            "inviter_name": "",
        },
        {
            "name": "an active group in sync",
            "setup": [],
            "meta": {"name": "Same", "purpose": ""},
            "inviter_name": "",
        },
    ]


def _record(store: Any, group: str, before_seq: int) -> dict[str, Any]:
    def rows(sql: str, *params: Any) -> list[list[Any]]:
        return [list(r) for r in store._all(sql, *params)]

    return {
        "group": rows(
            "SELECT name, purpose, policy, status, out_of_sync, out_of_sync_reason, epoch, "
            "last_own_commit_at, msgs_since_commit, hidden FROM groups WHERE group_id = ?",
            group,
        ),
        "members": rows(
            "SELECT identity, role, verified, verified_epoch FROM members WHERE group_id = ? "
            "ORDER BY identity",
            group,
        ),
        "left": {
            table: rows(f"SELECT COUNT(*) FROM {table} WHERE group_id = ?", group)[0][0]  # noqa: S608
            for table in ("agent_cards", "floor_writes")
        },
        "floor": rows("SELECT holder FROM floor_state WHERE group_id = ?", group),
        "invites": rows("SELECT invite_id, group_id, status FROM invites ORDER BY invite_id"),
        "outbox": rows("SELECT seq, kind, group_id, state FROM outbox ORDER BY seq"),
        "kv": rows(
            "SELECT key, value FROM kv WHERE key LIKE ? OR key LIKE ? ORDER BY key",
            f"%/{group}",
            f"%/{OTHER}",
        ),
        "inbox": rows("SELECT msg_id, state FROM inbox ORDER BY msg_id"),
        "introductions": rows("SELECT intro_id, group_id FROM introductions ORDER BY intro_id"),
        "events": [
            [g, kind, json.loads(body), at, None if event_id is None else "<id>"]
            for g, kind, body, at, event_id in store._all(
                "SELECT group_id, type, data, at, event_id FROM events WHERE seq > ? ORDER BY seq",
                before_seq,
            )
        ],
    }


async def _run(fixture: Path, seed: int, start: int, group: str, case: dict[str, Any]) -> Any:
    with tempfile.TemporaryDirectory() as d:
        data = Path(d) / "data"
        data.mkdir()
        for name in ("daemon.sqlite3", "mls.sqlite3"):
            shutil.copyfile(fixture / name, data / name)
        keystore = FileKeystore(data / "keys")
        keystore.put("db_key", hashlib.sha256(DB_KEY_LABEL).digest())
        config = Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=data,
            keystore="file",
            api_socket=Path(d) / "s.sock",
        )
        runtime = Runtime(
            config,
            clock=FakeClock(datetime.fromtimestamp(start, UTC)),
            keystore=keystore,
            options=Options(testing=Seeded(seed)),
            serve_api=False,
        )
        async with runtime as rt:
            engine = rt._engine
            store = engine.store
            for sql, params in case["setup"]:
                store._db.execute(sql, params)
            before_seq = store._all("SELECT COALESCE(MAX(seq), 0) FROM events")[0][0]
            with store.tx():
                before = await engine.groups.rejoined(group, case["meta"])
                engine._refresh(group)
                await engine.groups.tell_rejoined(group, before, case["inviter_name"])
            return {"before": before, **_record(store, group, before_seq)}


def vectors(gen: Any) -> dict[str, Any]:
    fixture = Path(gen.ROOT) / "testdata" / "data-dir"
    expected = json.loads((Path(gen.ROOT) / "testdata" / "data-dir.json").read_text())
    group, seed = expected["group_id"], expected["seed"]
    cases = _cases(group, gen.START)
    for case in cases:
        case["recorded"] = asyncio.run(_run(fixture, seed, gen.START, group, case))
    return {
        "about": "what joining again a group this instance has a row for does to its record",
        "group": group,
        "other": OTHER,
        "seed": seed,
        "start": gen.START,
        "cases": cases,
    }
