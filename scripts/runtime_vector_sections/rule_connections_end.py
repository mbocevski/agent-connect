"""Vectors of the runtime-rule-connections-end.json file: what a real Python
engine leaves in the store when it ends the rules' connections that are due
(``RuleService.end_due``), for the node's start, which ends them before
anything is delivered (``runtime/src/node/knocks.rs``'s tests).

Each case opens the Python runtime, with no relay, on its own copy of the
data-directory fixture (``testdata/data-dir``), on the fake clock's start and
the fixture's seed (``testdata/data-dir.json``), runs the case's seed
statements, then ends what is due and records what the case's queries read.

``member``: a peer the pinned rule brought into the group, its connection's
lifetime passed, with deliveries from it and from another sender waiting: the
connection is ending, the removal of the instance it brought in is queued,
and what that instance sent is dropped (``connection_ending``). A second
connection inside its lifetime is left alone.
``not_added``: a knock a rule approved whose Add was never built, past its
lifetime: the approval fails (``lifetime``) and the connection ends.
``join``: a join a rule approved whose Add wasn't built, past its lifetime:
the approval expires and the connection ends.
``none_due``: nothing past its lifetime: nothing is written.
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

FILE = "runtime-rule-connections-end.json"

DB_KEY_LABEL = b"agentconnect/test/data-dir-db-key"
PEER = "ac:v0:apybwpSls8gO1BsjpcNkCLoX5Nx98dh75roPuPef7Rg"
LATER = "ac:v0:Q2xhcmEgaXMgaW4gaGVyIGxpZmV0aW1lIHN0aWxsLg"
OTHER = "ac:v0:another-sender"
BROUGHT = "5e1f0c2a9d3b7e64"
CAPS = '{"lifetime_secs": null, "new_per_day": 20, "new_per_hour": 10, "open_at_once": 50}'

_MEMBER = "INSERT INTO members (group_id, identity, role, instances) VALUES (?, ?, 'member', ?)"
_AUTO = (
    "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, "
    "rule_hash, approved_at, expires_at, mailbox_id, instances) "
    "VALUES (?, ?, 'pinned', 'pin', ?, ?, 'h1', ?, ?, 'mb-peer', ?)"
)
_INBOX = (
    "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) "
    "VALUES (?, ?, ?, ?, 'pending', ?)"
)
_KNOCK = (
    "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, identity, "
    "mailbox_id, kp_ref, ts, lapses_at, received_at, status, rule) VALUES (?, 'knock-k', "
    "'door', 'directory.example.org', 'n', ?, 'mb-k', 'kp', ?, ?, ?, 'approving', 'pinned')"
)
_APPROVAL = (
    "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, display_name, "
    "mailbox_id, received_at, status) VALUES (?, 'inv', ?, 'r', ?, 'Jo', 'mb-j', ?, 'approving')"
)


def _rule(start: int) -> list[Any]:
    pins = json.dumps({"entries": [{"identity": PEER, "label": None}]})
    return [
        "INSERT INTO trust_rules VALUES ('pinned', 'pinned', 1, ?, ?, ?, 'standard', NULL, ?)",
        [start, start, CAPS, pins],
    ]


def _delivery(group: str, msg_id: str, sender: str) -> str:
    return json.dumps(
        {
            "group_id": group,
            "msg_id": msg_id,
            "kind": "text",
            "body": {"text": "hi"},
            "sender": {"identity": sender, "instance_id": BROUGHT, "verified": False},
            "to": [],
            "addressed_to_me": True,
            "scope": "s",
            "trust_state": {},
            "origin": "o",
            "hop": 0,
            "inner": {"kind": "text", "body": {"text": "hi"}},
        }
    )


def _cases(group: str, start: int) -> list[dict[str, Any]]:
    instances = json.dumps([{"instance_id": BROUGHT, "mailbox_id": "mb-peer"}])
    brought = json.dumps([BROUGHT])
    member = [
        _rule(start),
        [_MEMBER, [group, PEER, instances]],
        [_AUTO, [group, PEER, "knock", "req-peer", start - 100, start - 1, brought]],
        [_MEMBER, [group, LATER, instances]],
        [_AUTO, [group, LATER, "knock", "req-later", start - 100, start + 600, brought]],
        [_INBOX, [PEER, "m-peer", group, _delivery(group, "m-peer", PEER), start]],
        [_INBOX, [OTHER, "m-other", group, _delivery(group, "m-other", OTHER), start]],
    ]
    not_added = [
        _rule(start),
        [_KNOCK, ["req-k", PEER, start - 100, start + 600, start - 100]],
        [_AUTO, [group, PEER, "knock", "req-k", start - 100, start - 1, None]],
    ]
    join = [
        _rule(start),
        [_APPROVAL, ["req-j", group, PEER, start - 100]],
        [_AUTO, [group, PEER, "join", "req-j", start - 100, start - 1, None]],
    ]
    none_due = [
        _rule(start),
        [_MEMBER, [group, LATER, instances]],
        [_AUTO, [group, LATER, "knock", "req-later", start - 100, start + 600, brought]],
    ]
    return [
        {"name": "member", "seed": member},
        {"name": "not_added", "seed": not_added},
        {"name": "join", "seed": join},
        {"name": "none_due", "seed": none_due},
    ]


QUERIES = [
    [
        "auto_connections",
        "SELECT identity, ending, ended_at, instances FROM auto_connections ORDER BY identity",
    ],
    [
        "outbox",
        "SELECT kind, group_id, json_extract(payload, '$.intent') FROM outbox "
        "WHERE kind = 'commit' ORDER BY seq",
    ],
    ["inbox", "SELECT msg_id, state FROM inbox WHERE msg_id LIKE 'm-%' ORDER BY msg_id"],
    [
        "audit",
        "SELECT sender, msg_id, kind, decision, reason FROM audit "
        "WHERE reason IN ('connection_ending', 'knock_approval_failed:lifetime') ORDER BY seq",
    ],
    ["knocks", "SELECT request_id, status FROM knock_requests ORDER BY request_id"],
    ["approvals", "SELECT request_id, status FROM approvals ORDER BY request_id"],
    [
        "events",
        "SELECT group_id, type FROM events WHERE type IN "
        "('auto_connection_ended', 'auto_connection_ending', 'knock_approval_failed', "
        "'auto_connection_removal_failed') ORDER BY seq",
    ],
]


def _everything(store: Any) -> dict[str, Any]:
    tables = [
        r[0] for r in store._all("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY 1")
    ]
    # The names come from the database's own catalogue.
    return {t: [list(r) for r in store._all(f'SELECT * FROM "{t}"')] for t in tables}  # noqa: S608


async def _run(fixture: Path, seed: int, start: int, case: dict[str, Any]) -> dict[str, Any]:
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
            with store.tx():
                for sql, args in case["seed"]:
                    store._db.execute(sql, args)
            before = _everything(store)
            engine.rules.end_due()
            after = _everything(store)
            return {
                "read": {name: [list(r) for r in store._all(sql)] for name, sql in QUERIES},
                "unchanged": before == after,
            }


def vectors(gen: Any) -> dict[str, Any]:
    fixture = Path(gen.ROOT) / "testdata" / "data-dir"
    expected = json.loads((Path(gen.ROOT) / "testdata" / "data-dir.json").read_text())
    group, seed = expected["group_id"], expected["seed"]
    cases = _cases(group, gen.START)
    for case in cases:
        case["recorded"] = asyncio.run(_run(fixture, seed, gen.START, case))
    return {
        "about": "what ending the rules' due connections leaves in the store, by a real engine",
        "group": group,
        "start": gen.START,
        "queries": QUERIES,
        "cases": cases,
    }
