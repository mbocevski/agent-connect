"""Vectors of the runtime-join-add-hooks.json file: what follows the relay's
acceptance of an approved join's Add, as the Python engine decides and
records it: whether the join may still be admitted (``_join_withdrawn``),
and, when it may not or its Welcome can't go out, the joiner removed again
(``_undo_join``, ``_welcome_failed``), for the node's commit host
(``runtime/src/node/commits.rs``).

``cases``: seeded worlds on a copy of the data-directory fixture: an invite
(pinned-only or not), the join's approval (approving, or no longer), the
rule connection of the approval's identity in the group (none, the
approval's own or another request's; live, past its lifetime, ended or
ending; with the rule's hash then or a stale one), the standing rule (it
pins the joiner or not, enabled or not, with a lifetime or none, the rules
active or not), the group a restricted tier's or not, the joiner's instance
known or not, and a removal of it already queued or not. For each: whether
the join is withdrawn, and then, by ``_undo_join`` if it is and by
``_welcome_failed`` if it isn't, the approval's status, the connection's
end, and the commits queued after.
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

from agentconnect.runtime.engine import Engine
from agentconnect.runtime.trust import RuleService, rule_hash
from agentconnect.store import OutboxRow, Store

FILE = "runtime-join-add-hooks.json"

INVITE = "inv-1"
REQUEST = "req-1"
INSTANCE = "0000000000000001"
MAILBOX = "JoinerMailbox-0000000"


def _identity(rng: random.Random) -> str:
    return "ac:v0:" + base64.urlsafe_b64encode(rng.randbytes(32)).rstrip(b"=").decode()


def _rule(rng: random.Random, joiner: str, other: str, now: int) -> dict[str, Any]:
    pinned = [joiner, other] if rng.random() < 0.8 else [other]
    return {
        "name": "pinned",
        "kind": "pinned",
        "enabled": rng.random() < 0.85,
        "created_at": now - 1000,
        "changed_at": now - 1000,
        "caps": {
            "lifetime_secs": rng.choice([None, None, 60, 3600]),
            "new_per_day": 20,
            "new_per_hour": 10,
            "open_at_once": 50,
        },
        "profile": "standard",
        "purpose": None,
        "fields": {"entries": [{"identity": p, "label": None} for p in pinned]},
    }


def _rule_sql(rule: dict[str, Any]) -> list[Any]:
    return [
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
    ]


def _seed(rng: random.Random, gen: Any, group: str, now: int) -> dict[str, Any]:
    joiner, other = _identity(rng), _identity(rng)
    rule = _rule(rng, joiner, other, now)
    digest = rule_hash(
        {k: rule[k] for k in ("name", "kind", "enabled", "caps", "profile", "purpose", "fields")}
    )
    instance = INSTANCE if rng.random() < 0.85 else None
    seed: list[list[Any]] = [
        _rule_sql(rule),
        [
            "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, "
            "status, pinned_only, or_introduced) VALUES (?, ?, ?, 2, ?, 'open', ?, 0)",
            [INVITE, group, now + 86_400, now - 100, int(rng.random() < 0.5)],
        ],
        [
            "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, "
            "display_name, mailbox_id, received_at, status, instance_id) "
            "VALUES (?, ?, ?, 'cmVx', ?, 'Ada', ?, ?, ?, ?)",
            [
                REQUEST,
                INVITE,
                group,
                joiner,
                MAILBOX,
                now - 60,
                rng.choice(["approving"] * 8 + ["pending", "approved"]),
                instance,
            ],
        ],
    ]
    if rng.random() < 0.8:
        ended, ending = rng.choice([[None, None]] * 5 + [[now - 10, None], [None, "revoked"]])
        seed.append(
            [
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, "
                "request_id, rule_hash, approved_at, expires_at, ended_at, ending) "
                "VALUES (?, ?, 'pinned', 'pinned', 'join', ?, ?, ?, ?, ?, ?)",
                [
                    group,
                    joiner,
                    REQUEST if rng.random() < 0.85 else "req-other",
                    digest if rng.random() < 0.85 else "stale",
                    now - rng.choice([30, 120, 7200]),
                    rng.choice([None, None, now - 1, now, now + 600]),
                    ended,
                    ending,
                ],
            ]
        )
    if rng.random() < 0.2:
        seed.append(["UPDATE groups SET tier = 1 WHERE group_id = ?", [group]])
    if instance is not None and rng.random() < 0.2:
        removal = {"type": "remove_instances", "identity": joiner, "instances": [instance]}
        seed.append(
            [
                "INSERT INTO outbox (kind, group_id, payload, state, created_at) "
                "VALUES ('commit', ?, ?, 'queued', ?)",
                [group, json.dumps({"intent": removal}), now - 5],
            ]
        )
    return {"seed_sql": seed, "rules_active": rng.random() < 0.85, "now": now}


class _Engine:
    """The engine's methods under test, over the real store."""

    # The engine's own, bound to this stand-in below.
    _join_withdrawn: Callable[..., Any]
    _undo_join: Callable[..., Any]
    _welcome_failed: Callable[..., Any]

    def __init__(self, store: Store, now: int, active: bool) -> None:
        self.store = store
        self.at = now
        self._fail_codes: dict[int, str] = {}
        self._outbox_wake = types.SimpleNamespace(set=lambda: None)
        self.introductions = types.SimpleNamespace(used_by=lambda _intro: [])
        self.knocks = types.SimpleNamespace()
        rules = types.SimpleNamespace(active=active, _engine=self)
        rules.ends_at = types.MethodType(RuleService.ends_at, rules)
        self.rules = rules
        for name in (
            "_join_withdrawn",
            "_undo_join",
            "_welcome_failed",
            "_join_request_of",
            "_fail_intent",
            "_enqueue",
            "tier_limits",
        ):
            setattr(self, name, types.MethodType(getattr(Engine, name), self))

    def now(self) -> int:
        return self.at


def _rows(store: Store, sql: str, *params: Any) -> list[list[Any]]:
    return [list(r) for r in store._db.execute(sql, params).fetchall()]


def _case(gen: Any, rng: random.Random, group: str) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    now = gen.START + 90_000
    case = _seed(rng, gen, group, now)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            with store.tx():
                for sql, params in case["seed_sql"]:
                    store._db.execute(sql, params)  # the vectors write the rows as stored
            engine = _Engine(store, now, case["rules_active"])
            approval = store.approval(REQUEST)
            if approval is None:
                raise AssertionError(REQUEST)
            withdrawn = engine._join_withdrawn(group, approval)
            row = OutboxRow(7, "commit", group, {}, "sending")
            intent = {"type": "add", "request_id": REQUEST}
            g = store.group(group)
            if withdrawn:
                engine._undo_join(row, g, intent, approval)
            else:
                engine._welcome_failed(row, g, intent, approval)
            case["withdrawn"] = withdrawn
            case["fail_code"] = engine._fail_codes.get(7)
            case["after"] = {
                "approval": _rows(
                    store, "SELECT status FROM approvals WHERE request_id = ?", REQUEST
                ),
                "connection": _rows(
                    store,
                    "SELECT request_id, ended_at, ending FROM auto_connections "
                    "WHERE group_id = ? ORDER BY identity",
                    group,
                ),
                "commits": [
                    json.loads(r[0])
                    for r in store._db.execute(
                        "SELECT payload FROM outbox WHERE kind = 'commit' AND group_id = ? "
                        "ORDER BY seq",
                        (group,),
                    ).fetchall()
                ],
            }
            return case
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 4_731)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "What follows the relay's acceptance of an approved join's Add, as the Python "
            "engine decides and records it (Engine._join_withdrawn, then _undo_join when it "
            "is withdrawn, _welcome_failed when it isn't), on a copy of "
            "testdata/data-dir/daemon.sqlite3 seeded with an invite, the join's approval, "
            "the joiner's rule connection, the standing rule and a removal already queued: "
            "for each, whether the join is withdrawn, the fail code, and the approval, the "
            "connection and the queued commits after."
        ),
        "cases": [_case(gen, rng, gen.GROUP) for _ in range(40)],
    }
