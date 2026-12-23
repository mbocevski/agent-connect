"""Write the group vectors: what the Python runtime's group path answers for
a fixed set of inputs, so the Rust runtime (ADR-011, phase 2c) can be
checked against them.

* ``testdata/runtime-groups.json``: the store's group records
  (``agentconnect.store``): the ``groups`` row, ``members``, ``agent_cards``
  and forgetting a group's data, call by call on a copy of the
  data-directory fixture with rows of every table a group's data spans,
  with the rows as stored (``runtime/tests/groups_vectors.rs``).

* ``testdata/runtime-invites.json``: the store's invites, join approvals,
  the join replay ledger and the joiner's joins (``agentconnect.store``),
  call by call on a copy of the data-directory fixture, with the rows as
  stored (``runtime/tests/invites_vectors.rs``).

* ``testdata/runtime-group-policy.json``: the policy's arithmetic
  (``agentconnect.runtime.groups``): ``policy_changes``, ``planned_policy``,
  ``may_invite``, ``may_remove``, ``role_of`` and ``_role_holders`` over
  random policies, requests and intents (``runtime/tests/group_policy_vectors.rs``).

* ``testdata/runtime-group-policy-ops.json``: the policy operations of
  ``GroupService`` (``change_policy``, ``set_role``, ``transfer_to``,
  ``build_policy_commit``, ``initial_policy``, ``_returned``) over a
  recording stand-in core client and store, call by call
  (``runtime/tests/group_policy_vectors.rs``).

* ``testdata/runtime-group-invites.json``: closing and revoking a group's
  invites (``GroupService.close_invites``, ``revoke_closed_invites``) over a
  recording stand-in engine, with scripted relay answers and backoff
  (``runtime/tests/group_invites_vectors.rs``).

* ``testdata/runtime-group-events.json``: the events of a merged commit
  (``membership_events``, ``policy_events``) over random summaries,
  members and policies (``runtime/tests/group_events_vectors.rs``).

* ``testdata/runtime-group-members.json``: a group's member state after a
  commit (``GroupService.refresh``, ``member_gone``, ``trust_state``,
  ``_follow_policy`` and ``_record_departures``) over a recording stand-in
  engine (``runtime/tests/group_members_vectors.rs``).

* ``testdata/runtime-group-followup.json``: following a merged commit and
  a removal (``GroupService.after_commit``, ``on_removed``, ``gone``,
  ``release``, ``_propose_again``, ``_alone_now``) over a recording
  stand-in engine (``runtime/tests/group_members_vectors.rs``).

* ``testdata/runtime-group-leaves.json``: another member's leave proposal
  and the commit of pending leaves (``GroupService.on_leave_proposed``,
  ``check_leaves``) over a recording stand-in engine
  (``runtime/tests/group_members_vectors.rs``).

* ``testdata/runtime-group-mismatch.json``: the SAS mismatch's group action
  (``GroupService.sas_mismatch``, ``transfer_ownership``,
  and the start of the leave) over a recording stand-in engine
  (``runtime/tests/group_members_vectors.rs``).

``daemon/tests/test_group_vectors.py`` recomputes every answer, so the files
can't drift from the Python.

usage: gen_group_vectors.py [--check]
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import base64
import hashlib
import json
import random
import shutil
import sys
import tempfile
import types
from pathlib import Path
from typing import TYPE_CHECKING, Any, override

if TYPE_CHECKING:
    from collections.abc import Callable, Coroutine

ROOT = Path(__file__).resolve().parents[1]
GROUPS_OUT = ROOT / "testdata" / "runtime-groups.json"
INVITES_OUT = ROOT / "testdata" / "runtime-invites.json"
POLICY_OUT = ROOT / "testdata" / "runtime-group-policy.json"
POLICY_OPS_OUT = ROOT / "testdata" / "runtime-group-policy-ops.json"
INVITE_OPS_OUT = ROOT / "testdata" / "runtime-group-invites.json"
EVENTS_OUT = ROOT / "testdata" / "runtime-group-events.json"
MEMBERS_OUT = ROOT / "testdata" / "runtime-group-members.json"
FOLLOWUP_OUT = ROOT / "testdata" / "runtime-group-followup.json"
LEAVES_OUT = ROOT / "testdata" / "runtime-group-leaves.json"
MISMATCH_OUT = ROOT / "testdata" / "runtime-group-mismatch.json"
INVITE_API_OUT = ROOT / "testdata" / "runtime-group-invite-api.json"
SEED = 2026_12_05
START = 1_735_689_600  # 2025-01-01T00:00:00Z, the fake clocks' start
GROUP = "fIdXQ_h9VnIUKzSKeIp6xw"  # the data-directory fixture's group (testdata/data-dir.json)
OTHER_GROUP = "g2AAAAAAAAAAAAAAAAAAAA"
GROUPS = (GROUP, OTHER_GROUP, "g3")
IDENTITIES = ("ac:v0:alice", "ac:v0:bob", "ac:v0:carol")
ROLES = ("owner", "admin", "member")

#: The tables a group's data spans (``Store.delete_group_data`` and
#: ``delete_group``), each seeded with rows of two groups.
DATA_TABLES = (
    "groups",
    "members",
    "agent_cards",
    "group_safety",
    "task_decisions",
    "listed_peers",
    "floor_state",
    "floor_writes",
    "task_requests",
    "request_tasks",
    "answered_tasks",
    "asked_requests",
    "a2a_agent_tasks",
    "sas_answered",
    "sas_sent",
    "sas_warnings",
    "succession_votes",
    "auto_connections",
    "inbox",
    "held",
    "approvals",
    "invites",
    "join_ledger",
    "joins",
    "kv",
)
#: Rows seeded per group, where a table needs more than two: an invite in
#: each status, and a join in progress (no group yet), joined and failed.
SEED_ROWS = {"invites": 5, "join_ledger": 5, "joins": 3}
INVITE_STATUSES = ("open", "revoking", "revoked", "expired", "exhausted")
JOIN_STATES = ("pending", "joined", "failed")


#: The table each writing call changes, dumped after it.
TOUCHES = {
    "add_group": "groups",
    "update_group": "groups",
    "bump_messages": "groups",
    "set_group_adapters": "groups",
    "set_members": "members",
    "set_verified": "members",
    "set_display_name": "members",
    "put_card": "agent_cards",
}


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _cell(value: Any) -> Any:
    """A stored value as JSON: a BLOB as ``{"blob": <b64>}``."""
    if isinstance(value, bytes):
        return {"blob": _b64(value)}
    return value


def _tables(store: Any) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    out = {}
    for table in DATA_TABLES:
        n = len(db.execute(f"SELECT name FROM pragma_table_info('{table}')").fetchall())  # noqa: S608
        order = ", ".join(str(i + 1) for i in range(n))
        rows = db.execute(f"SELECT * FROM {table} ORDER BY {order}")  # noqa: S608
        out[table] = [[_cell(v) for v in row] for row in rows]
    return out


def _seed_value(table: str, column: str, kind: str, group: str, i: int) -> Any:  # noqa: PLR0911 - one per column
    """A column's value in a seeded row: the group, a state some delete
    looks for, or a value of the column's type."""
    if table == "joins" and column == "group_id":
        return None if i == 0 else group  # set once the join finishes
    if column == "group_id":
        return group
    if table in ("invites", "join_ledger") and column == "invite_id":
        return f"inv-{group[:2]}-{i}"
    if table == "invites" and column == "status":
        return INVITE_STATUSES[i]
    if table == "joins" and column == "status":
        return JOIN_STATES[i]
    if table == "auto_connections" and column == "ended_at":
        return None if i == 0 else START
    if table == "auto_connections" and column == "request_id":
        return f"req-{group[:2]}-{i}"
    if table == "approvals" and column == "request_id":
        # One the group's ended connection names (kept), one it doesn't.
        return f"req-{group[:2]}-{i}" if i == 1 else f"apr-{group[:2]}-{i}"
    if table == "inbox" and column == "state":
        return "held" if i == 0 else "pending"
    if table == "inbox" and column == "seq":
        return None
    if "INT" in kind:
        return i + 1
    if "BLOB" in kind:
        return bytes([i + 1]) * 4
    return f"{column}-{group[:2]}-{i}"


def _seed(store: Any) -> list[list[Any]]:
    """Rows of every table a group's data spans, for two groups, and the
    ``kv`` keys of each group's state (and keys that only look like one):
    the statements, so the Rust side runs the same."""
    db = store._db
    statements: list[list[Any]] = []
    for table in DATA_TABLES:
        if table in ("groups", "kv"):
            continue
        info = db.execute(f"SELECT name, type FROM pragma_table_info('{table}')")  # noqa: S608
        columns = [(str(r[0]), str(r[1]).upper()) for r in info]
        for group in (GROUP, OTHER_GROUP):
            for i in range(SEED_ROWS.get(table, 2)):
                values = [_seed_value(table, c, k, group, i) for c, k in columns]
                names = [c for (c, _), v in zip(columns, values, strict=True) if v is not None]
                kept = [v for v in values if v is not None]
                sql = (
                    f"INSERT OR IGNORE INTO {table} ({', '.join(names)}) "  # noqa: S608
                    f"VALUES ({', '.join('?' for _ in kept)})"
                )
                statements.append([sql, [_cell(v) for v in kept]])
                db.execute(sql, kept)
    prefixes = [*store.GROUP_KEYS, *store.REJOIN_KEYS, "sas_reset"]
    for group in (GROUP, OTHER_GROUP):
        for prefix in prefixes:
            for key in (
                f"{prefix}/{group}",
                f"{prefix}/{group}/ac:v0:alice",
                f"{prefix}/{group}x",
                f"{prefix}/{group[:-1]}",
            ):
                sql = "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)"
                statements.append([sql, [key, "1"]])
                db.execute(sql, (key, "1"))
        # The joiner's marks of a join whose invite has closed, per join.
        for i in range(SEED_ROWS["joins"]):
            key = f"join_closed/{_seed_value('joins', 'invite_id', 'TEXT', group, i)}"
            sql = "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)"
            statements.append([sql, [key, "1"]])
            db.execute(sql, (key, "1"))
    return statements


def _policy(rng: random.Random) -> dict[str, Any]:
    """A policy object, keys in a random order: stored as given."""
    items = [
        ("max_members", rng.randint(2, 50)),
        ("admins_can_add", rng.random() < 0.5),
        ("owner", rng.choice(IDENTITIES)),
        ("note", rng.choice(["é", "a\u2028b", "\U0001f600", "plain"])),
    ]
    rng.shuffle(items)
    return dict(items[: rng.randint(0, 4)])


def _origin(rng: random.Random) -> dict[str, Any] | None:
    if rng.random() < 0.5:
        return None
    return {"kind": "knock", "directory": "directory.example.org", "name": rng.choice(["a", "b"])}


def _adapters(rng: random.Random) -> list[str] | None:
    return None if rng.random() < 0.5 else rng.sample(["a2a", "webhook", "sse", "mcp"], 2)


def _group_row(rng: random.Random, now: int) -> dict[str, Any]:
    return {
        "group_id": rng.choice(GROUPS),
        "name": rng.choice(["Release", "Ops", "ünïcode"]),
        "purpose": rng.choice(["", "plan releases"]),
        "policy": _policy(rng),
        "adapter": rng.choice(["", "a2a"]),
        "status": rng.choice(["active", "left", "removed"]),
        "out_of_sync": rng.random() < 0.3,
        "out_of_sync_reason": rng.choice([None, "queue_overflow", "epoch_ahead"]),
        "epoch": rng.randint(0, 9),
        "created_at": now + rng.randint(-3, 3),
        "last_own_commit_at": now,
        "msgs_since_commit": rng.randint(0, 5),
        "hidden": rng.random() < 0.2,
        "origin": _origin(rng),
        "adapters": _adapters(rng),
        "tier": rng.random() < 0.2,
    }


def _field(rng: random.Random, column: str, now: int) -> Any:  # noqa: PLR0911 - one per column
    """A value of ``column`` as the engine passes one to ``update_group``."""
    if column == "policy":
        return _policy(rng)
    if column == "origin":
        return _origin(rng)
    if column == "adapters":
        return _adapters(rng)
    if column in ("out_of_sync", "hidden", "tier"):
        return rng.choice([True, False, 0, 1])
    if column == "out_of_sync_reason":
        return rng.choice([None, "queue_overflow", "fork"])
    if column in ("epoch", "created_at", "last_own_commit_at", "msgs_since_commit"):
        return rng.choice([rng.randint(0, 9), now, True])
    return rng.choice(["x", "active", "left", ""])


def _group_json(row: Any) -> Any:
    if row is None:
        return None
    return {
        "group_id": row.group_id,
        "name": row.name,
        "purpose": row.purpose,
        "policy": row.policy,
        "adapter": row.adapter,
        "status": row.status,
        "out_of_sync": row.out_of_sync,
        "out_of_sync_reason": row.out_of_sync_reason,
        "epoch": row.epoch,
        "created_at": row.created_at,
        "last_own_commit_at": row.last_own_commit_at,
        "msgs_since_commit": row.msgs_since_commit,
        "hidden": row.hidden,
        "origin": row.origin,
        "adapters": row.adapters,
        "tier": row.tier,
    }


def _member_json(m: Any) -> dict[str, Any]:
    return {
        "identity": m.identity,
        "display_name": m.display_name,
        "role": m.role,
        "verified": m.verified,
        "instances": m.instances,
        "verified_epoch": m.verified_epoch,
    }


def _instances(rng: random.Random) -> list[dict[str, Any]]:
    return [
        {
            "instance_id": f"{rng.getrandbits(32):08x}",
            "mailbox_id": f"mb{rng.randint(0, 9)}",
            "joined_epoch": rng.randint(0, 9),
        }
        for _ in range(rng.randint(0, 2))
    ]


def _group_op(  # noqa: PLR0912, PLR0915 - one branch per store call
    rng: random.Random, store: Any, now: int
) -> dict[str, Any]:
    """One store call on a group's records, with random arguments, and what
    it answered (or the name of the error it raised)."""
    op = rng.choice(
        ["add_group"] * 2
        + ["update_group"] * 5
        + ["set_members"] * 3
        + ["set_verified"] * 2
        + ["put_card"] * 2
        + [
            "group",
            "groups",
            "members",
            "cards",
            "bump_messages",
            "set_display_name",
            "set_group_adapters",
            "delete_group_data",
            "delete_group",
        ]
    )
    group, identity = rng.choice(GROUPS), rng.choice(IDENTITIES)
    args: dict[str, Any]
    call: Any
    if op == "add_group":
        row = _group_row(rng, now)
        args = {
            "row": {**row, "policy": json.dumps(row["policy"]), "origin": json.dumps(row["origin"])}
        }

        def call() -> None:
            from agentconnect.store import GroupRow  # noqa: PLC0415

            store.add_group(GroupRow(**row))

    elif op == "update_group":
        columns = rng.sample(sorted(store_columns()), rng.randint(0, 3))
        fields = {c: _field(rng, c, now) for c in columns}
        roll = rng.random()
        if roll < 0.08:
            fields[rng.choice(["group_id", "nope"])] = "x"
        elif roll < 0.12:
            fields["name"] = rng.choice([None, ["x"]])
        args = {"group_id": group, "fields": [[c, json.dumps(v)] for c, v in fields.items()]}
        call = lambda: store.update_group(group, **fields)  # noqa: E731
    elif op == "set_members":
        chosen = rng.sample(IDENTITIES, rng.randint(0, 3))
        members = {i: (rng.choice(ROLES), _instances(rng)) for i in chosen}
        args = {
            "group_id": group,
            "members": [[i, r, json.dumps(inst)] for i, (r, inst) in members.items()],
        }

        def call() -> list[list[str]]:
            joined, gone = store.set_members(group, members)
            return [sorted(joined), sorted(gone)]

    elif op == "set_verified":
        verified = rng.random() < 0.6
        epoch = rng.choice([None, rng.randint(0, 9)])
        args = {"group_id": group, "identity": identity, "verified": verified, "epoch": epoch}
        call = lambda: store.set_verified(group, identity, verified, epoch)  # noqa: E731
    elif op == "put_card":
        card = {"name": rng.choice(["Planner", "ünï"]), "version": "1.0", "skills": []}
        if rng.random() < 0.5:
            card = dict(reversed(card.items()))
        args = {"group_id": group, "identity": identity, "card": json.dumps(card)}
        call = lambda: store.put_card(group, identity, card)  # noqa: E731
    elif op == "group":
        args, call = {"group_id": group}, lambda: _group_json(store.group(group))
    elif op == "groups":
        args, call = {}, lambda: [_group_json(g) for g in store.groups()]
    elif op == "members":
        args, call = {"group_id": group}, lambda: [_member_json(m) for m in store.members(group)]
    elif op == "cards":
        args = {"group_id": group}
        call = lambda: [[i, json.dumps(c)] for i, c in store.cards(group).items()]  # noqa: E731
    elif op == "bump_messages":
        args, call = {"group_id": group}, lambda: store.bump_messages(group)
    elif op == "set_display_name":
        name = rng.choice(["Alice", "", "ünï"])
        args = {"group_id": group, "identity": identity, "name": name}
        call = lambda: store.set_display_name(group, identity, name)  # noqa: E731
    elif op == "set_group_adapters":
        adapters = _adapters(rng)
        args = {"group_id": group, "adapters": adapters}
        call = lambda: store.set_group_adapters(group, adapters)  # noqa: E731
    elif op == "delete_group_data":
        args, call = {"group_id": group}, lambda: store.delete_group_data(group)
    else:
        args, call = {"group_id": group}, lambda: store.delete_group(group)
    try:
        with store.tx():
            return {"op": op, "args": args, "result": call()}
    except Exception as e:
        return {"op": op, "args": args, "error": type(e).__name__}


def _scripted(store: Any) -> list[dict[str, Any]]:
    """A member that stays keeps its name and verified flag through a new
    member set; one that goes loses them, and comes back without them."""
    alice, bob = IDENTITIES[0], IDENTITIES[1]
    inst = [{"instance_id": "i1", "mailbox_id": "mb1", "joined_epoch": 1}]
    sets = [
        {alice: ("owner", inst), bob: ("member", [])},
        {alice: ("admin", []), bob: ("member", inst)},
        {bob: ("member", [])},
        {alice: ("member", []), bob: ("member", [])},
    ]
    steps: list[dict[str, Any]] = []

    def step(op: str, args: dict[str, Any], call: Any) -> None:
        with store.tx():
            result = call()
        steps.append(
            {
                "op": op,
                "args": args,
                "result": result,
                "tables": {"members": _tables(store)["members"]},
            }
        )

    for i, members in enumerate(sets):
        args = {
            "group_id": OTHER_GROUP,
            "members": [[m, r, json.dumps(inst)] for m, (r, inst) in members.items()],
        }

        def call(members: dict[str, Any] = members) -> list[list[str]]:
            joined, gone = store.set_members(OTHER_GROUP, members)
            return [sorted(joined), sorted(gone)]

        step("set_members", args, call)
        if i == 0:
            for who in (alice, bob):
                name_args = {"group_id": OTHER_GROUP, "identity": who, "name": f"name {who}"}
                step(
                    "set_display_name",
                    name_args,
                    lambda w=who: store.set_display_name(OTHER_GROUP, w, f"name {w}"),
                )
                v_args = {"group_id": OTHER_GROUP, "identity": who, "verified": True, "epoch": 3}
                step(
                    "set_verified",
                    v_args,
                    lambda w=who: store.set_verified(OTHER_GROUP, w, True, 3),
                )
    return steps


def store_columns() -> tuple[str, ...]:
    from agentconnect.store import GROUP_COLUMNS  # noqa: PLC0415

    return tuple(c for c in GROUP_COLUMNS if c != "group_id")


def groups_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s group calls on a copy of the data-directory
    fixture, for ``testdata/runtime-groups.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            with store.tx():
                seed = _seed(store)
            steps.append({"op": "start", "args": {}, "result": None, "tables": _tables(store)})
            steps.extend(_scripted(store))
            for i in range(300):
                step = _group_op(rng, store, START + i)
                if step["op"].startswith("delete") or i % 50 == 49:
                    step["tables"] = _tables(store)
                elif step["op"] in TOUCHES:
                    table = TOUCHES[step["op"]]
                    step["tables"] = {table: _tables(store)[table]}
                steps.append(step)
            steps.append({"op": "end", "args": {}, "result": None, "tables": _tables(store)})
        finally:
            store.close()
    return {"seed": seed, "steps": steps}


# -- invites, join approvals, the join ledger and joins ------------------------------

INVITE_TABLES = {
    "invites": "invite_id",
    "approvals": "request_id",
    "join_ledger": "request_id",
    "joins": "invite_id",
}
INVITE_IDS = tuple(f"inv{i}" for i in range(6))
REQUEST_IDS = tuple(f"req{i}" for i in range(12))
APPROVAL_STATES = ("pending", "approving", "approved", "rejected", "expired")


def _invite_tables(store: Any) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    return {
        t: [[_cell(v) for v in row] for row in db.execute(f"SELECT * FROM {t} ORDER BY {order}")]  # noqa: S608
        for t, order in INVITE_TABLES.items()
    }


def _invite_op(  # noqa: PLR0912, PLR0915 - one branch per store call
    rng: random.Random, store: Any, now: int
) -> dict[str, Any]:
    """One store call on invites, approvals, the join ledger or joins, with
    random arguments, and what it answered (or the error it raised)."""
    op = rng.choice(
        ["add_invite"] * 3
        + ["add_approval"] * 4
        + ["set_approval_status"] * 3
        + ["ledger_add"] * 3
        + ["add_join"] * 2
        + ["finish_join"] * 2
        + [
            "delete_invite",
            "invite",
            "invites",
            "set_invite_status",
            "approval",
            "approvals",
            "open_approval_for",
            "pending_approvals_for",
            "pending_approvals_of",
            "adding_to",
            "uses_taken",
            "join_ledger_count",
            "join_ledger_forget",
            "ledger_rows",
            "ledger_purge",
            "pending_joins",
            "joined_invites",
            "join_name",
            "join_status",
        ]
    )
    invite_id, request_id = rng.choice(INVITE_IDS), rng.choice(REQUEST_IDS)
    group, identity = rng.choice(GROUPS[:2]), rng.choice(IDENTITIES)
    when = now + rng.randint(-5, 5)
    since = now - rng.randint(0, 120)
    until = now + rng.randint(-10, 120)
    args: dict[str, Any]
    call: Any
    if op == "add_invite":
        args = {
            "invite_id": invite_id,
            "group_id": group,
            "expires_at": when,
            "max_uses": rng.randint(1, 3),
            "now": now,
            "status": rng.choice(["open", "open", "exhausted"]),
            "replica": rng.random() < 0.3,
            "instance": rng.choice([None, "inst1"]),
            "pinned_only": rng.random() < 0.3,
            "no_fallback": rng.random() < 0.3,
            "or_introduced": rng.random() < 0.3,
        }
        a = dict(args)
        call = lambda: store.add_invite(  # noqa: E731
            a.pop("invite_id"),
            a.pop("group_id"),
            a.pop("expires_at"),
            a.pop("max_uses"),
            a.pop("now"),
            **a,
        )
    elif op == "delete_invite":
        args, call = {"invite_id": invite_id}, lambda: store.delete_invite(invite_id)
    elif op == "invite":
        args, call = {"invite_id": invite_id}, lambda: store.invite(invite_id)
    elif op == "invites":
        status = rng.choice(["open", "exhausted", "revoked"])
        args, call = {"status": status}, lambda: store.invites(status)
    elif op == "set_invite_status":
        status = rng.choice(["open", "exhausted", "revoked", "expired"])
        args = {"invite_id": invite_id, "status": status}
        call = lambda: store.set_invite_status(invite_id, status)  # noqa: E731
    elif op == "add_approval":
        row: dict[str, Any] = {
            "request_id": request_id,
            "invite_id": invite_id,
            "group_id": group,
            "request": json.dumps({"kp": rng.randint(0, 9), "name": "Ünï"}),
            "identity": identity,
            "display_name": rng.choice(["Alice", "Bob", ""]),
            "mailbox_id": f"mb{rng.randint(0, 3)}",
            "received_at": when,
        }
        if rng.random() < 0.7:
            row["kp_ref"] = f"kp{rng.randint(0, 3)}"
        if rng.random() < 0.5:
            row["instance_id"] = f"inst{rng.randint(0, 2)}"
        args, call = {"row": row}, lambda: store.add_approval(row)
    elif op == "approval":
        args, call = {"request_id": request_id}, lambda: store.approval(request_id)
    elif op == "approvals":
        status = rng.choice(APPROVAL_STATES)
        args, call = {"status": status}, lambda: store.approvals(status)
    elif op == "set_approval_status":
        status = rng.choice(APPROVAL_STATES)
        args = {"request_id": request_id, "status": status}
        call = lambda: store.set_approval_status(request_id, status)  # noqa: E731
    elif op == "open_approval_for":
        kp = f"kp{rng.randint(0, 3)}"
        args, call = {"kp_ref": kp}, lambda: store.open_approval_for(kp)
    elif op == "pending_approvals_for":
        args = {"invite_id": invite_id, "since": since}
        call = lambda: store.pending_approvals_for(invite_id, since)  # noqa: E731
    elif op == "pending_approvals_of":
        args = {"invite_id": invite_id, "identity": identity, "since": since}
        call = lambda: store.pending_approvals_of(invite_id, identity, since)  # noqa: E731
    elif op == "adding_to":
        args, call = {"group_id": group}, lambda: store.adding_to(group)
    elif op == "uses_taken":
        args, call = {"invite_id": invite_id}, lambda: store.uses_taken(invite_id)
    elif op == "ledger_add":
        kp, inv = f"kp{rng.randint(0, 3)}", rng.choice([*INVITE_IDS, None, ""])
        args = {"request_id": request_id, "kp_ref": kp, "forget_after": until, "invite_id": inv}
        call = lambda: store.ledger_add(request_id, kp, until, ledger="join", invite_id=inv)  # noqa: E731
    elif op == "join_ledger_count":
        args, call = {"invite_id": invite_id}, lambda: store.join_ledger_count(invite_id)
    elif op == "join_ledger_forget":
        args, call = {"invite_id": invite_id}, lambda: store.join_ledger_forget(invite_id)
    elif op == "ledger_rows":
        args, call = (
            {"now": when},
            lambda: [list(r) for r in store.ledger_rows(when, ledger="join")],
        )
    elif op == "ledger_purge":
        args, call = {"now": when}, lambda: store.ledger_purge(when, ledger="join")
    elif op == "add_join":
        meta = {"relay": "wss://relay.example.org", "group_hint": rng.choice(["Ops", "Ünï"])}
        if rng.random() < 0.5:
            meta = dict(reversed(meta.items()))
        name = rng.choice(["Alice", "ünï"])
        args = {"invite_id": invite_id, "meta": json.dumps(meta), "display_name": name, "now": when}
        call = lambda: store.add_join(invite_id, meta, name, when)  # noqa: E731
    elif op == "pending_joins":
        args = {}
        call = lambda: [{**j, "meta": json.dumps(j["meta"])} for j in store.pending_joins()]  # noqa: E731
    elif op == "finish_join":
        status = rng.choice(["joined", "failed", "expired"])
        gid = group if status == "joined" else rng.choice([None, group])
        args = {"invite_id": invite_id, "status": status, "group_id": gid}
        call = lambda: store.finish_join(invite_id, status, gid)  # noqa: E731
    elif op == "joined_invites":
        args, call = {}, store.joined_invites
    elif op == "join_name":
        args, call = {"invite_id": invite_id}, lambda: store.join_name(invite_id)
    else:
        args = {"invite_id": invite_id}
        # A tuple, written as a JSON list.
        call = lambda: store.join_status(invite_id)  # noqa: E731
    try:
        with store.tx():
            return {"op": op, "args": args, "result": call()}
    except Exception as e:
        return {"op": op, "args": args, "error": type(e).__name__}


def _scripted_invites(store: Any) -> list[dict[str, Any]]:
    """Join requests that wait for the human, counted per invite and per
    identity across the lapse cutoff, then decided."""
    steps: list[dict[str, Any]] = []

    def step(op: str, args: dict[str, Any], call: Any) -> None:
        with store.tx():
            steps.append({"op": op, "args": args, "result": call()})

    for i, (identity, at) in enumerate(
        [(IDENTITIES[0], START), (IDENTITIES[0], START + 10), (IDENTITIES[1], START + 20)]
    ):
        row = {
            "request_id": f"pre{i}",
            "invite_id": "pre-invite",
            "group_id": GROUP,
            "request": "{}",
            "identity": identity,
            "display_name": "A",
            "mailbox_id": f"mb{i}",
            "received_at": at,
            "kp_ref": f"pre-kp{i}",
        }
        step("add_approval", {"row": row}, lambda r=row: store.add_approval(r))
    for since in (START, START + 10, START + 11, START + 21):
        args = {"invite_id": "pre-invite", "since": since}
        step(
            "pending_approvals_for",
            args,
            lambda s=since: store.pending_approvals_for("pre-invite", s),
        )
        args = {"invite_id": "pre-invite", "identity": IDENTITIES[0], "since": since}
        step(
            "pending_approvals_of",
            args,
            lambda s=since: store.pending_approvals_of("pre-invite", IDENTITIES[0], s),
        )
    for request, status in (("pre0", "approving"), ("pre1", "approved"), ("pre2", "rejected")):
        args = {"request_id": request, "status": status}
        step(
            "set_approval_status",
            args,
            lambda r=request, st=status: store.set_approval_status(r, st),
        )
        step("approval", {"request_id": request}, lambda r=request: store.approval(r))
        step("uses_taken", {"invite_id": "pre-invite"}, lambda: store.uses_taken("pre-invite"))
        step("adding_to", {"group_id": GROUP}, lambda: store.adding_to(GROUP))
        step("open_approval_for", {"kp_ref": "pre-kp0"}, lambda: store.open_approval_for("pre-kp0"))
    # An approved request is no longer open; the ledger counts only the
    # requests not being added or added.
    step("open_approval_for", {"kp_ref": "pre-kp1"}, lambda: store.open_approval_for("pre-kp1"))
    for request in ("pre0", "pre1", "pre2", "pre9"):
        args = {
            "request_id": request,
            "kp_ref": "k",
            "forget_after": START + 99,
            "invite_id": "pre-invite",
        }
        step(
            "ledger_add",
            args,
            lambda r=request: store.ledger_add(
                r, "k", START + 99, ledger="join", invite_id="pre-invite"
            ),
        )
    step(
        "join_ledger_count",
        {"invite_id": "pre-invite"},
        lambda: store.join_ledger_count("pre-invite"),
    )
    step(
        "join_ledger_forget",
        {"invite_id": "pre-invite"},
        lambda: store.join_ledger_forget("pre-invite"),
    )
    return steps


def invites_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s invite, approval, join ledger and join calls
    on a copy of the data-directory fixture, for
    ``testdata/runtime-invites.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 1)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            steps.append(
                {"op": "start", "args": {}, "result": None, "tables": _invite_tables(store)}
            )
            steps.extend(_scripted_invites(store))
            for i in range(500):
                step = _invite_op(rng, store, START + i * 2)
                if i % 25 == 24:
                    step["tables"] = _invite_tables(store)
                steps.append(step)
            steps.append({"op": "end", "args": {}, "result": None, "tables": _invite_tables(store)})
        finally:
            store.close()
    return {"steps": steps}


# -- writing the files ----------------------------------------------------------


# -- the policy's arithmetic ------------------------------------------------------

POLICY_KEYS = (
    "owner",
    "admins",
    "invite",
    "remove",
    "max_members",
    "floor",
    "floor_pinned",
    "floor_moderator",
    "freshness",
    "succession",
    "require_verified",
    "loop_guard",
)
MEMBERS = (*IDENTITIES, "ac:v0:dave")


def _value(rng: random.Random, key: str) -> Any:  # noqa: PLR0911 - one per key
    if key == "owner":
        return rng.choice([*MEMBERS, None, 5])
    if key == "admins":
        return rng.choice(
            [
                [],
                rng.sample(MEMBERS, rng.randint(1, 3)),
                [*rng.sample(MEMBERS, 2), 7],
                None,
            ]
        )
    if key in ("invite", "remove"):
        return rng.choice(["members", "admins", "owner", None])
    if key == "floor_moderator":
        return rng.choice([*MEMBERS, None])
    if key == "freshness":
        return rng.choice([None, 60, {"max_age": 5}])
    if key == "succession":
        return rng.choice([None, {"after": 3600}, False])
    if key == "loop_guard":
        return {"max_agent_turns": rng.randint(1, 9)}
    return rng.choice([True, False, 0, 1, 1.0, 12, "x", None])


def _a_policy(rng: random.Random) -> dict[str, Any]:
    keys = rng.sample(POLICY_KEYS, rng.randint(0, len(POLICY_KEYS)))
    return {k: _value(rng, k) for k in keys}


def _fields(rng: random.Random) -> dict[str, Any]:
    from agentconnect.runtime.groups import POLICY_FIELDS  # noqa: PLC0415

    pool = [*sorted(POLICY_FIELDS), "nope", "owner"]
    keys = rng.sample(pool, rng.randint(0, 3))
    return {k: (rng.randint(1, 9) if k == "max_agent_turns" else _value(rng, k)) for k in keys}


def _intent(rng: random.Random) -> dict[str, Any]:  # noqa: PLR0911 - one per intent type
    kind = rng.choice(["policy", "policy", "owner", "role", "role", "drop_roles", "nope"])
    if kind == "policy":
        roll = rng.random()
        if roll < 0.15:
            return {"type": "policy", "policy": rng.choice([_a_policy(rng), {"x": 1}, "p"])}
        if roll < 0.2:
            return {"type": "policy", "changes": rng.choice([None, "c", []])}
        return {"type": "policy", "changes": _a_policy(rng)}
    if kind == "owner":
        intent: dict[str, Any] = {"type": "owner", "identity": rng.choice(MEMBERS)}
        if rng.random() < 0.6:
            intent["keep_admin"] = rng.choice([True, False, 0, None, "y"])
        return intent
    if kind == "role":
        return {
            "type": "role",
            "identity": rng.choice(MEMBERS),
            "role": rng.choice(["admin", "member", "other"]),
        }
    if kind == "drop_roles":
        return {
            "type": "drop_roles",
            "identities": rng.choice([None, [], rng.sample(MEMBERS, rng.randint(1, 3))]),
        }
    return {"type": kind}


def _answer(f: Any) -> dict[str, Any]:
    from agentconnect.runtime.engine import DaemonError  # noqa: PLC0415

    try:
        return {"ok": json.dumps(f())}
    except DaemonError as exc:
        return {"error": exc.code, "message": str(exc)}


def policy_vectors() -> dict[str, Any]:
    """The policy's arithmetic over random policies, requests and intents,
    for ``testdata/runtime-group-policy.json``. Values travel as JSON text,
    so their keys' order is pinned."""
    from agentconnect.runtime import groups  # noqa: PLC0415

    rng = random.Random(SEED + 3)  # noqa: S311 - test vectors, not secrets
    changes = []
    for _ in range(150):
        fields = _fields(rng)
        changes.append(
            {"fields": json.dumps(fields), **_answer(lambda f=fields: groups.policy_changes(f))}
        )
    planned = []
    for _ in range(500):
        current = _a_policy(rng)
        intent = _intent(rng)
        present = sorted(rng.sample(MEMBERS, rng.randint(0, 4)))
        planned.append(
            {
                "current": json.dumps(current),
                "intent": json.dumps(intent),
                "present": present,
                **_answer(
                    lambda c=current, i=intent, p=present: groups.planned_policy(c, i, set(p))
                ),
            }
        )
    roles = []
    for _ in range(200):
        policy = _a_policy(rng)
        who = rng.choice(MEMBERS)
        roles.append(
            {
                "policy": json.dumps(policy),
                "identity": who,
                "may_invite": groups.may_invite(policy, who),
                "may_remove": groups.may_remove(policy, who),
                "role": groups.role_of(policy, who),
                "holders": sorted(groups._role_holders(policy)),
            }
        )
    # The requests and readings the Python tests name, scripted after the
    # random ones: a floor that pins itself unless the request says not to,
    # and admins that aren't a list.
    for fields in (
        {"max_agent_turns": 4, "invite": "members"},
        {"floor": "mention"},
        {"floor": "free", "floor_pinned": False},
        {"floor_moderator": None},
        {},
        {"owner": "x"},
    ):
        changes.append(
            {"fields": json.dumps(fields), **_answer(lambda f=fields: groups.policy_changes(f))}
        )
    for policy, who in (
        ({"owner": "o", "admins": ["x"]}, "o"),
        ({"owner": "o", "admins": ["x"]}, "x"),
        ({"owner": "o", "admins": ["x"]}, "y"),
        ({"owner": "o", "admins": "x"}, "x"),
    ):
        roles.append(
            {
                "policy": json.dumps(policy),
                "identity": who,
                "may_invite": groups.may_invite(policy, who),
                "may_remove": groups.may_remove(policy, who),
                "role": groups.role_of(policy, who),
                "holders": sorted(groups._role_holders(policy)),
            }
        )
    return {"policy_changes": changes, "planned_policy": planned, "roles": roles}


# -- changing roles and the policy (GroupService) ---------------------------------

ME = "ac:v0:eFmS97jDD1DLH9VG0_TfU7_quqpcBnrUCQJKbD1bCbY"  # testdata/data-dir.json's
CORE_KINDS = (
    None,
    None,
    None,
    "commit_pending",
    "unauthorized",
    "not_permitted",
    "malformed",
    "other",
)


class _Calls:
    """The calls a stand-in receives, in order."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def call(self, text: str) -> None:
        self.calls.append(text)


def _service(case: dict[str, Any], rec: _Calls) -> Any:
    """A stand-in for a GroupService, with the real methods it is made of
    bound to it, over a recording core client and store."""
    import agentconnect_core as ac  # noqa: PLC0415
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415
    from agentconnect.runtime.groups import GroupService  # noqa: PLC0415
    from agentconnect.store import GroupRow, MemberRow  # noqa: PLC0415

    def group(group_id: str) -> Any:
        rec.call(f"group:{group_id}")
        status = case["status"]
        if status is None:
            return None
        return GroupRow(group_id, "n", "", {}, "", status, False, None, 1, 0, 0, 0)

    def policy(gid: bytes) -> bytes:
        rec.call(f"policy:{_b64(gid)}")
        return str(case["policy"]).encode()

    def members(gid: bytes) -> list[dict[str, Any]]:
        rec.call(f"identities:{_b64(gid)}")
        return [{"identity": i} for i in case["present"]]

    def check_policy_change(gid: bytes, policy: bytes) -> None:
        rec.call(f"check:{_b64(gid)}:{policy.decode()}")
        kind = case["core"]
        if kind is not None:
            err = ac.AgentConnectError(f"the core says {kind}")
            setattr(err, "kind", kind)  # noqa: B010 - set as the core sets it
            raise err

    def set_policy(gid: bytes, policy: bytes) -> bytes:
        # The commit's build: the node's, given the policy this returns.
        rec.call(f"set_policy:{_b64(gid)}:{policy.decode()}")
        return policy

    def kv_get(key: str) -> Any:
        rec.call(f"kv:{key}")
        return case["kv"].get(key)

    def store_members(group_id: str) -> list[Any]:
        rec.call(f"members:{group_id}")
        return [
            MemberRow(m["identity"], None, "member", False, m["instances"]) for m in case["members"]
        ]

    def enqueue(kind: str, group_id: Any, payload: Any) -> int:
        rec.call(f"enqueue:{kind}:{group_id}:{json.dumps(payload)}")
        return 1

    engine = types.SimpleNamespace(
        me=ME,
        client=types.SimpleNamespace(
            policy=policy,
            members=members,
            check_policy_change=check_policy_change,
            set_policy=set_policy,
        ),
        store=types.SimpleNamespace(group=group, kv_get=kv_get, members=store_members),
        _enqueue=enqueue,
    )
    engine._group_or_raise = types.MethodType(Engine._group_or_raise, engine)
    service = types.SimpleNamespace(_engine=engine, _client=engine.client)
    service._kv = types.MethodType(GroupService._kv, service)
    for name in (
        "_policy",
        "_identities",
        "change_policy",
        "_dry_run",
        "build_policy_commit",
        "_departed",
        "_returned",
        "set_role",
        "transfer_to",
        "initial_policy",
    ):
        setattr(service, name, types.MethodType(getattr(GroupService, name), service))
    return service


def _service_case(rng: random.Random) -> dict[str, Any]:
    present = sorted(rng.sample([ME, *MEMBERS], rng.randint(1, 5)))
    policy = _a_policy(rng)
    if rng.random() < 0.7:
        policy["owner"] = rng.choice([ME, *present])
    if rng.random() < 0.5:
        policy["admins"] = rng.sample([ME, *MEMBERS], rng.randint(0, 3))
    departed = {i: rng.randint(1, 9) for i in rng.sample(MEMBERS, rng.randint(0, 3))}
    kv = {}
    if departed or rng.random() < 0.2:
        kv[f"departed_roles/{GROUP}"] = rng.choice([json.dumps(departed), "", "[1]"])
    op = rng.choice(
        [
            "change",
            "change",
            "set_role",
            "set_role",
            "transfer",
            "build",
            "build",
            "initial",
            "returned",
        ]
    )
    case: dict[str, Any] = {
        "op": op,
        "group_id": GROUP,
        "status": rng.choice(["active"] * 8 + ["left", None]),
        "policy": json.dumps(policy),
        "present": present,
        "core": rng.choice(CORE_KINDS),
        "kv": kv,
        "members": [
            {
                "identity": i,
                "instances": [
                    {
                        "instance_id": f"{n:016x}",
                        "joined_epoch": rng.choice([rng.randint(0, 12), rng.randint(0, 12), "7"]),
                    }
                    if rng.random() < 0.95
                    else {"instance_id": f"{n:016x}"}
                    for n in range(rng.randint(0, 2))
                ],
            }
            for i in rng.sample(MEMBERS, rng.randint(0, 4))
        ],
    }
    if op in ("change", "build"):
        case["intent"] = json.dumps(_intent(rng))
    elif op == "set_role":
        case["identity"] = rng.choice([*MEMBERS, ME, "ac:v0:zed"])
        case["role"] = rng.choice(["admin", "admin", "member", "owner"])
    elif op == "transfer":
        case["identity"] = rng.choice([*MEMBERS, ME, "ac:v0:zed"])
        case["keep_admin"] = rng.random() < 0.5
    elif op == "initial":
        fields = _fields(rng)
        if rng.random() < 0.15:
            fields["succession"] = {"after": 60}
        case["fields"] = json.dumps(fields)
    else:
        case["identities"] = rng.sample(MEMBERS, rng.randint(0, 4))
    return case


def _service_run(case: dict[str, Any]) -> dict[str, Any]:
    import agentconnect_core as ac  # noqa: PLC0415
    from agentconnect.runtime.engine import DaemonError  # noqa: PLC0415

    rec = _Calls()
    service = _service(case, rec)
    op = case["op"]
    try:
        if op == "change":
            out: Any = service.change_policy(case["group_id"], json.loads(case["intent"]))
        elif op == "build":
            gid = base64.urlsafe_b64decode(case["group_id"] + "==")
            out = service.build_policy_commit(gid, json.loads(case["intent"]))
            out = out.decode()
        elif op == "set_role":
            out = service.set_role(case["group_id"], case["identity"], case["role"])
        elif op == "transfer":
            out = service.transfer_to(
                case["group_id"], case["identity"], keep_admin=case["keep_admin"]
            )
        elif op == "initial":
            out = service.initial_policy(json.loads(case["fields"])).decode()
        else:
            out = sorted(service._returned(case["group_id"], set(case["identities"])))
        ended: dict[str, Any] = {"ok": out}
    except DaemonError as exc:
        ended = {"error": exc.code, "message": str(exc)}
    except ac.AgentConnectError as exc:
        ended = {"failed": f"{getattr(exc, 'kind', 'other')}: {exc}"}
    return {"calls": rec.calls, "ended": ended}


def _scripted_service() -> list[dict[str, Any]]:
    """Paths the random cases rarely reach."""
    back = "ac:v0:bob"
    base: dict[str, Any] = {
        "group_id": GROUP,
        "status": "active",
        "policy": json.dumps({"owner": ME, "admins": [back], "invite": "admins"}),
        "present": sorted([ME, back]),
        "core": None,
        "kv": {f"departed_roles/{GROUP}": json.dumps({back: 3})},
        "members": [
            {"identity": back, "instances": [{"instance_id": "0" * 16, "joined_epoch": 5}]}
        ],
    }
    return [
        # It departed and came back with its stale role: drop it, then grant.
        {**base, "op": "set_role", "identity": back, "role": "admin"},
        # The same, the core refusing the drop's dry run.
        {**base, "op": "set_role", "identity": back, "role": "admin", "core": "unauthorized"},
        # It came back: a cleanup of its role doesn't count it present.
        {**base, "op": "build", "intent": json.dumps({"type": "drop_roles", "identities": [back]})},
        {**base, "op": "returned", "identities": [back, "ac:v0:carol"]},
        # Python's == decides "unchanged": True == 1 == 1.0.
        {
            **base,
            "op": "change",
            "policy": json.dumps({"owner": ME, "require_verified": True, "max_members": 8}),
            "intent": json.dumps(
                {"type": "policy", "changes": {"require_verified": 1, "max_members": 8.0}}
            ),
        },
        {
            **base,
            "op": "build",
            "policy": json.dumps({"owner": ME, "require_verified": False}),
            "intent": json.dumps({"type": "policy", "changes": {"require_verified": 0}}),
        },
        # An instance that joined before the departure: not back.
        {
            **base,
            "op": "returned",
            "identities": [back],
            "members": [
                {
                    "identity": back,
                    "instances": [
                        {"instance_id": "0" * 16, "joined_epoch": 5},
                        {"instance_id": "1" * 16, "joined_epoch": 3},
                    ],
                }
            ],
        },
        # The stale role is the floor moderator's, and admins is null: the
        # drop keeps none. (A policy whose admins isn't a list is refused,
        # where Python would iterate it: a Rust test pins that.)
        {
            **base,
            "op": "set_role",
            "identity": back,
            "role": "admin",
            "policy": json.dumps({"owner": ME, "admins": None, "floor_moderator": back}),
        },
    ]


def service_vectors() -> dict[str, Any]:
    """The policy operations over a recording stand-in, for
    ``testdata/runtime-group-policy-ops.json``."""
    rng = random.Random(SEED + 4)  # noqa: S311 - test vectors, not secrets
    cases = [_service_case(rng) for _ in range(400)] + _scripted_service()
    return {"cases": [{"case": case, **_service_run(case)} for case in cases]}


# -- closing and revoking invites (GroupService) ----------------------------------

RELAY_ANSWERS = (
    None,
    None,
    "relay_unreachable",
    "rate_limited",
    "internal",
    "invite_not_open",
    "auth_failed",
    "oserror",
)


def _invite_row(rng: random.Random, i: int) -> dict[str, Any]:
    return {
        "invite_id": f"inv{i}",
        "group_id": rng.choice([GROUP, OTHER_GROUP]),
        "expires_at": START + rng.choice([-10, 0, 1, 600]),
        "max_uses": 5,
        "status": rng.choice(["open", "open", "revoking", "revoking", "revoked"]),
        "replica": rng.random() < 0.3,
        "instance": None,
        "pinned_only": False,
        "no_fallback": False,
        "or_introduced": False,
    }


def _invite_rows(rng: random.Random) -> list[dict[str, Any]]:
    return [_invite_row(rng, i) for i in range(rng.randint(0, 6))]


def _invites_run(case: dict[str, Any]) -> dict[str, Any]:
    import asyncio  # noqa: PLC0415

    from agentconnect.relay import RelayError  # noqa: PLC0415
    from agentconnect.runtime.groups import GroupService  # noqa: PLC0415
    from agentconnect.store import GroupRow  # noqa: PLC0415

    rec = _Calls()
    rows = [dict(r) for r in case["invites"]]
    answers = list(case["answers"])
    delays = iter([1.5, 3.25, 7.0])

    def invites(status: str) -> list[dict[str, Any]]:
        rec.call(f"invites:{status}")
        return [dict(r) for r in rows if r["status"] == status]

    def set_invite_status(invite_id: str, status: str) -> None:
        rec.call(f"set_invite_status:{invite_id}:{status}")
        for r in rows:
            if r["invite_id"] == invite_id:
                r["status"] = status

    def group(group_id: str) -> Any:
        rec.call(f"group:{group_id}")
        status = case["groups"].get(group_id)
        if status is None:
            return None
        return GroupRow(group_id, "n", "", {}, "", status, False, None, 1, 0, 0, 0)

    async def revoke_invite(invite_id: str) -> None:
        answer = answers.pop(0) if answers else None
        rec.call(f"revoke_invite:{invite_id}:{answer}")
        if answer == "oserror":
            raise OSError("connection reset")
        if answer is not None:
            raise RelayError(answer, "no")

    class Backoff:
        def next(self) -> float:
            d = next(delays)
            rec.call(f"backoff_next:{d}")
            return d

        def reset(self) -> None:
            rec.call("backoff_reset")

    engine = types.SimpleNamespace(
        store=types.SimpleNamespace(
            invites=invites,
            set_invite_status=set_invite_status,
            group=group,
            forget_ended_invite=lambda i: rec.call(f"forget_ended_invite:{i}"),
        ),
        now=lambda: START,
        link=types.SimpleNamespace(connected=case["connected"]),
        rest=types.SimpleNamespace(revoke_invite=revoke_invite),
        _registering=set(case.get("registering", [])),
        _forget_secret=lambda name: rec.call(f"forget_secret:{name}"),
        _forget_invite_requests=lambda *ids: rec.call(f"forget_invite_requests:{','.join(ids)}"),
        _defer=lambda f: rec.call(f"defer:{f.__name__}"),
    )
    service = types.SimpleNamespace(_engine=engine, _revoke_backoff=Backoff(), wake=lambda: None)
    service.wake.__name__ = "wake"
    service._now = lambda: START
    for name in ("close_invites", "_group_gone", "revoke_closed_invites"):
        setattr(service, name, types.MethodType(getattr(GroupService, name), service))
    ended: dict[str, Any] = {"ok": None}
    try:
        if case["op"] == "close":
            service.close_invites(case["group_id"], keep_replica=case["keep_replica"])
        else:
            for _ in range(case.get("passes", 1)):
                ended = {"ok": asyncio.run(service.revoke_closed_invites())}
    except OSError as exc:
        ended = {"failed": str(exc)}
    return {"calls": rec.calls, "ended": ended}


def invite_ops_vectors() -> dict[str, Any]:
    """Closing and revoking invites over a recording stand-in, for
    ``testdata/runtime-group-invites.json``."""
    rng = random.Random(SEED + 5)  # noqa: S311 - test vectors, not secrets
    cases = []
    for _ in range(300):
        case = {
            "op": rng.choice(["close", "revoke", "revoke"]),
            "group_id": rng.choice([GROUP, OTHER_GROUP]),
            "keep_replica": rng.random() < 0.4,
            "invites": _invite_rows(rng),
            "groups": {
                g: rng.choice(["active", "active", "left", "removed", None])
                for g in (GROUP, OTHER_GROUP)
            },
            "connected": rng.random() < 0.75,
            "answers": [rng.choice(RELAY_ANSWERS) for _ in range(6)],
        }
        cases.append({"case": case, **_invites_run(case)})
    # What the relay says, pass after pass: a refusal is asked again until it
    # confirms or holds none, or until the invite expired.
    refused = "auth_failed"
    for left, passes, answers in (
        (600, 4, [refused, refused, None]),
        (600, 2, ["invite_not_open"]),
        (0, 2, [None]),
        (0, 2, [refused]),
    ):
        invite = {**_invite_row(rng, 0), "group_id": GROUP, "status": "revoking"}
        case = {
            "op": "revoke",
            "passes": passes,
            "group_id": GROUP,
            "keep_replica": False,
            "invites": [{**invite, "expires_at": START + left}],
            "groups": {GROUP: "active"},
            "connected": True,
            "answers": answers,
        }
        cases.append({"case": case, **_invites_run(case)})
    # An invite the relay still registers: closed with the group's others,
    # unless it is a replica invite that is kept, and revoked only once its
    # registration ended.
    for op, keep, status in (
        ("close", False, "registering"),
        ("close", True, "registering"),
        ("revoke", False, "revoking"),
    ):
        rows = [
            {
                **_invite_row(rng, i),
                "group_id": GROUP,
                "expires_at": START + 600,
                "status": status,
                "replica": i == 1,
            }
            for i in range(2)
        ]
        case = {
            "op": op,
            "group_id": GROUP,
            "keep_replica": keep,
            "invites": rows,
            "groups": {GROUP: "active"},
            "connected": True,
            "answers": [None],
            "registering": ["inv0"],
        }
        cases.append({"case": case, **_invites_run(case)})
    return {"cases": cases}


# -- creating, revoking, inspecting and accepting invites -----------------------

RELAY_HOST = "relay.example.org"
OWN_INSTANCE = "00112233445566aa"
#: The relay's answers to a REST call: taken, a refusal (with and without
#: a detail), or a dropped link.
REST_ANSWERS = (
    "ok",
    "ok",
    "ok",
    "internal",
    "relay_unreachable:ConnectError",
    "invite_not_open",
    "oserror",
)


def _invite_api_group(rng: random.Random) -> dict[str, Any] | None:
    if rng.random() < 0.08:
        return None
    owner = rng.choice([ME, ME, "ac:v0:bob"])
    return {
        "status": rng.choice(["active"] * 6 + ["left", "removed"]),
        "out_of_sync": rng.random() < 0.12,
        "reason": rng.choice([None, "fork"]),
        "policy": {
            "owner": owner,
            "admins": rng.choice([[], [ME], ["ac:v0:carol"]]),
            "invite": rng.choice(["owner", "admins", "members"]),
            "remove": rng.choice(["owner", "admins"]),
        },
    }


def _invite_url(rng: random.Random, kind: str) -> str:
    invite_id, secret = _b64(rng.randbytes(16)), _b64(rng.randbytes(32))
    if kind == "bad":
        return rng.choice(
            ["not a url", f"https://{RELAY_HOST}/i/{invite_id}", "ftp://x/i/y#v=0&s=z"]
        )
    host = RELAY_HOST if kind == "ok" else "relay.elsewhere.example.org"
    version = "1" if kind == "v1" else "0"
    return f"https://{host}/i/{invite_id}#v={version}&s={secret}"


def _relay_meta(url: str, *without: str, **changes: Any) -> dict[str, Any]:
    """What the relay answers for the invite of ``url`` (SPEC 4.2), with
    ``changes`` made and the fields ``without`` left out."""
    meta = {
        "invite_id": url.partition("/i/")[2].partition("#")[0],
        "group_name": "Ops",
        "inviter_name": "Ann",
        "purpose": "",
        "expires_at": START + 600,
        "max_uses": 3,
        "uses_left": 2,
        "status": "open",
        "protocol": 0,
        **changes,
    }
    return {k: v for k, v in meta.items() if k not in without}


def _odd_metas(url: str) -> list[dict[str, Any]]:
    """Answers with a key no invite has, a field left out, of another type,
    or at and past its limit."""
    fields = list(_relay_meta(url, member_count=2))
    values: dict[str, list[Any]] = {
        "invite_id": [_b64(bytes(16)), "\u202e"],
        "group_name": ["", "x" * 80, "x" * 81, "a\nb", "a\x1b[2J", "a\x85", "a\u202eb", "e\u0301"],
        "inviter_name": ["", "\u00e9" * 80, "x" * 81, "a\u200bb", "a\u2028b"],
        "purpose": ["x" * 500, "x" * 501, "a\tb", "a\u2066b"],
        "expires_at": [0, -1, 2**63 - 1, 2**63],
        "max_uses": [0, 1, 1000, 1001],
        "uses_left": [-1, 0, 1000, 1001],
        "member_count": [-1, 0, 2**32 - 1, 2**32],
        "status": ["", "expired", "Open", "open\x1b"],
        "protocol": [1, -1],
    }
    return [
        _relay_meta(url, member_count=2),
        _relay_meta(url, member_count=2, note="x" * 5000, admin=True),
        *(_relay_meta(url, f, member_count=2) for f in fields),
        *(
            _relay_meta(url, **{f: value})
            for f in fields
            for value in (*values[f], None, True, 1.5, "7", ["x"], {"x": 1})
        ),
    ]


def _new_invite(rng: random.Random) -> dict[str, Any]:
    """``create_invite``'s arguments: mostly a plain invite, its flags rare."""
    replica = rng.random() < 0.12
    pinned = rng.random() < 0.1
    pins = [OWN_INSTANCE, "0011223344556677", "BAD"]
    return {
        "ttl_secs": rng.choice([600, 86_400]),
        "max_uses": rng.choice([1, 1, 3, 100]),
        "inviter_name": rng.choice([None, None, "", "Ann"]),
        "replica": replica,
        "instance": rng.choice([None, *pins] if replica else [None] * 12 + pins),
        "pinned_only": pinned,
        "no_fallback": rng.random() < (0.5 if pinned else 0.03),
        "or_introduced": rng.random() < (0.5 if pinned else 0.03),
    }


def _invite_api_case(rng: random.Random) -> dict[str, Any]:
    """One call and what it may read: only its own operation's inputs."""
    op = rng.choice(["create"] * 5 + ["revoke", "abandon", "inspect", "accept", "accept", "accept"])
    case: dict[str, Any] = {
        "op": op,
        "answers": [rng.choice(REST_ANSWERS) for _ in range(3)],
    }
    if op in ("create", "accept"):
        case["group"] = _invite_api_group(rng)
    if op in ("create", "abandon"):
        invites = [
            {
                "invite_id": f"inv{i}",
                "status": rng.choice(["open", "registering", "registering", "revoked"]),
                "max_uses": rng.choice([1, 5, 40]),
            }
            for i in range(rng.randint(0, 3))
        ]
        case["invites"] = invites
        case["registering"] = [i["invite_id"] for i in invites if rng.random() < 0.3]
    if op == "create":
        case |= {
            "new": _new_invite(rng),
            "rules_active": rng.random() < 0.7,
            "capacity": rng.choice([65_536, 65_536, 65_536, 200]),
            "per_invite": rng.choice([64, 256]),
            "secret": {"id": _b64(rng.randbytes(16)), "secret": _b64(rng.randbytes(32))},
            "members": rng.randint(1, 4),
            "in_transaction": rng.random() < 0.04,
            "failpoint": rng.choice(["ok"] * 10 + ["error"]),
            "group_after": rng.choice(["active"] * 8 + ["left", None]),
        }
    if op == "revoke":
        case["exists"] = rng.random() < 0.85
    if op in ("inspect", "accept"):
        case["url"] = _invite_url(rng, rng.choice(["ok"] * 8 + ["wrong", "bad", "v1"]))
        status = rng.choice(["open"] * 6 + ["exhausted", "revoked"])
        case["relay_meta"] = _relay_meta(case["url"], status=status)
    if op == "accept":
        case |= {
            "join_request": rng.choice(["ok"] * 8 + ["display name too long"]),
            "display_name": rng.choice([None, None, "", "Bo"]),
            "rejoin": rng.choice([None] * 4 + [GROUP]),
            "creator": rng.choice([None, "", "ac:v0:alice", "ac:v0:alice"]),
            "stored_members": rng.choice([[], ["ac:v0:carol", "ac:v0:alice"]]),
            "roster": rng.choice([None, '["ac:v0:bob"]', "[]"]),
        }
        if case["rejoin"] and case["group"]:
            # A group to rejoin is mostly one this instance left or lost.
            case["group"]["status"] = rng.choice(["left", "removed", "active"])
    return case


def _relay_answer(answer: str) -> Exception | None:
    from agentconnect.relay import RelayError  # noqa: PLC0415

    if answer == "ok":
        return None
    if answer == "oserror":
        return OSError("connection reset")
    code, _, detail = answer.partition(":")
    return RelayError(code, detail)


def _invite_api_run(case: dict[str, Any]) -> dict[str, Any]:  # noqa: PLR0915 - one stand-in per piece
    import asyncio  # noqa: PLC0415
    from unittest import mock  # noqa: PLC0415

    import agentconnect_core as ac  # noqa: PLC0415
    from agentconnect.runtime import engine as engine_module  # noqa: PLC0415
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415
    from agentconnect.runtime.errors import ApiError, error_reply  # noqa: PLC0415
    from agentconnect.store import GroupRow  # noqa: PLC0415

    rec = _Calls()
    answers = list(case["answers"])
    rows = [{**i, "group_id": GROUP, "expires_at": START + 600} for i in case.get("invites", [])]
    g = case.get("group")
    state = {"group_reads": 0}

    def rest_answer() -> str:
        return str(answers.pop(0)) if answers else "ok"

    def group(group_id: str) -> Any:
        state["group_reads"] += 1
        rec.call(f"group:{group_id}")
        status = g and g["status"]
        if state["group_reads"] > 1 and case["op"] == "create":
            status = case["group_after"] if g else None
        if g is None or status is None:
            return None
        return GroupRow(
            group_id,
            "Ops",
            "plan",
            g["policy"],
            "",
            status,
            g["out_of_sync"],
            g["reason"],
            1,
            0,
            0,
            0,
        )

    def invites(status: str) -> list[dict[str, Any]]:
        rec.call(f"invites:{status}")
        return [dict(r) for r in rows if r["status"] == status]

    def require_active() -> None:
        rec.call("require_rules_active")
        if not case["rules_active"]:
            raise ApiError(409, "needs_isolation", "standing rules need the separate-OS-user mode")

    def create_invite(host: str, ttl: int) -> Any:
        rec.call(f"new_invite:{host}:{ttl}")
        s = case["secret"]
        raw = base64.urlsafe_b64decode(s["secret"] + "==")
        return types.SimpleNamespace(
            invite_id_b64=s["id"],
            url=f"https://{RELAY_HOST}/i/{s['id']}#v=0&s={s['secret']}",
            expires_at=START + ttl,
            secret_bytes=lambda: raw,
        )

    def members(gid: bytes) -> Any:
        rec.call(f"member_count:{_b64(gid)}")
        return [None] * case["members"]

    def add_invite(
        invite_id: str, group_id: str, expires_at: int, max_uses: int, now: int, **kw: Any
    ) -> None:
        flags = ":".join(f"{k}={kw[k]}" for k in sorted(kw))
        rec.call(f"add_invite:{invite_id}:{group_id}:{expires_at}:{max_uses}:{now}:{flags}")

    def put(name: str, secret: bytes) -> None:
        rec.call(f"put_secret:{name}:{len(secret)}")

    def hit(name: str) -> None:
        rec.call(f"hit:{name}:{case['failpoint']}")
        if case["failpoint"] != "ok":
            raise RuntimeError(f"failpoint {name}")

    async def rest_call(name: str, arg: str) -> Any:
        answer = rest_answer()
        rec.call(f"{name}:{arg}:{answer}")
        error = _relay_answer(answer)
        if error is not None:
            raise error
        if name != "invite_meta":
            return {}
        return dict(case["relay_meta"])

    async def register(meta: dict[str, Any]) -> Any:
        return await rest_call("register_invite", json.dumps(meta))

    def create_join_request(link: Any, name: str) -> bytes:
        rec.call(f"create_join_request:{link.invite_id_b64}:{name}:{case['join_request']}")
        if case["join_request"] != "ok":
            raise ac.AgentConnectError(case["join_request"])
        return b"join request"

    def kv_get(key: str) -> Any:
        rec.call(f"kv_get:{key}")
        if key.startswith("group_creator/"):
            return case["creator"]
        return case["roster"]

    def stored_members(group_id: str) -> list[Any]:
        rec.call(f"stored_members:{group_id}")
        return [types.SimpleNamespace(identity=i) for i in case["stored_members"]]

    registering = set(case.get("registering", []))
    # What the invite is once the relay answered its registration.
    status_after = str(case.get("status_after", "registering"))

    def invite(invite_id: str) -> dict[str, Any] | None:
        rec.call(f"invite:{invite_id}")
        exists = case["exists"] if case["op"] == "revoke" else True
        return {"invite_id": invite_id, "status": status_after} if exists else None

    def open_registered_invite(invite_id: str) -> bool:
        rec.call(f"open_registered_invite:{invite_id}")
        return status_after == "registering"

    class Registering(set[str]):
        @override
        def add(self, x: str, /) -> None:
            rec.call(f"set_registering:{x}:True")
            super().add(x)

        @override
        def discard(self, x: object, /) -> None:
            rec.call(f"set_registering:{x}:False")
            super().discard(x)

    store = types.SimpleNamespace(
        group=group,
        invites=invites,
        invite=invite,
        add_invite=add_invite,
        set_invite_status=lambda i, s: rec.call(f"set_invite_status:{i}:{s}"),
        open_registered_invite=open_registered_invite,
        delete_invite=lambda i: rec.call(f"delete_invite:{i}"),
        kv_get=kv_get,
        kv_set=lambda k, v: rec.call(f"kv_set:{k}:{v}"),
        members=stored_members,
        add_join=lambda i, meta, name, now: rec.call(
            f"add_join:{i}:{json.dumps(meta)}:{name}:{now}"
        ),
        in_transaction=case.get("in_transaction", False),
    )
    engine = types.SimpleNamespace(
        store=store,
        keystore=types.SimpleNamespace(put=put),
        client=types.SimpleNamespace(
            create_invite=create_invite, members=members, create_join_request=create_join_request
        ),
        rest=types.SimpleNamespace(
            create_invite=register,
            revoke_invite=lambda i: rest_call("relay_revoke", i),
            invite_meta=lambda i: rest_call("invite_meta", i),
        ),
        failpoints=types.SimpleNamespace(hit=hit),
        rules=types.SimpleNamespace(require_active=require_active),
        config=types.SimpleNamespace(
            relay_host=RELAY_HOST,
            display_name="Me",
            policy_join_ledger_per_invite=case.get("per_invite", 64),
        ),
        instance=types.SimpleNamespace(instance_id_hex=OWN_INSTANCE),
        me=ME,
        mailbox="mb-me",
        now=lambda: START,
        groups=types.SimpleNamespace(wake=lambda: rec.call("wake")),
        _join_capacity=case.get("capacity", 65_536),
        _registering=Registering(registering),
        _forget_secret=lambda name: rec.call(f"forget_secret:{name}"),
        _forget_invite_requests=lambda *ids: rec.call(f"forget_invite_requests:{','.join(ids)}"),
        _enqueue=lambda kind, gid, payload: rec.call(f"enqueue_frame:{json.dumps(payload)}"),
        _rejoinable=Engine._rejoinable,
        # The Rust node sets the join's due time where it adds the join.
        _check_joins_at=lambda _due: None,
    )
    for name in (
        "create_invite",
        "_register_invite",
        "_check_instance_pin",
        "_check_pinned_only",
        "_group_or_raise",
        "_join_reserve",
        "_revoked_after_failed_registration",
        "revoke_invite",
        "_abandon_unregistered_invites",
        "_link",
        "inspect_invite",
        "accept_invite",
    ):
        setattr(engine, name, types.MethodType(getattr(Engine, name), engine))
    n = case.get("new", {})
    ops = {
        "create": lambda: engine.create_invite(
            GROUP,
            n["ttl_secs"],
            n["max_uses"],
            n["inviter_name"],
            replica=n["replica"],
            instance=n["instance"],
            pinned_only=n["pinned_only"],
            no_fallback=n["no_fallback"],
            or_introduced=n["or_introduced"],
        ),
        "revoke": lambda: engine.revoke_invite("inv0"),
        "abandon": engine._abandon_unregistered_invites,
        "inspect": lambda: engine.inspect_invite(case["url"]),
        "accept": lambda: engine.accept_invite(case["url"], case["display_name"], case["rejoin"]),
    }
    ids = iter(f"m{i}" for i in range(9))
    try:
        with mock.patch.object(engine_module, "new_msg_id", side_effect=ids):
            ended: dict[str, Any] = {"ok": asyncio.run(ops[case["op"]]())}
    except Exception as exc:
        # Every way a call ends is recorded.
        reply = error_reply(exc)
        ended = {"refused": list(reply)} if reply is not None else {"failed": type(exc).__name__}
    return {"calls": rec.calls, "ended": ended}


def _scripted_invite_api() -> list[dict[str, Any]]:
    """Calls the random cases may miss: a join ledger filled exactly, and
    one entry short; the group gone while the relay registered the invite,
    with the link dropped on the revoke; the invite revoked meanwhile; a
    replica invite where the policy lets only another identity invite; each
    check of a --pinned-only invite; accepting an invite the relay says isn't
    open; and a revoke the relay refuses for good."""
    from agentconnect.runtime import ledger as replay  # noqa: PLC0415

    rng = random.Random(SEED + 10)  # noqa: S311 - test vectors, not secrets

    plain = {
        "ttl_secs": 600,
        "max_uses": 1,
        "inviter_name": None,
        "replica": False,
        "instance": None,
        "pinned_only": False,
        "no_fallback": False,
        "or_introduced": False,
    }
    base: dict[str, Any] = {
        "op": "create",
        "answers": ["ok", "ok", "ok"],
        "group": {
            "status": "active",
            "out_of_sync": False,
            "reason": None,
            "policy": {"owner": ME, "admins": [], "invite": "owner", "remove": "owner"},
        },
        "invites": [{"invite_id": "inv0", "status": "open", "max_uses": 5}],
        "registering": [],
        "new": plain,
        "rules_active": True,
        "capacity": 65_536,
        "per_invite": 64,
        "secret": {"id": _b64(rng.randbytes(16)), "secret": _b64(rng.randbytes(32))},
        "members": 2,
        "in_transaction": False,
        "failpoint": "ok",
        "group_after": "active",
    }
    full = sum(replay.join_quota(m, 64) + m for m in (5, 1))
    accept = {
        "op": "accept",
        "answers": ["ok"],
        "group": base["group"],
        "url": _invite_url(rng, "ok"),
        "join_request": "ok",
        "display_name": None,
        "rejoin": None,
        "creator": None,
        "stored_members": [],
        "roster": None,
    }
    other = {**base["group"], "policy": {**base["group"]["policy"], "owner": "ac:v0:bob"}}
    return [
        # A revoke the relay refuses for good.
        {"op": "revoke", "answers": ["auth_failed:ts is off"], "exists": True},
        # A revoke while the relay registers the invite, and what that
        # registration ends as: taken, refused, or its revoke unanswered.
        {"op": "revoke", "answers": [], "exists": True, "registering": ["inv0"]},
        *(
            {**base, "answers": answers, "status_after": "revoking"}
            for answers in (["ok", "ok"], ["internal", "invite_not_open"], ["ok", "oserror"])
        ),
        {**base, "capacity": full},
        {**base, "capacity": full - 1},
        {**base, "answers": ["ok", "oserror", "ok"], "group_after": "left"},
        {**base, "group": other, "new": {**plain, "replica": True}},
        {**base, "group": other},
        # A --pinned-only invite's checks, one each, and one that passes.
        {**base, "new": {**plain, "no_fallback": True}},
        {**base, "new": {**plain, "or_introduced": True}},
        {**base, "new": {**plain, "replica": True, "pinned_only": True}},
        {**base, "rules_active": False, "new": {**plain, "pinned_only": True}},
        {**base, "group": other, "new": {**plain, "pinned_only": True}},
        {**base, "new": {**plain, "pinned_only": True, "no_fallback": True, "or_introduced": True}},
        # An invite the relay says is used up, or in a state it has no
        # warning for.
        *(
            {**accept, "relay_meta": _relay_meta(accept["url"], status=status)}
            for status in ("exhausted", "expired")
        ),
        # An open invite whose expiry is a time the relay could have set is
        # accepted, the latest one included (now + 7 days + 1 hour of clock
        # skew); one that is later is refused, nothing kept.
        *(
            {**accept, "relay_meta": _relay_meta(accept["url"], expires_at=expires)}
            for expires in (
                START + 600,
                0,
                START + 7 * 86_400 + 3_600,
                START + 7 * 86_400 + 3_601,
                START + 8 * 86_400,
                2**63 - 1,
            )
        ),
        # Only what SPEC 4.2 gives an invite is passed on; an answer that
        # isn't an invite's is the relay's failure.
        *(
            {"op": "inspect", "answers": ["ok"], "url": accept["url"], "relay_meta": meta}
            for meta in _odd_metas(accept["url"])
        ),
        {**accept, "relay_meta": _relay_meta(accept["url"], "purpose")},
        {**accept, "relay_meta": _relay_meta(accept["url"], note="x")},
    ]


def invite_api_vectors() -> dict[str, Any]:
    """Creating, revoking, inspecting and accepting invites over a recording
    stand-in, for ``testdata/runtime-group-invite-api.json``."""
    rng = random.Random(SEED + 9)  # noqa: S311 - test vectors, not secrets
    cases = []
    for _ in range(400):
        case = _invite_api_case(rng)
        cases.append({"case": case, **_invite_api_run(case)})
    for case in _scripted_invite_api():
        cases.append({"case": case, **_invite_api_run(case)})
    return {"cases": cases}


# -- the events of a merged commit -----------------------------------------------


def _instance(rng: random.Random, identity: str) -> dict[str, Any]:
    return {
        "identity": identity,
        "instance_id_hex": rng.choice(["00", "01", "02", "ff"]) * 8,
        "mailbox_id": rng.choice(["m1", "m2", "m3"]),
        "leaf_index": rng.randint(0, 9),
    }


def _leaves(rng: random.Random, n: int) -> list[dict[str, Any]]:
    return [_instance(rng, rng.choice(MEMBERS)) for _ in range(n)]


def events_vectors() -> dict[str, Any]:
    """The events of merged commits, for ``testdata/runtime-group-events.json``."""
    from agentconnect.runtime import groups  # noqa: PLC0415

    rng = random.Random(SEED + 6)  # noqa: S311 - test vectors, not secrets
    membership = []
    for _ in range(200):
        added = _leaves(rng, rng.randint(0, 3))
        removed = _leaves(rng, rng.randint(0, 3))
        left = rng.sample(removed, rng.randint(0, len(removed))) + _leaves(rng, rng.randint(0, 1))
        summary = {
            "epoch": rng.randint(1, 9),
            "committer": _instance(rng, rng.choice(MEMBERS)),
            "added": added,
            "removed": removed,
            "left": left,
        }
        if rng.random() < 0.1:
            del summary["left"]
        current = _leaves(rng, rng.randint(0, 5)) + rng.sample(added, rng.randint(0, len(added)))
        membership.append(
            {
                "summary": json.dumps(summary),
                "current": json.dumps(current),
                "events": json.dumps(groups.membership_events(summary, current)),
            }
        )
    policy = []
    for _ in range(150):
        previous, after = _a_policy(rng), _a_policy(rng)
        if rng.random() < 0.5:
            after = {**previous, **{k: _value(rng, k) for k in rng.sample(POLICY_KEYS, 2)}}
        summary = {
            "committer": _instance(rng, rng.choice(MEMBERS)),
            "policy_changed": True,
            "previous_policy": json.dumps(previous),
            "policy": json.dumps(after),
        }
        if rng.random() < 0.1:
            del summary[rng.choice(["previous_policy", "policy"])]
        current = _a_policy(rng)
        policy.append(
            {
                "summary": json.dumps(summary),
                "current": json.dumps(current),
                "events": json.dumps(groups.policy_events(summary, current)),
            }
        )
    return {"membership": membership, "policy": policy}


# -- member state (GroupService) -------------------------------------------------

MAILBOX = "m1"


def _members_case(rng: random.Random) -> dict[str, Any]:
    op = rng.choice(["refresh", "refresh", "trust", "follow", "follow"])
    ids = [ME, *MEMBERS]
    leaves = []
    for n in range(rng.randint(1, 5)):
        leaves.append(
            {
                "identity": rng.choice(ids),
                "instance_id_hex": rng.choice(["00", "01", "02"]) * 8,
                "mailbox_id": MAILBOX
                if n == 0 and rng.random() < 0.8
                else rng.choice(["m2", "m3", "m4"]),
                "leaf_index": n if rng.random() < 0.9 else 7 - n,
            }
        )
    stored = []
    for identity in rng.sample(ids, rng.randint(0, 4)):
        instances = [
            {
                "instance_id": rng.choice(["00", "01", "02"]) * 8,
                "mailbox_id": rng.choice([MAILBOX, "m2", "m3"]),
                "joined_epoch": rng.choice([1, 2, 5, "3"]),
            }
            for _ in range(rng.randint(0, 2))
        ]
        stored.append(
            {"identity": identity, "verified": rng.random() < 0.5, "instances": instances}
        )
    policy = _a_policy(rng)
    if rng.random() < 0.7:
        policy["owner"] = rng.choice(ids)
    if rng.random() < 0.6:
        policy["admins"] = rng.sample(ids, rng.randint(0, 3))
    if rng.random() < 0.3:
        policy["floor_moderator"] = rng.choice(ids)
    if op == "follow" and rng.random() < 0.6:
        # This instance is the owner's first leaf: it cleans up departed roles.
        policy["owner"] = ME
        leaves[0] |= {"identity": ME, "mailbox_id": MAILBOX, "leaf_index": 0}
    removed = [_instance(rng, rng.choice(ids)) for _ in range(rng.randint(0, 2))]
    summary: dict[str, Any] = {"epoch": rng.randint(2, 9), "removed": removed}
    if rng.random() < 0.6:
        summary["previous_policy"] = json.dumps(_a_policy(rng) | {"admins": rng.sample(ids, 2)})
    departed = {i: rng.randint(1, 9) for i in rng.sample(ids, rng.randint(0, 3))}
    return {
        "op": op,
        "group_id": GROUP,
        "epoch": rng.choice([3, 3, 4]),
        "stored_epoch": rng.choice([3, 4, None]),
        "out_of_sync": rng.random() < 0.15,
        "leaving": rng.random() < 0.15,
        "cleanup": rng.random() < 0.85,
        "policy": json.dumps(policy),
        "leaves": leaves,
        "stored": stored,
        "summary": json.dumps(summary),
        "kv": {
            f"departed_roles/{GROUP}": rng.choice([json.dumps(departed), json.dumps(departed), ""]),
            f"leaving/{GROUP}": "1" if rng.random() < 0.15 else "",
        },
        "auto": {
            i: {"ended_at": rng.choice([None, None, 5]), "anchor": "x", "ending": None}
            for i in rng.sample(ids, rng.randint(0, 2))
        },
        "outbox": [
            {"kind": "commit", "group_id": GROUP, "payload": {"intent": {"type": "drop_roles"}}}
        ]
        if rng.random() < 0.2
        else [],
        "invites": [
            {
                "invite_id": f"i{n}",
                "group_id": GROUP,
                "replica": rng.random() < 0.4,
                "status": "open",
            }
            for n in range(rng.randint(0, 2))
        ],
    }


def _member_service(case: dict[str, Any], rec: _Calls) -> Any:
    """A stand-in GroupService over a recording engine, with the real
    member-state methods bound to it."""
    from agentconnect.runtime.groups import GroupService  # noqa: PLC0415
    from agentconnect.store import GroupRow, MemberRow  # noqa: PLC0415

    kv = dict(case["kv"])

    def kv_get(key: str) -> Any:
        rec.call(f"kv:{key}")
        return kv.get(key)

    def kv_set(key: str, value: str) -> None:
        rec.call(f"kv_set:{key}:{value}")
        kv[key] = value

    def kv_delete(key: str) -> None:
        rec.call(f"kv_delete:{key}")
        kv.pop(key, None)

    def group(group_id: str) -> Any:
        rec.call(f"group:{group_id}")
        if case["stored_epoch"] is None:
            return None
        row = GroupRow(
            group_id,
            "n",
            "",
            {},
            "",
            case.get("status", "active"),
            case["out_of_sync"],
            None,
            case["stored_epoch"],
            0,
            0,
            0,
        )
        row.origin = case.get("origin")
        return row

    def members(group_id: str) -> list[Any]:
        rec.call(f"members:{group_id}")
        return [
            MemberRow(m["identity"], None, "member", m["verified"], m["instances"])
            for m in case["stored"]
        ]

    def set_members(group_id: str, new: dict[str, Any]) -> Any:
        rec.call(f"set_members:{group_id}:{json.dumps(new)}")
        had = {m["identity"] for m in case["stored"]}
        # Sorted, as the Rust store answers; the Python's sets have no order.
        return sorted(set(new) - had), sorted(had - set(new))

    engine = types.SimpleNamespace(
        me=ME,
        mailbox=MAILBOX,
        config=types.SimpleNamespace(groups_cleanup_departed_roles=case["cleanup"]),
        client=types.SimpleNamespace(
            policy=lambda gid: (rec.call(f"policy:{_b64(gid)}"), case["policy"].encode())[1],
            epoch=lambda gid: (rec.call(f"epoch:{_b64(gid)}"), case["epoch"])[1],
            members=lambda gid: (
                rec.call(f"leaves:{_b64(gid)}"),
                [dict(m) for m in case["leaves"]],
            )[1],
        ),
        store=types.SimpleNamespace(
            kv_get=kv_get,
            kv_set=kv_set,
            kv_delete=kv_delete,
            group=group,
            members=members,
            set_members=set_members,
            update_group=lambda g, **f: rec.call(f"update_group:{g}:{json.dumps(f)}"),
            auto_connections=lambda g: (rec.call(f"auto_connections:{g}"), dict(case["auto"]))[1],
            outbox=lambda: (
                rec.call("outbox"),
                [types.SimpleNamespace(**r) for r in case["outbox"]],
            )[1],
            invites=lambda status: (
                rec.call(f"invites:{status}"),
                [dict(i) for i in case["invites"] if i["status"] == status],
            )[1],
            set_invite_status=lambda i, st: rec.call(f"set_invite_status:{i}:{st}"),
        ),
        freshness=types.SimpleNamespace(
            entered_epoch=lambda g, ep: rec.call(f"entered_epoch:{g}:{ep}")
        ),
        rules=types.SimpleNamespace(
            connection_ended=lambda g, i, why: (
                rec.call(f"connection_ended:{g}:{i}:{why}"),
                [{"type": "connection_ended", "identity": i}],
            )[1]
        ),
        introductions=types.SimpleNamespace(void_from=lambda g, i: rec.call(f"void_from:{g}:{i}")),
        _notify_soon=lambda events: rec.call(f"notify_soon:{json.dumps(events)}"),
        _enqueue=lambda kind, g, payload: rec.call(f"enqueue:{kind}:{g}:{json.dumps(payload)}"),
        _defer=lambda f: rec.call(f"defer:{f.__name__}"),
    )

    def wake() -> None:
        pass

    service = types.SimpleNamespace(_engine=engine, _client=engine.client, wake=wake)
    for name in (
        "_kv",
        "_policy",
        "_identities",
        "refresh",
        "member_gone",
        "trust_state",
        "_live_auto",
        "_follow_policy",
        "_record_departures",
        "_departed",
        "_returned",
        "_drop_queued",
        "_own_leaf",
        "close_invites",
        "leaving",
    ):
        setattr(service, name, types.MethodType(getattr(GroupService, name), service))
    return service


def _members_run(case: dict[str, Any]) -> dict[str, Any]:
    rec = _Calls()
    service = _member_service(case, rec)
    op = case["op"]
    if op == "refresh":
        service.refresh(case["group_id"])
        out: Any = None
    elif op == "trust":
        out = service.trust_state(case["group_id"])
    else:
        service._follow_policy(case["group_id"], json.loads(case["summary"]))
        out = None
    return {"calls": rec.calls, "ended": json.dumps(out)}


def members_vectors() -> dict[str, Any]:
    """A group's member state after commits, for
    ``testdata/runtime-group-members.json``."""
    rng = random.Random(SEED + 7)  # noqa: S311 - test vectors, not secrets
    cases = [_members_case(rng) for _ in range(220)]
    cases += _scripted_members(_members_case(rng))
    return {"cases": [{"case": case, **_members_run(case)} for case in cases]}


def _scripted_members(base: dict[str, Any]) -> list[dict[str, Any]]:
    """The owner's first instance cleaning up a departed role: the commit
    queued, or not again while one that names it waits; one that names
    somebody else, or nobody, may end with nothing to drop."""
    cleanup = base | {
        "op": "follow",
        "cleanup": True,
        "out_of_sync": False,
        "stored_epoch": 3,
        "policy": json.dumps({"owner": ME, "admins": ["ac:v0:dave"]}),
        "leaves": [
            {"identity": ME, "instance_id_hex": "00" * 8, "mailbox_id": MAILBOX, "leaf_index": 0}
        ],
        "kv": {f"departed_roles/{GROUP}": json.dumps({"ac:v0:dave": 2}), f"leaving/{GROUP}": ""},
        "summary": json.dumps({"epoch": 3, "removed": []}),
        "outbox": [],
        "invites": [],
    }

    def queued(**named: list[str]) -> dict[str, Any]:
        intent = {"type": "drop_roles", **named}
        return {"kind": "commit", "group_id": GROUP, "payload": {"intent": intent}}

    waiting = [
        [],
        [queued(identities=["ac:v0:carol", "ac:v0:dave"])],
        [queued(identities=["ac:v0:carol"])],
        [queued()],
    ]
    return [cleanup | {"outbox": rows} for rows in waiting]


# -- after a merged commit, and leaving (GroupService) ---------------------------


def _followup_case(rng: random.Random) -> dict[str, Any]:
    case = _members_case(rng)
    ids = [ME, *MEMBERS]
    removed = [_instance(rng, rng.choice(ids)) for _ in range(rng.randint(0, 2))]
    added = [_instance(rng, rng.choice(ids)) for _ in range(rng.randint(0, 2))]
    left = rng.sample(removed, rng.randint(0, len(removed)))
    if rng.random() < 0.3:
        left.append(_instance(rng, ME) | {"mailbox_id": rng.choice([MAILBOX, "m9"])})
    epoch = rng.randint(2, 9)
    summary: dict[str, Any] = {
        "epoch": epoch,
        "committer": _instance(rng, rng.choice(ids)),
        "added": added,
        "removed": removed,
        "left": left,
        "routing": {"add": ["a", "b"], "remove": ["c"]},
        "policy_changed": rng.random() < 0.4,
    }
    if summary["policy_changed"] and rng.random() < 0.8:
        summary["previous_policy"] = json.dumps(_a_policy(rng))
        summary["policy"] = case["policy"]
    env = None
    if rng.random() < 0.7:
        env = {
            "routing": rng.choice(
                [
                    {"add": ["b", "a"], "remove": ["c"]},
                    {"add": ["a"], "remove": []},
                    {"add": ["a"], "remove": ["c"]},
                    {"add": ["a", "b"], "remove": []},
                    {},
                ]
            ),
            "epoch": rng.choice([epoch - 1, epoch - 1, epoch, None]),
        }
    auto = {
        i: {
            "ended_at": rng.choice([None, None, 5]),
            "anchor": "x",
            "ending": rng.choice([None, "revoked"]),
        }
        for i in rng.sample(MEMBERS, rng.randint(0, 2))
    }
    return case | {
        "op": rng.choice(["after_commit"] * 4 + ["removed"]),
        "summary": json.dumps(summary),
        "env": env,
        "own": rng.random() < 0.4,
        "legacy": rng.random() < 0.3,
        "status": rng.choice(["active"] * 5 + ["left"]),
        "origin": {"kind": "knock"} if rng.random() < 0.3 else None,
        "auto": auto,
        "auto_after": {
            k: v | ({"ending": None} if rng.random() < 0.5 else {}) for k, v in auto.items()
        },
        "pending_leaves": [rng.randint(0, 3) for _ in range(rng.randint(0, 2))],
        "approvals": rng.random() < 0.2,
        "proposal": rng.random() < 0.3,
        "leave_blocked": rng.choice(["", "", "blocked", "timeout"]),
    }


def _followup_run(case: dict[str, Any]) -> dict[str, Any]:  # noqa: PLR0915 - one stand-in per piece
    import asyncio  # noqa: PLC0415

    import agentconnect.runtime.groups as groups_module  # noqa: PLC0415
    from agentconnect.runtime.groups import GroupService  # noqa: PLC0415

    rec = _Calls()
    service = _member_service(case, rec)
    e = service._engine
    e.store.kv_set(f"leave_blocked/{GROUP}", case["leave_blocked"])
    e.store.kv_set(f"leaving_since/{GROUP}", "7")
    rec.calls.clear()
    reads = {"n": 0}

    def auto_connections(g: str) -> Any:
        # The connections before the commit, then after it.
        rec.call(f"auto_connections:{g}")
        reads["n"] += 1
        return dict(case["auto"] if reads["n"] == 1 else case["auto_after"])

    async def emit(group_id: str, kind: str, *, cause: str | None = None, **data: Any) -> None:
        rec.call(f"emit:{group_id}:{kind}:{cause}:{json.dumps(data)}")

    async def send_card(group_id: str, to: list[str]) -> None:
        rec.call(f"send_card:{group_id}:{json.dumps(to)}")

    async def drop_holds(group_id: str) -> None:
        rec.call(f"drop_group_holds:{group_id}")

    def hook(name: str) -> Any:
        async def run(group_id: str, _summary: Any, *rest: Any) -> None:
            extra = f":{json.dumps(rest[0])}" if rest else ""
            rec.call(f"{name}:{group_id}{extra}")

        return run

    base_outbox = e.store.outbox

    def outbox() -> Any:
        rows = base_outbox()
        if case["proposal"]:
            rows.append(types.SimpleNamespace(kind="proposal", group_id=GROUP, payload={}))
        return rows

    e.store.auto_connections = auto_connections
    e.store.delete_group_data = lambda g: rec.call(f"delete_group_data:{g}")
    e.store.approvals = lambda status: (
        rec.call(f"approvals:{status}"),
        [{"group_id": GROUP}] if case["approvals"] else [],
    )[1]
    e.store.outbox = outbox
    e.store.invite = lambda _i: None
    e._registering = []
    e.emit = emit
    e._send_card = send_card
    e._drop_group_holds = drop_holds
    e.now = lambda: START
    e.forks = types.SimpleNamespace(
        others=lambda g: (rec.call(f"forks_others:{g}"), {"x"})[1],
        after_commit=lambda g, ep, own, _before: rec.call(f"forks_after_commit:{g}:{ep}:{own}"),
    )
    e.rules.instances_gone = lambda g, removed: (
        rec.call(f"instances_gone:{g}:{json.dumps(removed)}"),
        [],
    )[1]
    e.succession = types.SimpleNamespace(after_commit=hook("succession_after_commit"))
    e.floor = types.SimpleNamespace(after_commit=hook("floor_after_commit"))
    e.freshness.after_commit = hook("freshness_after_commit")
    e.sas = types.SimpleNamespace(
        on_epoch_changed=lambda g, who: rec.call(f"sas_on_epoch_changed:{g}:{who}")
    )
    e.safety = types.SimpleNamespace(forget_group=lambda _g: None)
    e.client.pending_leaves = lambda gid: (
        rec.call(f"pending_leaves:{_b64(gid)}"),
        [{"leaf_index": n} for n in case["pending_leaves"]],
    )[1]
    service._now = lambda: START
    for name in (
        "after_commit",
        "_ending",
        "_alone_now",
        "gone",
        "release",
        "_end_leave",
        "_propose_again",
        "owner_must_transfer",
        "_proposal_queued",
        "_blocked",
        "on_removed",
    ):
        setattr(service, name, types.MethodType(getattr(GroupService, name), service))

    def fixed_msg_id() -> str:
        return "d1"

    saved = groups_module.new_msg_id
    setattr(groups_module, "new_msg_id", fixed_msg_id)  # noqa: B010 - a stand-in for one run
    try:
        summary = json.loads(case["summary"])
        if case["op"] == "after_commit":
            asyncio.run(service.after_commit(GROUP, summary, case["env"], case["own"]))
        else:
            asyncio.run(service.on_removed(GROUP, summary, legacy=case["legacy"]))
    finally:
        setattr(groups_module, "new_msg_id", saved)  # noqa: B010
    return {"calls": rec.calls}


def followup_vectors() -> dict[str, Any]:
    """Following merged commits and removals, for
    ``testdata/runtime-group-followup.json``."""
    rng = random.Random(SEED + 8)  # noqa: S311 - test vectors, not secrets
    cases = [_followup_case(rng) for _ in range(80)]
    cases += _scripted_followups(_followup_case(rng))
    return {"cases": [{"case": case, **_followup_run(case)} for case in cases]}


def _leave_seen(rng: random.Random, epoch: int) -> str:
    """A ``leave_seen`` record: none, this epoch's or an earlier one's,
    tried or not, and the shapes a corrupt one could have."""
    at = START - rng.choice([0, 30, 60, 90, 200])
    tried = START - rng.choice([0, 30, 59, 61, 120])
    # Two of the members' mailboxes, and one that is gone.
    first = {"m2": at, "m3": at + 20, "gone": at}
    return rng.choice(
        [
            "",
            "",
            json.dumps({"epoch": epoch, "first": first}),
            json.dumps({"epoch": epoch, "first": first}),
            json.dumps({"epoch": epoch, "first": first, "tried": tried}),
            json.dumps({"epoch": epoch, "first": first, "tried": tried}),
            json.dumps({"epoch": epoch - 1, "first": first, "tried": tried}),
            json.dumps({"epoch": epoch - 1, "first": first, "tried": tried}),
            json.dumps({"epoch": float(epoch), "first": {"m2": str(at)}, "x": 1}),
            json.dumps({"epoch": epoch, "first": {"m3": at + 0.5}, "tried": float(tried)}),
            json.dumps({"epoch": epoch, "first": first, "tried": True}),
            json.dumps({"epoch": epoch, "at": at}),
            "[1]",
            "null",
        ]
    )


def _leaves_case(rng: random.Random) -> dict[str, Any]:
    case = _members_case(rng)
    epoch = case["epoch"]
    indices = sorted({int(m["leaf_index"]) for m in case["leaves"]})
    pending = rng.sample(indices, rng.randint(0, min(2, len(indices))))
    if rng.random() < 0.1:
        pending.append(9)
    member = _instance(rng, rng.choice([ME, *MEMBERS])) | {
        "mailbox_id": rng.choice([MAILBOX, "m2", "m3"])
    }
    outbox = list(case["outbox"])
    if rng.random() < 0.25:
        outbox.append(
            {"kind": "commit", "group_id": GROUP, "payload": {"intent": {"type": "proposals"}}}
        )
    if rng.random() < 0.1:
        outbox.append({"kind": "commit", "group_id": "g2", "payload": {"intent": None}})
    return case | {
        "op": rng.choice(["check_leaves"] * 3 + ["leave_proposed"] * 2),
        "now": START + rng.choice([0, 0, 30, 60, 61, 120]),
        "member": member,
        "pending_leaves": pending,
        "outbox": outbox,
        "proposal": False,
        "kv": case["kv"]
        | {
            f"leave_seen/{GROUP}": _leave_seen(rng, epoch),
            f"leave_blocked/{GROUP}": rng.choice(["", "", "blocked", "timeout"]),
            f"leaving_since/{GROUP}": "7",
        },
    }


def _scripted_leaves(base: dict[str, Any]) -> list[dict[str, Any]]:
    """Paths the random cases rarely reach: the lowest staying instance
    committing at once, the second one waiting out its grace and then
    committing, a commit tried already, and the owner's kept instance,
    whose own leave was dropped, committing and blocked. And a leave seen in
    an earlier epoch: its wait goes on, a try in that epoch doesn't count, it
    is remembered between two proposals and forgotten with its leaf, and one
    seen later than now waits from now."""
    leaves = [
        {
            "identity": "ac:v0:alice",
            "instance_id_hex": "01" * 8,
            "mailbox_id": "m2",
            "leaf_index": 0,
        },
        {"identity": ME, "instance_id_hex": "00" * 8, "mailbox_id": MAILBOX, "leaf_index": 1},
        {"identity": "ac:v0:bob", "instance_id_hex": "02" * 8, "mailbox_id": "m3", "leaf_index": 2},
    ]
    common = base | {
        "op": "check_leaves",
        "stored_epoch": 3,
        "epoch": 3,
        "out_of_sync": False,
        "policy": json.dumps({"owner": "ac:v0:alice", "admins": []}),
        "leaves": leaves,
        "outbox": [],
        "now": START,
    }
    kv = {f"leaving/{GROUP}": "", f"leave_blocked/{GROUP}": "", f"leaving_since/{GROUP}": "7"}
    seen: dict[str, Any] = {"epoch": 3, "first": {"m3": START - 60}}
    before = seen | {"epoch": 2}
    owner_kv = kv | {f"leaving/{GROUP}": "1", f"leave_seen/{GROUP}": json.dumps(seen)}
    owner_kept = common | {
        "op": "leave_proposed",
        "policy": json.dumps({"owner": ME, "admins": []}),
        "leaves": [
            *leaves,
            {**leaves[1], "instance_id_hex": "03" * 8, "mailbox_id": "m4", "leaf_index": 3},
        ],
        "pending_leaves": [2, 3],
        "member": {"identity": ME, "instance_id_hex": "03" * 8, "mailbox_id": "m4"},
        "kv": owner_kv,
    }
    twin = {**leaves[0], "mailbox_id": "m5", "leaf_index": 1}
    bad_intent = {"kind": "commit", "group_id": GROUP, "payload": {"intent": "x"}}
    proposals = {"kind": "commit", "group_id": GROUP, "payload": {"intent": {"type": "proposals"}}}
    unseen = json.dumps({"epoch": 3, "tried": START})
    due = common | {"pending_leaves": [2], "kv": kv | {f"leave_seen/{GROUP}": json.dumps(seen)}}

    def with_seen(pending: list[int], record: dict[str, Any]) -> dict[str, Any]:
        text = json.dumps(record)
        return common | {"pending_leaves": pending, "kv": kv | {f"leave_seen/{GROUP}": text}}

    return [
        with_seen([2], before),
        with_seen([2], before | {"tried": START - 10}),
        with_seen([2], before | {"first": {"m3": START - 30}}),
        with_seen([0, 2], before | {"first": {"m3": START - 90, "m2": START - 5}}),
        with_seen([], before),
        with_seen([], before | {"first": {"gone": START - 60}}),
        with_seen([], before | {"first": {"gone": START - 60, "m2": START - 60}}),
        with_seen([2], before | {"first": {"m3": START + 9000}}),
        with_seen([2], seen | {"tried": START + 9000}),
        # A leaf index the core repeats: this instance's turn is its first.
        common
        | {
            "leaves": [twin, *leaves],
            "pending_leaves": [2],
            "kv": kv | {f"leave_seen/{GROUP}": json.dumps(seen | {"first": {"m3": START - 70}})},
        },
        # An old try doesn't bring this instance's turn forward.
        common
        | {
            "pending_leaves": [2],
            "kv": kv
            | {
                f"leave_seen/{GROUP}": json.dumps(
                    {"epoch": 3, "first": {"m3": START - 30}, "tried": START - 200}
                )
            },
        },
        due | {"outbox": [{"kind": "commit", "group_id": GROUP, "payload": {"intent": ""}}]},
        due | {"leaves": [*leaves, {"identity": "ac:v0:carol", "mailbox_id": "m6"}]},
        due | {"outbox": [bad_intent]},
        due | {"outbox": [proposals, bad_intent]},
        due | {"outbox": [{**bad_intent, "group_id": "g2"}]},
        common | {"pending_leaves": [2], "kv": kv | {f"leave_seen/{GROUP}": unseen}},
        common | {"pending_leaves": [2], "kv": kv | {f"leave_seen/{GROUP}": "{"}},
        common
        | {
            "pending_leaves": [2],
            "kv": kv | {f"leave_seen/{GROUP}": json.dumps({"epoch": 3, "first": "x"})},
        },
        common
        | {
            "op": "leave_proposed",
            "pending_leaves": [],
            "member": {"identity": ME, "instance_id_hex": "03" * 8},
        },
        common
        | {
            "op": "leave_proposed",
            "pending_leaves": [],
            "member": {"mailbox_id": "m4", "instance_id_hex": "03" * 8},
        },
        common | {"pending_leaves": [0], "kv": kv | {f"leave_seen/{GROUP}": ""}},
        common | {"pending_leaves": [2], "kv": kv | {f"leave_seen/{GROUP}": ""}},
        common | {"pending_leaves": [2], "kv": kv | {f"leave_seen/{GROUP}": json.dumps(seen)}},
        common
        | {
            "pending_leaves": [2],
            "kv": kv | {f"leave_seen/{GROUP}": json.dumps(seen | {"tried": START - 10})},
        },
        common | {"pending_leaves": [], "kv": kv | {f"leave_seen/{GROUP}": json.dumps(seen)}},
        common
        | {"pending_leaves": [0], "kv": kv | {f"leaving/{GROUP}": "1", f"leave_seen/{GROUP}": ""}},
        owner_kept,
        owner_kept | {"kv": owner_kv | {f"leave_blocked/{GROUP}": "blocked"}},
    ]


def _leaves_run(case: dict[str, Any]) -> dict[str, Any]:
    import asyncio  # noqa: PLC0415

    from agentconnect.runtime.groups import GroupService  # noqa: PLC0415

    rec = _Calls()
    service = _member_service(case, rec)
    e = service._engine
    now = case["now"]

    async def emit(group_id: str, kind: str, *, cause: str | None = None, **data: Any) -> None:
        rec.call(f"emit:{group_id}:{kind}:{cause}:{json.dumps(data)}")

    async def heard(group: Any, mailbox: str, epoch: int) -> None:
        rec.call(f"heard:{group.group_id}:{mailbox}:{epoch}")

    e.emit = emit
    e.now = lambda: now
    e.forks = types.SimpleNamespace(heard=heard)
    e.client.pending_leaves = lambda gid: (
        rec.call(f"pending_leaves:{_b64(gid)}"),
        [{"leaf_index": n} for n in case["pending_leaves"]],
    )[1]
    service._now = lambda: now
    for name in (
        "on_leave_proposed",
        "check_leaves",
        "_proposals_queued",
        "owner_must_transfer",
        "_blocked",
    ):
        setattr(service, name, types.MethodType(getattr(GroupService, name), service))
    out: Any = None
    try:
        if case["op"] == "check_leaves":
            out = service.check_leaves(GROUP)
        else:
            asyncio.run(service.on_leave_proposed(GROUP, dict(case["member"])))
    except (AttributeError, KeyError, TypeError, ValueError) as err:
        # A record or a member that can't be read fails the message.
        out = {"error": type(err).__name__}
    return {"calls": rec.calls, "ended": json.dumps(out)}


def leaves_vectors() -> dict[str, Any]:
    """Another member's leave proposal and the commit of pending leaves, for
    ``testdata/runtime-group-leaves.json``."""
    rng = random.Random(SEED + 11)  # noqa: S311 - test vectors, not secrets
    cases = [_leaves_case(rng) for _ in range(120)]
    cases += _scripted_leaves(_leaves_case(rng))
    return {"cases": [{"case": case, **_leaves_run(case)} for case in cases]}


# -- the SAS mismatch's group action (GroupService) -------------------------------


def _mismatch_case(rng: random.Random) -> dict[str, Any]:
    case = _members_case(rng)
    others = [m for m in case["leaves"] if m["identity"] != ME]
    stored_policy: dict[str, Any] = {}
    if rng.random() < 0.7:
        stored_policy["owner"] = rng.choice([ME, ME, ME, ME, *MEMBERS])
    if rng.random() < 0.6:
        stored_policy["admins"] = rng.sample(
            [m["identity"] for m in others] + [ME], rng.randint(0, len(others))
        )
    core_policy = json.loads(case["policy"])
    new_owner_guess = rng.choice([m["identity"] for m in others] or [ME])
    after = rng.choice(
        [
            json.dumps(core_policy | {"owner": new_owner_guess}),
            case["policy"],
            "raise",
        ]
    )
    return case | {
        "op": "sas_mismatch",
        "status": rng.choice(["active"] * 6 + ["left"]),
        "stored_epoch": rng.choice([3, 3, 3, 4, None]),
        "stored_policy": stored_policy,
        "epoch_fails": rng.random() < 0.1,
        "set_policy": rng.choice(["ok", "ok", "ok", "raise"]),
        "send": rng.choice(["ok", "ok", "error", "hang"]),
        "confirm": rng.choice(["ok", "ok", "raise"]),
        "policy_after": after,
        "propose": rng.choice(["ok", "ok", "raise"]),
        "run": rng.choice([None, "r1"]),
        "auto": {},
        "auto_after": {},
        "pending_leaves": [],
        "approvals": False,
        "proposal": False,
    }


def _mismatch_run(case: dict[str, Any]) -> dict[str, Any]:  # noqa: PLR0915 - one stand-in per piece
    import asyncio  # noqa: PLC0415

    import agentconnect.runtime.groups as groups_module  # noqa: PLC0415
    import agentconnect_core as ac  # noqa: PLC0415
    from agentconnect.relay import RelayError  # noqa: PLC0415
    from agentconnect.runtime.engine import DaemonError, Engine  # noqa: PLC0415
    from agentconnect.runtime.groups import GroupService  # noqa: PLC0415
    from agentconnect.store import GroupRow  # noqa: PLC0415

    rec = _Calls()
    service = _member_service(case, rec)
    e = service._engine
    client = e.client
    confirmed: dict[str, bool] = {"done": False}

    def group(group_id: str) -> Any:
        rec.call(f"group:{group_id}")
        if case["stored_epoch"] is None:
            return None
        row = GroupRow(
            group_id,
            "n",
            "",
            dict(case["stored_policy"]),
            "",
            case["status"],
            case["out_of_sync"],
            None,
            case["stored_epoch"],
            0,
            0,
            0,
        )
        row.origin = None
        return row

    def epoch(gid: bytes) -> Any:
        rec.call(f"epoch:{_b64(gid)}")
        if case["epoch_fails"]:
            raise ac.AgentConnectError("scripted epoch")
        return case["epoch"]

    def policy(gid: bytes) -> Any:
        rec.call(f"policy:{_b64(gid)}")
        if not confirmed["done"]:
            return case["policy"].encode()
        if case["policy_after"] == "raise":
            raise ac.AgentConnectError("scripted policy")
        return case["policy_after"].encode()

    def set_policy(gid: bytes, p: bytes) -> dict[str, Any]:
        rec.call(f"set_policy:{_b64(gid)}:{p.decode()}")
        if case["set_policy"] == "raise":
            raise ac.AgentConnectError("scripted set_policy")
        return {
            "epoch": case["epoch"] + 1,
            "msg_id": "c1",
            "routing": {"add": [], "remove": ["m2"]},
            "commit": b"commit",
        }

    async def request(frame: dict[str, Any], msg_id: str) -> Any:
        rec.call(f"request:{msg_id}:{json.dumps(frame)}")
        if case["send"] == "error":
            raise RelayError("stale_epoch")
        if case["send"] == "hang":
            await asyncio.Event().wait()
        return {}

    async def sleep(secs: float) -> None:
        rec.call(f"sleep:{secs}")
        if case["send"] != "hang":
            await asyncio.Event().wait()

    def confirm(gid: bytes, msg_id: str) -> None:
        rec.call(f"confirm:{_b64(gid)}:{msg_id}")
        confirmed["done"] = True
        if case["confirm"] == "raise":
            raise ac.AgentConnectError("scripted confirm")

    def propose_leave(gid: bytes) -> bytes:
        rec.call(f"propose_leave:{_b64(gid)}")
        if case["propose"] == "raise":
            raise ac.AgentConnectError("scripted propose")
        return b"proposal"

    async def emit(group_id: str, kind: str, *, cause: str | None = None, **data: Any) -> None:
        rec.call(f"emit:{group_id}:{kind}:{cause}:{json.dumps(data)}")

    async def drop_holds(group_id: str) -> None:
        rec.call(f"drop_group_holds:{group_id}")

    def drop_waiting(group_id: str, _reason: str) -> None:
        rec.call(f"drop_waiting:{group_id}")

    def joined_again(group_id: str) -> bool:
        rec.call(f"joined_again:{group_id}")
        return False

    async def apply(_path: str, body: Callable[[], Coroutine[Any, Any, str]]) -> str:
        return await body()

    e._apply = apply
    e.drop_waiting = drop_waiting
    e.joined_again = joined_again
    e.store.group = group
    client.epoch = epoch
    client.policy = policy
    client.set_policy = set_policy
    client.confirm_pending_commit = confirm
    client.propose_leave = propose_leave
    e._request = request
    e._sleep = sleep
    e.emit = emit
    e._drop_group_holds = drop_holds
    e.store.delete_group_data = lambda g: rec.call(f"delete_group_data:{g}")
    e.safety = types.SimpleNamespace(forget_group=lambda _g: None)
    e.now = lambda: START
    service._now = lambda: START
    for name in ("_group_or_raise", "_core_epoch", "_core_epoch_strict"):
        setattr(e, name, types.MethodType(getattr(Engine, name), e))
    for name in (
        "sas_mismatch",
        "finish_mismatch",
        "_is_last_owner_instance",
        "_next_owner",
        "transfer_ownership",
        "gone",
        "_end_leave",
    ):
        setattr(service, name, types.MethodType(getattr(GroupService, name), service))
    service.mismatch_leaves = types.SimpleNamespace(
        begin=lambda g, since: rec.call(f"begin_leave:{g}:{since}")
    )

    def fixed_msg_id() -> str:
        return "d1"

    saved = groups_module.new_msg_id
    setattr(groups_module, "new_msg_id", fixed_msg_id)  # noqa: B010 - a stand-in for one run
    out: Any
    try:
        out = asyncio.run(service.sas_mismatch(GROUP, case["run"]))
    except DaemonError as err:  # the refusal is what is recorded
        out = {"error": err.code}
    except (KeyError, TypeError):  # what Python can't read or iterate fails
        out = {"failed": True}
    finally:
        setattr(groups_module, "new_msg_id", saved)  # noqa: B010
    return {"calls": rec.calls, "ended": json.dumps(out)}


def _scripted_mismatches(base: dict[str, Any]) -> list[dict[str, Any]]:
    """The owner's last instance handing ownership over (to the lowest
    admin, else the lowest other member) and the hand-over confirmed, not
    confirmed, refused by the core or timed out; a sole member; and a group
    that isn't active."""
    leaves = [
        {"identity": ME, "instance_id_hex": "00" * 8, "mailbox_id": MAILBOX, "leaf_index": 0},
        {"identity": "ac:v0:bob", "instance_id_hex": "02" * 8, "mailbox_id": "m3", "leaf_index": 2},
        {
            "identity": "ac:v0:alice",
            "instance_id_hex": "01" * 8,
            "mailbox_id": "m2",
            "leaf_index": 1,
        },
    ]
    core = {"owner": ME, "admins": ["ac:v0:bob"], "name": "x"}
    owner = base | {
        "status": "active",
        "stored_epoch": 3,
        "epoch_fails": False,
        "leaves": leaves,
        "policy": json.dumps(core),
        "stored_policy": {"owner": ME, "admins": ["ac:v0:bob"]},
        "set_policy": "ok",
        "send": "ok",
        "confirm": "ok",
        "policy_after": json.dumps(core | {"owner": "ac:v0:bob", "admins": []}),
        "propose": "ok",
        "run": "r1",
    }
    return [
        owner,
        owner | {"stored_policy": {"owner": ME}},
        owner | {"policy_after": json.dumps(core)},
        owner | {"set_policy": "raise"},
        owner | {"send": "hang"},
        owner | {"send": "error"},
        owner | {"leaves": leaves[:1]},
        owner | {"leaves": [*leaves, {**leaves[0], "mailbox_id": "m9", "leaf_index": 3}]},
        owner | {"status": "left"},
        owner | {"stored_epoch": None},
        owner | {"propose": "raise", "stored_policy": {}},
        # Admins the way Python iterates them: a dict by its keys, a string by
        # its characters; a core policy whose admins are null hands nothing over.
        owner | {"stored_policy": {"owner": ME, "admins": {"ac:v0:alice": 1}}},
        owner | {"stored_policy": {"owner": ME, "admins": "ac:v0:bob"}},
        owner | {"policy": json.dumps(core | {"admins": {"ac:v0:bob": 1, "ac:v0:x": 2}})},
        owner | {"policy": json.dumps(core | {"admins": "ab"})},
        owner | {"policy": json.dumps(core | {"admins": None})},
        # Another member's leaf without its index fails, as its KeyError does.
        owner
        | {
            "leaves": [
                *leaves,
                {"identity": "ac:v0:carol", "instance_id_hex": "03" * 8, "mailbox_id": "m6"},
            ]
        },
    ]


def mismatch_vectors() -> dict[str, Any]:
    """The SAS mismatch's group action, for
    ``testdata/runtime-group-mismatch.json``."""
    rng = random.Random(SEED + 12)  # noqa: S311 - test vectors, not secrets
    cases = [_mismatch_case(rng) for _ in range(100)]
    cases += _scripted_mismatches(_mismatch_case(rng))
    return {"cases": [{"case": case, **_mismatch_run(case)} for case in cases]}


def _scripted_followups(base: dict[str, Any]) -> list[dict[str, Any]]:
    """Paths the random cases rarely reach: a knock's group left alone by
    the commit that ended its connection, kept by a waiting approval, and a
    leave under way (the owner's last instance, and any other)."""
    stranger = "ac:v0:bob"
    alone = base | {
        "op": "after_commit",
        "status": "active",
        "origin": {"kind": "knock"},
        "leaves": [
            {"identity": ME, "instance_id_hex": "00" * 8, "mailbox_id": MAILBOX, "leaf_index": 0}
        ],
        "auto": {stranger: {"ended_at": None, "anchor": "x", "ending": "revoked"}},
        "auto_after": {stranger: {"ended_at": 9, "anchor": "x", "ending": "revoked"}},
        "invites": [],
        "outbox": [],
        "proposal": False,
        "approvals": False,
        "env": None,
        "kv": {f"departed_roles/{GROUP}": "", f"leaving/{GROUP}": ""},
        "stored_epoch": 3,
    }
    leaving = base | {
        "op": "after_commit",
        "status": "active",
        "origin": None,
        "kv": {f"departed_roles/{GROUP}": "", f"leaving/{GROUP}": "1"},
        "stored_epoch": 3,
        "proposal": False,
    }
    owner = json.dumps({"owner": ME})
    own_leaf = [
        {"identity": ME, "instance_id_hex": "00" * 8, "mailbox_id": MAILBOX, "leaf_index": 0}
    ]
    second_leaf = {"identity": ME, "instance_id_hex": "01" * 8, "mailbox_id": "m2", "leaf_index": 3}
    return [
        alone,
        alone | {"approvals": True},
        leaving | {"policy": owner, "leave_blocked": "", "leaves": own_leaf},
        leaving | {"policy": owner, "leave_blocked": "blocked", "leaves": own_leaf},
        leaving | {"policy": json.dumps({"owner": stranger}), "leave_blocked": "blocked"},
        # An open invite of the group keeps it.
        alone
        | {"invites": [{"invite_id": "i0", "group_id": GROUP, "replica": False, "status": "open"}]},
        # The envelope's epoch as Python compares it: no overflow at the top
        # of i64, and a float compared exactly.
        *(
            base
            | {
                "op": "after_commit",
                "status": "active",
                "kv": {f"departed_roles/{GROUP}": "", f"leaving/{GROUP}": ""},
                "env": {"routing": {"add": ["a", "b"], "remove": ["c"]}, "epoch": sent},
            }
            for sent in (
                2**63 - 1,
                float(json.loads(base["summary"])["epoch"] - 1),
                json.loads(base["summary"])["epoch"] - 0.5,
            )
        ),
        # Only the ended connection's removal is queued: still alone, and
        # released. Another commit queued keeps the group.
        alone
        | {
            "outbox": [
                {
                    "kind": "commit",
                    "group_id": GROUP,
                    "payload": {"intent": {"type": "remove", "identity": stranger}},
                }
            ]
        },
        alone
        | {
            "outbox": [
                {"kind": "commit", "group_id": GROUP, "payload": {"intent": {"type": "update"}}}
            ]
        },
        # The owner has a second instance: one whose leave is pending doesn't
        # count, so this one must still hand ownership over; one that stays
        # lets it go on.
        leaving
        | {
            "policy": owner,
            "leave_blocked": "",
            "leaves": [*own_leaf, second_leaf],
            "pending_leaves": [3],
        },
        leaving
        | {
            "policy": owner,
            "leave_blocked": "",
            "leaves": [*own_leaf, second_leaf],
            "pending_leaves": [],
        },
        # A proposal built in this epoch is still queued; one built in an
        # earlier epoch is for an epoch that ended.
        leaving
        | {
            "policy": json.dumps({"owner": stranger}),
            "leave_blocked": "",
            "outbox": [
                {
                    "kind": "proposal",
                    "group_id": GROUP,
                    "payload": {"env": {"epoch": base["epoch"]}},
                }
            ],
        },
        leaving
        | {
            "policy": json.dumps({"owner": stranger}),
            "leave_blocked": "",
            "outbox": [
                {
                    "kind": "proposal",
                    "group_id": GROUP,
                    "payload": {"env": {"epoch": base["epoch"] - 1}},
                }
            ],
        },
        # This instance committed another member's leave: SAS runs end on
        # that member's doing.
        leaving
        | {
            "kv": {f"departed_roles/{GROUP}": "", f"leaving/{GROUP}": ""},
            "summary": json.dumps(
                json.loads(base["summary"])
                | {
                    "committer": _instance(random.Random(1), ME),  # noqa: S311 - not a secret
                    "left": [_instance(random.Random(2), stranger)],  # noqa: S311
                }
            ),
        },
    ]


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
        GROUPS_OUT: render(groups_vectors()),
        INVITES_OUT: render(invites_vectors()),
        POLICY_OUT: render(policy_vectors()),
        POLICY_OPS_OUT: render(service_vectors()),
        INVITE_OPS_OUT: render(invite_ops_vectors()),
        EVENTS_OUT: render(events_vectors()),
        MEMBERS_OUT: render(members_vectors()),
        FOLLOWUP_OUT: render(followup_vectors()),
        LEAVES_OUT: render(leaves_vectors()),
        MISMATCH_OUT: render(mismatch_vectors()),
        INVITE_API_OUT: render(invite_api_vectors()),
    }


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_group_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
