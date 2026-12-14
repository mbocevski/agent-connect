#!/usr/bin/env python3
"""Write the join path's contract vectors from the Python runtime.

``testdata/runtime-join-receive.json``: an inviter receiving JoinRequests
(``Engine._on_join_request``, with its own ``_verify_join``,
``_is_resent_copy``, ``_count_join_failure``, ``_tell_join_flood`` and
``_invite_closed``) over a recording stand-in engine. Each case is a sequence
of requests for one invite on one engine, so the failures counted carry from
one request to the next, with the clock moving on between them. The request's
transaction is the stand-in's (``_apply``): what it records is the next
slice's.

``testdata/runtime-join-record.json``: a verified request's transaction, the
engine's own body over a stand-in whose transaction, ledger, rules and
approval are scripted, with what follows its commit.

``daemon/tests/test_join_vectors.py`` recomputes them; the Rust runtime
checks them (``runtime/tests/join_receive_vectors.rs``,
``runtime/tests/join_record_vectors.rs``).

usage: gen_join_vectors.py [--check]
"""

from __future__ import annotations

import asyncio
import base64
import json
import random
import sys
import types
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RECEIVE_OUT = ROOT / "testdata" / "runtime-join-receive.json"
SEED = 2026_12_07
START = 1_735_689_600  # 2025-01-01T00:00:00Z, the fake clocks' start
GROUP = "fIdXQ_h9VnIUKzSKeIp6xw"  # the data-directory fixture's group
SENDER = "mbjoinerAAAAAAAAAAAAAA"
OTHER_SENDER = "mbrelayedAAAAAAAAAAAAA"

#: The core's refusals of a JoinRequest the stand-in raises: its message
#: and kind, as the core's errors say them (the Rust test holds its own
#: errors to this table).
REFUSALS = {
    "bad_mac": ("join request MAC verification failed", "authentication"),
    "bad_sig": ("join request signature verification failed", "authentication"),
    "sender": (
        "credential mismatch: sender is not the request's mailbox_id",
        "credential_mismatch",
    ),
    "expired": ("invite expired", "expired"),
    "mismatch": ("invite mismatch", "other"),
    "key_package": ("invalid key package: lifetime", "malformed"),
}


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class _Calls:
    """The calls a stand-in receives, in order."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def call(self, text: str) -> None:
        self.calls.append(text)


def _request(rng: random.Random, invite_id: str) -> bytes:
    """A JoinRequest's bytes, as far as receipt reads them: its invite and
    the mailbox it names."""
    shape = rng.choice(
        ["ok"] * 30 + ["not json", "int id", "non-ascii id", "int mailbox", "no mailbox", "list"]
    )
    if shape == "not json":
        return b"not json"
    if shape == "list":
        return b"[1]"
    body: dict[str, Any] = {"invite_id": invite_id, "mailbox_id": SENDER, "display_name": "Jo"}
    if shape == "int id":
        body["invite_id"] = 7
    elif shape == "non-ascii id":
        body["invite_id"] = "invé"
    elif shape == "int mailbox":
        body["mailbox_id"] = 5
    elif shape == "no mailbox":
        del body["mailbox_id"]
    return json.dumps(body).encode()


def _msg_id(rng: random.Random) -> str:
    good = _b64(rng.randbytes(16))
    return rng.choice([good] * 30 + [good[:-1], good + "A", _b64(rng.randbytes(19))])


def _step(rng: random.Random, now: int, invite_id: str) -> dict[str, Any]:
    verify = rng.choice(
        ["ok", "ok", "bad_mac", "bad_mac", "bad_mac", "sender", "sender", "sender", *REFUSALS]
    )
    answers = [verify]
    if verify == "sender":
        # The resent-copy check verifies again, as from the mailbox it names.
        answers.append(rng.choice(["ok", "ok", "bad_mac"]))
    return {
        "now": now,
        "env": {
            "v": 0,
            "kind": "join_request",
            "msg_id": _msg_id(rng),
            "sender": rng.choice([SENDER, SENDER, OTHER_SENDER]),
            "ct": _b64(_request(rng, invite_id)),
        },
        "verify": answers,
        "kp_ref": _b64(rng.randbytes(16)),
        "seen_ref": rng.choice([True, True, False, False, False]),
        "open_approval": rng.choice([True, False, False]),
    }


def _case(rng: random.Random) -> dict[str, Any]:
    invite_id = rng.choice(["inv1"] * 12 + ["inv2"])
    invite = None
    if rng.choice([True] * 19 + [False]):
        invite = {
            "invite_id": "inv1",
            "group_id": GROUP,
            # The steps run from before the start to after it.
            "expires_at": START + rng.choice([-5, 0] + [86_400] * 12),
            "max_uses": rng.choice([1, 2, 5]),
            "status": rng.choice(["open"] * 14 + ["revoked", "exhausted"]),
        }
    now, steps = START - 600, []
    for _ in range(rng.randint(1, 12)):
        now += rng.choice([0, 1, 30, 200, 599, 600, 601, 1200, 5000])
        steps.append(_step(rng, now, invite_id))
    return {
        "invite": invite,
        "secret": rng.choice([True] * 24 + [False]),
        "uses_taken": rng.choice([0] * 12 + [1, 5]),
        "limit": rng.choice([2, 2, 3]),
        "steps": steps,
    }


def _run(case: dict[str, Any]) -> dict[str, Any]:
    import agentconnect_core as ac  # noqa: PLC0415
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415

    rec = _Calls()
    clock = {"now": START}
    answers: list[str] = []
    step: dict[str, Any] = {}

    def invite(invite_id: str) -> dict[str, Any] | None:
        rec.call(f"invite:{invite_id}")
        row = case["invite"]
        return dict(row) if row is not None and row["invite_id"] == invite_id else None

    def invite_object(row: dict[str, Any]) -> Any:
        rec.call(f"invite_object:{row['invite_id']}")
        return object() if case["secret"] else None

    def uses_taken(invite_id: str) -> int:
        rec.call(f"uses_taken:{invite_id}")
        return int(case["uses_taken"])

    def verify(raw: bytes, obj: Any, sender: str) -> Any:
        answer = answers.pop(0) if answers else "ok"
        rec.call(f"verify:{sender}:{answer}")
        if answer != "ok":
            message, kind = REFUSALS[answer]
            e = ac.AgentConnectError(message)
            e.kind = kind  # type: ignore[attr-defined]
            raise e
        return types.SimpleNamespace(
            identity="ac:v0:jo",
            display_name="Jo",
            mailbox_id=sender,
            instance_id=bytes(8),
            key_package_ref=base64.urlsafe_b64decode(step["kp_ref"] + "=="),
            forget_after=START,
        )

    def audit(group_id: str, direction: str, **kw: Any) -> None:
        rec.call(
            f"audit:{group_id}:{direction}:{kw['sender']}:{kw['msg_id']}:{kw['kind']}:"
            f"{kw['size']}:{kw['decision']}:{kw['reason']}"
        )

    def seen_ref(ref: bytes) -> bool:
        rec.call(f"seen_ref:{_b64(ref)}")
        return bool(step["seen_ref"])

    def open_approval_for(kp_ref: str) -> str | None:
        rec.call(f"open_approval_for:{kp_ref}")
        return "r1" if step["open_approval"] else None

    async def emit(group_id: str | None, kind: str, **data: Any) -> None:
        rec.call(f"emit:{group_id}:{kind}:{json.dumps(data)}")

    async def apply(path: str, body: Any) -> str:
        del body  # the next slice runs it
        rec.call(f"apply:{path}")
        return "held"

    async def join_recorded(capped: Any, group_id: str, identity: str) -> None:
        rec.call(f"join_recorded:{group_id}:{identity}")

    engine = types.SimpleNamespace(
        store=types.SimpleNamespace(
            record_inbox=lambda row, msg_id, _gid, state, _now: rec.call(
                f"record_inbox:{row}:{msg_id}:{state}"
            ),
            invite=invite,
            uses_taken=uses_taken,
            open_approval_for=open_approval_for,
        ),
        client=types.SimpleNamespace(verify_join_request=verify),
        safety=types.SimpleNamespace(audit=audit),
        config=types.SimpleNamespace(
            policy_max_failed_joins_per_invite=case["limit"],
        ),
        _join_ledger=types.SimpleNamespace(seen_ref=seen_ref),
        _join_failures={},
        _join_failures_told={},
        _join_forgeries={},
        _join_forgeries_told={},
        _join_resends={},
        _join_resends_told={},
        now=lambda: clock["now"],
        emit=emit,
        _apply=apply,
        _join_recorded=join_recorded,
        _invite_object=invite_object,
    )
    for name in (
        "_on_join_request",
        "_invite_closed",
        "_verify_join",
        "_is_resent_copy",
        "_count_join_failure",
        "_tell_join_flood",
    ):
        setattr(engine, name, types.MethodType(getattr(Engine, name), engine))
    out = []
    for s in case["steps"]:
        step, answers[:] = s, list(s["verify"])
        clock["now"] = s["now"]
        rec.calls = []
        asyncio.run(engine._on_join_request(s["env"]))
        out.append(rec.calls)
    return {"calls": out}


def _scripted(rng: random.Random) -> list[dict[str, Any]]:
    """Failed requests that go on past the first notice, which random cases
    rarely reach: told at the limit; not again until the interval has
    passed, then told with the interval doubled; told at once, as new,
    after a quiet window."""
    # Every 300 seconds or less, so the window never empties, then a quiet
    # gap longer than the window.
    times = [0, 1, 300, 599, 601, 900, 1200, 1500, 1800, 1801, 2100, 2400, 2700, 3000]
    times += [3300, 3600, 3900, 4200, 4201, 4901, 4902]
    steps = []
    for t in times:
        step = _step(rng, START + t, "inv1")
        step["env"]["ct"] = _b64(json.dumps({"invite_id": "inv1", "mailbox_id": SENDER}).encode())
        step["env"]["msg_id"] = _b64(rng.randbytes(16))
        step["verify"] = ["bad_mac"]
        steps.append(step)
    invite = {
        "invite_id": "inv1",
        "group_id": GROUP,
        "expires_at": START + 86_400,
        "max_uses": 5,
        "status": "open",
    }
    return [{"invite": invite, "secret": True, "uses_taken": 0, "limit": 2, "steps": steps}]


def receive_vectors() -> dict[str, Any]:
    """Receiving JoinRequests, for ``testdata/runtime-join-receive.json``."""
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    cases = []
    for _ in range(130):
        case = _case(rng)
        cases.append({"case": case, **_run(case)})
    for case in _scripted(rng):
        cases.append({"case": case, **_run(case)})
    return {"cases": cases}


# -- a verified request's transaction -------------------------------------------

RECORD_OUT = ROOT / "testdata" / "runtime-join-record.json"
ME = "ac:v0:me"


def _record_case(rng: random.Random) -> dict[str, Any]:
    """A request the core verifies, and everything its transaction reads."""
    replica = rng.choice([False] * 12 + [True])
    identity = rng.choice([ME] * 3 + ["ac:v0:jo"] if replica else ["ac:v0:jo"])
    approval = None
    if rng.choice([True, True, False]):
        approval = {
            "rule": rng.choice(["friends", "intros"]),
            "anchor": rng.choice(["pinned", "introduction", "domain"]),
            "hash": "h1",
        }
    ruled = rng.choice(
        [None] + [{"approval": approval, "capped": rng.choice([[], [["busy", "per_day"]]])}] * 3
    )
    return {
        "invite": {
            "invite_id": "inv1",
            "group_id": GROUP,
            "expires_at": START + 86_400,
            "max_uses": rng.choice([1, 5]),
            "status": "open",
            "replica": replica,
            "instance": rng.choice([None, None, "0000000000000000", "00000000000000ff"]),
            "pinned_only": rng.choice([False] * 7 + [True]),
            "no_fallback": rng.choice([False] * 9 + [True]),
            "or_introduced": rng.choice([False, True]),
        },
        "identity": identity,
        "msg_id": _b64(rng.randbytes(16)),
        "kp_ref": _b64(rng.randbytes(16)),
        "ledger_count": rng.choice([0] * 9 + [3, 64]),
        "ledger_seen": rng.choice([False, False, True]),
        "remember": rng.choice([None] * 16 + ["join_replay", "join_ledger_full"]),
        "room": rng.choice([None, None, None, 3, 3, 0]),
        "group": rng.choice(
            [
                {"owner": ME, "remove": "owner"},
                {"owner": ME, "remove": "owner"},
                {"owner": ME, "remove": "owner"},
                {"owner": ME, "remove": "owner"},
                {"owner": "ac:v0:bob", "remove": "owner"},
                None,
            ]
        ),
        "earlier": rng.choice([None] * 6 + ["revoked", "lifetime"]),
        "introductions": rng.choice([0, 1, 2]),
        "ruled": ruled,
        "approval_taken": rng.choice([False] * 14 + [True]),
        "identity_pending": rng.choice([0] * 10 + [1, 4]),
        "invite_pending": rng.choice([0] * 12 + [2, 32]),
        "max_pending": 32,
        "auto_approve": rng.choice([False, True]),
        "picked": rng.choice([True, False]),
        "auto_open": rng.choice([False] * 5 + [True]),
        "expiry": rng.choice([None, START + 3600]),
        "approve": rng.choice(["ok"] * 6 + ["group_full", "invite_not_open"]),
        "connected": rng.choice([False, True]),
    }


def _record_run(case: dict[str, Any]) -> dict[str, Any]:  # noqa: PLR0915 - one stand-in per call
    from unittest import mock  # noqa: PLC0415

    from agentconnect.runtime import evaluation  # noqa: PLC0415
    from agentconnect.runtime import ledger as replay  # noqa: PLC0415
    from agentconnect.runtime.engine import DaemonError, Engine  # noqa: PLC0415
    from agentconnect.store import GroupRow, OpenConnectionError  # noqa: PLC0415

    rec = _Calls()
    inv = case["invite"]
    env = {
        "v": 0,
        "kind": "join_request",
        "msg_id": case["msg_id"],
        "sender": SENDER,
        "ct": _b64(json.dumps({"invite_id": "inv1", "mailbox_id": SENDER}).encode()),
    }

    def verify(raw: bytes, obj: Any, sender: str) -> Any:
        rec.call(f"verify:{sender}:ok")
        return types.SimpleNamespace(
            identity=case["identity"],
            display_name="Jo",
            mailbox_id=sender,
            instance_id=case.get("instance_id", 0),
            key_package_ref=base64.urlsafe_b64decode(case["kp_ref"] + "=="),
            forget_after=START + 90_000,
        )

    def remember(store: Any, ledger: str, core: Any, fn: Any, **kw: Any) -> Any:
        rec.call(
            f"remember:{ledger}:{kw['entry_id']}:{_b64(kw['kp_ref'])}:{kw['forget_after']}:"
            f"{kw['invite_id']}:{case['remember']}"
        )
        return case["remember"]

    def decide(store: Any, request: Any, *, active: bool, now: int) -> Any:
        rec.call(
            f"decide:{request.via}:{request.identity}:{request.invite_id}:{request.group_id}:"
            f"{request.pinned_only}:{request.or_introduced}:{len(request.introductions)}"
        )
        ruled = case["ruled"]
        if ruled is None:
            return types.SimpleNamespace(approval=None, capped=[])
        a = ruled["approval"]
        return types.SimpleNamespace(
            approval=None if a is None else types.SimpleNamespace(**a),
            capped=[tuple(c) for c in ruled["capped"]],
        )

    def group(group_id: str) -> Any:
        rec.call(f"group:{group_id}")
        policy = case["group"]
        if policy is None:
            return None
        return GroupRow(group_id, "Ops", "", policy, "", "active", False, None, 1, 0, 0, 0)

    def auto_connections(group_id: str) -> dict[str, Any]:
        rec.call(f"auto_connections:{group_id}")
        rows: dict[str, Any] = {}
        if case["earlier"] is not None:
            rows[case["identity"]] = {"ending": case["earlier"]}
        if case["connected"]:
            rows.setdefault(case["identity"], {"ending": None})
        return rows

    def add_auto(row: dict[str, Any]) -> None:
        rec.call(f"add_auto:{json.dumps(row)}:{case['auto_open']}")
        if case["auto_open"]:
            raise OpenConnectionError(row["group_id"], row["identity"])

    def approve_join(request_id: str) -> None:
        rec.call(f"approve_join:{request_id}:{case['approve']}")
        if case["approve"] != "ok":
            raise DaemonError(case["approve"], "refused")

    async def tell_capped(capped: Any) -> None:
        rec.call(f"tell_capped:{json.dumps(capped)}")

    async def emit(group_id: str | None, kind: str, **data: Any) -> None:
        rec.call(f"emit:{group_id}:{kind}:{json.dumps(data)}")

    async def apply(path: str, body: Any) -> str:
        rec.call(f"tx:{path}")
        try:
            out = await body()
        except Exception:
            rec.call("tx_rollback")
            raise
        rec.call(f"tx_end:{out}")
        return str(out)

    def audit(group_id: str, direction: str, **kw: Any) -> None:
        rec.call(
            f"audit:{group_id}:{direction}:{kw['sender']}:{kw['msg_id']}:{kw['kind']}:"
            f"{kw['size']}:{kw['decision']}:{kw['reason']}"
        )

    intro = [
        types.SimpleNamespace(intro_id=f"i{n}", introducer="ac:v0:al")
        for n in range(case["introductions"])
    ]

    def candidates(identity: str, now: int, since: int) -> tuple[Any, ...]:
        rec.call(f"introductions:{identity}")
        return tuple(intro)

    def pick(rule: str, found: tuple[Any, ...]) -> Any:
        rec.call(f"pick_introduction:{rule}:{len(found)}:{case['picked']}")
        return found[0] if case["picked"] and found else None

    def use(used: Any, request_id: str) -> dict[str, Any]:
        rec.call(f"use_introduction:{used.intro_id}:{request_id}")
        return {"introducer": used.introducer, "intro_id": used.intro_id, "intro_group": "g9"}

    engine = types.SimpleNamespace(
        store=types.SimpleNamespace(
            record_inbox=lambda row, msg_id, _gid, state, _now: rec.call(
                f"record_inbox:{row}:{msg_id}:{state}"
            ),
            invite=lambda i: rec.call(f"invite:{i}") or dict(inv),
            uses_taken=lambda i: rec.call(f"uses_taken:{i}") or 0,
            join_ledger_count=lambda i: rec.call(f"ledger_count:{i}") or case["ledger_count"],
            approval=lambda r: (
                rec.call(f"approval:{r}") or ("x" if case["approval_taken"] else None)
            ),
            open_approval_for=lambda k: rec.call(f"open_approval_for:{k}"),
            pending_approvals_for=lambda i, since: (
                rec.call(f"pending:{i}:None:{since}") or case["invite_pending"]
            ),
            pending_approvals_of=lambda i, ident, since: (
                rec.call(f"pending:{i}:{ident}:{since}") or case["identity_pending"]
            ),
            add_approval=lambda a: rec.call(f"add_approval:{json.dumps(a)}"),
            group=group,
            auto_connections=auto_connections,
            add_auto_connection=add_auto,
            add_rule_use=lambda rule, now: rec.call(f"add_rule_use:{rule}"),
        ),
        client=types.SimpleNamespace(verify_join_request=verify),
        safety=types.SimpleNamespace(audit=audit),
        config=types.SimpleNamespace(
            policy_max_failed_joins_per_invite=3,
            policy_join_ledger_per_invite=64,
            policy_max_pending_joins_per_invite=case["max_pending"],
            auto_approve=case["auto_approve"],
        ),
        groups=types.SimpleNamespace(
            room=lambda g: rec.call(f"room:{g}") or case["room"],
        ),
        rules=types.SimpleNamespace(
            active=True,
            expiry=lambda rule, now: rec.call(f"rule_expiry:{rule}") or case["expiry"],
            approved=lambda g, via, r: rec.call(f"rule_approved:{g}:{via}:{r}"),
            tell_capped=tell_capped,
        ),
        introductions=types.SimpleNamespace(candidates=candidates, pick=pick, use=use),
        knocks=types.SimpleNamespace(wake=lambda: rec.call("wake_knocks")),
        _join_ledger=types.SimpleNamespace(
            seen=lambda key, ref: (
                rec.call(f"ledger_seen:{key.decode()}:{_b64(ref)}") or case["ledger_seen"]
            ),
        ),
        _load_join_ledger=lambda: rec.call("reload_ledger"),
        _join_failures={},
        _join_failures_told={},
        _join_forgeries={},
        _join_forgeries_told={},
        _join_resends={},
        _join_resends_told={},
        me=ME,
        now=lambda: START,
        emit=emit,
        _apply=apply,
        _approve_join=approve_join,
        _invite_object=lambda row: rec.call(f"invite_object:{row['invite_id']}") or object(),
        _not_pinned=Engine._not_pinned,
    )
    for name in (
        "_on_join_request",
        "_invite_closed",
        "_verify_join",
        "_early_drop",
        "_over_join_quota",
        "_join_taken",
        "_identity_requests",
        "_join_recorded",
        "_rule_decision",
        "_rule_approves",
        "_auto_approve",
        "_tell_join_flood",
    ):
        setattr(engine, name, types.MethodType(getattr(Engine, name), engine))
    try:
        with (
            mock.patch.object(replay, "remember", remember),
            mock.patch.object(evaluation, "decide", decide),
        ):
            asyncio.run(engine._on_join_request(env))
        ended: dict[str, Any] = {"ok": None}
    except DaemonError as e:
        ended = {"refused": e.code}
    return {"env": env, "calls": rec.calls, "ended": ended}


def record_vectors() -> dict[str, Any]:
    """A verified request's transaction, for ``testdata/runtime-join-record.json``."""
    rng = random.Random(SEED + 1)  # noqa: S311 - test vectors, not secrets
    cases = []
    for _ in range(200):
        case = _record_case(rng)
        cases.append({"case": case, **_record_run(case)})
    # The owner's identity on an unpinned replica invite, from two instances:
    # the second while the first waits. Each is a pending approval showing
    # its own instance, so a KeyPackage of another instance is told apart
    # from the replica.
    for n, (instance_id, pending) in enumerate(((0xA1, 0), (0xB2, 1))):
        case = _record_case(rng) | {
            "invite": {
                "invite_id": "inv1",
                "group_id": GROUP,
                "expires_at": START + 86_400,
                "max_uses": 5,
                "status": "open",
                "replica": True,
                "instance": None,
                "pinned_only": False,
                "no_fallback": False,
                "or_introduced": False,
            },
            "identity": ME,
            "instance_id": instance_id,
            "msg_id": _b64(bytes([n + 1]) * 16),
            "kp_ref": _b64(bytes([n + 3]) * 16),
            "ledger_count": 0,
            "ledger_seen": False,
            "remember": None,
            "room": None,
            "group": {"owner": ME, "remove": "owner"},
            "earlier": None,
            "ruled": None,
            "approval_taken": False,
            "identity_pending": pending,
            "invite_pending": pending,
            "auto_approve": False,
        }
        cases.append({"case": case, **_record_run(case)})
    return {"cases": cases}


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (key, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        lines.append(f"{json.dumps(key)}: [")
        lines.extend(
            json.dumps(case, separators=(",", ":")) + ("," if j < len(value) - 1 else "")
            for j, case in enumerate(value)
        )
        lines.append("]" + comma)
    lines.append("}")
    return "\n".join(lines) + "\n"


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {RECEIVE_OUT: render(receive_vectors()), RECORD_OUT: render(record_vectors())}


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_join_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
