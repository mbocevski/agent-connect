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

``daemon/tests/test_join_vectors.py`` recomputes them; the Rust runtime
checks them (``runtime/tests/join_receive_vectors.rs``).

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
    return {RECEIVE_OUT: render(receive_vectors())}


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
