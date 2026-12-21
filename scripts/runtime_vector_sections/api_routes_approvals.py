"""Vectors of the runtime-api-routes-approvals.json file: what the Python's
local API answers the human's approval routes (``POST
/v0/approvals/{rid}/approve`` and ``POST /v0/approvals/{rid}/reject``), for
the routes the Rust node binds (``runtime/src/api_server/handlers/approvals.rs``).

The cases run on one runtime, in order (``_api_routes``), with no relay.
The setup keeps an open invite to the fixture's group and join requests for
it: one the human approves, one past its hour, one whose invite closed, one
that didn't come from the mailbox it names, one the human rejects; and two
knocks, one the human rejects and one past its lapse. Each decision is read
back by the same request again, so what a refusal keeps (a request marked
expired or rejected) shows in the answer after it. What an approval then
builds is the approvals' and knocks' own vectors' (``runtime-approvals.json``,
``runtime-knock-approve.json``).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

FILE = "runtime-api-routes-approvals.json"

HOUR = 3600

_INVITE = (
    "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, status) "
    "VALUES (?, ?, ?, ?, ?, ?)"
)
_APPROVAL = (
    "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, display_name, "
    "mailbox_id, received_at, status) VALUES (?, ?, ?, 'e30=', ?, 'Bob', ?, ?, 'pending')"
)
_INBOX = (
    "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) "
    "VALUES (?, ?, ?, NULL, 'done', ?)"
)
_KNOCK = (
    "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, identity, "
    "mailbox_id, kp_ref, ts, lapses_at, received_at, status) "
    "VALUES (?, ?, 'd1', 'directory.example.org', 'listing', ?, ?, ?, ?, ?, ?, 'pending')"
)


def _identity(n: int) -> str:
    return f"ac:v0:{chr(ord('a') + n) * 43}"


def _setup(root: Path, start: int) -> list[list[Any]]:
    group = json.loads((root / "testdata" / "data-dir.json").read_text())["group_id"]
    out: list[list[Any]] = [
        [_INVITE, ["inv-open", group, start + HOUR, 5, start - HOUR, "open"]],
        [_INVITE, ["inv-closed", group, start - 1, 5, start - HOUR, "open"]],
    ]
    requests = [
        # (request, invite, mailbox, received, has its inbox row)
        ("r-ok", "inv-open", "mb-ok", start - 60, True),
        ("r-late", "inv-open", "mb-late", start - HOUR - 1, True),
        ("r-closed", "inv-closed", "mb-closed", start - 60, True),
        ("r-elsewhere", "inv-open", "mb-elsewhere", start - 60, False),
        ("r-reject", "inv-open", "mb-reject", start - 60, True),
    ]
    for n, (rid, invite, mailbox, received, inbox) in enumerate(requests):
        out.append([_APPROVAL, [rid, invite, group, _identity(n), mailbox, received]])
        if inbox:
            out.append([_INBOX, [mailbox, rid, group, received]])
    knocks = [
        ("k-reject", start + HOUR),
        ("k-lapsed", start - 1),
    ]
    for n, (rid, lapses_at) in enumerate(knocks):
        out.append(
            [
                _KNOCK,
                [
                    rid,
                    f"kn-{rid}",
                    _identity(10 + n),
                    f"mb-{rid}",
                    f"kp-{rid}",
                    start - HOUR,
                    lapses_at,
                    start - HOUR,
                ],
            ]
        )
    return out


def _body(value: Any) -> str:
    return json.dumps(value)


def _cases() -> list[dict[str, Any]]:
    c = routes.case
    approve = "/v0/approvals/{}/approve"
    reject = "/v0/approvals/{}/reject"
    return [
        *routes.matrix("approve", "POST", approve.format("none")),
        *routes.matrix("reject", "POST", reject.format("none")),
        c(
            "approve/purpose_for_a_join",
            "POST",
            approve.format("r-ok"),
            "human",
            body=_body({"purpose": "Plans"}),
        ),
        c(
            "approve/purpose_not_text",
            "POST",
            approve.format("r-ok"),
            "human",
            body=_body({"purpose": 1}),
        ),
        c("approve/late", "POST", approve.format("r-late"), "human"),
        c("approve/late_again", "POST", approve.format("r-late"), "human"),
        c("approve/invite_closed", "POST", approve.format("r-closed"), "human"),
        c("approve/invite_closed_again", "POST", approve.format("r-closed"), "human"),
        c("approve/not_from_its_mailbox", "POST", approve.format("r-elsewhere"), "human"),
        c("approve/not_from_its_mailbox_again", "POST", approve.format("r-elsewhere"), "human"),
        c("approve/agent_on_a_request", "POST", approve.format("r-ok"), "agent"),
        c("approve/ok", "POST", approve.format("r-ok"), "human", body=_body({})),
        c("approve/ok_again", "POST", approve.format("r-ok"), "human"),
        c("reject/approving", "POST", reject.format("r-ok"), "human"),
        c("reject/agent_on_a_request", "POST", reject.format("r-reject"), "agent"),
        c("reject/ok", "POST", reject.format("r-reject"), "human"),
        c("reject/ok_again", "POST", reject.format("r-reject"), "human"),
        c("approve/rejected", "POST", approve.format("r-reject"), "human"),
        c("reject/knock", "POST", reject.format("k-reject"), "human"),
        c("reject/knock_again", "POST", reject.format("k-reject"), "human"),
        c("approve/knock_rejected", "POST", approve.format("k-reject"), "human"),
        c(
            "approve/knock_lapsed",
            "POST",
            approve.format("k-lapsed"),
            "human",
            body=_body({"purpose": "Plans"}),
        ),
        c("approve/knock_lapsed_again", "POST", approve.format("k-lapsed"), "human"),
    ]


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    return routes.record(
        root,
        (
            "The Python's local API answering the human's approval routes on a copy of "
            "testdata/data-dir, by token kind, socket and gate: join requests approved, "
            "refused and rejected, and knocks rejected and past their lapse, each decision "
            "read back by the same request again."
        ),
        _setup(root, routes.START),
        _cases(),
    )
