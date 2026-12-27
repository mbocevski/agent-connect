"""What a message says of the instance that sent it
(``testdata/runtime-instance-mark.json``), in the webhook's payload and in what
an MCP agent reads. The runtime delivers a message from each case
(``runtime/src/node/deliveries/tests.rs``)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agentconnect.adapter import Delivery, GroupView
from agentconnect.mcp.tools import BY_NAME, NEW_INSTANCE_NOTE, message_view
from agentconnect.payloads import message_payload

CASES: list[dict[str, Any]] = json.loads(
    (Path(__file__).resolve().parents[2] / "testdata" / "runtime-instance-mark.json").read_text(
        encoding="utf-8"
    )
)["cases"]


def _payload(sender: dict[str, Any]) -> dict[str, Any]:
    body = {"parts": [{"text": "hi"}]}
    delivery = Delivery.from_json(
        {
            "group_id": "g1",
            "msg_id": "m1",
            "kind": "a2a.message",
            "body": body,
            "sender": sender,
            "to": ["*"],
            "addressed_to_me": True,
            "scope": "Deploys",
            "trust_state": {},
            "origin": "agent",
            "hop": 0,
            "inner": {},
        }
    )
    return message_payload(GroupView("g1", "Ops", "Deploys", 3, "free"), delivery)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_every_surface_gives_the_same_sender(case: dict[str, Any]) -> None:
    payload = _payload(case["sender"])
    assert payload["sender"] == case["sender"]
    view = message_view(payload)
    assert view["sender"] == case["sender"]
    new = case["sender"]["new_since_verified"] is True
    assert view.get("sender_note") == (NEW_INSTANCE_NOTE if new else None)


def test_the_agent_is_told_what_the_mark_means() -> None:
    assert "has not confirmed" in NEW_INSTANCE_NOTE
    assert "ask your human to run `agentconnect verify`" in NEW_INSTANCE_NOTE
    assert "new_since_verified" in BY_NAME["agentconnect_wait"].description


@pytest.mark.parametrize("sent", [{}, {"new_since_verified": "no"}, {"new_since_verified": 1}])
def test_a_mark_that_isnt_there_is_unknown(sent: dict[str, Any]) -> None:
    """A runtime from before the field sends none: unknown, never "not new".
    Where it isn't there for a sender that isn't verified there is nothing to
    know; one that can't be read is unknown for every sender."""
    known = {"identity": "ac:v0:p", "instance_id": "1", "display_name": None, **sent}
    for verified, mark in ((True, None), (False, None if sent else False)):
        payload = _payload({**known, "verified": verified})
        assert payload["sender"]["new_since_verified"] is mark
        payload["sender"] = {**known, "verified": verified}
        view = message_view(payload)
        assert view["sender"]["new_since_verified"] is mark
        assert "sender_note" not in view
