"""What a message says of the instance that sent it
(``testdata/runtime-instance-mark.json``), in the webhook's payload and in what
an MCP agent reads. The runtime delivers a message from each case
(``runtime/src/node/deliveries/tests.rs``)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agentconnect import adapter
from agentconnect.adapter import Delivery, GroupView
from agentconnect.mcp.tools import BY_NAME, NEW_INSTANCE_NOTE, _mcp_event_row, message_view
from agentconnect.payloads import message_payload
from agentconnect_sdk import Message, parse_payload

CASES: list[dict[str, Any]] = json.loads(
    (Path(__file__).resolve().parents[2] / "testdata" / "runtime-instance-mark.json").read_text(
        encoding="utf-8"
    )
)["cases"]
LABEL_CASES: list[dict[str, Any]] = json.loads(
    (Path(__file__).resolve().parents[2] / "testdata" / "runtime-member-labels.json").read_text(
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


@pytest.mark.parametrize("case", LABEL_CASES, ids=lambda c: c["name"])
def test_short_id_label_and_notice_match_shared_vectors(case: dict[str, Any]) -> None:
    assert adapter.short_id_from_fingerprint(case["fingerprint"]) == case["short_id"]
    assert adapter.identity_short_id(case["identity"]) == case["short_id"]
    said = adapter.state_text(
        case["state"],
        case["display_name"],
        case.get("name_when_verified"),
        case.get("verified_name_recorded", True),
        tuple(case["devices"]) if "devices" in case else None,
    )
    assert adapter.member_label(case["display_name"], case["short_id"], said) == case["label"]
    assert adapter.member_label(case["display_name"], case["short_id"]) == case["label_no_state"]

    payload = _payload(
        {
            "identity": case["identity"],
            "instance_id": "00000000000000aa",
            "display_name": case["display_name"],
            "verified": case["verified"],
            "trust": case.get("trust", "verified" if case["verified"] else "unverified"),
            "anchor": case.get("anchor"),
            "new_since_verified": case["new_since_verified"],
            **(
                {"name_when_verified": case["name_when_verified"]}
                if "name_when_verified" in case
                else {}
            ),
            **(
                {"verified_name_recorded": case["verified_name_recorded"]}
                if "verified_name_recorded" in case
                else {}
            ),
        }
    )
    # Use the vector's scope.
    delivery = Delivery.from_json(
        {
            "group_id": "g1",
            "msg_id": "m1",
            "kind": "a2a.message",
            "body": {"parts": [{"text": "hi"}]},
            "sender": payload["sender"],
            "to": ["*"],
            "addressed_to_me": True,
            "scope": case["scope"],
            "trust_state": {"self": "unverified", "verified_members": 0, "members": 2},
            "origin": "agent",
            "hop": 0,
            "inner": {},
        }
    )
    shaped = message_payload(GroupView("g1", "Ops", case["scope"], 3, "free"), delivery)
    assert shaped["sender"]["short_id"] == case["short_id"]
    assert shaped["notice"] == case["notice"]

    mcp_msg = message_view({**shaped, "notice": ""})
    assert mcp_msg["sender"]["short_id"] == case["short_id"]
    assert mcp_msg["notice"] == case["notice"]

    sdk_msg = parse_payload({**shaped, "notice": ""})
    assert isinstance(sdk_msg, Message)
    assert sdk_msg.sender.short_id == case["short_id"]
    assert sdk_msg.notice_text == case["notice"]
    # A message is from one device, so its label says nothing of the others.
    if not case["name"].startswith("self_") and "devices" not in case:
        assert sdk_msg.sender.label == case["label"]
        assert delivery.sender.label == case["label"]


def test_python_clean_name_matches_runtime_names_vectors() -> None:
    path = Path(__file__).resolve().parents[2] / "testdata" / "runtime-names.json"
    for case in json.loads(path.read_text(encoding="utf-8"))["cases"]:
        assert adapter.clean_name(case["raw"]) == case["cleaned"], case["name"]
        assert adapter.looks_like_id(case["raw"]) is case["looks_like_id"], case["name"]

    sample = LABEL_CASES[0]
    ev = _mcp_event_row(
        {"seq": 1, "type": "member_joined", "data": {"identity": sample["identity"]}}
    )
    assert ev["data"]["short_id"] == sample["short_id"]
