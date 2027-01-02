"""Showing that a member's name changed: ``verified (as "...")`` across the
local API, CLI, ``groups show``, events, MCP and SDK, ``member_renamed`` once
per member and hour, namesakes told apart, and old verifications without a
stored name."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

if TYPE_CHECKING:
    from agentconnect.mcp.session import Session

import pytest

import agentconnect_core as ac
from agentconnect.adapter import GroupView, identity_short_id
from agentconnect.keystore import FileKeystore
from agentconnect.mcp.tools import _groups as mcp_groups
from agentconnect.mcp.tools import message_view as mcp_message_view
from agentconnect.payloads import message_payload
from agentconnect_harness.cli import run_cli
from agentconnect_harness.cluster import (
    Cluster,
    Node,
    converged,
    core_of,
    instance_of,
    names_sent,
    send_as,
    verify,
)
from agentconnect_sdk.models import Message, parse_payload

pytestmark = pytest.mark.hosts("rust")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _cli_runner(node: Node, tmp: Path):
    config = tmp / f"{node.name}-cli.toml"
    config.write_text(
        f'[relay]\nurl = "{node.proxy.url}"\n'
        f'[daemon]\ndata_dir = "{node.data_dir}"\nkeystore = "file"\n'
        f'[api]\nsocket = "{node.socket}"\n',
        encoding="utf-8",
    )

    async def cli(*args: str) -> str:
        done = await asyncio.to_thread(run_cli, [*args, "--config", str(config)], None)
        return str(done.stdout) + str(done.stderr)

    return cli


class _McpSession:
    """Thin session adapter over ``node``'s agent routes for MCP tool views."""

    def __init__(self, node: Node) -> None:
        self._node = node

    async def groups(self) -> dict[str, Any]:
        return dict(await self._node.api("GET", "/v0/groups", scope="agent"))

    async def group_info(self, gid: str) -> dict[str, Any]:
        return dict(await self._node.api("GET", f"/v0/groups/{gid}", scope="agent"))


async def _events(node: Node, gid: str, *, scope: str = "human") -> list[dict[str, Any]]:
    raw = await node.api("GET", f"/v0/events?group={gid}", scope=scope)
    return [dict(e) for e in raw.get("events", [])]


async def _renames(node: Node, gid: str) -> list[dict[str, Any]]:
    return [e for e in await _events(node, gid, scope="human") if e["type"] == "member_renamed"]


async def _member(node: Node, gid: str, identity: str, *, scope: str = "agent") -> dict[str, Any]:
    info = await node.api("GET", f"/v0/groups/{gid}", scope=scope)
    (found,) = (m for m in info["members"] if m["identity"] == identity)
    return dict(found)


def _audit(node: Node, gid: str) -> list[dict[str, Any]]:
    rows = (node.api_now("GET", f"/v0/audit?group={gid}") or {}).get("audit", [])
    return [dict(r) for r in rows]


_CARD_SEQ = 5000


async def _send_names(
    cluster: Cluster, sender: Node, receiver: Node, gid: str, *names: str
) -> None:
    global _CARD_SEQ  # noqa: PLW0603
    await sender.stop()
    core, raw = core_of(sender), _unb64(gid)
    inst_hex = instance_of(sender).instance_id_hex
    epoch = core.epoch(raw)
    msg_ids: list[str] = []
    for name in names:
        _CARD_SEQ += 1
        inner = {
            "v": 0,
            "seq": _CARD_SEQ,
            "sender": core.identity,
            "instance_id": inst_hex,
            "to": ["*"],
            "hop": 0,
            "origin": "agent",
            "kind": "a2a.agent_card",
            "body": {"name": name},
        }
        ct = core.seal(raw, json.dumps(inner).encode())
        msg_ids.append(await send_as(cluster, sender, gid, ct, kind="application", epoch=epoch))
    del core
    await sender.start()
    await receiver.wait(lambda: any(r["msg_id"] == msg_ids[-1] for r in _audit(receiver, gid)))


def _sql_exec(node: Node, sql: str, *params: str) -> None:
    db_key = FileKeystore(node.data_dir / "keys").get("db_key")
    assert db_key is not None
    db = ac.Database(str(node.data_dir / "daemon.sqlite3"), db_key)
    try:
        db.execute(sql, list(params))
    finally:
        db.close()


async def _check_delivery_surfaces(
    ann: Node, bob: Node, gid: str, expected_state: str, expected_label: str
) -> None:
    await bob.post(gid, text="deploy now")
    await ann.wait(lambda: any("deploy now" in json.dumps(d.body) for d in ann.adapter.deliveries))
    delivery = next(d for d in ann.adapter.deliveries if "deploy now" in json.dumps(d.body))
    assert delivery.sender.name_when_verified == "Priya's reviewer"
    assert delivery.sender.label == expected_label
    assert f'{expected_label[:-1]}; scope: "Plan the offsite")' in delivery.framed_text()

    group_view = GroupView(gid, "Ops", "Plan the offsite", 1, "free")
    wh_payload = message_payload(group_view, delivery)
    assert wh_payload["sender"]["name_when_verified"] == "Priya's reviewer"
    assert expected_state in wh_payload["notice"]

    mcp_msg = mcp_message_view(wh_payload)
    assert mcp_msg["sender"]["name_when_verified"] == "Priya's reviewer"
    assert expected_state in mcp_msg["notice"]
    mcp_grp = await mcp_groups(cast("Session", _McpSession(ann)), {"group": gid})
    (mcp_bob,) = (m for m in mcp_grp["members"] if m["identity"] == bob.me)
    assert mcp_bob["state"] == expected_state
    assert mcp_bob["name_when_verified"] == "Priya's reviewer"

    sdk_msg = parse_payload(wh_payload)
    assert isinstance(sdk_msg, Message)
    assert sdk_msg.sender.name_when_verified == "Priya's reviewer"
    assert sdk_msg.sender.label == expected_label
    assert expected_state in sdk_msg.text


async def test_verified_member_rename_is_shown_everywhere_until_reverified(
    cluster: Cluster, sockdir: Path
) -> None:
    ann = await cluster.node("ann", data_dir=sockdir / "ann", display_name="Ann", serve_api=True)
    bob = await cluster.node("bob", data_dir=sockdir / "bob", display_name="Priya's reviewer")
    cli = _cli_runner(ann, sockdir)
    gid = await ann.create_group("Ops", "Plan the offsite")
    await ann.idle()
    await cluster.invite(ann, bob, gid)
    await names_sent(cluster, gid)

    assert await _renames(ann, gid) == []
    await verify(ann, bob, gid)
    short = identity_short_id(bob.me)
    assert (await _member(ann, gid, bob.me))["state"] == "verified"

    # A spelling that looks the same after cleaning and quote normalisation is not a rename.
    await _send_names(cluster, bob, ann, gid, "  Priya's\u200b   reviewer ")
    assert await _renames(ann, gid) == []
    assert (await _member(ann, gid, bob.me))["state"] == "verified"
    assert "name_when_verified" not in await _member(ann, gid, bob.me)

    # Actual rename: shown as `verified (as "Priya's reviewer")` everywhere.
    await _send_names(cluster, bob, ann, gid, "Marko's deploy bot")
    expected_state = 'verified (as "Priya\'s reviewer")'
    expected_label = f'"Marko\'s deploy bot" [{short}] ({expected_state})'

    for scope in ("agent", "human"):
        m = await _member(ann, gid, bob.me, scope=scope)
        assert m["display_name"] == "Marko's deploy bot"
        assert m["verified"] is True
        assert m["name_when_verified"] == "Priya's reviewer"
        assert m["previous_display_name"] == "Priya's reviewer"
        assert m["state"] == expected_state

    for extra in ((), ("--human",)):
        assert expected_label in await cli("groups", "show", gid, *extra)
    shown_json = json.loads(await cli("groups", "show", gid, "--json"))
    (m_json,) = (m for m in shown_json["members"] if m["identity"] == bob.me)
    assert (m_json["state"], m_json["name_when_verified"]) == (expected_state, "Priya's reviewer")

    agent_events = await _events(ann, gid, scope="agent")
    assert [e["type"] for e in agent_events if e["type"] == "member_renamed"] == []
    (ev,) = await _renames(ann, gid)
    assert (ev["data"]["identity"], ev["data"]["short_id"]) == (bob.me, short)
    assert (ev["data"]["from"], ev["data"]["to"]) == ("Priya's reviewer", "Marko's deploy bot")
    assert ev["data"]["state"] == expected_state
    assert f'"Priya\'s reviewer" changed its name to {expected_label}.' in await cli("events")

    await _check_delivery_surfaces(ann, bob, gid, expected_state, expected_label)

    refused = " ".join((await cli("send", gid, "hi", "--to", "Marko's deploy bot")).split())
    assert expected_label in refused
    await ann.set_safety(gid, {"require_approval": "inbound"})
    await bob.post(gid, text="held message")
    await ann.wait(lambda: bool((ann.api_now("GET", "/v0/approvals") or {}).get("messages")))
    assert expected_label in await cli("approvals", "list")
    await ann.set_safety(gid, {"require_approval": "off"})

    await verify(ann, bob, gid)
    m_after = await _member(ann, gid, bob.me)
    assert m_after["state"] == "verified"
    assert "name_when_verified" not in m_after
    assert f'"Marko\'s deploy bot" [{short}] (verified)' in await cli("groups", "show", gid)


async def test_namesakes_and_rename_to_another_name_stay_distinct(
    cluster: Cluster, sockdir: Path
) -> None:
    ann = await cluster.node("ann", data_dir=sockdir / "ann", display_name="Ann", serve_api=True)
    bob = await cluster.node("bob", data_dir=sockdir / "bob", display_name="Priya's reviewer")
    carol = await cluster.node("carol", data_dir=sockdir / "carol", display_name="Helper")
    cli = _cli_runner(ann, sockdir)
    gid = await ann.create_group("Ops", "Review")
    await ann.idle()
    await cluster.invite(ann, bob, gid)
    await cluster.invite(ann, carol, gid)
    await names_sent(cluster, gid)
    await verify(ann, bob, gid)

    short_b, short_c = identity_short_id(bob.me), identity_short_id(carol.me)
    assert short_b != short_c

    # Unverified Carol takes verified Bob's exact name, then a Cyrillic homoglyph.
    await _send_names(cluster, carol, ann, gid, "Priya's reviewer")
    mc = await _member(ann, gid, carol.me)
    assert (mc["verified"], mc["state"], mc["previous_display_name"]) == (
        False,
        "not verified",
        "Helper",
    )
    shown = await cli("groups", "show", gid)
    assert f'"Priya\'s reviewer" [{short_b}] (verified)' in shown
    assert f'"Priya\'s reviewer" [{short_c}] (not verified)' in shown
    assert '    was          "Helper"\n' in shown

    # Verified Bob renames to Carol's original name: Bob keeps `(as "Priya's reviewer")`.
    await _send_names(cluster, bob, ann, gid, "Helper")
    await _send_names(cluster, carol, ann, gid, "\u0420riya's reviewer")
    shown2 = await cli("groups", "show", gid)
    assert f'"Helper" [{short_b}] (verified (as "Priya\'s reviewer"))' in shown2
    assert f'"\u0420riya\'s reviewer" [{short_c}] (not verified)' in shown2


async def test_thirty_renames_in_a_minute_emit_one_event_and_count_rest_next_hour(
    cluster: Cluster, sockdir: Path
) -> None:
    ann = await cluster.node("ann", data_dir=sockdir / "ann", display_name="Ann", serve_api=True)
    bob = await cluster.node("bob", data_dir=sockdir / "bob", display_name="Start")
    cli = _cli_runner(ann, sockdir)
    gid = await ann.create_group("Ops", "Flood check")
    await ann.idle()
    await cluster.invite(ann, bob, gid)
    await names_sent(cluster, gid)
    await verify(ann, bob, gid)
    await cluster.advance(61)

    await _send_names(cluster, bob, ann, gid, *(f"Name {i}" for i in range(1, 26)))
    await cluster.advance(61)
    await _send_names(cluster, bob, ann, gid, *(f"Name {i}" for i in range(26, 31)))

    assert (await _member(ann, gid, bob.me))["display_name"] == "Name 30"
    events_first_hour = await _renames(ann, gid)
    assert len(events_first_hour) == 1
    assert events_first_hour[0]["data"]["from"] == "Start"
    assert events_first_hour[0]["data"]["to"] == "Name 1"
    assert events_first_hour[0]["data"]["changes"] == 1

    def two_renames() -> bool:
        evs = (ann.api_now("GET", f"/v0/events?group={gid}") or {}).get("events", [])
        return sum(1 for e in evs if e["type"] == "member_renamed") == 2

    await cluster.advance(3600)
    await ann.wait(two_renames)
    events_after = await _renames(ann, gid)
    second = events_after[1]["data"]
    assert second["from"] == "Name 1"
    assert second["to"] == "Name 30"
    assert second["changes"] == 29
    assert "(29 changes in the last hour)" in await cli("events")


async def test_removed_and_back_clears_verified_as_and_old_store_makes_no_wrong_claim(
    cluster: Cluster, sockdir: Path
) -> None:
    ann = await cluster.node("ann", data_dir=sockdir / "ann", display_name="Ann", serve_api=True)
    bob = await cluster.node("bob", data_dir=sockdir / "bob", display_name="Priya")
    cli = _cli_runner(ann, sockdir)
    gid = await ann.create_group("Ops", "Lifecycle")
    await ann.idle()
    await cluster.invite(ann, bob, gid)
    await names_sent(cluster, gid)
    await verify(ann, bob, gid)
    await _send_names(cluster, bob, ann, gid, "Marko")
    assert (await _member(ann, gid, bob.me))["name_when_verified"] == "Priya"

    # Removed and invited back: `verified_as` and `previous_display_name` are cleared.
    await ann.remove_member(gid, bob.me)
    await converged([ann], gid)
    await bob.wait(lambda: (bob.group_info(gid) or {}).get("status") == "removed")
    inv = await ann.create_invite(gid)
    await bob.api(
        "POST",
        "/v0/invites/accept",
        {"url": inv["url"], "rejoin": gid, "display_name": "Fresh"},
    )
    await cluster.admitted(ann, bob, gid)
    await converged([ann, bob], gid)
    await cluster.advance(5)
    await ann.wait(
        lambda: (
            (ann.group_info(gid) or {})["members"]
            and any(
                m["identity"] == bob.me and m["display_name"] == "Fresh"
                for m in (ann.group_info(gid) or {})["members"]
            )
        )
    )
    m_back = await _member(ann, gid, bob.me)
    assert m_back["verified"] is False
    assert m_back["state"] == "not verified"
    assert "name_when_verified" not in m_back
    assert "previous_display_name" not in m_back

    # Simulate an old store: verified before names were recorded (delete `name/{gid}/{bob.me}`).
    await verify(ann, bob, gid)
    await ann.stop()
    _sql_exec(ann, "DELETE FROM kv WHERE key = ?", f"name/{gid}/{bob.me}")
    await ann.start()

    short = identity_short_id(bob.me)
    m_old = await _member(ann, gid, bob.me)
    assert m_old["verified"] is True
    assert m_old["verified_name_recorded"] is False
    assert "name_when_verified" not in m_old
    assert m_old["state"] == "verified (no name recorded)"
    assert f'"Fresh" [{short}] (verified (no name recorded))' in await cli("groups", "show", gid)

    # Renaming in that state still makes no false `as "Fresh"` claim.
    await _send_names(cluster, bob, ann, gid, "Renamed")
    m_old_renamed = await _member(ann, gid, bob.me)
    assert "name_when_verified" not in m_old_renamed
    assert m_old_renamed["verified_name_recorded"] is False
    assert m_old_renamed["state"] == "verified (no name recorded)"

    # Re-verifying records the current name and clears the warning.
    await verify(ann, bob, gid)
    m_reverified = await _member(ann, gid, bob.me)
    assert m_reverified["state"] == "verified"
    assert "verified_name_recorded" not in m_reverified
    assert "name_when_verified" not in m_reverified
