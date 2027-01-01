"""Paused groups on the A2A facade, ``groups show`` and ``group resume``."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from dataclasses import replace
from pathlib import Path
from random import Random
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest
import pytest_asyncio
from a2a.client import Client, ClientConfig, ClientFactory
from a2a.types import (
    AgentCard,
    GetTaskRequest,
    Message,
    Part,
    Role,
    SendMessageRequest,
    StreamResponse,
    TaskState,
    TaskStatusUpdateEvent,
)
from typer.testing import CliRunner

from agentconnect import cli
from agentconnect.a2a_adapter import A2AAdapter, A2AOptions, convert
from agentconnect.adapter import Delivery, Event, GroupView, Sender, identity_short_id
from agentconnect.base64url import b64
from agentconnect.cli_json import SCHEMAS
from agentconnect.shapes import conforms

GID = "Z3JvdXA"
PEER = "ac:v0:peer"
OTHER_PEER = "ac:v0:other"
VIEW = GroupView(GID, "Ops", "Testing", 1, "mention")


class Outbox:
    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []
        self.changed = asyncio.Event()

    async def __call__(self, group_id: str, body: dict[str, Any], **kw: Any) -> str:
        idx = len(self.sent) + 1
        self.sent.append({"group_id": group_id, "body": body, **kw})
        self.changed.set()
        return f"sent-{idx}"

    async def wait_for(self, n: int) -> list[dict[str, Any]]:
        while len(self.sent) < n:
            self.changed.clear()
            await self.changed.wait()
        return self.sent


def send_req(text: str) -> SendMessageRequest:
    return SendMessageRequest(
        message=Message(role=Role.ROLE_USER, message_id=f"u-{text}", parts=[Part(text=text)])
    )


def pause_delivery(
    reason: str = "loop_guard",
    *,
    sender: str = PEER,
    instance: str = "11" * 8,
    reply_to: str | None = None,
) -> Delivery:
    body = {"reason": reason}
    inner: dict[str, Any] = {"kind": "control.pause", "body": body}
    if reply_to is not None:
        inner["reply_to"] = [reply_to]
    return Delivery(
        group_id=GID,
        msg_id=f"pause-{reason}-{sender}-{instance}-{reply_to}",
        kind="control.pause",
        body=body,
        sender=Sender(sender, instance, "peer", True),
        to=["*"],
        addressed_to_me=False,
        scope="Testing",
        trust_state={"self": "verified", "verified_members": 2, "members": 3},
        origin="agent",
        hop=21,
        inner=inner,
    )


def message_delivery(reply_to: str, text: str) -> Delivery:
    body = convert.to_json(convert.agent_text(text, GID))
    return Delivery(
        group_id=GID,
        msg_id=f"msg-{reply_to}",
        kind="a2a.message",
        body=body,
        sender=Sender(PEER, "11" * 8, "peer", True),
        to=["*"],
        addressed_to_me=True,
        scope="Testing",
        trust_state={"self": "verified", "verified_members": 2, "members": 3},
        origin="agent",
        hop=2,
        inner={"kind": "a2a.message", "body": body, "reply_to": [reply_to]},
    )


def status_delivery(reply_to: str, state: TaskState) -> Delivery:
    event = TaskStatusUpdateEvent(task_id="theirs", context_id=GID)
    event.status.state = state
    body = convert.to_json(event)
    d = message_delivery(reply_to, "")
    inner = {"kind": "a2a.task_status", "body": body, "reply_to": [reply_to]}
    return replace(d, msg_id=f"s-{reply_to}", kind="a2a.task_status", body=body, inner=inner)


async def collect(stream: AsyncIterator[StreamResponse]) -> list[StreamResponse]:
    return [e async for e in stream]


@pytest_asyncio.fixture
async def setup(tmp_path: Path) -> AsyncIterator[tuple[A2AAdapter, Outbox, Client, Client]]:
    adapter = A2AAdapter(A2AOptions(facade_port=0, data_dir=tmp_path, reply_timeout=600.0))
    outbox = Outbox()
    await adapter.on_outbound(outbox)
    assert adapter.facade is not None
    http = httpx.AsyncClient(headers={"Authorization": f"Bearer {adapter.facade_token}"})
    card = AgentCard(name="x")
    card.supported_interfaces.add(
        url=adapter.facade.url(GID, PEER), protocol_binding="JSONRPC", protocol_version="1.0"
    )
    card.capabilities.streaming = True
    stream_client = ClientFactory(ClientConfig(httpx_client=http, streaming=True)).create(card)
    plain_client = ClientFactory(ClientConfig(httpx_client=http, streaming=False)).create(card)
    try:
        yield adapter, outbox, stream_client, plain_client
    finally:
        await http.aclose()
        await adapter.aclose()


async def test_waiting_and_new_facade_calls_follow_own_guard_and_awaited_peer(
    setup: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter, outbox, stream_client, plain_client = setup

    # 1. A pause from another member (or without reply_to) leaves a waiting call alone;
    # a pause from PEER answering sent-1 ends it at once as TASK_STATE_REJECTED.
    waiting_plain = asyncio.ensure_future(collect(plain_client.send_message(send_req("turn-1"))))
    await asyncio.wait_for(outbox.wait_for(1), 5)
    bystander = pause_delivery("human", sender=OTHER_PEER, reply_to="sent-1")
    unlinked = pause_delivery("human", sender=PEER, reply_to=None)
    await adapter.deliver(VIEW, bystander.sender, bystander.to, bystander)
    await adapter.deliver(VIEW, unlinked.sender, unlinked.to, unlinked)
    assert not waiting_plain.done()

    direct_pause = pause_delivery("peer-custom-word", sender=PEER, reply_to="sent-1")
    await adapter.deliver(VIEW, direct_pause.sender, direct_pause.to, direct_pause)
    (resp,) = await asyncio.wait_for(waiting_plain, 5)
    assert resp.task.status.state == TaskState.TASK_STATE_REJECTED
    text = resp.task.status.message.parts[0].text
    assert "peer-custom-word" not in text
    assert text == f"the group is paused; a person lifts it with `agentconnect group resume {GID}`"

    # 2. This node's own guard ends no waiting call, even when it tripped on a
    # message that names the call.
    waiting_stream = asyncio.ensure_future(collect(stream_client.send_message(send_req("turn-2"))))
    await asyncio.wait_for(outbox.wait_for(2), 5)
    own = {"msg_id": "m-21", "sender": PEER, "hop": 21, "max_agent_turns": 20}
    await adapter.on_event(
        VIEW, Event("loop_guard", GID, {**own, "reply_to": ["sent-2"]}, event_id="ev-own-2")
    )
    assert not waiting_stream.done()
    answer = message_delivery("sent-2", "answered")
    await adapter.deliver(VIEW, answer.sender, answer.to, answer)
    events = await asyncio.wait_for(waiting_stream, 5)
    assert events[-1].message.parts[0].text == "answered"

    # 3. When the runtime says the call's own hop is past the limit, the call is
    # refused before sending, with the runtime's words.
    expected = "past the limit"
    monkeypatch.setattr(adapter, "facade_pause", lambda _gid: expected)
    before = len(outbox.sent)
    (refused,) = await collect(plain_client.send_message(send_req("after-pause")))
    assert len(outbox.sent) == before
    assert refused.task.status.state == TaskState.TASK_STATE_REJECTED
    assert refused.task.status.message.parts[0].text == expected


@pytest.mark.parametrize(
    "state", [TaskState.TASK_STATE_INPUT_REQUIRED, TaskState.TASK_STATE_AUTH_REQUIRED]
)
async def test_a_refused_or_paused_follow_up_leaves_its_task_open(
    setup: Any, monkeypatch: pytest.MonkeyPatch, state: TaskState
) -> None:
    adapter, outbox, _, client = setup

    async def deliver(d: Delivery) -> None:
        await adapter.deliver(VIEW, d.sender, d.to, d)

    def follow_up(text: str) -> asyncio.Future[list[StreamResponse]]:
        request = send_req(text)
        request.message.task_id = task_id
        return asyncio.ensure_future(collect(client.send_message(request)))

    first = asyncio.ensure_future(collect(client.send_message(send_req("first"))))
    await asyncio.wait_for(outbox.wait_for(1), 5)
    await deliver(status_delivery("sent-1", state))
    task_id = (await asyncio.wait_for(first, 5))[-1].task.id

    # Refused before it is sent.
    with monkeypatch.context() as patched:
        patched.setattr(adapter, "facade_pause", lambda _gid: "past the limit")
        refused = (await asyncio.wait_for(follow_up("early"), 5))[-1].task
    assert (refused.id, refused.status.state) == (task_id, state)
    assert refused.status.message.parts[0].text == "past the limit"
    assert len(outbox.sent) == 1

    # Sent, then ended by the asked member's pause.
    paused = follow_up("again")
    await asyncio.wait_for(outbox.wait_for(2), 5)
    await deliver(pause_delivery("human", reply_to="sent-2"))
    after = (await asyncio.wait_for(paused, 5))[-1].task
    assert (after.id, after.status.state) == (task_id, state)
    assert "paused by a person" in after.status.message.parts[0].text

    # The task goes on.
    last = follow_up("more")
    await asyncio.wait_for(outbox.wait_for(3), 5)
    assert outbox.sent[2]["body"]["taskId"] == "theirs"
    await deliver(status_delivery("sent-3", TaskState.TASK_STATE_COMPLETED))
    done = (await asyncio.wait_for(last, 5))[-1].task
    assert (done.id, done.status.state) == (task_id, TaskState.TASK_STATE_COMPLETED)


async def test_pause_after_follow_up_reached_working_ends_rejected(setup: Any) -> None:
    adapter, outbox, stream_client, plain_client = setup

    async def deliver(d: Delivery) -> None:
        await adapter.deliver(VIEW, d.sender, d.to, d)

    first = asyncio.ensure_future(collect(plain_client.send_message(send_req("first"))))
    await asyncio.wait_for(outbox.wait_for(1), 5)
    await deliver(status_delivery("sent-1", TaskState.TASK_STATE_INPUT_REQUIRED))
    task_id = (await asyncio.wait_for(first, 5))[-1].task.id

    req = send_req("answer")
    req.message.task_id = task_id
    turn = asyncio.ensure_future(collect(stream_client.send_message(req)))
    await asyncio.wait_for(outbox.wait_for(2), 5)
    await deliver(status_delivery("sent-2", TaskState.TASK_STATE_WORKING))
    await deliver(pause_delivery("human", reply_to="sent-2"))
    events = await asyncio.wait_for(turn, 5)
    states = [e.status_update.status.state for e in events if e.HasField("status_update")]
    assert states == [TaskState.TASK_STATE_WORKING, TaskState.TASK_STATE_REJECTED]
    stored = await plain_client.get_task(GetTaskRequest(id=task_id))
    assert stored.status.state == TaskState.TASK_STATE_REJECTED


def _mock_cli_api(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[dict[str, Any], list[tuple[bool, str, str, Any]]]:
    group_data: dict[str, Any] = {
        "group_id": GID,
        "name": "Ops",
        "purpose": "Testing",
        "status": "active",
        "epoch": 2,
        "policy": {"require_verified": False},
        "out_of_sync": False,
        "out_of_sync_reason": None,
        "stale": False,
        "adapters": None,
        "delivers_to": ["a2a"],
        "delivery_held": False,
        "trust_state": {"self": "verified", "verified_members": 1, "auto_members": 0, "members": 2},
        "close_pending": False,
        "paused": {"by": "self", "reason": "loop_guard", "since": 1_740_000_000},
        "leaving": None,
        "mismatch_leave": None,
        "own_key": {"renewed_at": 1_740_000_000, "overdue": False, "weekly": False, "paused": None},
        "changes_unseen": None,
        "policy_summary": {
            "invite": "owner",
            "remove": "owner",
            "max_members": 50,
            "max_agent_turns": 20,
            "freshness": None,
        },
        "floor": {
            "mode": "free",
            "pinned": False,
            "moderator": None,
            "effective_moderator": None,
            "holder": None,
        },
        "pending_leaves": [],
        "members": [],
        "agent_cards": {},
    }
    sent_calls: list[tuple[bool, str, str, Any]] = []

    def make_api(*_a: Any, human: bool = False, **_kw: Any) -> MagicMock:
        api = MagicMock()

        def request(method: str, path: str, body: Any = None) -> dict[str, Any]:
            sent_calls.append((human, method, path, body))
            if path == "/v0/groups":
                return {
                    "groups": [
                        {
                            "group_id": GID,
                            "name": "Ops",
                            "status": "active",
                            "epoch": 2,
                            "members": 2,
                            "out_of_sync": False,
                            "stale": False,
                        }
                    ]
                }
            if path == "/v0/approvals":
                return {"approvals": [], "messages": []}
            if method == "POST" and path == f"/v0/groups/{GID}/messages":
                return {"msg_id": "m-resume-1", "status": "queued"}
            return group_data

        api.request.side_effect = request
        return api

    monkeypatch.setattr(cli, "connect", make_api)
    return group_data, sent_calls


def test_groups_show_paused_output(monkeypatch: pytest.MonkeyPatch, rng: Random) -> None:
    group_data, _ = _mock_cli_api(monkeypatch)
    runner = CliRunner()

    plain = runner.invoke(cli.app, ["groups", "show", GID])
    assert plain.exit_code == 0, plain.output
    when = cli._when(1_740_000_000)
    assert f"Paused    loop guard (20 agent turns) since {when}" in plain.output
    assert "A new conversation whose turn count is within the limit still works." in plain.output
    assert "Your calls to other members still work." not in plain.output
    assert f"Lift with `agentconnect group resume {GID}`." in plain.output

    as_json = runner.invoke(cli.app, ["groups", "show", GID, "--json"])
    assert as_json.exit_code == 0, as_json.output
    parsed = json.loads(as_json.output)
    assert conforms(parsed, SCHEMAS["groups show"])
    assert parsed["paused"] == {"by": "self", "reason": "loop_guard", "since": 1_740_000_000}

    # A member's pause: its name (cleaned and quoted, so that it can't pass for the
    # short id) and its short id, or only the short id if it isn't in the list. No
    # state: nobody knows any more which device it was. Only when another member
    # besides the one that paused is in the group do other calls work.
    gone = "ac:v0:" + b64(rng.randbytes(32))
    group_data["paused"] = {"by": gone, "reason": "human", "since": None}
    peer_plain = runner.invoke(cli.app, ["groups", "show", GID])
    short = identity_short_id(gone)
    assert f"Paused    reported by [{short}] (no name) (by a person)" in peer_plain.output
    group_data["paused"]["by"] = PEER
    assert "Your calls to other members still work." not in peer_plain.output
    fingerprint = "-".join(["cd59", "3c15", "df4c", "cccc", "0011", "2233", "4455", "6677"])
    member = {
        "identity": PEER,
        "display_name": 'Bo"b\u202e',
        "display_name_verified": False,
        "fingerprint": fingerprint,
        "role": "member",
        "self": False,
        "verified": True,
        "instances": [],
    }
    self_member = {**member, "identity": "ac:v0:me", "display_name": "Me", "self": True}
    group_data["members"] = [self_member, member]
    named = runner.invoke(cli.app, ["groups", "show", GID])
    assert """Paused    reported by "Bo'b" [cd59-3c15-df4c-cccc] (by a person)""" in named.output
    assert "Your calls to other members still work." not in named.output
    # A long line is wrapped, and never inside the name.
    member["display_name"] = long = " ".join(["Reviewer"] * 8)
    wrapped = runner.invoke(cli.app, ["groups", "show", GID]).output.splitlines()
    at = wrapped.index(f'Paused    reported by "{long}"')
    assert wrapped[at + 1].strip() == "[cd59-3c15-df4c-cccc] (by a person)"
    member["display_name"] = None
    group_data["members"] = [self_member, member, {**member, "identity": OTHER_PEER}]
    unnamed = runner.invoke(cli.app, ["groups", "show", GID])
    assert "Paused    reported by [cd59-3c15-df4c-cccc] (no name) (by a person)" in unnamed.output
    assert "Your calls to other members still work." in unnamed.output
    assert (
        "A new conversation whose turn count is within the limit still works." not in unnamed.output
    )


def test_group_resume_command(monkeypatch: pytest.MonkeyPatch) -> None:
    group_data, sent_calls = _mock_cli_api(monkeypatch)
    runner = CliRunner()

    res_plain = runner.invoke(cli.app, ["group", "resume", GID])
    assert res_plain.exit_code == 0, res_plain.output
    assert f"Resumed {GID} (m-resume-1)" in res_plain.output
    assert sent_calls[-1] == (
        True,
        "POST",
        f"/v0/groups/{GID}/messages",
        {"kind": "control.resume", "body": {}},
    )

    res_json = runner.invoke(cli.app, ["group", "resume", GID, "--json"])
    assert res_json.exit_code == 0, res_json.output
    res_data = json.loads(res_json.output)
    assert conforms(res_data, SCHEMAS["group resume"])
    assert res_data == {"group_id": GID, "msg_id": "m-resume-1", "was_paused": True}

    group_data["paused"] = None
    unpaused_plain = runner.invoke(cli.app, ["group", "resume", GID])
    assert unpaused_plain.exit_code == 0, unpaused_plain.output
    assert "turn count starts again" in unpaused_plain.output
    assert "wasn't shown as paused" in unpaused_plain.output
