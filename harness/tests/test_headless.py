"""The headless adapter and the Python SDK against real daemons.

The webhook adapter POSTs to the SDK's receiver; the SSE hub feeds the SDK's
stream consumer. Replies go back through the local API with the agent token.
"""

from __future__ import annotations

import asyncio
import json
import random
import secrets
from pathlib import Path
from typing import Any

import httpx
import pytest

from agentconnect.adapter import Delivery
from agentconnect.adapter import Event as AdapterEvent
from agentconnect.relay import b64, unb64
from agentconnect.sse import SseAdapter
from agentconnect_harness.cluster import WAIT, Cluster, Node, advance_until
from agentconnect_harness.directory import DirectoryProcess
from agentconnect_harness.headless import Headless, headless
from agentconnect_harness.hosted_node import HostedNode
from agentconnect_harness.rust_node import socket_request
from agentconnect_harness.twin import dump
from agentconnect_sdk import AgentConnect, AgentConnectError, Event, Group, Message, TaskState


async def pair(cluster: Cluster, sockdir: Path, **kw: Any) -> tuple[Node, Headless, str]:
    """Alice (plain daemon) and Bob (headless), joined in one group."""
    alice = await cluster.node("alice", serve_api=True, data_dir=sockdir / "alice")
    gid = await alice.create_group("Ops", "Plan the offsite")
    await alice.idle()
    bob = await headless(cluster, "bob", sockdir, **kw)
    # Bob's webhook may be down (started=False): its events wait.
    bob.node.events_may_fail = not kw.get("started", True)
    await cluster.invite(alice, bob.node, gid)
    return alice, bob, gid


async def say(alice: Node, gid: str, text: str, **more: Any) -> str:
    """Send as Alice's agent; the message's id."""
    body = {"body": {"text": text}, **more}
    sent = await alice.api("POST", f"/v0/groups/{gid}/messages", body, scope="agent")
    return str(sent["msg_id"])


def received(node: Node, kind: str = "a2a.message") -> list[Delivery]:
    return [d for d in node.adapter.deliveries if d.kind == kind]


async def test_a_message_triggers_the_handler_and_the_reply_carries_hop(
    cluster: Cluster, sockdir: Path
) -> None:
    alice, bob, gid = await pair(cluster, sockdir)
    seen: list[Message] = []

    @bob.sdk.on_message
    async def handle(msg: Message, group: Group) -> None:
        seen.append(msg)
        if msg.addressed_to_me:
            await group.reply(msg, f"echo {msg.raw_text}")

    sent = await say(alice, gid, "ping")
    await alice.adapter.wait_for(lambda: bool(received(alice)), WAIT)
    (msg,) = seen
    assert msg.msg_id == sent
    assert msg.untrusted
    assert msg.scope == "Plan the offsite"
    assert msg.sender.identity == alice.me
    assert msg.addressed_to_me
    assert msg.group.id == gid
    assert msg.trust_state.members == 2
    assert msg.raw_text == "ping"
    (answer,) = received(alice)
    assert answer.body["parts"] == [{"text": "echo ping"}]
    assert answer.inner["reply_to"] == [sent]
    assert answer.hop == 2  # SPEC 10.3: one more than the message replied to
    # SPEC 9.3: to the whole group, addressed to the requester.
    assert (answer.to, answer.inner["addressee"], answer.addressed_to_me) == (
        ["*"],
        [alice.me],
        True,
    )
    await bob.close()


async def test_addressee_reaches_the_sdk_and_triggers_only_who_it_names(
    cluster: Cluster, sockdir: Path
) -> None:
    alice, bob, gid = await pair(cluster, sockdir)
    carol = await cluster.node("carol")
    await cluster.invite(alice, carol, gid)
    seen: list[Message] = []

    @bob.sdk.on_message
    async def handle(msg: Message, group: Group) -> None:
        seen.append(msg)
        if msg.addressed_to_me:
            await group.reply(msg, "for alice")

    # Alice's agent names Bob as the addressee of a message to everyone.
    sent = await say(alice, gid, "bob, you", addressee=[bob.node.me])
    await carol.adapter.wait_for(lambda: bool(received(carol)), WAIT)
    assert not received(carol)[0].addressed_to_me
    await alice.adapter.wait_for(lambda: bool(received(alice)), WAIT)
    (msg,) = [m for m in seen if m.msg_id == sent]
    assert msg.addressee == (bob.node.me,)
    assert msg.addressed_to_me
    # Bob's answer reaches Carol as context only.
    await carol.adapter.wait_for(lambda: len(received(carol)) == 2, WAIT)
    answer = received(carol)[1]
    assert answer.sender.identity == bob.node.me
    assert not answer.addressed_to_me
    await bob.close()


async def test_task_status_and_artifact_replies(cluster: Cluster, sockdir: Path) -> None:
    alice, bob, gid = await pair(cluster, sockdir)

    @bob.sdk.on_message
    async def handle(msg: Message, group: Group) -> None:
        await group.reply_status(msg, TaskState.WORKING, "on it", task_id="t1")
        await group.reply_artifact(msg, "the plan", name="plan", task_id="t1")
        await group.reply_status(msg, TaskState.COMPLETED, task_id="t1")

    await say(alice, gid, "make a plan")
    await alice.adapter.wait_for(lambda: len(received(alice, "a2a.task_status")) == 2, WAIT)
    await alice.adapter.wait_for(lambda: bool(received(alice, "a2a.task_artifact")), WAIT)
    states = [d.body["status"]["state"] for d in received(alice, "a2a.task_status")]
    assert states == ["TASK_STATE_WORKING", "TASK_STATE_COMPLETED"]
    (artifact,) = received(alice, "a2a.task_artifact")
    assert artifact.body["artifact"]["parts"] == [{"text": "the plan"}]
    assert {d.hop for d in received(alice, "a2a.task_status")} == {2}
    await bob.close()


@pytest.mark.parametrize("over", ["tcp", "socket"])
async def test_messages_queue_while_the_webhook_is_down_and_arrive_in_order(
    cluster: Cluster, sockdir: Path, over: str
) -> None:
    alice, bob, gid = await pair(cluster, sockdir, started=False, hook_socket=over == "socket")
    handled: list[str] = []
    done = asyncio.Event()

    @bob.sdk.on_message
    async def handle(msg: Message, _group: Group) -> None:
        handled.append(msg.raw_text)
        if len(handled) == 3:
            done.set()

    for text in ("one", "two", "three"):
        await say(alice, gid, text)
    await bob.node.wait(lambda: bob.node.runtime.status()["inbox_pending"] == 3)
    assert handled == []

    # The first ack is lost: the handler ran, the daemon got a 500.
    await bob.up()
    assert bob.receiver is not None
    real = bob.sdk.dispatch
    lost: list[str] = []

    async def lossy(payload: dict[str, Any]) -> str:
        result = await real(payload)
        if not lost:
            lost.append(str(payload["msg_id"]))
            msg = "ack lost"
            raise RuntimeError(msg)
        return result

    bob.receiver._dispatch = lossy
    await advance_until(cluster.advance, 300, done.is_set)
    assert handled == ["one", "two", "three"]  # in order, none twice
    assert len(lost) == 1
    await bob.node.wait(lambda: bob.node.runtime.status()["inbox_pending"] == 0)
    await bob.close()


async def test_events_reach_the_sdk_once_with_their_ids(cluster: Cluster, sockdir: Path) -> None:
    alice, bob, gid = await pair(cluster, sockdir)
    events: list[Event] = []

    @bob.sdk.on_event
    async def on_event(event: Event, group: Group | None) -> None:
        events.append(event)

    carol = await cluster.node("carol")
    await cluster.invite(alice, carol, gid)
    await bob.node.wait(lambda: any(e.type == "member_joined" for e in events))
    ids = [e.event_id for e in events]
    assert len(ids) == len(set(ids))
    assert all(e.untrusted and e.event_id for e in events)
    joined = next(e for e in events if e.type == "member_joined")
    assert joined.group is not None
    assert joined.group.id == gid
    await bob.close()


@pytest.mark.parametrize("over", ["unix", "tcp"])
async def test_sse_streams_resume_after_a_disconnect(
    cluster: Cluster, sockdir: Path, over: str
) -> None:
    alice, bob, gid = await pair(cluster, sockdir, mode="sse", tcp=over == "tcp")
    handled: list[str] = []
    after_m1: list[str | None] = []

    @bob.sdk.on_message
    async def handle(msg: Message, _group: Group) -> None:
        if msg.raw_text == "m2":  # what was handed over before it: up to m1
            after_m1.append(bob.sdk.last_event_id)
        handled.append(msg.raw_text)

    stream = asyncio.create_task(bob.sdk.stream())
    await bob.listening(1)
    await say(alice, gid, "m1")
    await say(alice, gid, "m2")
    await advance_until(cluster.advance, 1, lambda: len(handled) == 2)
    stream.cancel()
    await asyncio.gather(stream, return_exceptions=True)
    await bob.listening(0)

    # Nobody listens: the daemon keeps m3 in its queue and retries.
    await say(alice, gid, "m3")
    if not isinstance(
        bob.node, HostedNode
    ):  # there it may still go to the closed stream, for the resume
        await bob.node.wait(lambda: bob.node.runtime.status()["inbox_pending"] == 1)
    stream = asyncio.create_task(bob.sdk.stream())  # resumes with Last-Event-ID
    await bob.listening(1)
    await advance_until(cluster.advance, 300, lambda: len(handled) == 3)
    assert handled == ["m1", "m2", "m3"]

    # A second consumer that only got as far as m1 resumes from there.
    other = AgentConnect(
        data_dir=bob.node.config.data_dir,
        socket=None if over == "tcp" else bob.socket,
        tcp_port=bob.node.config.api_tcp_port if over == "tcp" else None,
    )
    replayed: list[str] = []
    again = asyncio.Event()

    @other.on_message
    async def collect(msg: Message, _group: Group) -> None:
        replayed.append(msg.raw_text)
        again.set()

    second = asyncio.create_task(other.stream(last_event_id=after_m1[0]))
    while len(replayed) < 2:
        again.clear()
        await asyncio.wait_for(again.wait(), WAIT)
    assert replayed == ["m2", "m3"]
    for task in (stream, second):
        task.cancel()
    await asyncio.gather(stream, second, return_exceptions=True)
    await other.aclose()
    await bob.close()


async def test_sse_resume_survives_a_daemon_restart(cluster: Cluster, sockdir: Path) -> None:
    alice, bob, gid = await pair(cluster, sockdir, mode="sse")
    handled: list[str] = []
    after_m1: list[str | None] = []

    @bob.sdk.on_message
    async def handle(msg: Message, _group: Group) -> None:
        if msg.raw_text == "m2":  # what was handed over before it: up to m1
            after_m1.append(bob.sdk.last_event_id)
        handled.append(msg.raw_text)

    stream = asyncio.create_task(bob.sdk.stream())
    await bob.listening(1)
    await say(alice, gid, "m1")
    await say(alice, gid, "m2")
    await advance_until(cluster.advance, 1, lambda: len(handled) == 2)
    stream.cancel()
    await asyncio.gather(stream, return_exceptions=True)
    await bob.listening(0)

    # The daemon goes down and comes back; the feed is in its database.
    await bob.stop()
    await bob.start(sockdir)

    resumed = AgentConnect(data_dir=bob.node.config.data_dir, socket=bob.socket)
    replayed: list[str] = []
    again = asyncio.Event()

    @resumed.on_message
    async def collect(msg: Message, _group: Group) -> None:
        replayed.append(msg.raw_text)
        again.set()

    task = asyncio.create_task(resumed.stream(last_event_id=after_m1[0]))
    while not replayed:
        again.clear()
        await asyncio.wait_for(again.wait(), WAIT)
    assert replayed == ["m2"]
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    await resumed.aclose()
    await bob.close()


async def test_sse_filters_by_group_and_refuses_without_the_adapter(
    cluster: Cluster, sockdir: Path
) -> None:
    alice, bob, gid = await pair(cluster, sockdir, mode="sse")
    with pytest.raises(AgentConnectError) as info:
        await bob.sdk.stream("no-such-group")
    assert (info.value.status, info.value.code) == (404, "not_found")

    other = await alice.create_group("Other", "Elsewhere")
    await alice.idle()
    seen: list[str] = []
    got = asyncio.Event()

    @bob.sdk.on_message
    async def handle(msg: Message, _group: Group) -> None:
        seen.append(msg.raw_text)
        got.set()

    stream = asyncio.create_task(bob.sdk.stream(gid))
    await bob.listening(1)
    await say(alice, gid, "for the stream")
    await advance_until(cluster.advance, 1, got.is_set)
    assert seen == ["for the stream"]
    stream.cancel()
    await asyncio.gather(stream, return_exceptions=True)
    assert other != gid
    await bob.close()

    plain = await cluster.node("plain")
    server_sdk = await headless(cluster, "hook", sockdir)
    with pytest.raises(AgentConnectError) as info:
        await server_sdk.sdk.stream()
    assert (info.value.status, info.value.code) == (409, "no_sse_adapter")
    assert plain.me != alice.me
    await server_sdk.close()


async def test_the_json_events_log_filters_by_group_and_carries_event_ids(
    cluster: Cluster, sockdir: Path
) -> None:
    _alice, bob, gid = await pair(cluster, sockdir)
    other = await bob.node.create_group("Other", "Elsewhere")
    await bob.node.idle()
    everything = (await bob.sdk._request("GET", "/v0/events"))["events"]
    mine = (await bob.sdk._request("GET", f"/v0/events?group={gid}"))["events"]
    assert mine
    assert {e["group_id"] for e in mine} == {gid}
    assert len(mine) < len(everything) or other not in {e["group_id"] for e in everything}
    assert all(e["event_id"] for e in everything)
    await bob.close()


async def test_the_sdk_cannot_do_human_only_things(cluster: Cluster, sockdir: Path) -> None:
    alice, bob, gid = await pair(cluster, sockdir)
    with pytest.raises(AgentConnectError) as info:
        await bob.sdk._request("POST", f"/v0/groups/{gid}/members/{alice.me}/verify", {})
    assert (info.value.status, info.value.code) == (403, "human_only")
    with pytest.raises(AgentConnectError) as info:
        await bob.sdk._request("POST", "/v0/approvals/x/approve", {})
    assert info.value.code == "human_only"
    await bob.sdk.group(gid).send("allowed", to=["*"])
    with pytest.raises(AgentConnectError) as info:
        await bob.sdk._request(
            "POST", f"/v0/groups/{gid}/messages", {"kind": "control.resume", "body": {}}
        )
    assert info.value.code == "human_only"
    await bob.close()


async def test_a_wrong_token_is_refused(cluster: Cluster, sockdir: Path) -> None:
    alice, bob, _gid = await pair(cluster, sockdir)
    bad = AgentConnect(
        data_dir=bob.node.config.data_dir,
        socket=bob.socket,
        token=secrets.token_urlsafe(8),
    )
    with pytest.raises(AgentConnectError) as info:
        await bad.status()
    assert info.value.status == 401
    await bad.aclose()
    async with httpx.AsyncClient(
        transport=httpx.AsyncHTTPTransport(uds=str(bob.socket)), base_url="http://x"
    ) as c:
        resp = await c.get("/v0/events", headers={"accept": "text/event-stream"})
    assert resp.status_code == 401
    assert alice.me != ""
    await bob.close()


# It publishes on the Python stream hub itself. On the node, Rust tests cover it: the
# hub in a_subscriber_waits_for_its_next_item_and_ends_once_it_overflowed, the
# connection in a_client_that_stops_reading_loses_its_stream_at_the_write_deadline.
@pytest.mark.hosts("daemon")
async def test_a_stream_too_slow_to_keep_up_is_ended_for_a_resume(
    cluster: Cluster, sockdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A client that stops reading falls more than SUBSCRIBER_QUEUE events
    # behind: the daemon drops it and ends the stream once what was queued
    # is written, so the client reconnects with Last-Event-ID. A short queue and
    # events larger than the socket's buffer get there with few events: each
    # one is a database commit, and 4096 of them took seconds.
    queue = 8
    monkeypatch.setattr("agentconnect.sse.SUBSCRIBER_QUEUE", queue)
    h = await headless(cluster, "slow", sockdir, mode="sse")
    hub = h.node.daemon.adapters["sse"]
    assert isinstance(hub, SseAdapter)
    token = h.node.token("agent")
    reader, writer = await asyncio.open_unix_connection(str(h.socket))
    writer.write(
        b"GET /v0/events HTTP/1.1\r\nhost: localhost\r\naccept: text/event-stream\r\n"
        + f"authorization: Bearer {token}\r\n\r\n".encode()
    )
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b": connected\n\n"), WAIT)
    assert head.startswith(b"HTTP/1.1 200")
    published = 4 * queue
    for i in range(published):
        await hub.on_event(
            None, AdapterEvent("epoch_changed", None, {"n": i, "pad": "x" * 65_536}, f"e{i}")
        )
    got = await asyncio.wait_for(reader.read(-1), WAIT)  # until the daemon closes it
    writer.close()
    frames = got.count(b"\nid: ") + got.startswith(b"id: ")
    assert 0 < frames < published
    await h.close()


async def test_the_text_shorthand_is_an_a2a_message(cluster: Cluster, sockdir: Path) -> None:
    """``agentconnect send`` posts ``text``; the daemon wraps it (SPEC 7.2)."""
    alice, bob, gid = await pair(cluster, sockdir)
    await bob.sdk._request("POST", f"/v0/groups/{gid}/messages", {"text": "hello"})
    await alice.adapter.wait_for(lambda: bool(received(alice)), WAIT)
    (agent_msg,) = received(alice)
    assert agent_msg.body["role"] == "ROLE_AGENT"
    assert agent_msg.body["parts"] == [{"text": "hello"}]
    assert agent_msg.body["contextId"] == gid
    assert agent_msg.body["messageId"]
    assert alice.adapter.texts(gid) == ["hello"]

    human_token = (bob.node.config.data_dir / "human-token").read_text().strip()
    async with httpx.AsyncClient(
        transport=httpx.AsyncHTTPTransport(uds=str(bob.socket)), base_url="http://x"
    ) as c:
        resp = await c.post(
            f"/v0/groups/{gid}/messages",
            json={"text": "from the human"},
            headers={"authorization": f"Bearer {human_token}"},
        )
    assert resp.status_code == 200
    await alice.adapter.wait_for(lambda: len(received(alice)) == 2, WAIT)
    assert received(alice)[1].body["role"] == "ROLE_USER"
    assert received(alice)[1].origin == "human"
    await bob.close()


async def test_nothing_is_written_to_the_feed_without_the_sse_adapter(
    cluster: Cluster, sockdir: Path
) -> None:
    alice, bob, gid = await pair(cluster, sockdir)  # webhook
    handled = asyncio.Event()

    @bob.sdk.on_message
    async def handle(_msg: Message, _group: Group) -> None:
        handled.set()

    await say(alice, gid, "hello")
    await asyncio.wait_for(handled.wait(), WAIT)
    await bob.close()
    # Read once both have stopped: every audience's feed, and the ids it ever gave.
    for node in (bob.node, alice):
        await node.stop()
        kept = dump(node.config.data_dir, ["feed", "feed_restricted", "sqlite_sequence"])
        assert kept["feed"] == kept["feed_restricted"] == []
        assert not {r["name"] for r in kept["sqlite_sequence"]} & {
            "feed",
            "feed_restricted",
        }


async def test_sse_resume_past_the_retention_window_gets_a_gap_event(
    cluster: Cluster, sockdir: Path
) -> None:
    alice, bob, gid = await pair(cluster, sockdir, mode="sse", sse_retention=60)
    handled: list[str] = []
    before: list[str | None] = []

    @bob.sdk.on_message
    async def handle(msg: Message, _group: Group) -> None:
        before.append(bob.sdk.last_event_id)
        handled.append(msg.raw_text)

    stream = asyncio.create_task(bob.sdk.stream())
    await bob.listening(1)
    await say(alice, gid, "m1")
    await advance_until(
        cluster.advance, 1, lambda: bool(handled) and bob.sdk.last_event_id != before[0]
    )
    first_id = int(bob.sdk.last_event_id or 0)
    stream.cancel()
    await asyncio.gather(stream, return_exceptions=True)
    await bob.listening(0)

    # Inside the window the items survive a restart.
    await bob.stop()
    await bob.start(sockdir)
    within = AgentConnect(data_dir=bob.node.config.data_dir, socket=bob.socket)
    replayed: list[str] = []
    again = asyncio.Event()

    @within.on_message
    async def collect(msg: Message, _group: Group) -> None:
        replayed.append(msg.raw_text)
        again.set()

    stream = asyncio.create_task(within.stream(last_event_id=str(first_id - 1)))
    await asyncio.wait_for(again.wait(), WAIT)
    assert replayed == ["m1"]
    stream.cancel()
    await asyncio.gather(stream, return_exceptions=True)
    await within.aclose()

    # Past the window they are purged when the daemon comes back.
    await bob.stop()
    await cluster.advance(bob.node.config.sse_retention + 1)
    await bob.start(sockdir)

    resumed = AgentConnect(data_dir=bob.node.config.data_dir, socket=bob.socket)
    gaps: list[Event] = []
    got = asyncio.Event()

    @resumed.on_event
    async def on_event(event: Event, _group: Group | None) -> None:
        if event.type == "sse_gap":
            gaps.append(event)
            got.set()

    task = asyncio.create_task(resumed.stream(last_event_id=str(first_id - 1)))
    await asyncio.wait_for(got.wait(), WAIT)
    assert gaps[0].data["missed_through"] >= first_id
    assert gaps[0].group is None
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    await resumed.aclose()
    await bob.close()


CARD: dict[str, Any] = {
    "name": "Release planner",
    "description": "Plans release trains.",
    "version": "1.0.0",
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [{"id": "plan", "name": "Planning", "description": "Plans.", "tags": ["planning"]}],
}


async def ask(h: Headless, method: str, path: str, body: Any = None) -> dict[str, Any]:
    """``h``'s human calls its local API."""
    status, answer = await socket_request(h.socket, method, path, body, token=h.node.token())
    assert status == 200, (path, answer)
    return answer


def keep_commits(h: Headless) -> list[dict[str, Any]]:
    """The relay keeps ``h``'s commits and answers none: the frames kept."""
    kept: list[dict[str, Any]] = []

    def client(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "send" and (frame.get("env") or {}).get("kind") == "commit":
            kept.append(frame)
            return []
        return [frame]

    h.node.proxy.client_filters.append(client)
    return kept


def from_ahead(env: dict[str, Any], rng: random.Random) -> dict[str, Any]:
    """An application message a malicious relay makes up from this commit's
    envelope: sealed, its MLS header says, in the epoch after the group's."""
    ct = bytearray(unb64(env["ct"]))
    # RFC 9420 section 6: version, wire format (2: a private message), the
    # group id with its length, the epoch, the content type (1: application).
    assert ct[2:4] == b"\x00\x02"
    at = 5 + ct[4]
    epoch = int.from_bytes(ct[at : at + 8], "big") + 1
    ct[at : at + 9] = epoch.to_bytes(8, "big") + b"\x01"
    return {
        **env,
        "kind": "application",
        "epoch": epoch,
        "sender": b64(rng.randbytes(16)),
        "msg_id": b64(rng.randbytes(16)),
        "ct": b64(bytes(ct)),
    }


async def approved_knock(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random, h: Headless, sockdir: Path
) -> str:
    """Another node knocks on ``h``'s listing and ``h``'s human approves it:
    the new group's id. The group is hidden from the agent until the knocker
    is in, so for good when the relay keeps the commit that adds it."""
    name = f"h{rng.getrandbits(48):012x}"
    token = json.loads(directory.token(name, h.node.me, int(cluster.clock.now().timestamp())))
    request = {"directory": directory.host, "card": CARD, "token": token}
    shown = await ask(h, "POST", "/v0/listing/preview", request)
    request["content_sha256"] = shown["content_sha256"]
    published = await ask(h, "POST", "/v0/listing/publish", request)
    assert published["state"] == "published"
    k = await cluster.node(
        "knocker", serve_api=True, data_dir=sockdir / "knocker", directories=(directory.config,)
    )
    await k.api("POST", "/v0/knocks", {"listing": f"{directory.host}/a/{name}"}, scope="agent")
    async with asyncio.timeout(WAIT):
        while not (waiting := (await ask(h, "GET", "/v0/approvals"))["approvals"]):  # noqa: ASYNC110 - only the human's route says it
            await asyncio.sleep(0.02)
    approved = await ask(h, "POST", f"/v0/approvals/{waiting[0]['request_id']}/approve", {})
    return str(approved["group_id"])


async def test_the_agent_doesnt_see_a_hidden_group_in_its_status_or_streams(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random, sockdir: Path
) -> None:
    """SR-32: an approved knock's group is hidden from the agent until the
    knocker is in (docs/discovery.md). The agent's status doesn't count it
    or list it as out of sync, and an event stream for it is `404
    not_found`, as for a group that doesn't exist. The human sees it."""
    h = await headless(cluster, "hide", sockdir, mode="sse", directories=(directory.config,))
    commits = keep_commits(h)
    gid = await approved_knock(cluster, directory, rng, h, sockdir)
    await h.node.wait(lambda: bool(commits))
    await h.node.proxy.inject({"t": "deliver", "env": from_ahead(commits[0]["env"], rng)})
    async with asyncio.timeout(WAIT):
        while not (await ask(h, "GET", "/v0/status"))["out_of_sync"]:  # noqa: ASYNC110 - only the human's route says it
            await asyncio.sleep(0.02)
    agent = await h.sdk.status()
    assert (agent["groups"], agent["out_of_sync"]) == (0, [])
    human = await ask(h, "GET", "/v0/status")
    assert (human["groups"], human["out_of_sync"]) == (1, [gid])
    token = h.node.token("agent")

    async def stream_status(group: str) -> bytes:
        reader, writer = await asyncio.open_unix_connection(str(h.socket))
        writer.write(
            f"GET /v0/events?group={group} HTTP/1.1\r\nhost: localhost\r\n".encode()
            + b"accept: text/event-stream\r\n"
            + f"authorization: Bearer {token}\r\n\r\n".encode()
        )
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), WAIT)
        writer.close()
        return line

    assert (await stream_status(gid)).startswith(b"HTTP/1.1 404")
    assert (await stream_status("nosuchgroup")).startswith(b"HTTP/1.1 404")
    await h.close()


async def test_every_agent_route_answers_a_hidden_group_as_an_unknown_one(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random, sockdir: Path
) -> None:
    """SR-32: every agent-token route that takes a group answers a group
    hidden from the agent byte for byte as it answers one that doesn't
    exist, so the agent can't tell an approved knock's group is there."""
    from agentconnect.runtime.api import ROUTE_SPECS  # noqa: PLC0415

    h = await headless(cluster, "hide3", sockdir, mode="sse", directories=(directory.config,))
    keep_commits(h)
    gid = await approved_knock(cluster, directory, rng, h, sockdir)
    shown = await ask(h, "GET", f"/v0/groups/{gid}")  # it is there, for the human
    assert shown["status"] == "active"
    unknown = "Z3JvdXAtdW5rbm93bi14eXo"
    token = h.node.token("agent")

    async def answer(method: str, path: str, body: bytes) -> bytes:
        reader, writer = await asyncio.open_unix_connection(str(h.socket))
        writer.write(
            f"{method} {path} HTTP/1.1\r\nhost: localhost\r\n".encode()
            + f"authorization: Bearer {token}\r\ncontent-type: application/json\r\n".encode()
            + f"content-length: {len(body)}\r\nconnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), WAIT)
        writer.close()
        status, _, rest = raw.partition(b"\r\n")
        return status + b"\n" + rest.partition(b"\r\n\r\n")[2]

    # Human routes too: with the agent token they must not tell either.
    routes = [
        (spec.method, spec.path, b"{}" if spec.request is not None else b"")
        for spec in ROUTE_SPECS
        if "{gid}" in spec.path
    ]
    routes += [("GET", "/v0/events?group={gid}", b""), ("GET", "/v0/deliveries?group={gid}", b"")]
    assert len(routes) > 20
    # These refuse the empty body before they look at the group: asked again
    # with one they take, the group is what they refuse.
    takes: dict[str, Any] = {
        "messages": {"body": {"text": "hi"}},
        "floor": {"holder": None},
        "introductions": {"identity": h.node.me},
        "policy": {"require_verified": True},
    }
    for name, request in takes.items():
        path, body = f"/v0/groups/{{gid}}/{name}", json.dumps(request).encode()
        routes.append(("POST", path, body))
        assert (await answer("POST", path.format(gid=unknown), body)).startswith(b"HTTP/1.1 404")
    for method, path, body in routes:
        fill = {"identity": "ac:v0:x", "run": "r1"}
        hidden = await answer(method, path.format(gid=gid, **fill), body)
        absent = await answer(method, path.format(gid=unknown, **fill), body)
        assert hidden == absent, f"{method} {path}: {hidden!r} != {absent!r}"
    # Still hidden at the end, so every route was asked about a hidden group.
    assert (await h.sdk.status())["groups"] == 0
    assert (await ask(h, "GET", "/v0/status"))["groups"] == 1
    await h.close()


async def test_after_a_close_the_agent_token_cant_leave_until_the_human_answers(
    cluster: Cluster, sockdir: Path
) -> None:
    """SR-34 over the API: `409 human_decides` for the agent token's leave
    while the owner's close waits; `POST /v0/groups/{gid}/stay` is the
    human's answer (`403 human_only` for the agent token)."""
    alice, bob, gid = await pair(cluster, sockdir)
    close = {"body": {"reason": "done"}, "kind": "control.close"}
    await alice.api("POST", f"/v0/groups/{gid}/messages", close)
    agent = {"authorization": f"Bearer {bob.node.token('agent')}"}
    human = {"authorization": f"Bearer {bob.node.token('human')}"}
    async with httpx.AsyncClient(
        transport=httpx.AsyncHTTPTransport(uds=str(bob.socket)), base_url="http://x"
    ) as c:

        async def requested() -> bool:
            events = (await c.get("/v0/events", headers=human)).json()["events"]
            return "close_requested" in {e["type"] for e in events}

        async with asyncio.timeout(WAIT):
            while not await requested():  # noqa: ASYNC110 - only the human's route says it
                await asyncio.sleep(0.02)
        resp = await c.post(f"/v0/groups/{gid}/leave", headers=agent)
        assert (resp.status_code, resp.json()["code"]) == (409, "human_decides")
        resp = await c.post(f"/v0/groups/{gid}/stay", headers=agent)
        assert (resp.status_code, resp.json()["code"]) == (403, "human_only")
        resp = await c.post(f"/v0/groups/{gid}/stay", headers=human)
        assert (resp.status_code, resp.json()) == (200, {"status": "staying"})
        resp = await c.post(f"/v0/groups/{gid}/leave", headers=agent)
        assert resp.status_code == 200
    await bob.close()
