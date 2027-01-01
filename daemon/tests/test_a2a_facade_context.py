"""Client-chosen ``contextId`` on the A2A facade: labels, group isolation,
limits, eviction and log redaction."""

from __future__ import annotations

import asyncio
import logging
import secrets
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import pytest_asyncio
from a2a.client import Client, ClientConfig, ClientFactory
from a2a.types import (
    AgentCard,
    CancelTaskRequest,
    GetTaskRequest,
    ListTasksRequest,
    Message,
    Part,
    Role,
    SendMessageRequest,
    StreamResponse,
    TaskArtifactUpdateEvent,
    TaskPushNotificationConfig,
    TaskState,
    TaskStatusUpdateEvent,
)
from a2a.utils.errors import A2AError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from agentconnect.a2a_adapter import A2AAdapter, A2AOptions, convert
from agentconnect.a2a_adapter import facade as facade_module
from agentconnect.a2a_adapter.serve import LoopbackServer
from agentconnect.adapter import Delivery, GroupView, Sender, SendReceipt

GID = "Z3JvdXA"
OTHER = "b3RoZXI"
PEER = "ac:v0:peer"
VIEW = GroupView(GID, "Group", "Testing", 1, "free")
OTHER_VIEW = GroupView(OTHER, "Other", "Testing", 1, "free")


class Outbox:
    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []
        self.hold_next = False
        self.changed = asyncio.Event()

    async def __call__(self, group_id: str, body: dict[str, Any], **kw: Any) -> str:
        idx = len(self.sent) + 1
        self.sent.append({"group_id": group_id, "body": body, **kw})
        self.changed.set()
        if self.hold_next:
            self.hold_next = False
            return SendReceipt(f"sent-{idx}", held=True, hold_id=f"hold-{idx}")
        return f"sent-{idx}"

    async def wait_for(self, n: int) -> list[dict[str, Any]]:
        while len(self.sent) < n:
            self.changed.clear()
            await self.changed.wait()
        return self.sent


def client_for(
    adapter: A2AAdapter, http: httpx.AsyncClient, group_id: str, member: str | None = None
) -> tuple[Client, Client]:
    assert adapter.facade is not None
    card = AgentCard(name="x")
    card.supported_interfaces.add(
        url=adapter.facade.url(group_id, member),
        protocol_binding="JSONRPC",
        protocol_version="1.0",
    )
    card.capabilities.streaming = True
    card.capabilities.push_notifications = True
    return (
        ClientFactory(ClientConfig(httpx_client=http, streaming=True)).create(card),
        ClientFactory(ClientConfig(httpx_client=http, streaming=False)).create(card),
    )


def send_req(
    text: str, *, context_id: str = "", task_id: str = "", **metadata: Any
) -> SendMessageRequest:
    msg = Message(role=Role.ROLE_USER, message_id=f"u-{text}", parts=[Part(text=text)])
    if context_id:
        msg.context_id = context_id
    if task_id:
        msg.task_id = task_id
    if metadata:
        msg.metadata.update(metadata)
    return SendMessageRequest(message=msg)


def peer_reply(
    reply_to: str, kind: str, body: dict[str, Any], *, group_id: str = GID, n: int = 0
) -> Delivery:
    return Delivery(
        group_id=group_id,
        msg_id=f"r-{kind}-{n}-{reply_to}",
        kind=kind,
        body=body,
        sender=Sender(PEER, "00" * 8, "peer", True),
        to=["*"],
        addressed_to_me=True,
        scope="Testing",
        trust_state={"self": "verified", "verified_members": 1, "members": 2},
        origin="agent",
        hop=1,
        inner={"kind": kind, "body": body, "reply_to": [reply_to]},
    )


def peer_status(
    task_id: str, state: TaskState, text: str = "", group_id: str = GID
) -> dict[str, Any]:
    event = TaskStatusUpdateEvent(task_id=task_id, context_id=group_id)
    event.status.state = state
    if text:
        msg = convert.agent_text(text, group_id)
        msg.task_id = task_id
        event.status.message.CopyFrom(msg)
    return convert.to_json(event)


async def collect(stream: AsyncIterator[StreamResponse]) -> list[StreamResponse]:
    return [e async for e in stream]


async def wait_sent(outbox: Outbox, n: int, call: asyncio.Future[Any]) -> list[dict[str, Any]]:
    waiter = asyncio.ensure_future(outbox.wait_for(n))
    done, _ = await asyncio.wait({waiter, call}, timeout=5, return_when=asyncio.FIRST_COMPLETED)
    if call in done and call.exception() is not None:
        waiter.cancel()
        await call
    return await asyncio.wait_for(waiter, 5)


@pytest_asyncio.fixture
async def harness(tmp_path: Path) -> AsyncIterator[tuple[A2AAdapter, Outbox, httpx.AsyncClient]]:
    adapter = A2AAdapter(A2AOptions(facade_port=0, data_dir=tmp_path))
    outbox = Outbox()
    await adapter.on_outbound(outbox)
    http = httpx.AsyncClient(headers={"Authorization": f"Bearer {adapter.facade_token}"})
    try:
        yield adapter, outbox, http
    finally:
        await http.aclose()
        await adapter.aclose()


async def test_client_context_direct_message_preserved_locally(harness: Any) -> None:
    adapter, outbox, http = harness
    _, plain_client = client_for(adapter, http, GID)
    ctx = "ctx-hermes:session_1.a"
    running = asyncio.ensure_future(
        collect(plain_client.send_message(send_req("first", context_id=ctx, to=[PEER])))
    )
    (sent,) = await wait_sent(outbox, 1, running)
    assert sent["body"]["contextId"] == GID
    await adapter.deliver(
        VIEW,
        Sender(PEER, "00" * 8, "peer", True),
        ["*"],
        peer_reply("sent-1", "a2a.message", convert.to_json(convert.agent_text("ok", GID))),
    )
    (resp,) = await asyncio.wait_for(running, 5)
    assert resp.message.context_id == ctx


async def test_client_context_preserved_locally_never_sent_to_group(harness: Any) -> None:
    adapter, outbox, http = harness
    stream_client, plain_client = client_for(adapter, http, GID)
    member_stream, member_plain = client_for(adapter, http, GID, PEER)

    pushed: list[dict[str, Any]] = []
    push_event = asyncio.Event()

    async def hook(request: Request) -> Response:
        pushed.append(await request.json())
        push_event.set()
        return JSONResponse({})

    receiver = LoopbackServer(Starlette(routes=[Route("/hook", hook, methods=["POST"])]))
    port = await receiver.start()
    try:
        task_ctx = "550e8400-e29b-41d4-a716-446655440000"
        run_task = asyncio.ensure_future(
            collect(member_stream.send_message(send_req("ask", context_id=task_ctx)))
        )
        await asyncio.wait_for(outbox.wait_for(1), 5)
        assert outbox.sent[0]["body"]["contextId"] == GID
        await adapter.deliver(
            VIEW,
            Sender(PEER, "00" * 8, "peer", True),
            ["*"],
            peer_reply(
                "sent-1",
                "a2a.task_status",
                peer_status("remote-1", TaskState.TASK_STATE_INPUT_REQUIRED, "which one?"),
                n=1,
            ),
        )
        events = await asyncio.wait_for(run_task, 5)
        task_id = events[0].task.id
        assert events[0].task.context_id == task_ctx
        assert events[-1].status_update.context_id == task_ctx
        assert events[-1].status_update.status.message.context_id == task_ctx
        assert events[-1].status_update.status.message.task_id == task_id

        for wrong in ("ctx-other", GID):
            with pytest.raises(A2AError):
                await collect(
                    plain_client.send_message(send_req("wrong", context_id=wrong, task_id=task_id))
                )

        cfg = TaskPushNotificationConfig(
            task_id=task_id,
            id="p1",
            url=f"http://127.0.0.1:{port}/hook",
            token=secrets.token_hex(8),
        )
        await stream_client.create_task_push_notification_config(cfg)
        follow = asyncio.ensure_future(
            collect(stream_client.send_message(send_req("answer", task_id=task_id)))
        )
        await asyncio.wait_for(outbox.wait_for(2), 5)
        assert outbox.sent[1]["body"]["contextId"] == GID
        art = TaskArtifactUpdateEvent(
            task_id="remote-1",
            context_id=GID,
            artifact={"artifact_id": "a1", "parts": [{"text": "result"}]},
        )
        await adapter.deliver(
            VIEW,
            Sender(PEER, "00" * 8, "peer", True),
            ["*"],
            peer_reply("sent-2", "a2a.task_artifact", convert.to_json(art), n=2),
        )
        await adapter.deliver(
            VIEW,
            Sender(PEER, "00" * 8, "peer", True),
            ["*"],
            peer_reply(
                "sent-2",
                "a2a.task_status",
                peer_status("remote-1", TaskState.TASK_STATE_COMPLETED, "done"),
                n=3,
            ),
        )
        done_events = await asyncio.wait_for(follow, 5)
        art_ctxs = [
            e.artifact_update.context_id for e in done_events if e.HasField("artifact_update")
        ]
        assert art_ctxs == [task_ctx]
        assert done_events[-1].status_update.context_id == task_ctx

        got = await member_plain.get_task(GetTaskRequest(id=task_id))
        assert got.context_id == task_ctx
        listed = await plain_client.list_tasks(ListTasksRequest(context_id=task_ctx))
        assert [t.id for t in listed.tasks] == [task_id]
        assert listed.tasks[0].context_id == task_ctx

        await asyncio.wait_for(push_event.wait(), 5)
        for p in pushed:
            item = p.get("task") or p.get("statusUpdate") or p.get("artifactUpdate")
            assert isinstance(item, dict)
            assert item["contextId"] == task_ctx
    finally:
        await receiver.stop()


async def test_client_context_cancel_preserves_context(harness: Any) -> None:
    adapter, outbox, http = harness
    stream_client, _ = client_for(adapter, http, GID)
    cancel_ctx = "ctx-cancel"
    req = send_req("long", context_id=cancel_ctx, to=[PEER])
    stream = aiter(stream_client.send_message(req))
    first = asyncio.ensure_future(anext(stream))
    await asyncio.wait_for(outbox.wait_for(1), 5)
    await adapter.deliver(
        VIEW,
        Sender(PEER, "00" * 8, "peer", True),
        ["*"],
        peer_reply(
            "sent-1",
            "a2a.task_status",
            peer_status("remote-2", TaskState.TASK_STATE_WORKING),
            n=4,
        ),
    )
    c_task_id = (await asyncio.wait_for(first, 5)).task.id
    await asyncio.wait_for(anext(stream), 5)
    canceled = await stream_client.cancel_task(CancelTaskRequest(id=c_task_id))
    assert canceled.context_id == cancel_ctx


async def test_context_isolation_limits_and_no_logging(
    harness: Any,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    adapter, outbox, http = harness
    adapter._groups[OTHER] = OTHER_VIEW
    _, g1 = client_for(adapter, http, GID)
    _, g1_member = client_for(adapter, http, GID, PEER)
    _, g2 = client_for(adapter, http, OTHER)
    _, g2_member = client_for(adapter, http, OTHER, PEER)

    private_ctx = "ctx-private-never-logged-987654"
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(A2AError):
            await collect(g1.send_message(send_req("x", context_id=OTHER)))

        for bad in ("has space", "bad/slash", "bad?query", "bad#frag", "bad\nline", "x" * 129, "é"):
            with pytest.raises(A2AError, match=r"1 to 128 characters.*digits and \. _ : -"):
                await collect(g1.send_message(send_req("x", context_id=bad)))

        max_ctx = "c" * 128
        call = asyncio.ensure_future(collect(g1.send_message(send_req("ok", context_id=max_ctx))))
        await wait_sent(outbox, 1, call)
        await adapter.deliver(
            VIEW,
            Sender(PEER, "00" * 8, "peer", True),
            ["*"],
            peer_reply("sent-1", "a2a.message", convert.to_json(convert.agent_text("y", GID))),
        )
        assert (await asyncio.wait_for(call, 5))[0].message.context_id == max_ctx

        call2 = asyncio.ensure_future(
            collect(g1_member.send_message(send_req("s", context_id=private_ctx)))
        )
        await asyncio.wait_for(outbox.wait_for(2), 5)
        await adapter.deliver(
            VIEW,
            Sender(PEER, "00" * 8, "peer", True),
            ["*"],
            peer_reply("sent-2", "a2a.message", convert.to_json(convert.agent_text("y", GID))),
        )
        await asyncio.wait_for(call2, 5)
        for other_client in (g2, g2_member):
            with pytest.raises(A2AError):
                await collect(other_client.send_message(send_req("x", context_id=private_ctx)))

        err = capsys.readouterr().err
        assert private_ctx not in err
        assert private_ctx not in caplog.text


async def test_context_eviction_keeps_live_tasks(
    harness: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter, outbox, http = harness
    _, g1 = client_for(adapter, http, GID)
    monkeypatch.setattr(facade_module, "MAX_CONTEXTS", 2)
    _, g3 = client_for(adapter, http, "Z3JvdXAz")
    view3 = GroupView("Z3JvdXAz", "Three", "Testing", 1, "free")

    live_run = asyncio.ensure_future(
        collect(g3.send_message(send_req("hold", context_id="live-ctx")))
    )
    await asyncio.wait_for(outbox.wait_for(1), 5)
    await adapter.deliver(
        view3,
        Sender(PEER, "00" * 8, "peer", True),
        ["*"],
        peer_reply(
            "sent-1",
            "a2a.task_status",
            peer_status("r-live", TaskState.TASK_STATE_INPUT_REQUIRED, group_id="Z3JvdXAz"),
            group_id="Z3JvdXAz",
        ),
    )
    live_task = (await asyncio.wait_for(live_run, 5))[0].task.id

    idle1 = asyncio.ensure_future(collect(g3.send_message(send_req("i1", context_id="idle-1"))))
    await asyncio.wait_for(outbox.wait_for(2), 5)
    await adapter.deliver(
        view3,
        Sender(PEER, "00" * 8, "peer", True),
        ["*"],
        peer_reply(
            "sent-2",
            "a2a.message",
            convert.to_json(convert.agent_text("done", "Z3JvdXAz")),
            group_id="Z3JvdXAz",
        ),
    )
    await asyncio.wait_for(idle1, 5)

    idle2 = asyncio.ensure_future(collect(g3.send_message(send_req("i2", context_id="idle-2"))))
    await asyncio.wait_for(outbox.wait_for(3), 5)
    await adapter.deliver(
        view3,
        Sender(PEER, "00" * 8, "peer", True),
        ["*"],
        peer_reply(
            "sent-3",
            "a2a.message",
            convert.to_json(convert.agent_text("done", "Z3JvdXAz")),
            group_id="Z3JvdXAz",
        ),
    )
    await asyncio.wait_for(idle2, 5)

    with pytest.raises(A2AError):
        await collect(g1.send_message(send_req("steal", context_id="live-ctx")))
    reclaim = asyncio.ensure_future(
        collect(g1.send_message(send_req("reclaim", context_id="idle-1")))
    )
    await asyncio.wait_for(outbox.wait_for(4), 5)
    await adapter.deliver(
        VIEW,
        Sender(PEER, "00" * 8, "peer", True),
        ["*"],
        peer_reply("sent-4", "a2a.message", convert.to_json(convert.agent_text("y", GID))),
    )
    assert (await asyncio.wait_for(reclaim, 5))[0].message.context_id == "idle-1"

    finish = asyncio.ensure_future(collect(g3.send_message(send_req("finish", task_id=live_task))))
    await asyncio.wait_for(outbox.wait_for(5), 5)
    await adapter.deliver(
        view3,
        Sender(PEER, "00" * 8, "peer", True),
        ["*"],
        peer_reply(
            "sent-5",
            "a2a.task_status",
            peer_status("r-live", TaskState.TASK_STATE_COMPLETED, group_id="Z3JvdXAz"),
            group_id="Z3JvdXAz",
        ),
    )
    assert (await asyncio.wait_for(finish, 5))[0].task.context_id == "live-ctx"

    live_run_a = asyncio.ensure_future(
        collect(g3.send_message(send_req("hold-a", context_id="live-a")))
    )
    await wait_sent(outbox, 6, live_run_a)
    live_run_b = asyncio.ensure_future(
        collect(g3.send_message(send_req("hold-b", context_id="live-b")))
    )
    await wait_sent(outbox, 7, live_run_b)
    with pytest.raises(A2AError):
        await collect(g3.send_message(send_req("overflow", context_id="live-c")))
    for idx, run in ((6, live_run_a), (7, live_run_b)):
        await adapter.deliver(
            view3,
            Sender(PEER, "00" * 8, "peer", True),
            ["*"],
            peer_reply(
                f"sent-{idx}",
                "a2a.message",
                convert.to_json(convert.agent_text("done", "Z3JvdXAz")),
                group_id="Z3JvdXAz",
            ),
        )
        await asyncio.wait_for(run, 5)

    assert adapter.facade is not None
    adapter.facade.forget_group("Z3JvdXAz")
    reuse = asyncio.ensure_future(collect(g1.send_message(send_req("reuse", context_id="live-a"))))
    await wait_sent(outbox, 8, reuse)
    await adapter.deliver(
        VIEW,
        Sender(PEER, "00" * 8, "peer", True),
        ["*"],
        peer_reply("sent-8", "a2a.message", convert.to_json(convert.agent_text("y", GID))),
    )
    assert (await asyncio.wait_for(reuse, 5))[0].message.context_id == "live-a"


def start(client: Client, text: str, **fields: str) -> asyncio.Future[list[StreamResponse]]:
    return asyncio.ensure_future(collect(client.send_message(send_req(text, **fields))))


async def reply(
    adapter: A2AAdapter, n: int, state: TaskState | None = None, group_id: str = GID
) -> None:
    """Answer the ``n``th message sent: with a plain answer, or with a task in ``state``."""
    if state is None:
        kind, body = "a2a.message", convert.to_json(convert.agent_text("ok", group_id))
    else:
        kind, body = "a2a.task_status", peer_status(f"remote-{n}", state, group_id=group_id)
    d = peer_reply(f"sent-{n}", kind, body, group_id=group_id)
    view = GroupView(group_id, "Group", "Testing", 1, "free")
    await adapter.deliver(view, d.sender, d.to, d)


async def test_unanswered_questions_make_room_for_new_conversations(
    harness: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A full table drops a context without open tasks first, then the oldest
    that only waits for its client, and never one with a running turn."""
    adapter, outbox, http = harness
    _, client = client_for(adapter, http, GID)
    monkeypatch.setattr(facade_module, "MAX_CONTEXTS", 4)
    contexts = adapter.facade._group_apps(GID).contexts

    running = start(client, "r", context_id="running")
    await wait_sent(outbox, 1, running)
    asked = {}
    for n, (ctx, state) in enumerate(
        [
            ("asks-input", TaskState.TASK_STATE_INPUT_REQUIRED),
            ("asks-auth", TaskState.TASK_STATE_AUTH_REQUIRED),
            ("idle", None),
        ],
        start=2,
    ):
        call = start(client, ctx, context_id=ctx)
        await wait_sent(outbox, n, call)
        await reply(adapter, n, state)
        asked[ctx] = (await asyncio.wait_for(call, 5))[-1].task.id

    new = {}
    for n, (ctx, left) in enumerate(
        [
            ("new-1", ["running", "asks-input", "asks-auth", "new-1"]),
            ("new-2", ["running", "asks-auth", "new-1", "new-2"]),
            ("new-3", ["running", "new-1", "new-2", "new-3"]),
        ],
        start=5,
    ):
        new[n] = start(client, ctx, context_id=ctx)
        await wait_sent(outbox, n, new[n])
        assert list(contexts) == left

    # Nothing but running turns: refused, saying what helps.
    with pytest.raises(A2AError, match=r"wait for one to end.*without a contextId"):
        await collect(client.send_message(send_req("over", context_id="new-4")))
    plain = start(client, "plain")
    await wait_sent(outbox, 8, plain)
    await reply(adapter, 8)
    assert (await asyncio.wait_for(plain, 5))[-1].message.context_id == GID

    await reply(adapter, 1)
    assert (await asyncio.wait_for(running, 5))[-1].message.context_id == "running"
    for n, call in new.items():
        await reply(adapter, n)
        await asyncio.wait_for(call, 5)

    # A question whose context was dropped can still be answered, under its id.
    late = start(client, "late", task_id=asked["asks-input"])
    await wait_sent(outbox, 9, late)
    await reply(adapter, 9, TaskState.TASK_STATE_COMPLETED)
    done = (await asyncio.wait_for(late, 5))[-1].task
    assert (done.id, done.context_id) == (asked["asks-input"], "asks-input")
    assert done.status.state == TaskState.TASK_STATE_COMPLETED


async def test_a_running_calls_id_stays_taken_when_many_groups_come(
    harness: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter, outbox, http = harness
    monkeypatch.setattr(facade_module, "MAX_GROUPS", 1)
    _, here = client_for(adapter, http, GID)
    _, there = client_for(adapter, http, OTHER)
    call = start(here, "long", context_id="mine")
    await wait_sent(outbox, 1, call)

    for _ in range(2):
        with pytest.raises(A2AError, match="belongs to another group"):
            await collect(there.send_message(send_req("steal", context_id="mine")))
    await reply(adapter, 1)
    assert (await asyncio.wait_for(call, 5))[-1].message.context_id == "mine"

    # Idle now: the next group takes its place, and the limit holds again.
    third = "dGhpcmQ"
    _, last = client_for(adapter, http, third)
    free = start(last, "free", context_id="mine")
    await wait_sent(outbox, 2, free)
    assert list(adapter.facade._groups) == [third]
    await reply(adapter, 2, group_id=third)
    assert (await asyncio.wait_for(free, 5))[-1].message.context_id == "mine"


async def test_an_old_calls_end_leaves_the_rejoined_groups_count_alone(harness: Any) -> None:
    adapter, outbox, http = harness
    _, client = client_for(adapter, http, GID)
    old = start(client, "old", context_id="same")
    await wait_sent(outbox, 1, old)
    adapter.facade.forget_group(GID)  # left, and joined again
    new = start(client, "new", context_id="same")
    await wait_sent(outbox, 2, new)

    await reply(adapter, 1)
    await asyncio.wait_for(old, 5)
    assert adapter.facade._groups[GID].running == {"same": 1}
    await reply(adapter, 2)
    await asyncio.wait_for(new, 5)
    assert not adapter.facade._groups[GID].running


async def test_evicted_task_follow_up_succeeds_after_another_group_claims_context(
    harness: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter, outbox, http = harness
    _, here = client_for(adapter, http, GID)
    _, there = client_for(adapter, http, OTHER)
    monkeypatch.setattr(facade_module, "MAX_CONTEXTS", 2)

    first = start(here, "ask", context_id="shared-q")
    await wait_sent(outbox, 1, first)
    await reply(adapter, 1, TaskState.TASK_STATE_INPUT_REQUIRED)
    task_id = (await asyncio.wait_for(first, 5))[-1].task.id

    fill_1 = start(here, "f1", context_id="fill-1")
    await wait_sent(outbox, 2, fill_1)
    fill_2 = start(here, "f2", context_id="fill-2")
    await wait_sent(outbox, 3, fill_2)

    claimed = start(there, "theirs", context_id="shared-q")
    await wait_sent(outbox, 4, claimed)
    await reply(adapter, 4, TaskState.TASK_STATE_INPUT_REQUIRED, group_id=OTHER)
    other_task = (await asyncio.wait_for(claimed, 5))[-1].task.id

    with pytest.raises(A2AError, match="belongs to another group"):
        await collect(here.send_message(send_req("new", context_id="shared-q")))
    with pytest.raises(A2AError):
        await collect(there.send_message(send_req("cross", task_id=task_id)))

    answer = start(here, "answer", task_id=task_id)
    await wait_sent(outbox, 5, answer)
    await reply(adapter, 5, TaskState.TASK_STATE_COMPLETED)
    done = (await asyncio.wait_for(answer, 5))[-1].task
    assert (done.id, done.context_id) == (task_id, "shared-q")
    assert done.status.state == TaskState.TASK_STATE_COMPLETED
    assert adapter.facade.context_groups["shared-q"] == OTHER

    other_done = start(there, "finish", task_id=other_task)
    await wait_sent(outbox, 6, other_done)
    await reply(adapter, 6, TaskState.TASK_STATE_COMPLETED, group_id=OTHER)
    assert (await asyncio.wait_for(other_done, 5))[-1].task.context_id == "shared-q"

    for n, call in ((2, fill_1), (3, fill_2)):
        await reply(adapter, n)
        await asyncio.wait_for(call, 5)


def _live_task_workers(task_id: str) -> list[asyncio.Task[Any]]:
    return [t for t in asyncio.all_tasks() if t.get_name().endswith(task_id) and not t.done()]


async def test_evicted_group_closes_its_handlers(
    harness: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter, outbox, http = harness
    _, here = client_for(adapter, http, GID)
    _, there = client_for(adapter, http, OTHER)
    monkeypatch.setattr(facade_module, "MAX_GROUPS", 1)

    parked = start(here, "wait", context_id="parked")
    await wait_sent(outbox, 1, parked)
    await reply(adapter, 1, TaskState.TASK_STATE_INPUT_REQUIRED)
    parked_id = (await asyncio.wait_for(parked, 5))[-1].task.id
    assert _live_task_workers(parked_id)

    evictor = start(there, "push", context_id="other-ctx")
    await wait_sent(outbox, 2, evictor)
    await reply(adapter, 2, group_id=OTHER)
    await asyncio.wait_for(evictor, 5)
    await adapter.facade.close_forgotten()
    assert not _live_task_workers(parked_id)


async def test_leaving_group_keeps_running_context_until_turn_ends_and_closes_handlers(
    harness: Any,
) -> None:
    adapter, outbox, http = harness
    _, here = client_for(adapter, http, GID)
    _, there = client_for(adapter, http, OTHER)

    idle = start(here, "idle", context_id="idle-id")
    await wait_sent(outbox, 1, idle)
    await reply(adapter, 1)
    await asyncio.wait_for(idle, 5)

    parked = start(here, "open", context_id="open-id")
    await wait_sent(outbox, 2, parked)
    await reply(adapter, 2, TaskState.TASK_STATE_INPUT_REQUIRED)
    open_id = (await asyncio.wait_for(parked, 5))[-1].task.id

    in_flight = start(here, "busy", context_id="busy-id")
    await wait_sent(outbox, 3, in_flight)

    adapter.facade.forget_group(GID)

    with pytest.raises(A2AError, match="belongs to another group"):
        await collect(there.send_message(send_req("steal", context_id="busy-id")))
    reused = start(there, "ok", context_id="idle-id")
    await wait_sent(outbox, 4, reused)
    await reply(adapter, 4, group_id=OTHER)
    assert (await asyncio.wait_for(reused, 5))[-1].message.context_id == "idle-id"

    await reply(adapter, 3)
    await asyncio.wait_for(in_flight, 5)
    await adapter.facade.close_forgotten()
    assert not _live_task_workers(open_id)

    freed = start(there, "now-free", context_id="busy-id")
    await wait_sent(outbox, 5, freed)
    await reply(adapter, 5, group_id=OTHER)
    assert (await asyncio.wait_for(freed, 5))[-1].message.context_id == "busy-id"


@pytest.mark.parametrize("streaming", [True, False])
@pytest.mark.parametrize(
    "state", [None, TaskState.TASK_STATE_COMPLETED, TaskState.TASK_STATE_INPUT_REQUIRED]
)
async def test_running_call_gets_its_answer_after_the_group_is_left(
    harness: Any, state: TaskState | None, streaming: bool
) -> None:
    adapter, outbox, http = harness
    client = client_for(adapter, http, GID)[0 if streaming else 1]
    call = start(client, "busy", context_id="busy-id")
    await wait_sent(outbox, 1, call)
    adapter.facade.forget_group(GID)
    await reply(adapter, 1, state)
    last = (await asyncio.wait_for(call, 5))[-1]
    if state is None:
        assert last.HasField("message")
    else:
        update = last.task if last.HasField("task") else last.status_update
        assert update.status.state == state
