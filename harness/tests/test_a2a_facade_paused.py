"""End-to-end paused group behaviour: facade refusal before send, waiting-call
termination on responder pause, bystander pause ignored, human message + agent
answer while guard is tripped, ``groups show`` and ``group resume``."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
import pytest_asyncio
from a2a.client import A2ACardResolver, Client, ClientConfig, ClientFactory
from a2a.types import (
    AgentCard,
    Message,
    Part,
    Role,
    SendMessageRequest,
    StreamResponse,
    TaskState,
)

from agentconnect.a2a_adapter import A2AAdapter
from agentconnect.adapter import identity_short_id
from agentconnect_harness.a2a_agents import (
    AgentServer,
    ScriptedExecutor,
    a2a_node,
    a2a_of,
)
from agentconnect_harness.cli import run_cli
from agentconnect_harness.cluster import WAIT, Cluster, Node, converged


@dataclass
class FacadeHandle:
    http: httpx.AsyncClient
    stream: Client
    plain: Client


async def open_facade(node: Node, group_id: str, member: str | None = None) -> FacadeHandle:
    adapter: A2AAdapter = a2a_of(node)
    assert adapter.facade is not None
    url = adapter.facade.url(group_id, member)
    http = httpx.AsyncClient(
        headers={"Authorization": f"Bearer {adapter.facade_token}"},
        timeout=WAIT,
    )
    card: AgentCard = await A2ACardResolver(http, url).get_agent_card()
    return FacadeHandle(
        http=http,
        stream=ClientFactory(ClientConfig(httpx_client=http, streaming=True)).create(card),
        plain=ClientFactory(ClientConfig(httpx_client=http, streaming=False)).create(card),
    )


def req(text: str) -> SendMessageRequest:
    return SendMessageRequest(
        message=Message(role=Role.ROLE_USER, message_id=f"u-{text}", parts=[Part(text=text)])
    )


async def collect(stream: AsyncIterator[StreamResponse]) -> list[StreamResponse]:
    return [r async for r in stream]


def past_limit(gid: str, turns: int) -> str:
    return (
        f"this conversation reached its limit of {turns} agent turns; a person lets it go on "
        f"with `agentconnect group resume {gid}`"
    )


async def cli_for(cfg_path: Any, *args: str) -> tuple[int, str]:
    res = await asyncio.to_thread(run_cli, [*args, "--config", str(cfg_path)])
    return res.exit_code, res.stdout


@pytest_asyncio.fixture
async def scripted() -> AsyncIterator[AgentServer]:
    agent = AgentServer(ScriptedExecutor(), "scripted", skills=["stream"])
    await agent.start()
    try:
        yield agent
    finally:
        await agent.stop()


async def heard_out(a: Node, others: list[Node], gid: str) -> None:
    """Wait until ``a`` has all that the guards of ``others`` sent: each one
    pauses the group on its own, and a pause that comes after the resume would
    trip the guard of ``a`` again. Messages keep their order, so a later one
    of the same node says that its pause is there."""
    for node in others:
        await node.wait(lambda n=node: (n.group_info(gid) or {}).get("paused") is not None)
        last = await node.post(gid, scope="human", text="echo heard out", to=[a.me])
        await a.wait(lambda n=node, m=last: a.inbox_state(n.mailbox, m) is not None)


async def test_facade_paused_group_and_group_resume(
    cluster: Cluster, scripted: AgentServer, advance: Any
) -> None:
    a = await a2a_node(cluster, "a", facade=True, serve_api=True)
    b = await a2a_node(cluster, "b", scripted)
    c = await cluster.node("c", python_adapter=True)
    cfg_path = cluster.tmp / "a.toml"
    cfg_path.write_text(
        f'[relay]\nurl = "{a.proxy.url}"\n'
        f'[daemon]\ndata_dir = "{a.data_dir}"\nkeystore = "file"\n'
        f'[api]\nsocket = "{a.socket}"\n',
        encoding="utf-8",
    )
    gid = await a.create_group("Ops", "Trip planning")
    await a.change_policy(gid, {"max_agent_turns": 2})
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.invite(a, c, gid)
    await converged([a, b, c], gid)
    await a.wait(lambda: b.me in a2a_of(a).peer_cards(gid))

    f = await open_facade(a, gid, member=b.me)
    executor = scripted.executor
    assert isinstance(executor, ScriptedExecutor)
    expected_msg = past_limit(gid, 2)
    try:
        (r1,) = await collect(f.plain.send_message(req("echo one")))
        assert r1.message.parts[0].text.endswith("echo one")

        seen_before = len(executor.received)
        (refused,) = await asyncio.wait_for(collect(f.plain.send_message(req("echo two"))), WAIT)
        assert refused.task.status.state == TaskState.TASK_STATE_REJECTED
        assert refused.task.status.message.parts[0].text == expected_msg
        assert len(executor.received) == seen_before

        await advance(30.0)
        expected_since = int(cluster.clock.now().timestamp())
        await a.post(gid, text="raw hop 3", to=[b.me])
        await a.wait(lambda: (a.group_info(gid) or {}).get("paused") is not None)

        code_txt, out_txt = await cli_for(cfg_path, "groups", "show", gid)
        assert code_txt == 0
        assert "Paused    loop guard (2 agent turns) since " in out_txt
        assert f"Lift with `agentconnect group resume {gid}`." in out_txt
        code_j, out_j = await cli_for(cfg_path, "groups", "show", gid, "--json")
        assert code_j == 0
        assert json.loads(out_j)["paused"] == {
            "by": "self",
            "reason": "loop_guard",
            "since": expected_since,
        }

        before_c = len(c.adapter.texts(gid))
        await a.post(gid, scope="human", text="echo from person", to=[b.me])
        await c.adapter.wait_for(
            lambda: any("echo from person" in t for t in c.adapter.texts(gid)[before_c:]), WAIT
        )

        await heard_out(a, [b, c], gid)
        code_r, out_r = await cli_for(cfg_path, "group", "resume", gid)
        assert (code_r, f"Resumed {gid}" in out_r) == (0, True)
        await b.wait(lambda: (b.group_info(gid) or {}).get("paused") is None)
        code_r2, out_r2 = await cli_for(cfg_path, "group", "resume", gid)
        assert code_r2 == 0
        assert "wasn't shown as paused" in out_r2
        assert "turn count starts again" in out_r2
        await _check_waiting_call_pause(cluster, a, b, c, gid, f, executor, advance)
    finally:
        await f.http.aclose()


async def _check_waiting_call_pause(  # noqa: PLR0913, PLR0917
    cluster: Cluster,
    a: Node,
    b: Node,
    c: Node,
    gid: str,
    f: FacadeHandle,
    executor: ScriptedExecutor,
    advance: Any,
) -> None:
    waiting = asyncio.ensure_future(collect(f.stream.send_message(req("wait here"))))

    def asked() -> list[Message]:
        """The call, at the agent: an earlier message may still come first."""
        got = [s.message for s in executor.received]
        return [m for m in got if any(p.text == "wait here" for p in m.parts)]

    while not asked():
        await executor.wait_for(len(executor.received) + 1)
    sent_msg_id = str(asked()[0].metadata["msg_id"])
    await advance(15.0)
    c_since = int(cluster.clock.now().timestamp())
    await c.post(gid, scope="human", kind="control.pause", body={"reason": "human"})
    await a.wait(lambda: (a.group_info(gid) or {}).get("paused") is not None)
    info = a.group_info(gid)
    assert info is not None
    assert info["paused"] == {"by": c.me, "reason": "human", "since": c_since}
    assert not waiting.done()

    await b.post(
        gid,
        scope="human",
        kind="control.pause",
        body={"reason": "human"},
        reply_to=[sent_msg_id],
    )
    stream_out = await asyncio.wait_for(waiting, WAIT)
    assert stream_out[-1].status_update.status.state == TaskState.TASK_STATE_REJECTED
    want = (
        f"the group was paused by a person; a person lifts it with "
        f"`agentconnect group resume {gid}`"
    )
    assert stream_out[-1].status_update.status.message.parts[0].text == want
    info_after = a.group_info(gid)
    assert info_after is not None
    assert info_after["paused"] == {"by": c.me, "reason": "human", "since": c_since}


@dataclass
class Trio:
    """``a`` calls ``b`` through its facade; ``c`` is in the group too."""

    a: Node
    b: Node
    c: Node
    gid: str
    f: FacadeHandle
    executor: ScriptedExecutor

    async def ask(self, text: str, task_id: str = "") -> StreamResponse:
        request = req(text)
        request.message.task_id = task_id
        return (await asyncio.wait_for(collect(self.f.plain.send_message(request)), WAIT))[-1]

    async def limit(self, turns: int) -> None:
        await self.a.change_policy(self.gid, {"max_agent_turns": turns})
        await converged([self.a, self.b, self.c], self.gid)

    def paused(self) -> Any:
        return (self.a.group_info(self.gid) or {}).get("paused")

    def say(self, node: Node, hop: int, **fields: Any) -> None:
        """An agent message of ``node`` that claims ``hop``."""
        body = {"messageId": "m", "role": "ROLE_AGENT", "parts": [{"text": "hi"}]}
        node.queue_inner(self.gid, "a2a.message", body, hop=hop, **fields)


@pytest_asyncio.fixture
async def trio(cluster: Cluster, scripted: AgentServer) -> AsyncIterator[Trio]:
    a = await a2a_node(cluster, "a", facade=True)
    b = await a2a_node(cluster, "b", scripted)
    c = await cluster.node("c", python_adapter=True)
    gid = await a.create_group("Ops", "Trip planning")
    await cluster.invite(a, b, gid)
    await cluster.invite(a, c, gid)
    await converged([a, b, c], gid)
    await a.wait(lambda: b.me in a2a_of(a).peer_cards(gid))
    f = await open_facade(a, gid, member=b.me)
    executor = scripted.executor
    assert isinstance(executor, ScriptedExecutor)
    try:
        yield Trio(a, b, c, gid, f, executor)
    finally:
        await f.http.aclose()


async def test_a_members_message_past_the_limit_refuses_no_other_call(
    trio: Trio, cluster: Cluster
) -> None:
    """The guard trips and says so, with the time; the calls, whose own hop
    is low, are answered."""
    trio.say(trio.c, hop=99)
    await trio.a.wait(lambda: trio.paused() is not None and trio.paused()["by"] == "self")
    now = int(cluster.clock.now().timestamp())
    assert trio.paused() == {"by": "self", "reason": "loop_guard", "since": now}
    for i in range(3):
        assert (await trio.ask(f"echo {i}")).message.parts[0].text == f"echo: echo {i}"
    assert len(trio.executor.received) == 3


@pytest.mark.parametrize("by_short_id", [False, True])
async def test_only_the_asked_members_pause_ends_a_waiting_call(
    trio: Trio, by_short_id: bool
) -> None:
    """The member asked is the one of the path, or the one whose short id is
    in ``metadata.to`` on the group's path."""
    f, request = trio.f, req("wait here")
    if by_short_id:
        f = await open_facade(trio.a, trio.gid)
        request.message.metadata["to"] = identity_short_id(trio.b.me)
    waiting = asyncio.ensure_future(collect(f.stream.send_message(request)))
    seen = await trio.executor.wait_for(1)
    asked = str(seen[-1].message.metadata["msg_id"])
    trio.say(trio.c, hop=99, reply_to=[asked])
    await trio.a.wait(lambda: trio.paused() is not None and trio.paused()["by"] == "self")
    await trio.a.idle()
    assert not waiting.done()

    trio.b.queue_inner(trio.gid, "control.pause", {"reason": "human"}, reply_to=[asked])
    last = (await asyncio.wait_for(waiting, WAIT))[-1].status_update.status
    assert last.state == TaskState.TASK_STATE_REJECTED
    # In the words of b's pause: c's message, which came first, ended nothing.
    assert last.message.parts[0].text.startswith("the group was paused by a person")
    if by_short_id:
        await f.http.aclose()


@pytest.mark.parametrize("limit", [1, 3])
async def test_an_answer_past_the_limit_still_answers_its_call(trio: Trio, limit: int) -> None:
    """The call's hop is the limit, so its answer's is past it: this node's
    guard trips on the answer, which the caller gets all the same."""
    await trio.limit(limit)
    for i in range(3):
        assert (await trio.ask(f"echo {i}")).message.parts[0].text == f"echo: echo {i}"
    assert trio.paused()["reason"] == "loop_guard"


async def test_calls_in_a_row_stop_at_the_limit(trio: Trio) -> None:
    await trio.limit(4)
    for i in range(2):
        assert (await trio.ask(f"echo {i}")).message.parts[0].text == f"echo: echo {i}"
    refused = (await trio.ask("echo 2")).task.status
    assert refused.state == TaskState.TASK_STATE_REJECTED
    assert refused.message.parts[0].text == past_limit(trio.gid, 4)
    assert len(trio.executor.received) == 2


async def test_a_follow_up_past_the_limit_keeps_its_task_open(trio: Trio) -> None:
    question = (await trio.ask("ask me")).task
    assert question.status.state == TaskState.TASK_STATE_INPUT_REQUIRED
    trio.say(trio.c, hop=20, to=[trio.a.me])  # the limit: it triggers, its answer can't
    await trio.a.wait(lambda: a2a_of(trio.a).facade_pause(trio.gid) is not None)

    refused = (await trio.ask("answer", question.id)).task
    assert (refused.id, refused.status.state) == (question.id, question.status.state)
    assert refused.status.message.parts[0].text == past_limit(trio.gid, 20)
    assert len(trio.executor.received) == 1

    await trio.a.post(trio.gid, scope="human", kind="control.resume", body={})
    await trio.b.idle()
    done = (await trio.ask("answer", question.id)).task
    assert (done.id, done.status.state) == (question.id, TaskState.TASK_STATE_COMPLETED)
    assert done.status.message.parts[0].text == "thanks, answer"
