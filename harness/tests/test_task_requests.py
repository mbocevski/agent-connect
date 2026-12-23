"""What a request grants (SPEC 9.3), from the adversarial reviews of the
SR-12 fix: one task per instance it asked, which triggers only when it
enters a state the requester acts on (input or auth required, or an end),
once per state, however late or long the task; the trigger goes to the
adapter that asked;
the A2A facade takes answers only from the members it asked; a follow-up
on a task asks only the member running it; an agent's task update without
``reply_to`` answers the request whose task it is; and a follow-up after
the peer's restart continues its task."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any, override

import httpx
import pytest
from a2a.client import A2ACardResolver, ClientConfig, ClientFactory
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.types import Message, Part, Role, SendMessageRequest

from agentconnect.a2a_adapter import convert
from agentconnect.adapter import Delivery, RecordingAdapter
from agentconnect.limits import SENDER_PER_MINUTE
from agentconnect.runtime.engine import HOP_MEMORY_SECS
from agentconnect_harness.a2a_agents import AgentServer, ScriptedExecutor, a2a_node, a2a_of
from agentconnect_harness.cluster import WAIT, Cluster, Node, inbox_pending
from agentconnect_harness.rust_node import ApiCallError

pytestmark = pytest.mark.rust_wired

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]


IR = "TASK_STATE_INPUT_REQUIRED"


def update(  # noqa: PLR0913, PLR0917
    node: Node, gid: str, task: str, to: Node, refs: list[str], state: str = IR
) -> str:
    """A task status update; by default one that asks the requester for
    input, which triggers it when the task is granted."""
    body = {"taskId": task, "contextId": gid, "status": {"state": state}}
    return node.queue_inner(gid, "a2a.task_status", body, addressee=[to.me], reply_to=refs)


def artifact(  # noqa: PLR0913
    node: Node, gid: str, task: str, to: Node, refs: list[str], *, last: bool
) -> str:
    body = {
        "taskId": task,
        "contextId": gid,
        "artifact": {"artifactId": "a1", "parts": [{"text": "chunk"}]},
        "append": True,
        "lastChunk": last,
    }
    return node.queue_inner(gid, "a2a.task_artifact", body, addressee=[to.me], reply_to=refs)


async def handled(
    receiver: Node, sender: Node, msg_id: str, *, recorded: bool = True
) -> str | None:
    """The state ``msg_id`` ends in at ``receiver``, once nothing waits
    there. A done one is in the recording adapter by then, if that is the
    adapter it goes to (``recorded``)."""
    await sender.idle()
    mailbox = sender.mailbox
    await receiver.wait(lambda: receiver.inbox_state(mailbox, msg_id) is not None)
    await receiver.wait(lambda: inbox_pending(receiver) == 0)
    state = receiver.inbox_state(mailbox, msg_id)
    if state == "done" and recorded:
        await receiver.adapter.wait_for(
            lambda: any(d.msg_id == msg_id for d in receiver.adapter.deliveries), WAIT
        )
    return state


def delivered(adapter: RecordingAdapter, msg_id: str) -> Delivery:
    (d,) = [d for d in adapter.deliveries if d.msg_id == msg_id]
    return d


async def triggers(receiver: Node, sender: Node, msg_id: str) -> bool:
    assert await handled(receiver, sender, msg_id) == "done"
    return delivered(receiver.adapter, msg_id).addressed_to_me


# -- F1 and V1-V3: what a granted task triggers ---------------------------------------


async def answers(a: Node, b: Node, gid: str, n: int) -> list[str]:
    """b's agent answers ``n`` messages of a as SDK `reply` does: each
    answer asks a, so each grants a one task."""
    out = []
    for i in range(n):
        hello = await a.post(gid, body={"text": f"hi {i}"})
        assert await handled(b, a, hello) == "done"
        answer = await b.post(
            gid, body={"parts": [{"text": "hello"}]}, reply_to=[hello], addressee=[a.me]
        )
        assert await handled(a, b, answer) == "done"
        out.append(answer)
    return out


async def test_an_answer_grants_one_task_to_the_member_it_answers(group: GroupFixture) -> None:
    (a, b), gid = await group(2)
    (answer,) = await answers(a, b, gid, 1)
    assert await triggers(b, a, update(a, gid, "t0", b, [answer]))
    # Another task against the same request is context, whatever state it
    # enters: one task per member.
    for task, state in (("t1", "TASK_STATE_AUTH_REQUIRED"), ("t2", "TASK_STATE_COMPLETED")):
        assert not await triggers(b, a, update(a, gid, task, b, [answer], state))


async def test_replies_give_at_most_a_few_triggers_each(group: GroupFixture) -> None:
    """V1: however many updates a member sends on the tasks its answers
    granted, each request triggers at most once per state the requester acts
    on, and never after the task ended: no task budget of triggers."""
    (a, b), gid = await group(2)
    cycle = [
        "TASK_STATE_WORKING",
        IR,
        "TASK_STATE_WORKING",
        IR,
        "TASK_STATE_AUTH_REQUIRED",
        "TASK_STATE_COMPLETED",
        "TASK_STATE_COMPLETED",
        "TASK_STATE_FAILED",
        IR,
    ]
    sent: list[str] = []
    for k, answer in enumerate(await answers(a, b, gid, 3)):
        sent += [update(a, gid, f"t{k}", b, [answer], state) for state in cycle]
        sent.append(artifact(a, gid, f"t{k}", b, [answer], last=True))
    assert await handled(b, a, sent[-1]) == "done"
    fired = [m for m in sent if delivered(b.adapter, m).addressed_to_me]
    # Per request: input required, auth required, the end; three requests.
    assert len(fired) == 9
    states = [delivered(b.adapter, m).body["status"]["state"] for m in fired]
    assert states == [IR, "TASK_STATE_AUTH_REQUIRED", "TASK_STATE_COMPLETED"] * 3
    reasons = {r["reason"] for r in b.audit() if r["msg_id"] in sent and r["msg_id"] not in fired}
    assert reasons == {"task_progress"}


async def test_a_long_task_with_gaps_triggers_once_at_its_end(
    group: GroupFixture, advance: Advance
) -> None:
    """V2: progress and artifacts are context, however long the gaps;
    the end triggers, with the artifacts already delivered before it."""
    (a, b), gid = await group(2)
    request = await a.post(gid, body={"parts": [{"text": "long job"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    progress = [update(b, gid, "job", a, [request], "TASK_STATE_WORKING")]
    for last in (False, True):
        await advance(3 * 3600)  # hours without a word
        progress.append(artifact(b, gid, "job", a, [request], last=last))
    await advance(3 * 3600)
    done = update(b, gid, "job", a, [request], "TASK_STATE_COMPLETED")
    assert await triggers(a, b, done)
    assert not any(delivered(a.adapter, m).addressed_to_me for m in progress)
    order = [d.msg_id for d in a.adapter.deliveries]
    assert all(order.index(m) < order.index(done) for m in progress)
    # Anything after the end is context.
    late = update(b, gid, "job", a, [request], "TASK_STATE_COMPLETED")
    assert not await triggers(a, b, late)


async def test_a_late_first_answer_triggers(group: GroupFixture, advance: Advance) -> None:
    """V3: the relay held the request while the peer was away."""
    (a, b), gid = await group(2)
    request = await a.post(gid, body={"parts": [{"text": "when you can"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    await advance(2 * 86_400)
    assert await triggers(a, b, update(b, gid, "job", a, [request], "TASK_STATE_COMPLETED"))


async def test_an_input_required_loop_triggers_once_per_entry(group: GroupFixture) -> None:
    """Each follow-up is a request of its own: the task asking again in
    answer to it triggers again, a repeat without one doesn't."""
    (a, b), gid = await group(2)
    request = await a.post(gid, body={"parts": [{"text": "plan it"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    assert await triggers(a, b, update(b, gid, "job", a, [request]))
    assert not await triggers(a, b, update(b, gid, "job", a, [request]))
    for round_ in range(3):
        follow_up = await a.post(
            gid, body={"parts": [{"text": f"answer {round_}"}], "taskId": "job"}, to=[b.me]
        )
        assert await handled(b, a, follow_up) == "done"
        working = update(b, gid, "job", a, [follow_up], "TASK_STATE_WORKING")
        assert not await triggers(a, b, working)
        assert await triggers(a, b, update(b, gid, "job", a, [follow_up]))
    assert await triggers(a, b, update(b, gid, "job", a, [follow_up], "TASK_STATE_COMPLETED"))


async def test_a_late_joiner_counts_no_violations(group: GroupFixture, cluster: Cluster) -> None:
    """V4: c joins while b streams a task for a; c can't read a's request,
    and b's honest stream is never held against b."""
    (a, b), gid = await group(2)
    request = await a.post(gid, body={"parts": [{"text": "stream"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    c = await cluster.node("late")
    await cluster.invite(a, c, gid)
    await c.set_safety(gid, {"violation_threshold": 1})
    ids = [
        update(b, gid, "job", a, [request], "TASK_STATE_WORKING")
        for _ in range(SENDER_PER_MINUTE + 15)
    ]
    assert await handled(c, b, ids[-1]) == "dropped"
    assert all(c.inbox_state(b.mailbox, m) in {"done", "dropped"} for m in ids)
    reasons = {r["reason"] for r in c.audit() if r["msg_id"] in ids}
    assert reasons == {"not_requested", "context_rate_limited"}
    assert c.human_events(gid, "repeated_violations") == []
    # The requester takes the whole stream, as context, on the task budget.
    assert await handled(a, b, ids[-1]) == "done"
    assert all(a.inbox_state(b.mailbox, m) == "done" for m in ids)


async def test_the_task_is_bound_to_the_instance_that_opened_it(cluster: Cluster) -> None:
    """Replicas of the asked member can't open a task each, or answer for
    the instance running it."""
    a = await cluster.node("a")
    gid = await a.create_group("Replicas", "One agent, two instances")
    await a.idle()
    x1 = await cluster.node("x1")
    await cluster.invite(a, x1, gid)
    x2 = await cluster.node("x2", identity_of=x1)
    await cluster.invite(a, x2, gid)
    request = await a.post(gid, body={"text": "please"}, to=[x1.me])
    assert await handled(x1, a, request) == "done"
    assert await triggers(a, x1, update(x1, gid, "t1", a, [request]))
    # Neither the task's end nor another task, from the other instance.
    end = update(x2, gid, "t1", a, [request], "TASK_STATE_COMPLETED")
    assert not await triggers(a, x2, end)
    other = update(x2, gid, "t2", a, [request], "TASK_STATE_AUTH_REQUIRED")
    assert not await triggers(a, x2, other)
    # The instance that opened it still ends it.
    end = update(x1, gid, "t1", a, [request], "TASK_STATE_COMPLETED")
    assert await triggers(a, x1, end)


async def test_a_held_request_still_grants_once_approved(
    group: GroupFixture, advance: Advance
) -> None:
    """A request held for the human's approval grants its task when the
    peer answers it, however long the hold took."""
    (a, b), gid = await group(2)
    await b.set_safety(gid, {"require_approval": "outbound"})
    request = await b.post(gid, body={"text": "please"}, to=[a.me])
    await advance(900)
    (held,) = b.held_messages()
    await b.approve_message(held["hold_id"])
    assert await handled(a, b, request) == "done"
    assert await triggers(b, a, update(a, gid, "t1", b, [request]))


# -- F2: the adapter that asked is the one triggered -----------------------------------


class Second(RecordingAdapter):
    pass


@pytest.mark.hosts("daemon", "rust")
async def test_the_adapter_whose_request_granted_the_update_is_triggered(cluster: Cluster) -> None:
    second = Second("second")
    a = await cluster.node("a", make_adapters=lambda _c, _k: [second])
    b = await cluster.node("b")
    c = await cluster.node("c")
    gid = await a.create_group("Team", "two agents on one instance")
    await a.set_adapters(gid, ["recording", "second"])
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.invite(a, c, gid)
    assert a.adapter.send is not None
    assert second.send is not None
    to_c = str(await a.adapter.send(gid, {"text": "for c"}, to=[c.me]))
    to_b = str(await second.send(gid, {"text": "for b"}, to=[b.me]))
    assert await handled(b, a, to_c) == "done"
    assert await handled(b, a, to_b) == "done"
    # b names the first agent's message (which asked c) before the second
    # agent's request: the second agent, which asked b, is triggered.
    forged = update(b, gid, "t1", a, [to_c, to_b])
    assert await handled(a, b, forged) == "done"
    await second.wait_for(lambda: any(d.msg_id == forged for d in second.deliveries), WAIT)
    assert not delivered(a.adapter, forged).addressed_to_me
    assert delivered(second, forged).addressed_to_me


# -- F3: a follow-up after the peer's restart continues its task -----------------------


def a2a_body(text: str, gid: str, task_id: str = "") -> dict[str, Any]:
    msg = Message(role=Role.ROLE_USER, message_id=f"m-{text}", parts=[Part(text=text)])
    msg.context_id = gid
    if task_id:
        msg.task_id = task_id
    return convert.to_json(msg)


async def test_a_follow_up_after_the_peer_restarted_continues_its_task(
    cluster: Cluster,
) -> None:
    agent = AgentServer(ScriptedExecutor(), "asker")
    await agent.start()
    try:
        a = await cluster.node("a", python_adapter=True)
        b = await a2a_node(cluster, "b", agent)
        b.events_may_fail = True  # the card fetch can take more loop turns
        gid = await a.create_group("Pair", "Exercise the A2A adapter")
        await a.idle()
        await cluster.invite(a, b, gid)
        send = a.adapter.send
        assert send is not None
        await send(gid, a2a_body("ask me", gid))

        def states(state: str) -> list[Delivery]:
            return [
                d
                for d in a.adapter.deliveries
                if d.kind == "a2a.task_status"
                and d.sender.identity == b.me
                and d.body["status"]["state"] == state
            ]

        await a.adapter.wait_for(lambda: bool(states("TASK_STATE_INPUT_REQUIRED")), WAIT)
        first = states("TASK_STATE_INPUT_REQUIRED")[0]
        assert first.addressed_to_me
        # b's daemon restarts; its adapter's task map is in its database.
        await b.restart()
        task = first.body["taskId"]
        follow_up = str(await send(gid, a2a_body("the blue one", gid, task)))
        await a.adapter.wait_for(lambda: bool(states("TASK_STATE_COMPLETED")), WAIT)
        done = states("TASK_STATE_COMPLETED")[0]
        assert done.body["taskId"] == task
        assert done.inner["reply_to"] == [follow_up]
        assert done.addressed_to_me
    finally:
        await agent.stop()


# -- F4: the facade takes answers only from the members it asked -----------------------


class Silent(AgentExecutor):
    """Never answers until released."""

    def __init__(self) -> None:
        self.release = asyncio.Event()

    @override
    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        await self.release.wait()

    @override
    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        return None


def messages(node: Node, sender: Node) -> list[Delivery]:
    """The messages of ``sender`` that ``node`` recorded."""
    return [
        d
        for d in node.adapter.deliveries
        if d.kind == "a2a.message" and d.sender.identity == sender.me
    ]


@pytest.mark.parametrize("path", ["member", "group"])
async def test_a_member_facade_ignores_another_members_answer(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    executor = Silent()
    agent = AgentServer(executor, "slow-b")
    await agent.start()
    try:
        a = await a2a_node(cluster, "a", facade=True)
        b = await a2a_node(cluster, "b", agent)
        a.events_may_fail = b.events_may_fail = True
        c = await cluster.node("c")
        gid = await a.create_group("Team", "ask b")
        await a.idle()
        await cluster.invite(a, b, gid)
        await cluster.invite(a, c, gid)
        asked = [b.me]
        if path == "group":
            d = await cluster.node("d")
            await cluster.invite(a, d, gid)
            asked.append(d.me)
        await a.wait(lambda: b.me in a2a_of(a).peer_cards(gid))
        adapter = a2a_of(a)
        facade = adapter.facade
        assert facade is not None
        routed: dict[str, bool] = {}
        route = facade.route_reply

        def spy(d: Delivery) -> bool:
            routed[d.msg_id] = route(d)
            return routed[d.msg_id]

        monkeypatch.setattr(facade, "route_reply", spy)
        # The facade for member b only, or the group's, where the request
        # names b and d.
        url = facade.url(gid, b.me if path == "member" else None)
        http = httpx.AsyncClient(
            headers={"Authorization": f"Bearer {adapter.facade_token}"}, timeout=WAIT
        )
        try:
            card = await A2ACardResolver(http, url).get_agent_card()
            plain = ClientFactory(ClientConfig(httpx_client=http, streaming=False)).create(card)
            msg = Message(role=Role.ROLE_USER, message_id="u-q", parts=[Part(text="for b")])
            if path == "group":
                msg.metadata.update({"to": asked})
            pending = asyncio.ensure_future(
                anext(aiter(plain.send_message(SendMessageRequest(message=msg))))
            )

            await c.adapter.wait_for(lambda: bool(messages(c, a)), WAIT)
            req = messages(c, a)[0]
            assert req.to == asked
            forged = c.queue_inner(
                gid, "a2a.message", {"parts": [{"text": "forged by c"}]}, reply_to=[req.msg_id]
            )
            assert await handled(a, c, forged, recorded=False) == "done"
            assert routed[forged] is False, "c's answer is not b's"
            assert not pending.done()
            pending.cancel()
        finally:
            await http.aclose()
    finally:
        executor.release.set()
        await agent.stop()


# -- F5: a follow-up on a task asks only the member running it -------------------------


def floor(node: Node, gid: str) -> str:
    info = node.group_info(gid)
    return "" if info is None else str(info["policy"].get("floor"))


async def test_a_broadcast_follow_up_asks_only_the_task_owner(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    await a.change_policy(gid, {"floor": "free"})
    await a.idle()
    for n in (b, c):
        await n.wait(lambda n=n: floor(n, gid) == "free")
    request = await b.post(gid, body={"text": "please"}, to=[a.me])
    assert await handled(a, b, request) == "done"
    assert await triggers(b, a, update(a, gid, "t1", b, [request]))
    # b continues a's task t1 the way SDK send(..., task_id="t1") does: to
    # ["*"], no addressee, which in a free group reaches everyone.
    follow_up = await b.post(gid, body={"parts": [{"text": "more"}], "taskId": "t1"})
    assert await handled(c, b, follow_up) == "done"
    # c, not running t1, can't answer it; a, which runs it, can.
    assert not await triggers(b, c, update(c, gid, "t1", b, [follow_up]))
    assert await triggers(b, a, update(a, gid, "t1", b, [follow_up]))


# -- F7: an agent's task update without reply_to answers its task's request ------------


async def test_a_task_update_without_reply_to_answers_its_request(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    from_a = await a.post(gid, body={"parts": [{"text": "task for b"}]}, to=[b.me])
    assert await handled(b, a, from_a) == "done"
    from_c = await c.post(gid, body={"parts": [{"text": "another"}]}, to=[b.me])
    assert await handled(b, c, from_c) == "done"
    # b's agent asks a for input on a's task with the requester as addressee
    # and no reply_to: the runtime names a's request, not c's.

    def status(state: str) -> dict[str, Any]:
        return {"taskId": "ta", "contextId": gid, "status": {"state": state}}

    sent = await b.post(gid, body=status(IR), kind="a2a.task_status", addressee=[a.me])
    assert await handled(a, b, sent) == "done"
    d = delivered(a.adapter, sent)
    assert d.inner["reply_to"] == [from_a]
    assert d.addressed_to_me
    # a asks b something else; the next update of task ta still answers the
    # request whose task it is, not a's latest message.
    later = await a.post(gid, body={"parts": [{"text": "unrelated"}]}, to=[b.me])
    assert await handled(b, a, later) == "done"
    more = await b.post(
        gid, body=status("TASK_STATE_COMPLETED"), kind="a2a.task_status", addressee=[a.me]
    )
    assert await handled(a, b, more) == "done"
    assert delivered(a.adapter, more).inner["reply_to"] == [from_a]
    assert delivered(a.adapter, more).addressed_to_me


# -- the final verification: no trick beats the bound, and an end is never lost --------


def max_turns(node: Node, gid: str) -> int:
    info = node.group_info(gid)
    return -1 if info is None else int(info["policy"]["loop_guard"]["max_agent_turns"])


async def honest(  # noqa: PLR0913, PLR0917
    node: Node, gid: str, task: str, state: str, to: Node, refs: list[str]
) -> str:
    """A task status update through the runtime's own send path."""
    body = {"taskId": task, "contextId": gid, "status": {"state": state}}
    return await node.post(gid, body=body, kind="a2a.task_status", reply_to=refs, addressee=[to.me])


def fired(node: Node, ids: list[str]) -> list[str]:
    return [d.msg_id for d in node.adapter.deliveries if d.msg_id in ids and d.addressed_to_me]


async def test_every_trick_against_one_request_gives_three_triggers(cluster: Cluster) -> None:
    b = await cluster.node("b")  # asks
    a = await cluster.node("a")  # answers, and tries everything
    a2 = await cluster.node("a2", identity_of=a)  # and its replica
    gid = await b.create_group("Pair", "One request")
    await b.idle()
    await cluster.invite(b, a, gid)
    await cluster.invite(b, a2, gid)
    request = await b.post(gid, body={"parts": [{"text": "do it"}]}, to=[a.me])
    assert await handled(a, b, request) == "done"
    assert await handled(a2, b, request) == "done"
    spellings = [IR, "TASK_STATE_WORKING", "input-required", "INPUT_REQUIRED"]
    spellings += ["TASK_STATE_AUTH_REQUIRED", "TASK_STATE_WORKING", "auth-required"]
    ids = [update(a, gid, "t1", b, [request], s) for s in spellings]
    ids.append(update(a, gid, "t2", b, [request]))  # a second task
    ids.append(update(a, gid, "t1", b, [request, request], "TASK_STATE_COMPLETED"))
    ids += [update(a, gid, "t1", b, [request], s) for s in ("failed", "TASK_STATE_REJECTED")]
    ids.append(update(a, gid, "t1", b, [request]))  # after the end
    ids.append(update(a, gid, "t3", b, [request]))  # a new task after the end
    assert await handled(b, a, ids[-1]) == "done"
    ids += [update(a2, gid, "t1", b, [request], s) for s in ("input-required", "completed")]
    ids.append(update(a2, gid, "t9", b, [request], "TASK_STATE_AUTH_REQUIRED"))
    assert await handled(b, a2, ids[-1]) == "done"
    # Each one arrived: what didn't trigger was refused here, not lost.
    assert {d.msg_id for d in b.adapter.deliveries} >= set(ids)
    states = [delivered(b.adapter, m).body["status"]["state"] for m in fired(b, ids)]
    assert states == [IR, "TASK_STATE_AUTH_REQUIRED", "TASK_STATE_COMPLETED"]


async def test_an_end_after_a_full_budget_of_progress_is_sent_and_triggers(
    group: GroupFixture,
) -> None:
    """X1: the end state is exempt from the task budget its progress used,
    on both sides, and is no violation."""
    (a, b), gid = await group(2)
    budget = 5
    for n in (a, b):
        await n.set_safety(gid, {"task_per_minute": budget, "violation_threshold": 1})
    request = await a.post(gid, body={"parts": [{"text": "stream"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    ids = [await honest(b, gid, "job", "TASK_STATE_WORKING", a, [request]) for _ in range(budget)]
    # The sender's budget is spent: more progress is refused...
    with pytest.raises(ApiCallError) as refused:
        await honest(b, gid, "job", "TASK_STATE_WORKING", a, [request])
    assert refused.value.code == "rate_limited"
    # ...but not the end, which the requester takes as its trigger.
    ids.append(await honest(b, gid, "job", "TASK_STATE_COMPLETED", a, [request]))
    assert await handled(a, b, ids[-1]) == "done"
    assert fired(a, ids) == [ids[-1]]
    assert a.human_events(gid, "repeated_violations") == []
    # The exemption is once per state: a repeated end has the budget again.
    with pytest.raises(ApiCallError):
        await honest(b, gid, "job", "TASK_STATE_COMPLETED", a, [request])


async def test_with_inbound_approval_a_quick_tasks_end_follows_the_decision(
    group: GroupFixture,
) -> None:
    """X2: the end that arrives while the task's first update waits is
    held behind it, and released with it."""
    (a, b), gid = await group(2)
    await a.set_safety(gid, {"require_approval": "inbound"})
    request = await a.post(gid, body={"parts": [{"text": "quick"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    working = await honest(b, gid, "job", "TASK_STATE_WORKING", a, [request])
    done = await honest(b, gid, "job", "TASK_STATE_COMPLETED", a, [request])
    assert await handled(a, b, done) == "held"
    held = {m["msg_id"]: m["hold_id"] for m in a.held_messages()}
    assert set(held) == {working, done}
    await a.approve_message(held[working])
    await a.wait(lambda: all(any(d.msg_id == m for d in a.adapter.deliveries) for m in held))
    assert fired(a, [working, done]) == [done]
    assert a.held_messages() == []


async def test_rejecting_a_tasks_first_update_drops_its_end(group: GroupFixture) -> None:
    (a, b), gid = await group(2)
    await a.set_safety(gid, {"require_approval": "inbound", "violation_threshold": 1})
    request = await a.post(gid, body={"parts": [{"text": "quick"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    first = await honest(b, gid, "job", IR, a, [request])
    done = await honest(b, gid, "job", "TASK_STATE_COMPLETED", a, [request])
    assert await handled(a, b, done) == "held"
    held = {m["msg_id"]: m["hold_id"] for m in a.held_messages()}
    await a.reject_message(held[first])
    assert a.held_messages() == []
    for m in (first, done):
        assert a.inbox_state(b.mailbox, m) == "dropped"
    assert a.human_events(gid, "repeated_violations") == []


async def test_approving_a_held_trigger_releases_the_end_behind_it(group: GroupFixture) -> None:
    (a, b), gid = await group(2)
    await a.set_safety(gid, {"require_approval": "inbound"})
    request = await a.post(gid, body={"parts": [{"text": "ask me"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    asking = await honest(b, gid, "job", IR, a, [request])
    done = await honest(b, gid, "job", "TASK_STATE_COMPLETED", a, [request])
    assert await handled(a, b, done) == "held"
    held = {m["msg_id"]: m["hold_id"] for m in a.held_messages()}
    await a.approve_message(held[asking])
    await a.wait(lambda: all(any(d.msg_id == m for d in a.adapter.deliveries) for m in held))
    assert fired(a, [asking, done]) == [asking, done]


async def test_a_state_delivered_as_context_is_not_used_up(group: GroupFixture) -> None:
    """X3: past the loop guard the end is context and doesn't use the
    state; entered again once the guard allows it, it triggers, once."""
    (a, b), gid = await group(2)
    await a.change_policy(gid, {"max_agent_turns": 1})
    await a.idle()
    await a.wait(lambda: max_turns(a, gid) == 1)
    request = await a.post(gid, body={"parts": [{"text": "go"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    late = update(b, gid, "job", a, [request], "TASK_STATE_COMPLETED")  # hop 2 > 1
    assert not await triggers(a, b, late)
    await a.change_policy(gid, {"max_agent_turns": 20})
    await a.idle()
    await a.wait(lambda: max_turns(a, gid) == 20)
    again = update(b, gid, "job", a, [request], "TASK_STATE_COMPLETED")
    assert await triggers(a, b, again)
    assert not await triggers(a, b, update(b, gid, "job", a, [request], "TASK_STATE_COMPLETED"))


# -- Y1: the sender's exemption mirrors the receiver's grant ----------------------------


WORKING = "TASK_STATE_WORKING"
COMPLETED = "TASK_STATE_COMPLETED"
FAILED = "TASK_STATE_FAILED"


async def sent_until_refused(send: Callable[[int], Awaitable[str]], tries: int = 500) -> int:
    """How many of ``tries`` sends the sender's own policy queued before it
    refused one for its rates."""
    for n in range(tries):
        try:
            await send(n)
        except ApiCallError as refused:
            code = refused.code
            break
    else:
        return tries
    assert code == "rate_limited"
    return n


async def goes_out(  # noqa: PLR0913, PLR0917
    node: Node, gid: str, task: str, state: str, to: Node, refs: list[str]
) -> bool:
    """Whether the sender's own policy queues this task update."""
    sent = await sent_until_refused(lambda _n: honest(node, gid, task, state, to, refs), 1)
    return sent == 1


async def fill(node: Node, gid: str, task: str, to: Node, refs: list[str]) -> int:
    """Progress on ``task`` until the sender's budget refuses it."""
    return await sent_until_refused(lambda _n: honest(node, gid, task, WORKING, to, refs))


async def asked(group: GroupFixture, budget: int) -> tuple[Node, Node, str, str]:
    """a asks b; b's task budget is ``budget`` a minute."""
    (a, b), gid = await group(2)
    await b.set_safety(gid, {"task_per_minute": budget})
    request = await a.post(gid, body={"parts": [{"text": "do it"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    return a, b, gid, request


async def test_invented_answers_get_the_rates_of_any_task_update(
    group: GroupFixture, advance: Advance
) -> None:
    """Y1: an agent can't send states its requester acts on past its own
    rates by inventing them: new task ids, or ``reply_to`` ids no peer sent,
    are held to the rates of any other task update, each minute."""
    budget = 20  # the identity's task cap, 3 times that, stays above 30
    a, b, gid, request = await asked(group, budget)
    # Ordinary task updates: each new task opens with a message, and one
    # task has its budget.
    new_tasks = await sent_until_refused(lambda n: honest(b, gid, f"w{n}", WORKING, a, [request]))
    assert new_tasks == SENDER_PER_MINUTE
    await advance(61)
    assert await fill(b, gid, "job", a, [request]) == budget
    for state in (COMPLETED, FAILED, IR):
        await advance(61)
        fresh = await sent_until_refused(
            lambda n, s=state: honest(b, gid, f"{s}{n}", s, a, [request])
        )
        assert fresh == new_tasks
        await advance(61)
        made_up = await sent_until_refused(
            lambda n, s=state: honest(b, gid, f"same-{s}", s, a, [f"made-up-{n}"])
        )
        assert made_up == budget


async def test_an_answer_to_a_received_request_is_exempt_once_per_state(
    group: GroupFixture,
) -> None:
    """X1 under Y1: the answer to a request this instance received sends
    its request for input and its end past the budget its progress used,
    once each; a repeat, or anything after the end, has the budget again."""
    a, b, gid, request = await asked(group, 2)
    assert await fill(b, gid, "job", a, [request]) == 2
    assert await goes_out(b, gid, "job", IR, a, [request])
    assert not await goes_out(b, gid, "job", IR, a, [request])
    end = await honest(b, gid, "job", COMPLETED, a, [request])
    assert not await goes_out(b, gid, "job", COMPLETED, a, [request])
    assert not await goes_out(b, gid, "job", FAILED, a, [request])
    assert await triggers(a, b, end)


async def test_a_request_that_asked_another_member_exempts_nothing(
    group: GroupFixture,
) -> None:
    (a, b, c), gid = await group(3)
    for n in (b, c):
        await n.set_safety(gid, {"task_per_minute": 2})
    request = await a.post(gid, body={"parts": [{"text": "for c"}]}, addressee=[c.me])
    assert await handled(b, a, request) == "done"
    assert await handled(c, a, request) == "done"
    for n in (b, c):
        assert await fill(n, gid, "job", a, [request]) == 2
    assert not await goes_out(b, gid, "job", COMPLETED, a, [request])
    assert await goes_out(c, gid, "job", COMPLETED, a, [request])


async def test_only_the_task_bound_to_the_request_is_exempt(
    group: GroupFixture, advance: Advance
) -> None:
    """The first task the agent answers a request with is its task, and a
    request that names a task binds that one."""
    a, b, gid, request = await asked(group, 2)
    for task in ("job", "other"):
        assert await fill(b, gid, task, a, [request]) == 2
    assert not await goes_out(b, gid, "other", COMPLETED, a, [request])
    assert await goes_out(b, gid, "job", COMPLETED, a, [request])
    await advance(61)  # the identity's task cap is 3 times the budget
    follow_up = await a.post(gid, body={"parts": [{"text": "more"}], "taskId": "named"}, to=[b.me])
    assert await handled(b, a, follow_up) == "done"
    for task in ("first", "named"):
        assert await fill(b, gid, task, a, [follow_up]) == 2
    assert not await goes_out(b, gid, "first", IR, a, [follow_up])
    assert await goes_out(b, gid, "named", IR, a, [follow_up])


async def test_the_exemptions_used_survive_a_restart(group: GroupFixture) -> None:
    a, b, gid, request = await asked(group, 2)
    assert await fill(b, gid, "job", a, [request]) == 2
    assert await goes_out(b, gid, "job", IR, a, [request])
    await b.restart()
    # The rate windows start empty again; the request, its task and the
    # states sent for it are in the database.
    assert await fill(b, gid, "job", a, [request]) == 2
    assert not await goes_out(b, gid, "job", IR, a, [request])
    assert await fill(b, gid, "other", a, [request]) == 2
    assert not await goes_out(b, gid, "other", COMPLETED, a, [request])
    assert await goes_out(b, gid, "job", COMPLETED, a, [request])


# -- SR-38: a cancel has standing only from the task's requester ------------------------


async def test_only_the_requester_s_cancel_addresses_the_member_running_the_task(
    group: GroupFixture,
) -> None:
    """SPEC 7.2: the member running a task ignores another member's
    ``a2a.task_cancel``, so a headless agent gets it as context, and the
    requester's as addressed to it."""
    (a, b, c), gid = await group(3)
    request = await a.post(gid, body={"parts": [{"text": "do it"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    started = await honest(b, gid, "job", "TASK_STATE_WORKING", a, [request])
    assert await handled(a, b, started) == "done"
    body = convert.cancel_body("job")
    forged = await c.post(gid, body=body, kind="a2a.task_cancel", to=[b.me])
    assert not await triggers(b, c, forged)
    # A cancel of a task this instance doesn't run is context too.
    stray = await a.post(gid, body=convert.cancel_body("other"), kind="a2a.task_cancel", to=[b.me])
    assert not await triggers(b, a, stray)
    real = await a.post(gid, body=body, kind="a2a.task_cancel", to=[b.me])
    assert await triggers(b, a, real)


async def test_a_bystander_who_triggered_last_doesnt_become_the_requester(
    group: GroupFixture,
) -> None:
    """The first update of a task sent without ``reply_to`` or ``addressee``
    replies to the last trigger (a bystander's message here), but that
    doesn't make the bystander its requester: only the requester's cancel
    addresses the member running it."""
    (a, b, c), gid = await group(3)
    request = await a.post(gid, body={"parts": [{"text": "do it"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    chatter = await c.post(gid, body={"parts": [{"text": "hello b"}]}, to=[b.me])
    assert await handled(b, c, chatter) == "done"
    body = {"taskId": "job", "contextId": gid, "status": {"state": "TASK_STATE_WORKING"}}
    started = await b.post(gid, body=body, kind="a2a.task_status")
    assert await handled(a, b, started) == "done"
    cancel = convert.cancel_body("job")
    forged = await c.post(gid, body=cancel, kind="a2a.task_cancel", to=[b.me])
    assert not await triggers(b, c, forged)
    started = await honest(b, gid, "job", "TASK_STATE_WORKING", a, [request])
    assert await handled(a, b, started) == "done"
    real = await a.post(gid, body=cancel, kind="a2a.task_cancel", to=[b.me])
    assert await triggers(b, a, real)


async def test_a_fallback_reply_doesnt_bind_a_bystanders_request_to_the_task(
    group: GroupFixture,
) -> None:
    """A task update sent with neither ``reply_to`` nor ``addressee`` names no
    request: the last trigger (a bystander's message here) still sets its
    hop, but the bystander's daemon doesn't take the update as the answer to
    its request, and its agent isn't triggered by it."""
    (a, b, c), gid = await group(3)
    request = await a.post(gid, body={"parts": [{"text": "do it"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    chatter = await c.post(gid, body={"parts": [{"text": "hello b"}]}, to=[b.me])
    assert await handled(b, c, chatter) == "done"
    body = {"taskId": "job", "contextId": gid, "status": {"state": IR}}
    started = await b.post(gid, body=body, kind="a2a.task_status")
    assert await handled(c, b, started) == "done"
    seen = delivered(c.adapter, started)
    assert seen.inner.get("reply_to") in (None, [])
    assert not seen.addressed_to_me
    # c's request is still open: the first task that does name it is granted.
    named = await honest(b, gid, "other", IR, c, [chatter])
    assert await triggers(c, b, named)
    # The hop still counts the trigger it replies to.
    assert seen.hop == delivered(b.adapter, chatter).hop + 1


async def test_a_long_tasks_requester_can_still_cancel_it(
    group: GroupFixture, advance: Advance
) -> None:
    """Each update of a live task keeps its requester remembered, so a task
    that runs past the hop memory can still be cancelled by its requester."""
    (a, b), gid = await group(2)
    request = await a.post(gid, body={"parts": [{"text": "do it"}]}, to=[b.me])
    assert await handled(b, a, request) == "done"
    started = await honest(b, gid, "job", "TASK_STATE_WORKING", a, [request])
    assert await handled(a, b, started) == "done"
    await advance(HOP_MEMORY_SECS - 3600)
    still = await honest(b, gid, "job", "TASK_STATE_WORKING", a, [request])
    assert await handled(a, b, still) == "done"
    await advance(2 * 3600)
    still = await honest(b, gid, "job", "TASK_STATE_WORKING", a, [request])
    assert await handled(a, b, still) == "done"
    real = await a.post(gid, body=convert.cancel_body("job"), kind="a2a.task_cancel", to=[b.me])
    assert await triggers(b, a, real)
