"""The loop guard across a person's resume (SPEC 10.3), on real nodes and the
real relay: a group that a person resumed stays resumed until its agents reach
the limit again, whoever was offline and whatever arrives late."""

from __future__ import annotations

import contextlib
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
import pytest_asyncio

from agentconnect.adapter import RecordingAdapter
from agentconnect_harness.cluster import WAIT, Cluster, Node, converged
from agentconnect_harness.crash import arm, cut_off
from agentconnect_harness.proxy import Frame, RelayProxy

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Proxy = Callable[[Node], RelayProxy]
Cut = Callable[[Node], Awaitable[None]]
Advance = Callable[[float], Awaitable[None]]

LIMIT = 4
SAID = {"messageId": "m", "role": "ROLE_AGENT", "parts": [{"text": "hi"}]}


def paused_by(node: Node, gid: str) -> str | None:
    info = node.group_info(gid)
    assert info is not None
    return None if info["paused"] is None else str(info["paused"]["by"])


def members(node: Node, gid: str) -> list[dict[str, Any]]:
    info = node.group_info(gid)
    assert info is not None
    return list(info["members"])


def trips(node: Node) -> list[str]:
    """The messages this node's guard told its person about."""
    return [e.data["msg_id"] for e in node.adapter.unique_events() if e.type == "loop_guard"]


def has(node: Node, msg_id: str) -> bool:
    return any(d.msg_id == msg_id for d in node.adapter.deliveries)


def triggered(node: Node, msg_id: str) -> bool:
    (found,) = [d for d in node.adapter.deliveries if d.msg_id == msg_id]
    return found.addressed_to_me


def pauses(node: Node, sender: Node) -> list[list[str]]:
    """What the pauses of ``sender`` that ``node`` got reply to."""
    return [
        d.inner["reply_to"]
        for d in node.adapter.deliveries
        if d.kind == "control.pause" and d.sender.identity == sender.me
    ]


def told(node: Node) -> int:
    return len(trips(node))


def copies(node: Node, msg_id: str) -> int:
    return sum(d.msg_id == msg_id for d in node.adapter.deliveries)


def reuse(node: Node, other: str) -> None:
    """The node's next message goes out under ``other``, the id of somebody
    else's: the relay takes an id once from each sender, and can itself give
    a message another one."""
    own: list[str] = []

    def out(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if frame.get("t") != "send" or env.get("kind") != "application":
            return [frame]
        if not own:
            own.append(env["msg_id"])
        if env["msg_id"] != own[0]:
            return [frame]
        return [{**frame, "env": {**env, "msg_id": other}}]

    def back(frame: Frame) -> list[Frame]:
        answers = frame.get("t") != "deliver" and frame.get("msg_id") == other and own
        return [{**frame, "msg_id": own[0]}] if answers else [frame]

    node.proxy.client_filters.append(out)
    node.proxy.server_filters.append(back)


class Group:
    def __init__(self, nodes: list[Node], gid: str) -> None:
        self.nodes, self.gid = nodes, gid

    async def heard(self, msg_id: str, *nodes: Node) -> str:
        for n in nodes:
            await n.adapter.wait_for(lambda n=n: has(n, msg_id), WAIT)
        return msg_id

    async def settled(self, *nodes: Node) -> None:
        """Everything the nodes have sent is handled by the others: a mark
        from each, after an empty outbox, has reached everyone."""
        for _ in range(2):  # a pause answers what the first marks followed
            for n in nodes:
                await n.idle()
                mark = await n.post(self.gid, scope="human", text="mark")
                await self.heard(mark, *(o for o in nodes if o is not n))

    async def say(self, node: Node, hop: int, *refs: str) -> str:
        """A message of an agent whose node claims ``hop``."""
        fields: dict[str, Any] = {"hop": hop, "to": [n.me for n in self.nodes if n is not node]}
        if refs:
            fields["reply_to"] = list(refs)
        msg_id = node.queue_inner(self.gid, "a2a.message", SAID, **fields)
        return await self.heard(msg_id, *(n for n in self.nodes if n is not node))

    async def paused_everywhere(self) -> None:
        for n in self.nodes:
            await n.wait(lambda n=n: paused_by(n, self.gid) is not None)

    async def ended(self) -> list[str]:
        """An episode that a person's resume has ended: its messages."""
        a, b = self.nodes[:2]
        old = await self.talk(a, b, LIMIT + 1)
        await self.settled(*self.nodes)
        await self.resume(a, *self.nodes[1:])
        await self.settled(*self.nodes)
        assert self.paused() == [None] * len(self.nodes)
        return old

    async def talk(self, a: Node, b: Node, turns: int) -> list[str]:
        """The agents of ``a`` and ``b`` answer each other, ``a`` first."""
        sent: list[str] = []
        for i in range(turns):
            me, other = (a, b) if i % 2 == 0 else (b, a)
            more: dict[str, Any] = {"reply_to": [sent[-1]]} if sent else {}
            sent.append(await me.post(self.gid, text=f"turn {i}", to=[other.me], **more))
            await self.heard(sent[-1], other)
        return sent

    async def resume(self, node: Node, *others: Node) -> None:
        await self.heard(
            await node.post(self.gid, scope="human", kind="control.resume", body={}), *others
        )

    def paused(self) -> list[str | None]:
        return [paused_by(n, self.gid) for n in self.nodes]


@pytest_asyncio.fixture
async def trio(group: GroupFixture) -> Group:
    nodes, gid = await group(3, invite="multi", python_adapter=True)
    await nodes[0].change_policy(gid, {"max_agent_turns": LIMIT})
    await converged(nodes, gid)
    return Group(nodes, gid)


@pytest.mark.parametrize("resumed", [True, False])
@pytest.mark.parametrize("away", ["offline", "stopped"])
async def test_a_member_that_was_away(
    trio: Group, partition: Cut, heal: Cut, away: str, resumed: bool
) -> None:
    """It reads the message past the limit, then the resume behind it: nobody
    hears of the episode that is over. Without a resume it tells its person
    and the group, as always."""
    a, b, c = trio.nodes
    await (partition(c) if away == "offline" else c.stop())
    loop = await trio.talk(a, b, LIMIT + 1)
    await a.wait(lambda: paused_by(a, trio.gid) is not None)
    after: list[str] = []
    if resumed:
        await trio.resume(a, b)
        after = await trio.talk(a, b, 2)
    await (heal(c) if away == "offline" else c.start())
    await trio.heard((after or loop)[-1], c)
    await trio.settled(a, b, c)
    if resumed:
        assert trio.paused() == [None, None, None]
        assert trips(c) == []
        assert pauses(a, c) == pauses(b, c) == []
        return
    await c.adapter.wait_for(lambda: trips(c) == [loop[-1]], WAIT)
    await a.adapter.wait_for(lambda: pauses(a, c) == [[loop[-1]]], WAIT)
    assert paused_by(c, trio.gid) == "self"


async def test_a_relay_that_never_ends_the_drain_delays_the_notice_only(
    trio: Group, malicious_relay: Proxy, partition: Cut, heal: Cut, advance: Advance
) -> None:
    a, b, c = trio.nodes
    await partition(c)
    loop = await trio.talk(a, b, LIMIT + 1)
    malicious_relay(c).server_filters.append(lambda f: [] if f.get("t") == "drained" else [f])
    await heal(c)
    await trio.heard(loop[-1], c)
    await c.wait(lambda: paused_by(c, trio.gid) == "self")
    assert trips(c) == []
    await advance(61)
    await c.adapter.wait_for(lambda: trips(c) == [loop[-1]], WAIT)


async def test_a_resume_overtakes_a_pause(trio: Group, malicious_relay: Proxy) -> None:
    """c's pause reaches the relay after the resume of a's person."""
    a, b, c = trio.nodes
    held: list[Frame] = []
    state = {"holds": True}

    def hold(frame: Frame) -> list[Frame]:
        if state["holds"] and frame.get("t") == "send":
            held.append(frame)
            return []
        if state["holds"]:
            return [frame]
        out = [*held, frame]
        held.clear()
        return out

    malicious_relay(c).client_filters.append(hold)
    loop = await trio.talk(a, b, LIMIT + 1)
    await c.wait(lambda: bool(held))
    await a.wait(lambda: paused_by(a, trio.gid) is not None)
    await trio.resume(a, b, c)
    assert pauses(a, c) == []
    state["holds"] = False
    await trio.settled(a, b, c)
    assert pauses(a, c) == pauses(b, c) == [[loop[-1]]]
    assert trio.paused() == [None, None, None]


async def test_two_episodes_one_after_the_other(trio: Group) -> None:
    a, b, c = trio.nodes
    for round_, who in enumerate((a, b), start=1):
        last = (await trio.talk(a, b, LIMIT + 1))[-1]
        for n in (b, c):  # a sent the last turn: it hears of it from them
            await n.adapter.wait_for(lambda n=n, m=last: trips(n)[-1:] == [m], WAIT)
            assert len(trips(n)) == round_
        await a.adapter.wait_for(lambda r=round_: len(trips(a)) == r, WAIT)
        await trio.settled(a, b, c)
        assert None not in trio.paused()
        await trio.resume(who, *(n for n in trio.nodes if n is not who))
        await trio.settled(a, b, c)
        assert trio.paused() == [None, None, None]


async def test_a_loop_after_the_resume_stops_at_the_limit_whatever_it_names(
    trio: Group,
) -> None:
    """Both agents name a message of the first episode in every answer."""
    a, b, c = trio.nodes
    old = (await trio.talk(a, b, LIMIT + 1))[-1]
    await trio.resume(a, b, c)
    await trio.settled(a, b, c)
    for turn in range(1, LIMIT + 2):
        me, other = (a, b) if turn % 2 else (b, a)
        sent = await me.post(trio.gid, text=f"turn {turn}", to=[other.me], reply_to=[old])
        await trio.heard(sent, other, c)
        assert triggered(other, sent) == (turn <= LIMIT), turn
    for n in trio.nodes:
        await n.wait(lambda n=n: paused_by(n, trio.gid) is not None)
    await c.adapter.wait_for(lambda: trips(c)[-1] == sent, WAIT)


async def test_a_hostile_members_late_repeated_and_odd_pauses(trio: Group) -> None:
    a, b, c = trio.nodes
    old = await trio.talk(a, b, LIMIT + 1)
    await trio.resume(a, b, c)
    await trio.settled(a, b, c)
    guard = {"reason": "loop_guard"}

    async def pause(body: dict[str, Any], hop: int, *refs: str) -> str:
        fields: dict[str, Any] = {"hop": hop, **({"reply_to": list(refs)} if refs else {})}
        msg_id = c.queue_inner(trio.gid, "control.pause", body, **fields)
        return await trio.heard(msg_id, a, b)

    last = old[-1]
    for hop in (LIMIT + 2, 0, 99, 99, 2**32 - 1):
        last = await pause(guard, hop, old[-1], last)
    await pause(guard, 99, last)
    assert [paused_by(n, trio.gid) for n in (a, b)] == [None, None]
    assert await trio.talk(a, b, 2)
    # One that isn't late is shown as c's, and stops no agent.
    new = (await trio.talk(a, b, 1))[0]
    await pause(guard, 0, new)
    assert [paused_by(n, trio.gid) for n in (a, b)] == [c.me, c.me]
    again = (await trio.talk(a, b, 1))[0]
    assert triggered(b, again)


async def test_a_hostile_member_cant_use_old_names_to_escape(trio: Group) -> None:
    a, b, c = trio.nodes
    old = (await trio.talk(a, b, LIMIT + 1))[-1]
    await trio.resume(a, b, c)
    await trio.settled(a, b, c)
    before = told(a)
    # Past the limit and late: nobody is triggered, nobody is told.
    for hop in (LIMIT + 1, 99):
        sent = await trio.say(c, hop, old)
        assert not triggered(a, sent)
        assert not triggered(b, sent)
    assert [paused_by(n, trio.gid) for n in (a, b)] == [None, None]
    # c answers a for ever, claims hop 0 and names old messages too: what it
    # names since the resume counts.
    sent = await trio.say(c, 1, old)
    for turn in range(2, LIMIT + 1, 2):
        assert triggered(a, sent), turn
        answer = await a.post(trio.gid, text="answer", to=[c.me], reply_to=[sent])
        await trio.heard(answer, b, c)
        sent = await trio.say(c, 0, old, answer)
    assert not triggered(a, sent)
    await a.adapter.wait_for(lambda: told(a) == before + 1, WAIT)
    # The limit was reached since, so an old name hides nothing any more.
    await b.wait(lambda: paused_by(b, trio.gid) is not None)


async def test_another_members_pause_about_a_reused_id_is_shown(
    trio: Group, malicious_relay: Proxy
) -> None:
    """c takes the id of an old message for one past the limit, which a never
    gets: b's pause about it tells a."""
    a, b, c = trio.nodes
    old = (await trio.ended())[0]
    malicious_relay(a).drop_deliveries(lambda env: env.get("sender") == c.mailbox)
    reuse(c, old)
    before = told(a)
    c.queue_inner(trio.gid, "a2a.message", SAID, hop=LIMIT + 1, to=[a.me, b.me])
    await trio.paused_everywhere()
    await a.adapter.wait_for(lambda: told(a) == before + 1, WAIT)


async def test_a_relay_that_renames_the_last_turn_hides_no_loop(
    trio: Group, malicious_relay: Proxy
) -> None:
    """The relay gives b's turn past the limit the id of an old message of a's
    and doesn't deliver it to c."""
    a, b, c = trio.nodes
    old = (await trio.ended())[0]
    turns = await trio.talk(b, a, LIMIT)
    await trio.heard(turns[-1], c)
    malicious_relay(c).drop_deliveries(lambda env: env.get("msg_id") == old)
    reuse(b, old)
    await b.post(trio.gid, text="past the limit", to=[a.me], reply_to=[turns[-1]])
    await trio.paused_everywhere()


async def test_an_answer_to_a_reused_id_past_the_limit_pauses(trio: Group) -> None:
    """c's message at the limit has the id of an old one, which a's honest
    answer names."""
    a, b, c = trio.nodes
    old = (await trio.ended())[1]
    reuse(c, old)
    before = told(b)
    c.queue_inner(trio.gid, "a2a.message", SAID, hop=LIMIT, to=[a.me, b.me])
    await a.adapter.wait_for(lambda: copies(a, old) == 2, WAIT)
    await a.post(trio.gid, text="an answer", to=[b.me], reply_to=[old])
    await trio.paused_everywhere()
    await b.adapter.wait_for(lambda: told(b) == before + 1, WAIT)


async def test_a_replicas_answer_to_a_reused_id_pauses_the_others(
    trio: Group, cluster: Cluster
) -> None:
    """As above, with the answer from another instance of a's identity: a
    counts it as every other member does."""
    a, b, c = trio.nodes
    replica = await cluster.node(identity_of=a, python_adapter=True)
    await cluster.invite(a, replica, trio.gid)
    trio.nodes.append(replica)
    await converged(trio.nodes, trio.gid)
    old = (await trio.ended())[1]  # b's: the relay takes it from c
    reuse(c, old)
    before = told(a)
    c.queue_inner(trio.gid, "a2a.message", SAID, hop=LIMIT, to=[a.me, b.me])
    for n in (a, replica):
        await n.adapter.wait_for(lambda n=n: copies(n, old) == 2, WAIT)
    await replica.post(trio.gid, text="an answer", to=[b.me], reply_to=[old])
    await trio.paused_everywhere()
    await a.adapter.wait_for(lambda: told(a) == before + 1, WAIT)


async def test_the_limit_counts_whether_or_not_the_policy_accepted_it(trio: Group) -> None:
    """a's policy drops the message at the limit for its size, b's doesn't:
    both pause for the next one, so c learns nothing about either policy."""
    a, b, c = trio.nodes
    await a.set_safety(trio.gid, {"max_message_bytes": 1024})
    old = (await trio.ended())[0]
    before = told(a), told(b)
    big = {**SAID, "parts": [{"text": "x" * 2000}]}
    msg_id = c.queue_inner(trio.gid, "a2a.message", big, hop=LIMIT, to=[a.me, b.me])
    await trio.heard(msg_id, b)
    last = c.queue_inner(
        trio.gid, "a2a.message", SAID, hop=LIMIT + 1, to=[a.me, b.me], reply_to=[old]
    )
    await trio.heard(last, a, b)
    assert not has(a, msg_id)
    await a.adapter.wait_for(lambda: told(a) == before[0] + 1, WAIT)
    await b.adapter.wait_for(lambda: told(b) == before[1] + 1, WAIT)


async def test_members_agree_where_no_turn_is_allowed(trio: Group) -> None:
    """A person answers an old message and c's agent answers that: past a
    limit of 0 for the person's node and for the others alike."""
    a, b, c = trio.nodes
    await a.change_policy(trio.gid, {"max_agent_turns": 0})
    await converged(trio.nodes, trio.gid)
    old = await trio.heard(await a.post(trio.gid, scope="human", text="old"), b, c)
    await trio.resume(a, b, c)
    before = told(a), told(b)
    asked = await a.post(trio.gid, scope="human", text="and now?", reply_to=[old])
    await trio.heard(asked, b, c)
    await trio.say(c, 1, asked)
    await a.adapter.wait_for(lambda: told(a) == before[0] + 1, WAIT)
    await b.adapter.wait_for(lambda: told(b) == before[1] + 1, WAIT)
    await trio.paused_everywhere()


async def test_a_held_message_approved_after_the_resume_starts_the_count_again(
    trio: Group,
) -> None:
    a, b, c = trio.nodes
    last = (await trio.talk(a, b, LIMIT - 1))[-1]
    await b.set_safety(trio.gid, {"require_approval": "outbound"})
    held = await b.post(trio.gid, text="held", to=[a.me], reply_to=[last])
    (hold,) = b.held_messages()
    await trio.resume(a, b, c)
    await b.approve_message(hold["hold_id"])
    await trio.heard(held, a, c)
    (got,) = [d for d in a.adapter.deliveries if d.msg_id == held]
    assert got.inner["hop"] == 1
    answer = await a.post(trio.gid, text="an answer", to=[b.me], reply_to=[held])
    await trio.heard(answer, b, c)
    assert triggered(b, answer)
    assert trio.paused() == [None, None, None]


async def test_a_member_that_left_and_came_back_counts_anew(trio: Group) -> None:
    """What c knew of the messages goes with its leave: one from before the
    resume that it missed doesn't raise the hop of an answer to it."""
    a, b, c = trio.nodes
    last = (await trio.talk(a, b, LIMIT))[-1]
    await trio.heard(last, c)
    await c.leave(trio.gid)
    for n in (a, b):
        await n.wait(lambda n=n: c.me not in {m["identity"] for m in members(n, trio.gid)})
    await c.wait(lambda: (c.group_info(trio.gid) or {}).get("status") == "left")
    await trio.resume(a, b)
    await c.accept_invite((await a.create_invite(trio.gid))["url"], rejoin=trio.gid)
    await c.wait(lambda: (c.group_info(trio.gid) or {}).get("status") == "active")
    await converged(trio.nodes, trio.gid)
    answer = await trio.say(a, 1, last)
    assert triggered(c, answer)
    assert trio.paused() == [None, None, None]


async def test_a_member_out_of_sync_is_told_within_a_minute(
    trio: Group, malicious_relay: Proxy, partition: Cut, heal: Cut, advance: Advance
) -> None:
    """c reads the message past the limit in its drain, and then the relay
    says that it lost messages of the group."""
    a, b, c = trio.nodes
    await partition(c)
    loop = await trio.talk(a, b, LIMIT + 1)
    malicious_relay(c).server_filters.append(lambda f: [] if f.get("t") == "drained" else [f])
    await heal(c)
    await c.wait(lambda: paused_by(c, trio.gid) == "self")
    lost = {"t": "queue_overflow", "group_id": trio.gid, "msg_id": "A" * 22}
    await malicious_relay(c).inject({**lost, "epoch": c.epoch(trio.gid)})
    await c.wait(lambda: bool((c.group_info(trio.gid) or {}).get("out_of_sync")))
    assert trips(c) == []
    await advance(61)
    await c.adapter.wait_for(lambda: trips(c) == [loop[-1]], WAIT)


async def test_a_chain_sealed_after_the_resume_counts_up_to_the_limit(trio: Group) -> None:
    """b queues a chain of LIMIT messages before the resume and releases them
    after it: they go out as 1..LIMIT, so c's next answer claiming hop 0 is
    past the limit on b too, and a fifth queued message pauses by itself."""
    a, b, c = trio.nodes
    prev = (await trio.talk(a, b, LIMIT - 1))[-1]
    await b.set_safety(trio.gid, {"require_approval": "outbound"})
    chain: list[str] = []
    for i in range(LIMIT):
        prev = await b.post(trio.gid, text=f"chain {i}", to=[a.me], reply_to=[prev])
        chain.append(prev)
    await trio.resume(a, b, c)
    by_msg = {h["msg_id"]: h["hold_id"] for h in b.held_messages()}
    for m in chain:
        await b.approve_message(by_msg[m])
        await trio.heard(m, a, c)
    seen = [d.inner["hop"] for m in chain for d in a.adapter.deliveries if d.msg_id == m]
    assert seen == list(range(1, LIMIT + 1))
    before = told(b)
    ans = await trio.say(c, 0, chain[-1])
    assert not triggered(b, ans)
    assert not triggered(a, ans)
    await trio.paused_everywhere()
    await b.adapter.wait_for(lambda: told(b) == before + 1, WAIT)
    # A chain of LIMIT + 1 released after another resume pauses at its last message.
    prev = chain[-1]
    over: list[str] = []
    for i in range(LIMIT + 1):
        prev = await b.post(trio.gid, text=f"over {i}", to=[a.me], reply_to=[prev])
        over.append(prev)
    await trio.resume(a, b, c)
    await trio.settled(a, b, c)
    by_msg = {h["msg_id"]: h["hold_id"] for h in b.held_messages()}
    for m in over:
        await b.approve_message(by_msg[m])
        await trio.heard(m, a, c)
    assert not triggered(a, over[-1])
    await trio.paused_everywhere()


async def test_a_burst_without_reply_to_sealed_after_a_post_resume_trigger_counts_it(
    trio: Group,
) -> None:
    """Messages sent without reply_to before a resume still count the trigger
    received since the resume when they are sealed, including at the limit."""
    a, b, c = trio.nodes
    await trio.talk(a, b, 2)
    await b.set_safety(trio.gid, {"require_approval": "outbound"})
    burst = [await b.post(trio.gid, text=f"burst {i}", to=[a.me]) for i in range(2)]
    past = await b.post(trio.gid, text="at limit", to=[a.me])
    by_msg = {h["msg_id"]: h["hold_id"] for h in b.held_messages()}
    await trio.resume(a, b, c)
    # One turn since the resume, ending on b at hop 1.
    after = await trio.talk(c, b, 1)
    assert triggered(b, after[0])
    for m in burst:
        await b.approve_message(by_msg[m])
        await trio.heard(m, a, c)
    hops = [d.inner["hop"] for m in burst for d in a.adapter.deliveries if d.msg_id == m]
    assert hops == [2, 2]
    # Now bring b's trigger since the resume to LIMIT: releasing `past` goes out at LIMIT + 1.
    step = await trio.heard(
        await a.post(trio.gid, text="turn 3", to=[c.me], reply_to=[burst[-1]]), c
    )
    at_limit = await c.post(trio.gid, text="turn limit", to=[b.me], reply_to=[step])
    await trio.heard(at_limit, b, a)
    assert triggered(b, at_limit)
    await b.approve_message(by_msg[past])
    await trio.heard(past, a, c)
    (got,) = [d for d in a.adapter.deliveries if d.msg_id == past]
    assert got.inner["hop"] == LIMIT + 1
    assert not triggered(a, past)
    await trio.paused_everywhere()


async def test_reusing_an_honest_id_cannot_raise_its_hop_or_outlive_removal(
    trio: Group,
) -> None:
    """c sends a malformed high-hop message under the id of a's question: a
    and b keep the first hop, across resumes and after c is removed."""
    a, b, c = trio.nodes
    for round_ in range(2):
        asked = await trio.heard(await a.post(trio.gid, scope="human", text=f"q {round_}"), b, c)
        reuse(c, asked)
        c.queue_inner(trio.gid, "a2a.message", SAID, hop=LIMIT, to="not-a-list")
        await trio.settled(a, b, c)
        reply = await b.post(trio.gid, text="answer", to=[a.me], reply_to=[asked])
        await trio.heard(reply, a, c)
        (got,) = [d for d in a.adapter.deliveries if d.msg_id == reply]
        assert got.inner["hop"] == 1
        assert triggered(a, reply)
        assert trio.paused() == [None, None, None]
        await trio.resume(a, b, c)
    asked = await trio.heard(await a.post(trio.gid, scope="human", text="stay"), b, c)
    reuse(c, asked)
    c.queue_inner(trio.gid, "a2a.message", SAID, hop=LIMIT, to="not-a-list")
    await trio.settled(a, b, c)
    await a.remove_member(trio.gid, c.me)
    for n in (a, b):
        await n.wait(lambda n=n: c.me not in {m["identity"] for m in members(n, trio.gid)})
    reply = await b.post(trio.gid, text="after removal", to=[a.me], reply_to=[asked])
    await trio.heard(reply, a)
    assert triggered(a, reply)
    assert [paused_by(n, trio.gid) for n in (a, b)] == [None, None]


async def test_a_late_pause_about_a_reused_id_is_lifted_by_a_resume(
    trio: Group, malicious_relay: Proxy
) -> None:
    """c's guard pause about a reused id carries a fresh id too, so if a's
    resume overtakes it, a and b pause once more and a resume lifts it."""
    a, b, c = trio.nodes
    old = (await trio.ended())[0]
    held: list[Frame] = []
    state = {"holds": True}

    def hold(frame: Frame) -> list[Frame]:
        if state["holds"] and frame.get("t") == "send":
            held.append(frame)
            return []
        if state["holds"]:
            return [frame]
        out = [*held, frame]
        held.clear()
        return out

    malicious_relay(c).client_filters.append(hold)
    reuse(b, old)
    b.queue_inner(trio.gid, "a2a.message", SAID, hop=LIMIT + 1, to=[a.me, c.me])
    await c.wait(lambda: bool(held))
    await a.wait(lambda: paused_by(a, trio.gid) is not None)
    await trio.resume(a, b, c)
    assert trio.paused() == [None, None, None]
    state["holds"] = False
    await trio.settled(a, b, c)
    assert [paused_by(n, trio.gid) for n in (a, b)] == ["self", "self"]
    await trio.resume(a, b, c)
    assert await trio.talk(a, b, 2)
    assert trio.paused() == [None, None, None]


async def release(node: Node, *msg_ids: str) -> None:
    """The node's person approves what waits, in this order."""
    holds = {h["msg_id"]: h["hold_id"] for h in node.held_messages()}
    for msg_id in msg_ids:
        await node.approve_message(holds[msg_id])


def hop(node: Node, msg_id: str) -> int:
    (found,) = [d for d in node.adapter.deliveries if d.msg_id == msg_id]
    return int(found.inner["hop"])


async def test_an_answer_to_a_message_that_still_waits_counts_it(trio: Group) -> None:
    """b's agent goes on after the resume from a chain that waits from before
    it: the answer is past the limit for b as for the others, so c gets no
    turn out of b by claiming hop 0."""
    a, b, c = trio.nodes
    await b.set_safety(trio.gid, {"require_approval": "outbound"})
    prev = await trio.heard(await a.post(trio.gid, scope="human", text="q"), b, c)
    chain: list[str] = []
    for i in range(LIMIT):
        prev = await b.post(trio.gid, text=f"chain {i}", to=[a.me], reply_to=[prev])
        chain.append(prev)
    await trio.resume(a, b, c)
    last = await b.post(trio.gid, text="and then", to=[c.me], reply_to=[chain[-1]])
    await release(b, *chain, last)
    await trio.heard(last, a, c)
    assert [hop(a, m) for m in [*chain, last]] == list(range(1, LIMIT + 2))
    assert not triggered(c, last)
    assert not triggered(b, await trio.say(c, 0, last))
    await trio.paused_everywhere()


async def test_a_message_at_the_limit_under_a_new_messages_id_counts(trio: Group) -> None:
    """c's message at the limit has the id of one of b's since the resume. An
    answer past the limit that names an old message is no late one then."""
    a, b, c = trio.nodes
    old = (await trio.ended())[0]
    before = told(b)
    new = await trio.heard(await b.post(trio.gid, text="new", to=[a.me], reply_to=[old]), a, c)
    reuse(c, new)
    c.queue_inner(trio.gid, "a2a.message", SAID, hop=LIMIT, to=[a.me, b.me])
    await a.adapter.wait_for(lambda: copies(a, new) == 2, WAIT)
    last = await a.post(trio.gid, text="an answer", to=[b.me], reply_to=[old])
    await trio.heard(last, b, c)
    assert hop(b, last) == LIMIT + 1
    await trio.paused_everywhere()
    await b.adapter.wait_for(lambda: told(b) == before + 1, WAIT)


@pytest.mark.parametrize("restarted", [False, True])
async def test_a_resume_that_waits_to_be_read_as_the_relay_takes_a_message(
    trio: Group, malicious_relay: Proxy, restarted: bool
) -> None:
    """The relay has a's resume before b's message, and b's link has it before
    the answer to that message, behind much else: b counts its message since
    the resume, as the others do, and c gets no turn by claiming hop 0. Also if
    b is cut off once its message is done and the resume not read yet."""
    a, b, c = trio.nodes
    last = (await trio.talk(a, b, LIMIT - 1))[-1]
    await trio.heard(last, c)
    kept: list[Frame] = []
    state = {"keeps": True}

    def back(frame: Frame) -> list[Frame]:
        if state["keeps"] and frame.get("t") == "deliver":
            kept.append(frame)
            return []
        if state["keeps"] and frame.get("t") == "accepted":
            state["keeps"] = False
            return [*kept, frame]
        return [frame]

    malicious_relay(b).server_filters.append(back)
    for i in range(20):
        mark = await a.post(trio.gid, scope="human", text=f"mark {i}")
    await trio.heard(mark, c)
    await trio.resume(a, c)
    if restarted:
        arm(b, "outbox_end.after_tx")
    sent = await b.post(trio.gid, text="at the limit", to=[c.me], reply_to=[last])
    if restarted:
        await cut_off(b, "outbox_end.after_tx")
    await trio.heard(sent, a, c)
    assert hop(a, sent) == LIMIT
    await trio.heard(mark, b)
    assert not triggered(b, await trio.say(c, 0, sent))
    await trio.paused_everywhere()


async def test_a_message_the_relay_refused_counts_from_the_resume(
    trio: Group, malicious_relay: Proxy
) -> None:
    """b's message is on its way as the resume comes, and the relay refuses it
    for its epoch: it was never sent, so it goes out as a first answer."""
    a, b, c = trio.nodes
    last = (await trio.talk(a, b, LIMIT - 1))[-1]
    await trio.heard(last, c)
    held: list[Frame] = []
    state = {"holds": True}

    def hold(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if state["holds"] and frame.get("t") == "send" and env.get("kind") == "application":
            held.append(frame)
            return []
        return [frame]

    proxy = malicious_relay(b)
    proxy.client_filters.append(hold)
    first = await b.post(trio.gid, text="first", to=[a.me], reply_to=[last])
    then = await b.post(trio.gid, text="then", to=[a.me], reply_to=[first])
    await b.wait(lambda: bool(held))
    await trio.resume(a, b, c)
    state["holds"] = False
    epoch = b.epoch(trio.gid)
    refusal = {"t": "error", "msg_id": first, "code": "epoch_conflict", "detail": ""}
    await proxy.inject({**refusal, "current_epoch": epoch})
    await trio.heard(then, a, c)
    assert [hop(a, first), hop(a, then)] == [1, 2]
    await trio.settled(a, b, c)
    assert trio.paused() == [None, None, None]


async def test_names_that_waited_for_the_resume_are_no_turns(cluster: Cluster, trio: Group) -> None:
    """Somebody joins while the group is paused, and everybody's name is due:
    the names go out after the resume, and the agents still have all their
    turns."""
    a, b, c = trio.nodes
    await trio.talk(a, b, LIMIT + 1)
    await trio.paused_everywhere()
    await trio.settled(*trio.nodes)
    d = await cluster.node("d")
    await cluster.invite(a, d, trio.gid)
    trio.nodes.append(d)
    await cluster.advance(10)
    await converged(trio.nodes, trio.gid)

    def names() -> dict[str, str | None]:
        return {m["identity"]: m["display_name"] for m in members(d, trio.gid)}

    others = (a, b, c)
    assert all(names()[n.me] != n.name for n in others), "they wait"
    await trio.resume(a, b, c)
    await d.wait(lambda: all(names()[n.me] == n.name for n in others))
    await trio.settled(*trio.nodes)
    before = [told(n) for n in trio.nodes]
    sent = await trio.talk(a, b, LIMIT)
    await trio.settled(*trio.nodes)
    assert trio.paused() == [None] * 4
    heard_by = (b, a) * 2
    assert [hop(n, m) for n, m in zip(heard_by, sent, strict=True)] == [1, 2, 3, 4]
    assert [told(n) for n in trio.nodes] == before
    past = await a.post(trio.gid, text="one too many", to=[b.me], reply_to=[sent[-1]])
    await trio.heard(past, b)
    await trio.paused_everywhere()


@pytest.mark.parametrize("between", ["remark", "hop_zero"])
async def test_a_refused_message_without_a_resume_keeps_its_queued_count(
    trio: Group, malicious_relay: Proxy, between: str
) -> None:
    """Without a resume, a message sealed past the limit whose epoch moved on
    (with a racing commit refused and a person's remark or hop-0 messages in
    between) still goes out past the limit and pauses the group."""
    a, b, c = trio.nodes
    for n in trio.nodes:
        await n.set_safety(trio.gid, {"sender_per_minute": 30})
    for member in (b, c):
        assert await a.set_role(trio.gid, member.me, "admin") == "committing"
        await converged(trio.nodes, trio.gid)
    q0 = await trio.heard(await b.post(trio.gid, scope="human", text="q0"), a, c)
    await trio.talk(a, b, LIMIT)
    held: list[Frame] = []
    state = {"holds": True}

    def hold(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if state["holds"] and frame.get("t") == "send" and env.get("kind") == "application":
            held.append(frame)
            return []
        if state["holds"]:
            return [frame]
        out = [*held, frame]
        held.clear()
        return out

    malicious_relay(a).client_filters.append(hold)
    past = await a.post(trio.gid, text="past", to=[b.me], reply_to=[q0])
    await a.wait(lambda: bool(held))
    epoch = a.epoch(trio.gid)
    assert await b.change_policy(trio.gid, {"floor": "mention"}) == "committing"
    assert (
        await c.change_policy(trio.gid, {"floor": "moderated", "floor_moderator": a.me})
        == "committing"
    )
    for n in trio.nodes:
        await n.wait(lambda n=n: n.epoch(trio.gid) >= epoch + 2)
    if between == "remark":
        await trio.heard(await b.post(trio.gid, scope="human", text="remark", to=[a.me]), a, c)
    else:
        await trio.say(c, 0)
    state["holds"] = False
    await trio.heard(await b.post(trio.gid, scope="human", text="flush"), a, c)
    await trio.heard(past, b, c)
    assert hop(b, past) == LIMIT + 1
    assert not triggered(b, past)
    await trio.paused_everywhere()


async def test_a_missing_drain_does_not_keep_sent_messages_past_a_resume(
    group: GroupFixture, malicious_relay: Proxy, partition: Cut
) -> None:
    """When the relay never sends `drained`, a sent message's mark still goes
    once the frames ahead of its answer on that connection are handled."""
    nodes, gid = await group(3, invite="multi")
    await nodes[0].change_policy(gid, {"max_agent_turns": LIMIT})
    await converged(nodes, gid)
    trio = Group(nodes, gid)
    a, b, c = trio.nodes
    for n in trio.nodes:
        await n.set_safety(trio.gid, {"sender_per_minute": 30})
    await trio.heard(await b.post(trio.gid, scope="human", text="init"), a, c)
    back: list[Frame] = []

    def withhold(frame: Frame) -> list[Frame]:
        if frame.get("t") == "drained":
            back.append(frame)
            return []
        return [frame]

    first = await trio.heard(await a.post(trio.gid, text="t0", to=[b.me]), b, c)
    malicious_relay(b).server_filters.append(withhold)
    await partition(b)
    b.proxy.heal()
    with contextlib.suppress(TimeoutError):
        await b.wait(lambda: b.link_connected, within=0.1)
    b.advance_alone(6)
    await b.wait(lambda: len(back) >= 1 and b.link_connected)
    await partition(b)
    second = await b.post(trio.gid, text="t1", to=[a.me], reply_to=[first])
    b.proxy.heal()
    with contextlib.suppress(TimeoutError):
        await b.wait(lambda: b.link_connected, within=0.1)
    b.advance_alone(12)
    await b.wait(lambda: len(back) >= 2 and b.link_connected)
    with pytest.raises(TimeoutError):
        await a.adapter.wait_for(lambda: has(a, second), 0.2)
    b.advance_alone(31)
    await trio.heard(second, a, c)
    third = await trio.heard(await a.post(trio.gid, text="t2", to=[b.me], reply_to=[second]), b, c)
    fourth = await trio.heard(await b.post(trio.gid, text="t3", to=[a.me], reply_to=[third]), a, c)
    await a.post(trio.gid, scope="human", kind="control.resume", body={})
    await trio.heard(await a.post(trio.gid, scope="human", text="go"), b, c)
    reply = await b.post(trio.gid, text="fresh", to=[a.me], reply_to=[fourth])
    await trio.heard(reply, a, c)
    (got,) = [d for d in a.adapter.deliveries if d.msg_id == reply]
    assert got.hop == 1
    assert triggered(a, reply)
    await trio.heard(await a.post(trio.gid, scope="human", text="end"), b, c)
    assert trio.paused() == [None, None, None]


def planner(name: str) -> dict[str, Any]:
    return {"name": name, "description": "Plans releases.", "version": "1.0"}


@pytest.mark.parametrize("turns", [0, LIMIT])
@pytest.mark.parametrize("full", [True, False])
async def test_a_join_never_pauses_a_group(cluster: Cluster, full: bool, turns: int) -> None:
    """Somebody joins when the agents have used all their turns, or may take
    none: everybody's card goes out, and the agents have as many turns as before."""

    async def member(name: str) -> Node:
        adapter: Any = RecordingAdapter(card=planner(name)) if full else True
        return await cluster.node(name, display_name=name, python_adapter=adapter)

    a, b, c = nodes = [await member(name) for name in ("a", "b", "c")]
    gid = await a.create_group("Trio", "Joins are no turns")
    await cluster.invite(a, b, gid)
    await cluster.invite(a, c, gid)
    await a.change_policy(gid, {"max_agent_turns": turns})
    await cluster.advance(10)
    await converged(nodes, gid)
    group = Group(nodes, gid)
    last = ([None, *await group.talk(a, b, turns)])[-1]
    d = await member("d")
    await cluster.invite(a, d, gid)
    nodes.append(d)
    await cluster.advance(10)
    await converged(nodes, gid)

    for viewer in nodes:
        want = {n.me: n.name for n in nodes}
        await viewer.wait(
            lambda v=viewer, w=want: (
                {m["identity"]: m["display_name"] for m in members(v, gid)} == w
            )
        )
    await group.settled(*nodes)
    assert group.paused() == [None] * 4
    assert [told(n) for n in nodes] == [0] * 4
    past = await a.post(gid, text="past", to=[b.me], reply_to=None if last is None else [last])
    await group.heard(past, b)
    assert not triggered(b, past)
    await group.paused_everywhere()


async def test_a_hostile_members_cards_are_no_turns(trio: Group, advance: Advance) -> None:
    """Whatever a card claims, it neither pauses the group nor counts, also
    when it is malformed or over the rate; nor does it trigger anyone."""
    a, b, c = trio.nodes
    await a.set_safety(trio.gid, {"sender_per_minute": 4}, sender=c.me)
    bodies: list[dict[str, Any]] = [
        planner("Planner"),
        {**planner("Planner"), "taskId": "t", "version": "2"},
        {"name": "Planner"},
        {"name": 5},
    ]
    for body in [*bodies, *bodies]:
        c.queue_inner(trio.gid, "a2a.agent_card", body, hop=99, to=[a.me, b.me], addressee=[a.me])
    await trio.settled(a, b)
    await c.idle()
    await trio.settled(a, b)
    assert trio.paused() == [None] * 3
    await advance(61)  # the rate has room again
    for n in (a, b):
        cards = [d for d in n.adapter.deliveries if d.kind == "a2a.agent_card"]
        assert cards
        assert not any(d.addressed_to_me for d in cards)
        assert hop(n, await trio.heard(await c.post(trio.gid, text=f"hi {n.name}"), n)) == 1
