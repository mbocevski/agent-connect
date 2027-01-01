"""Epoch freshness (SPEC 9.5, ADR-009) between real daemons on the real relay,
on the shared fake clock: beacons, who each member has heard from, and the
content a stale member holds back."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any
from weakref import WeakKeyDictionary

import pytest

from agentconnect_harness.cluster import WAIT, Cluster, Node, core_of
from agentconnect_harness.proxy import Frame, RelayProxy
from agentconnect_harness.rust_node import ApiCallError
from agentconnect_harness.wire import b64, canonical, unb64

Proxy = Callable[[Node], RelayProxy]

T = 60  # the smallest interval: S = 30, a beacon counts for 120 s
K = 2
FRESHNESS = {"interval": T, "identities": K}
STEP = 10
SETTLED = 0.1


def stale(node: Node, gid: str) -> bool:
    info = node.group_info(gid)
    assert info is not None
    return bool(info["stale"])


def members(node: Node, gid: str) -> set[str]:
    info = node.group_info(gid)
    return set() if info is None else {m["identity"] for m in info["members"]}


async def committed(node: Node, gid: str) -> None:
    """The human of ``node``, the owner or an admin, queues a commit that
    leaves the members and the freshness as they are."""
    info = node.group_info(gid)
    assert info is not None
    pinned = info["policy"]["floor_pinned"]
    assert await node.change_policy(gid, {"floor_pinned": not pinned}) == "committing"


async def make_admin(cluster: Cluster, owner: Node, member: Node, gid: str) -> None:
    """The owner makes ``member`` an admin, whose human may commit too."""
    epoch = owner.epoch(gid)
    assert await owner.set_role(gid, member.me, "admin") == "committing"
    await cluster.settle(gid, epoch + 1)


async def said(node: Node, gid: str, text: str) -> dict[str, Any]:
    """The answer to the agent of ``node`` that sends ``text``."""
    path = f"/v0/groups/{gid}/messages"
    return await node.api("POST", path, {"text": text}, scope="agent")


def no_beacon_reached_an_adapter(*nodes: Node) -> None:
    for n in nodes:
        assert not [d for d in n.adapter.deliveries if d.kind == "control.beacon"]


async def turn_on(cluster: Cluster, owner: Node, gid: str, nodes: list[Node]) -> None:
    epoch = owner.epoch(gid)
    assert await owner.change_policy(gid, {"freshness": FRESHNESS}) == "committing"
    await cluster.settle(gid, epoch + 1)


async def ran(nodes: list[Node]) -> None:
    """Wait until what the last advance woke on the Rust nodes ran: no timer
    of theirs is due, and no frame came through a proxy for
    :data:`SETTLED` seconds. Nothing on such a node says that its beacon
    went out. One that comes a step or two later still counts, but on a slow
    machine a shorter wait lets a minute of the clock pass meanwhile, and an
    honest member is rightly stale."""
    loop = asyncio.get_running_loop()
    for n in nodes:
        await n.wait(lambda n=n: n.native is None or n.native._next_wake_for_testing() != 0)
    seen, since = -1, loop.time()
    while loop.time() - since < SETTLED:
        now = sum(len(n.proxy.delivered) for n in nodes)
        if now != seen:
            seen, since = now, loop.time()
        await asyncio.sleep(0.005)


#: Per proxy: how many application messages its node had sent at the last step
#: that saw a new one, how long ago that is on the shared clock, and on which
#: connection: a node that restarted plans its beacons anew.
_since_sent: WeakKeyDictionary[RelayProxy, tuple[int, float, int]] = WeakKeyDictionary()


def _sent_in(node: Node, gid: str) -> list[str]:
    return [
        m for m in node.proxy.sent_application if node.proxy.sent_application_groups.get(m) == gid
    ]


async def beaconed(nodes: list[Node], gid: str, step: float, earlier: dict[str, int]) -> None:
    """``step`` seconds passed: wait for each node that sent nothing for an
    interval, since its beacon is due by then, and then until the others
    processed what was sent after the first ``earlier`` messages of each: a
    member never sees what was sent before it joined. However slow the machine
    is, the clock doesn't outrun a beacon by more than a step.

    With a filter or a fork at a proxy the relay isn't honest, and what it
    keeps back never arrives: then only the sending is waited for."""
    for n in nodes:
        link = len(n.proxy.handshakes)
        before, quiet, on = _since_sent.get(n.proxy, (earlier[n.name], 0.0, link))
        quiet = step if on != link else quiet + step
        now_count = len(_sent_in(n, gid))
        if now_count == before and quiet >= T:
            await n.wait(lambda n=n, before=before: len(_sent_in(n, gid)) > before)
            now_count = len(_sent_in(n, gid))
        _since_sent[n.proxy] = (now_count, quiet if now_count == before else 0.0, link)
    if any(n.proxy.server_filters or n.proxy.client_filters for n in nodes):
        return
    for n in nodes:
        others = [m for o in nodes if o is not n for m in _sent_in(o, gid)[earlier[o.name] :]]
        await n.wait(lambda n=n, others=others: n.proxy.acked.issuperset(others))


async def tick(cluster: Cluster, nodes: list[Node], gid: str, seconds: float) -> None:
    """Let ``seconds`` pass in steps: after each, every node's beacon timer
    has run (:func:`ran`), and the beacons due arrived (:func:`beaconed`)."""
    earlier = {n.name: len(_sent_in(n, gid)) for n in nodes}
    left = seconds
    while left > 0:
        step = min(STEP, left)
        left -= step
        await cluster.advance(step)
        await ran(nodes)
        await beaconed(nodes, gid, step, earlier)


async def test_an_honest_group_stays_fresh_across_a_commit(cluster: Cluster) -> None:
    """Every member starts stale, is fresh once it heard k others, and stays
    fresh through a commit: the window spans it, with no grace period."""
    nodes, gid = await cluster.group(3)
    a, b, _ = nodes
    await turn_on(cluster, a, gid, nodes)
    assert all(stale(n, gid) for n in nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))
    told = {n.me: len(n.human_events(gid, "group_stale")) for n in nodes}
    epoch = a.epoch(gid)
    await committed(a, gid)
    await cluster.settle(gid, epoch + 1)
    await tick(cluster, nodes, gid, 3 * T)
    assert not any(stale(n, gid) for n in nodes)
    assert {n.me: len(n.human_events(gid, "group_stale")) for n in nodes} == told
    await a.send(gid, {"text": "still fresh"})
    assert await b.wait_texts(gid, 1) == ["still fresh"]
    no_beacon_reached_an_adapter(*nodes)


def _from(*nodes: Node) -> Callable[[Frame], bool]:
    mailboxes = {n.mailbox for n in nodes}
    return lambda env: env.get("sender") in mailboxes


async def _withheld(
    cluster: Cluster, malicious_relay: Proxy
) -> tuple[Node, Node, Node, str, RelayProxy]:
    """a (owner), b, c, all fresh; then a commits, and the relay withholds
    from b and from c everything a sends, that commit included: b and c
    stay in the old epoch together, c in the part of a member a removed
    (the test's relay is honest about membership, so a removed member's own
    sends would be refused there; with the Update c's still go)."""
    nodes, gid = await cluster.group(3)
    a, b, c = nodes
    await make_admin(cluster, a, c, gid)
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))
    proxy = malicious_relay(b)
    proxy.drop_deliveries(_from(a))
    malicious_relay(c).drop_deliveries(_from(a))
    epoch = a.epoch(gid)
    await committed(a, gid)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    return a, b, c, gid, proxy


async def test_a_withheld_removal_makes_the_held_member_stale(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """c goes on beaconing in the old epoch, and b hears it, but c alone is
    one identity: at k = 2 b goes stale, and what its agent sends waits
    instead of reaching c."""
    a, b, c, gid, _ = await _withheld(cluster, malicious_relay)
    epoch = b.epoch(gid)
    await tick(cluster, [a, b, c], gid, 2 * T + T // 2 + STEP)
    await b.wait(lambda: stale(b, gid))
    assert b.epoch(gid) == epoch
    (told,) = b.human_events(gid, "group_stale")[-1:]
    assert told["reason"] == "too_few_heard"
    sent = await said(b, gid, "for the old members")
    assert (sent["status"], sent.get("stale")) == ("queued", True)
    await tick(cluster, [a, b, c], gid, 2 * T)
    assert "for the old members" not in c.adapter.texts(gid)
    assert b.outbox_queued > 0
    no_beacon_reached_an_adapter(a, b, c)


async def test_a_commit_fed_to_the_held_member_alone_buys_nothing(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """c commits in the old epoch and the relay shows that commit to b
    alone. b merges it and is in a new epoch, but no grace period starts
    with it: b stays stale."""
    a, b, c, gid, proxy = await _withheld(cluster, malicious_relay)
    await tick(cluster, [a, b, c], gid, 2 * T + T // 2 + STEP)
    await b.wait(lambda: stale(b, gid))
    epoch = b.epoch(gid)
    to_c = malicious_relay(c)
    to_c.fork_own_commits()
    await committed(c, gid)
    await c.wait(lambda: bool(to_c.forked))
    await proxy.inject({"t": "deliver", "env": to_c.forked[-1]["env"]})
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    for _ in range(3):
        await tick(cluster, [a, b, c], gid, T)
        assert stale(b, gid)


async def test_hoarded_beacons_released_late_dont_count(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """The relay holds back everything a and c send b, then hands it over
    once it is older than 2T + S: b counts none of it and stays stale."""
    nodes, gid = await cluster.group(3)
    a, b, c = nodes
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))
    proxy = malicious_relay(b)
    hoard: list[Frame] = []

    def keep(env: Frame) -> bool:
        if _from(a, c)(env):
            hoard.append({"t": "deliver", "env": dict(env)})
            return True
        return False

    proxy.drop_deliveries(keep)
    await tick(cluster, nodes, gid, T)

    def held() -> list[Frame]:
        return [f for f in hoard if f["env"].get("kind") == "application"]

    # The beacons were sent; the relay may not have got to one yet.
    async with asyncio.timeout(WAIT):
        while not held():
            proxy.changed.clear()
            await proxy.changed.wait()
    beacons = held()
    await tick(cluster, nodes, gid, 2 * T + T // 2 + STEP)
    await b.wait(lambda: stale(b, gid))
    for frame in beacons:
        await proxy.replay(frame)
    await tick(cluster, nodes, gid, STEP)
    assert stale(b, gid)


async def test_an_offline_peer_makes_a_small_group_stale_until_it_returns(
    cluster: Cluster,
) -> None:
    """At k = 2 in a group of three, one member offline leaves the others
    hearing one: they go stale, sends wait, and all of it goes once the peer
    is back and heard."""
    nodes, gid = await cluster.group(3)
    a, b, c = nodes
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))
    await c.stop()
    await tick(cluster, [a, b], gid, 2 * T + T // 2 + STEP)
    await a.wait(lambda: stale(a, gid))
    sent = await said(a, gid, "while c is away")
    assert sent.get("stale") is True
    await c.start()
    await c.connected()
    await tick(cluster, nodes, gid, 2 * T)
    await a.wait(lambda: not stale(a, gid))
    assert "while c is away" in await b.wait_texts(gid, 1)
    (fresh,) = a.human_events(gid, "group_fresh")[-1:]
    assert fresh["reason"] == "heard"


async def test_a_sybil_the_victims_own_daemon_adds_never_counts(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """v, the owner, auto-approves joins. The relay holds v and c in the old
    epoch, and an identity of the attacker's, d, redeems v's invite: v's own
    daemon commits the Add, which the relay shows to c and to nobody else.
    d beacons, and so does c, but a newcomer counts only once v has heard k
    countable identities other than it, and a is withheld: v stays stale,
    hearing c alone, though c and d together are k."""
    nodes, gid = await cluster.group(3)
    v, a, c = nodes
    await make_admin(cluster, v, a, gid)
    await turn_on(cluster, v, gid, nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))
    to_v, to_c = malicious_relay(v), malicious_relay(c)
    to_v.drop_deliveries(_from(a))
    to_c.drop_deliveries(_from(a))
    epoch = a.epoch(gid)
    await committed(a, gid)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    url = (await v.create_invite(gid))["url"]
    to_v.fork_own_commits()
    to_v.fork_own("welcome_wrapped")
    d = await cluster.node("sybil")
    await d.accept_invite(url)
    await v.wait(lambda: d.me in members(v, gid))
    await v.idle()
    forked = {f["env"]["kind"]: f["env"] for f in to_v.forked}
    await to_c.inject({"t": "deliver", "env": forked["commit"]})
    await malicious_relay(d).inject({"t": "deliver", "env": forked["welcome_wrapped"]})
    await d.wait(lambda: d.has_group(gid))
    # The relay never saw d join: it takes d's messages and shows them to v.
    to_d = malicious_relay(d)
    to_d.fork_own("application")
    shown = 0
    await c.wait(lambda: d.me in members(c, gid))
    assert d.me in members(v, gid)
    for _ in range(4 * T // STEP):
        await tick(cluster, [v, a, c, d], gid, STEP)
        for frame in to_d.forked[shown:]:
            await to_v.inject({"t": "deliver", "env": frame["env"]})
        shown = len(to_d.forked)
    last = to_d.forked[-1]["env"]
    await v.wait(lambda: v.inbox_state(d.mailbox, last["msg_id"]) == "done")
    assert stale(v, gid)


async def test_a_member_that_joins_starts_stale_and_beacons(cluster: Cluster) -> None:
    """A joiner starts stale and beacons on its own, with nothing else
    happening in the group; the others count it once they have been fresh
    without it, and it is fresh once it hears k of them."""
    nodes, gid = await cluster.group(3)
    a = nodes[0]
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))
    joiner = await cluster.node("joiner")
    # Not cluster.invite: the joiner's card and capabilities wait while it
    # is stale, so its outbox isn't empty until it is fresh.
    await cluster.invite(a, joiner, gid, approve=False)
    await joiner.wait(lambda: bool(joiner.human_events(gid, "group_stale")))
    assert stale(joiner, gid)
    assert [e["reason"] for e in joiner.human_events(gid, "group_stale")] == ["too_few_heard"]
    everyone = [*nodes, joiner]
    await tick(cluster, everyone, gid, 2 * T)
    await joiner.wait(lambda: not stale(joiner, gid))


def only_its_forged_beacons(malicious_relay: Proxy, sender: Node, *receivers: Node) -> set[str]:
    """``sender``'s own messages never reach ``receivers``: only those whose
    ids are put in the set this returns, once a scenario has queued them."""
    forged: set[str] = set()
    mailbox = sender.mailbox

    def pick(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        own = env.get("kind") == "application" and env.get("sender") == mailbox
        return [] if own and env["msg_id"] not in forged else [frame]

    for n in receivers:
        malicious_relay(n).server_filters.append(pick)
    return forged


async def _sends_sealed(node: Node, gid: str, kind: str, body: dict[str, Any]) -> str:
    """A message its daemon would never write, sealed with ``node``'s own core
    while it is stopped: once it runs again it goes out in the envelope of a
    plain message. Its message id."""
    me, instance = node.me, node.instance_id
    await node.stop()
    core = core_of(node)
    inner = {
        "v": 0,
        "seq": 1_000_000,
        "sender": me,
        "instance_id": instance,
        "to": ["*"],
        "hop": 0,
        "origin": "agent",
        "kind": kind,
        "body": body,
    }
    sealed = b64(core.seal(unb64(gid), canonical(inner)))
    del core  # it holds the node's files open
    await node.start()
    out: list[str] = []

    def swap(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if out and frame.get("t") == "send" and env.get("msg_id") == out[0]:
            return [{**frame, "env": {**env, "ct": sealed}}]
        return [frame]

    node.proxy.client_filters.append(swap)
    out.append(node.queue_inner(gid, "a2a.message", {"parts": [{"text": "in its place"}]}))
    return out[0]


async def test_a_beacon_dated_ahead_doesnt_count_and_the_human_is_told(cluster: Cluster) -> None:
    """c's clock runs more than S ahead: its beacons don't count, and each
    other member's human is told once, not to the agent."""
    nodes, gid = await cluster.group(3)
    a, b, c = nodes
    # Far more than S = T / 2: the test's ticks don't wait for receivers,
    # so a beacon may be processed a few ticks after it was sealed.
    c.advance(20 * T)  # its own clock alone
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, 3 * T)
    for n in (a, b):
        await n.wait(lambda n=n: bool(n.human_events(gid, "beacon_clock_ahead")))
        assert stale(n, gid), "only one other identity counts"
        (told,) = n.human_events(gid, "beacon_clock_ahead")
        assert told["identity"] == c.me
        assert not [e for e in n.adapter.events if e.type == "beacon_clock_ahead"]


async def test_only_the_daemon_sends_a_beacon(cluster: Cluster) -> None:
    """A beacon's `at` is the daemon's clock: neither the human token nor
    the agent's may send one with a time of its choosing."""
    a = await cluster.node()
    gid = await a.create_group("Harness", "Exercise the daemon")
    await cluster.invite(a, await cluster.node(), gid)
    request = {"body": {"epoch": a.epoch(gid), "at": 1}, "kind": "control.beacon"}
    for scope in ("human", "agent"):
        with pytest.raises(ApiCallError) as e:
            await a.api("POST", f"/v0/groups/{gid}/messages", request, scope=scope)
        assert (e.value.status, e.value.body["code"]) == (403, "forbidden"), scope


@pytest.mark.parametrize("bad", ["at", "epoch"])
async def test_a_malformed_beacon_is_dropped_and_counted(
    cluster: Cluster, malicious_relay: Proxy, bad: str
) -> None:
    """A beacon outside its schema, or one naming another epoch than the
    one it was sealed in, is dropped as malformed and counts against its
    sender (SPEC 7.3, 10.2), never recorded as handled."""
    nodes, gid = await cluster.group(3)
    a, b, c = nodes
    forged = only_its_forged_beacons(malicious_relay, c, a, b)
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, T)
    epoch, now = c.epoch(gid), int(cluster.clock.unix_millis() / 1000)
    beacon = {"epoch": epoch, "at": -1} if bad == "at" else {"epoch": epoch + 5, "at": now}
    sent = await _sends_sealed(c, gid, "control.beacon", beacon)
    forged.add(sent)
    for n in (a, b):
        await n.wait(lambda n=n: n.inbox_state(c.mailbox, sent) is not None)
        assert n.inbox_state(c.mailbox, sent) == "dropped"
        assert stale(n, gid), "only one other identity counts"


async def test_a_restart_doesnt_make_a_lapsed_group_fresh(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """After a restart, b decides from what it heard and when, not from a
    flag stored while it was fresh."""
    nodes, gid = await cluster.group(3)
    a, b, c = nodes
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))
    await b.stop()
    for _ in range(3 * T // STEP):
        await cluster.advance(STEP)
    malicious_relay(b).drop_deliveries(_from(a, c))
    await b.start()
    assert stale(b, gid)


async def test_the_human_confirms_an_introduction_into_a_stale_group(cluster: Cluster) -> None:
    """An introduction the human sends goes out even while the group is
    stale (a control of the human's), so the daemon asks first: refused
    with `stale` until the request confirms it, and then sent, its answer
    saying the group is stale."""
    a, b = await cluster.node(), await cluster.node()
    gid = await a.create_group("Harness", "Exercise the daemon")
    await cluster.invite(a, b, gid)
    epoch = a.epoch(gid)
    freshness = {"interval": T, "identities": 1}
    assert await a.change_policy(gid, {"freshness": freshness}) == "committing"
    await cluster.settle(gid, epoch + 1)
    assert stale(b, gid)
    c = await cluster.node("carol")
    path = f"/v0/groups/{gid}/introductions"
    with pytest.raises(ApiCallError) as refused:
        await b.api("POST", path, {"identity": c.me})
    assert (refused.value.status, refused.value.body["code"]) == (409, "stale")
    sent = await b.api("POST", path, {"identity": c.me, "confirm_stale": True})
    assert sent["stale"] is True
    assert "stale" in sent["warning"]
    # Not held while stale: it leaves b's outbox.
    await b.idle()
