"""Epoch freshness (SPEC 9.5, ADR-009) between real daemons on the real relay,
on the shared fake clock: beacons, who each member has heard from, and the
content a stale member holds back."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import WAIT, Cluster, Node, core_of
from agentconnect_harness.proxy import Frame, RelayProxy
from agentconnect_harness.rust_node import ApiCallError, RustNode
from agentconnect_harness.wire import b64, canonical, unb64

Proxy = Callable[[Node], RelayProxy]

pytestmark = pytest.mark.rust_wired

T = 60  # the smallest interval: S = 30, a beacon counts for 120 s
K = 2
FRESHNESS = {"interval": T, "identities": K}
STEP = 10
SETTLED = 0.03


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
    if isinstance(node, RustNode):
        path = f"/v0/groups/{gid}/messages"
        return await node.api("POST", path, {"text": text}, scope="agent")
    return await node.runtime.agent.send(gid, text=text)


def no_beacon_reached_an_adapter(*nodes: Node) -> None:
    for n in nodes:
        assert not [d for d in n.adapter.deliveries if d.kind == "control.beacon"]


async def turn_on(cluster: Cluster, owner: Node, gid: str, nodes: list[Node]) -> None:
    epoch = owner.epoch(gid)
    assert await owner.change_policy(gid, {"freshness": FRESHNESS}) == "committing"
    await cluster.settle(gid, epoch + 1)


def unheld(node: Node, gid: str) -> list[Any]:
    """Queued rows the outbox isn't holding for a stale group (each row by
    its own group; ``gid`` must exist)."""
    assert node.daemon.store.group(gid) is not None
    out = []
    for row in node.daemon.store.outbox():
        group = node.daemon.store.group(row.group_id or "")
        if group is None or not node.daemon.freshness.holds(row, group):
            out.append(row)
    return out


async def ran(nodes: list[Node]) -> None:
    """Wait until what the last advance woke on the Rust nodes ran: no timer
    of theirs is due, and no frame came through a proxy for
    :data:`SETTLED` seconds. Nothing on such a node says that its beacon
    went out; one that comes later still counts, as the clock stands still."""
    loop = asyncio.get_running_loop()
    for n in nodes:
        if isinstance(n, RustNode):
            await n.wait(lambda n=n: n.native is None or n.native._next_wake_for_testing() != 0)
    seen, since = -1, loop.time()
    while loop.time() - since < SETTLED:
        now = sum(len(n.proxy.delivered) for n in nodes)
        if now != seen:
            seen, since = now, loop.time()
        await asyncio.sleep(0.005)


async def tick(cluster: Cluster, nodes: list[Node], gid: str, seconds: float) -> None:
    """Let ``seconds`` pass in steps: after each, every node's beacon timer
    has run, and every beacon queued so far has reached its live peers
    (or was withheld, which ``heard`` can't tell: it only waits for frames
    the relay delivers)."""
    left = seconds
    while left > 0:
        step = min(STEP, left)
        left -= step
        await cluster.advance(step)
        if any(isinstance(n, RustNode) for n in nodes):
            await ran(nodes)
        now = cluster.clock.unix_millis() / 1000
        for n in nodes:
            if isinstance(n, RustNode):
                continue
            await n.wait(
                lambda n=n, now=now: (n.daemon.freshness.next_beacon(gid) or now + 1) > now
            )
            await n.wait(lambda n=n: not unheld(n, gid))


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
    if not isinstance(b, RustNode):
        assert b.daemon.freshness.counted(gid) == {c.me}, "c is heard, and alone"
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
    if not isinstance(v, RustNode):
        assert v.daemon.freshness.credited(gid) == {c.me, d.me}, "d is heard"
        assert v.daemon.freshness.counted(gid) == {c.me}, "and doesn't count"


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
    if not isinstance(a, RustNode):
        await a.wait(lambda: joiner.me in a.daemon.freshness.counted(gid))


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


async def test_a_beacon_dated_ahead_doesnt_count_and_the_human_is_told(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """c's clock runs more than S ahead: its beacons don't count, and each
    other member's human is told once, not to the agent."""
    nodes, gid = await cluster.group(3)
    a, b, c = nodes
    # Far more than S = T / 2: the test's ticks don't wait for receivers,
    # so a beacon may be processed a few ticks after it was sealed.
    ahead = 20 * T
    if isinstance(c, RustNode):
        c.advance(ahead)  # its own clock alone
    else:  # which shares its clock with the others

        def seal(inner: dict[str, Any], epoch: int) -> None:
            if inner.get("kind") == "control.beacon":
                now = int(cluster.clock.unix_millis() / 1000)
                inner["body"] = {"epoch": epoch, "at": now + ahead}

        monkeypatch.setattr(c.daemon.freshness, "seal", seal)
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
    a = await cluster.node(serve_api=True)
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
        if not isinstance(n, RustNode):
            assert n.daemon.safety.violations(gid, c.me) >= 1


@pytest.mark.rust_pending("a rust node's timer can't be broken from outside")
async def test_the_gate_holds_once_credits_lapse_though_the_timer_stopped(
    cluster: Cluster, malicious_relay: Proxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Staleness is computed when the gate asks, not read from what the
    timer last stored: b is fresh, its timer then fails on every step, and
    the relay withholds a and c. Once every credit has lapsed, b's agent
    send waits."""
    nodes, gid = await cluster.group(3)
    a, b, c = nodes
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))

    async def broken() -> float | None:
        raise RuntimeError("timer step failed")

    monkeypatch.setattr(b.daemon.freshness, "step", broken)
    malicious_relay(b).drop_deliveries(_from(a, c))
    for _ in range(3 * T // STEP):
        await cluster.advance(STEP)
    assert b.daemon.freshness.counted(gid) == set()
    assert stale(b, gid)
    sent = await said(b, gid, "after every credit lapsed")
    assert sent.get("stale") is True
    await tick(cluster, [a, c], gid, STEP)
    await b.wait(lambda: b.daemon.store.outbox_state_of(sent["msg_id"]) == "queued")
    assert "after every credit lapsed" not in a.adapter.texts(gid)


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


@pytest.mark.rust_pending("whom a rust node counts isn't readable from outside")
async def test_a_removed_identity_counts_again_only_as_a_newcomer(cluster: Cluster) -> None:
    """d is removed while b is fresh: it stops being countable with the
    commit that removes it, so when it is added again it waits like any
    newcomer instead of counting at once."""
    nodes, gid = await cluster.group(4)
    a, b, c, d = nodes
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))
    await a.remove_member(gid, d.me)
    await b.wait(lambda: d.me not in members(b, gid))
    assert d.me not in b.daemon.freshness.countable(gid)
    await tick(cluster, [a, b, c], gid, 3 * T)
    await b.wait(lambda: not stale(b, gid))
    assert d.me not in b.daemon.freshness.countable(gid)
    await cluster.invite(a, d, gid, approve=False)
    await b.wait(lambda: d.me in members(b, gid))
    assert d.me not in b.daemon.freshness.countable(gid), "a newcomer, not countable at once"


@pytest.mark.rust_pending("a rust node's step can't be failed from outside")
async def test_one_groups_failing_step_stops_no_other_group(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each group's beacons and events are stepped on their own: a group
    whose step fails doesn't stop another's."""
    nodes, gid = await cluster.group(3)
    a = nodes[0]
    other = a.daemon.create_group("Other", "Another group")
    await a.idle()
    await turn_on(cluster, a, gid, nodes)
    real = a.daemon.freshness._step_group

    async def step_group(group: Any, now: float) -> list[float]:
        if group.group_id == other:
            raise RuntimeError("this group's step fails")
        return await real(group, now)

    monkeypatch.setattr(a.daemon.freshness, "_step_group", step_group)
    a.daemon.freshness.wake()
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))


@pytest.mark.rust_pending("a rust node's commit can't be interrupted from outside")
async def test_a_timer_step_during_a_merge_doesnt_let_a_newcomer_count(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The store holds the new member before the freshness bookkeeping of
    the commit that added it runs, and the timer may step at an await in
    between. A reset of the countable there takes the members freshness
    itself processed, not the store's: the newcomer waits as one."""
    nodes, gid = await cluster.group(3)
    a, b, _ = nodes
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))
    real = b.daemon.floor.after_commit
    ran: list[bool] = []

    async def floor_then_timer(group_id: str, summary: Any, joined: Any) -> None:
        await real(group_id, summary, joined)
        if joined:
            await b.daemon.freshness.step()  # the timer's turn at this await
            ran.append(True)

    monkeypatch.setattr(b.daemon.floor, "after_commit", floor_then_timer)
    d = await cluster.node("d")
    await cluster.invite(a, d, gid, approve=False)
    await b.wait(lambda: d.me in members(b, gid))
    await b.wait(lambda: bool(ran))
    assert d.me not in b.daemon.freshness.countable(gid), "a newcomer, not countable at once"


@pytest.mark.rust_pending("a rust node's state isn't writable from outside")
async def test_state_without_its_members_is_started_again(cluster: Cluster) -> None:
    """State that doesn't record the members freshness processed is treated
    as absent: the group is stale and rebuilds, and an identity left in its
    countable never comes back through it."""
    nodes, gid = await cluster.group(3)
    a, b, _ = nodes
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))
    key = "freshness/" + gid
    old = json.loads(b.daemon.store.kv_get(key) or "{}")
    del old["members"]
    old["countable"] = [*old["countable"], "ac:v0:departed"]
    b.daemon.store.kv_set(key, json.dumps(old))
    assert stale(b, gid)
    assert "ac:v0:departed" not in b.daemon.freshness.countable(gid)


async def test_the_human_confirms_an_introduction_into_a_stale_group(cluster: Cluster) -> None:
    """An introduction the human sends goes out even while the group is
    stale (a control of the human's), so the daemon asks first: refused
    with `stale` until the request confirms it, and then sent, its answer
    saying the group is stale."""
    a, b = await cluster.node(), await cluster.node(serve_api=True)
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
    if not isinstance(b, RustNode):
        assert not unheld(b, gid)
    sent = await b.api("POST", path, {"identity": c.me, "confirm_stale": True})
    assert sent["stale"] is True
    assert "stale" in sent["warning"]
    # Not held while stale: it leaves b's outbox.
    await b.idle()


@pytest.mark.parametrize(
    "older_state",
    [
        False,
        pytest.param(True, marks=pytest.mark.rust_pending("no way to write the state")),
    ],
)
async def test_a_member_forked_by_a_false_accepted_goes_stale(
    cluster: Cluster, malicious_relay: Proxy, older_state: bool
) -> None:
    """The relay withholds a's commit from everyone and answers `accepted`:
    a merges alone and moves on, and the others stay in the old epoch. a
    still reads their old-epoch beacons in the grace window, but one that
    arrives past the in-flight allowance (S) earns no new credit: within
    2T + S, a is stale and told. The others, still k strong, stay fresh.
    With a state stored before the rule (no entry time), the allowance runs
    from the first old-epoch beacon, which comes within T: stale within
    3T + S."""
    nodes, gid = await cluster.group(4)
    a, b, c, d = nodes
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))
    told = {n.me: len(n.human_events(gid, "group_stale")) for n in nodes}
    proxy = malicious_relay(a)
    withheld: dict[str, str] = {}
    sent = asyncio.Event()

    def client(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if not withheld and frame.get("t") == "send" and env.get("kind") == "commit":
            withheld["msg_id"] = env["msg_id"]
            sent.set()
            return []  # no other member ever gets it
        return [frame]

    proxy.client_filters.append(client)
    epoch = a.epoch(gid)
    await committed(a, gid)
    await asyncio.wait_for(sent.wait(), WAIT)
    await proxy.inject({"t": "accepted", "msg_id": withheld["msg_id"]})
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    if older_state:
        key = f"freshness/{gid}"
        saved = json.loads(a.daemon.store.kv_get(key) or "{}")
        del saved["entered"]
        a.daemon.store.kv_set(key, json.dumps(saved))
    # Only the held-back members' sends drain: a's, sealed in its own epoch,
    # are refused by the relay and wait to retry on the cluster's clock, so
    # waiting for its outbox before each step could never end. Whether a is
    # stale depends on the clock and its credits, not on its sends.
    await tick(cluster, [b, c, d], gid, (3 if older_state else 2) * T + T // 2 + STEP)
    assert [n.epoch(gid) for n in (b, c, d)] == [epoch] * 3
    assert stale(a, gid)
    assert len(a.human_events(gid, "group_stale")) == told[a.me] + 1
    assert not any(stale(n, gid) for n in (b, c, d))
    assert {n.me: len(n.human_events(gid, "group_stale")) for n in (b, c, d)} == {
        n.me: told[n.me] for n in (b, c, d)
    }


@pytest.mark.rust_pending("a rust node's effects can't be failed from outside")
async def test_the_epoch_entry_is_recorded_when_a_commit_s_effects_fail(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The old-epoch allowance (SPEC 9.5) runs from when this instance
    entered its epoch, recorded wherever the group's epoch moves: also when
    the commit's own bookkeeping, freshness's included, never ran."""
    nodes, gid = await cluster.group(3)
    a, b, _ = nodes
    await turn_on(cluster, a, gid, nodes)

    async def failed(*_: object) -> None:
        return None

    monkeypatch.setattr(a.daemon.freshness, "after_commit", failed)
    epoch = a.epoch(gid)
    b.daemon.update(gid)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    saved = json.loads(a.daemon.store.kv_get(f"freshness/{gid}") or "{}")
    assert saved["entered"] == [epoch + 1, cluster.clock.unix_millis() / 1000]
