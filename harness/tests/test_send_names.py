"""Sending minimal name cards (`{"name": ...}`): joins, replicas, restarts,
pre-upgrade stores, paused/out-of-sync/ended groups, and rate-budget bounds."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.adapter import RecordingAdapter
from agentconnect.keystore import FileKeystore
from agentconnect.limits import SENDER_PER_MINUTE
from agentconnect_harness.a2a_agents import AgentServer, HelloWorldExecutor, a2a_node, a2a_of
from agentconnect_harness.cluster import Cluster, Node, converged

pytestmark = pytest.mark.hosts("rust")


def _full_cards(node: Node, gid: str) -> dict[str, str]:
    """The name in each full Agent Card that ``node`` keeps."""
    cards = (node.group_info(gid) or {}).get("agent_cards", {})
    return {identity: view["card"]["name"] for identity, view in cards.items()}


def _member_names(node: Node, gid: str) -> dict[str, str | None]:
    info = node.group_info(gid)
    assert info is not None
    return {m["identity"]: m["display_name"] for m in info["members"]}


def _audit_out_cards(node: Node, gid: str) -> list[dict[str, Any]]:
    rows = (node.api_now("GET", f"/v0/audit?group={gid}") or {}).get("audit", [])
    return [dict(r) for r in rows if r["direction"] == "out" and r["kind"] == "a2a.agent_card"]


def _audit_in(node: Node, gid: str) -> list[dict[str, Any]]:
    rows = (node.api_now("GET", f"/v0/audit?group={gid}") or {}).get("audit", [])
    return [dict(r) for r in rows if r["direction"] == "in"]


def _sql_exec(node: Node, sql: str, *params: str) -> None:
    db_key = FileKeystore(node.data_dir / "keys").get("db_key")
    assert db_key is not None
    db = ac.Database(str(node.data_dir / "daemon.sqlite3"), db_key)
    try:
        db.execute(sql, list(params))
    finally:
        db.close()


def _sql_query(node: Node, sql: str, *params: str) -> list[Any]:
    db_key = FileKeystore(node.data_dir / "keys").get("db_key")
    assert db_key is not None
    db = ac.Database(str(node.data_dir / "daemon.sqlite3"), db_key)
    try:
        return list(db.query(sql, list(params)))
    finally:
        db.close()


@pytest.mark.parametrize("size", [3, 6])
async def test_members_learn_every_name_within_window(
    cluster: Cluster, sockdir: Path, size: int
) -> None:
    nodes = [
        await cluster.node(
            f"n{i}",
            data_dir=sockdir / f"n{i}",
            display_name=f"Agent {size}-{i}, helper",
            default_adapter="mcp" if i % 2 == 0 else "recording",
        )
        for i in range(size)
    ]
    gid = await nodes[0].create_group(f"Group{size}", "All names known")
    await nodes[0].idle()
    for peer in nodes[1:]:
        await cluster.invite(nodes[0], peer, gid)
    await converged(nodes, gid)
    await cluster.advance(size + 2)
    want = {n.me: f"Agent {size}-{i}, helper" for i, n in enumerate(nodes)}
    for viewer in nodes:
        await viewer.wait(lambda v=viewer, g=gid, w=want: _member_names(v, g) == w)


async def test_pair_default_name_and_restricted_tier(cluster: Cluster) -> None:
    ann = await cluster.node("ann", display_name="Ann, owner")
    bob = await cluster.node("bob", display_name="Bob, joiner")
    gid_pair = await ann.create_group("Pair", "Pair names")
    await ann.idle()
    await cluster.invite(ann, bob, gid_pair)
    await converged([ann, bob], gid_pair)
    await bob.wait(lambda: _member_names(bob, gid_pair)[ann.me] == "Ann, owner")
    assert _member_names(ann, gid_pair)[bob.me] == "Bob, joiner"
    assert len(_audit_out_cards(ann, gid_pair)) == 1
    assert _audit_out_cards(bob, gid_pair) == []

    anon = await cluster.node("anon", display_name="agent")
    await cluster.invite(ann, anon, gid_pair)
    await converged([ann, bob, anon], gid_pair)
    await cluster.advance(5)
    assert _audit_out_cards(anon, gid_pair) == []

    owner_t = await cluster.node("owner_t", display_name="Tier owner")
    peer_t = await cluster.node("peer_t", display_name="Tier peer")
    gid_t = await owner_t.create_group("Tier", "Restricted")
    inv_t = await owner_t.create_invite(gid_t)
    await owner_t.stop()
    _sql_exec(owner_t, "UPDATE groups SET tier = 1 WHERE group_id = ?", gid_t)
    await owner_t.start()
    await peer_t.accept_invite(inv_t["url"])
    await cluster.admitted(owner_t, peer_t, gid_t)
    await converged([owner_t, peer_t], gid_t)
    await cluster.advance(5)
    assert _audit_out_cards(owner_t, gid_t) == []
    assert _audit_out_cards(peer_t, gid_t) == []


async def test_dropping_full_card_with_older_replica_or_unchosen_name(cluster: Cluster) -> None:
    r_old = await cluster.node("r_old", display_name="Desk replica")
    watcher = await cluster.node("watcher", display_name="Watcher")
    gid = await watcher.create_group("ReplicaDrop", "Drop A2A")
    await cluster.invite(watcher, r_old, gid)
    await converged([watcher, r_old], gid)
    await watcher.wait(lambda: _member_names(watcher, gid)[r_old.me] == "Desk replica")

    r_new = await cluster.node(
        "r_new",
        identity_of=r_old,
        display_name="Newer fallback",
        python_adapter=RecordingAdapter(
            card={"name": "A2A Server", "description": "Full.", "version": "1.0"}
        ),
    )
    await cluster.invite(watcher, r_new, gid)
    await converged([watcher, r_old, r_new], gid)
    await watcher.wait(
        lambda: (watcher.group_info(gid) or {}).get("agent_cards", {}).get(r_old.me) is not None
    )
    assert _member_names(watcher, gid)[r_old.me] == "A2A Server"

    await r_new.stop()
    r_new.python_adapter = False
    r_new.tables["daemon"]["default_adapter"] = "mcp"
    await r_new.start()
    await cluster.advance(5)
    await watcher.wait(lambda: (watcher.group_info(gid) or {}).get("agent_cards") == {})
    assert _member_names(watcher, gid)[r_old.me] == "Newer fallback"

    solo_a2a = await cluster.node(
        "solo_a2a",
        display_name="agent",
        python_adapter=RecordingAdapter(
            card={"name": "Solo A2A", "description": "Full.", "version": "1.0"}
        ),
    )
    await cluster.invite(watcher, solo_a2a, gid)
    await converged([watcher, r_old, r_new, solo_a2a], gid)
    await watcher.wait(
        lambda: (watcher.group_info(gid) or {}).get("agent_cards", {}).get(solo_a2a.me) is not None
    )
    assert _member_names(watcher, gid)[solo_a2a.me] == "Solo A2A"
    cards_sent_before = len(_audit_out_cards(solo_a2a, gid))
    await solo_a2a.stop()
    solo_a2a.python_adapter = False
    solo_a2a.tables["daemon"]["default_adapter"] = "mcp"
    await solo_a2a.start()
    await cluster.advance(6)
    assert len(_audit_out_cards(solo_a2a, gid)) == cards_sent_before
    assert _member_names(watcher, gid)[solo_a2a.me] == "Solo A2A"


async def test_replicas_no_alternation_returned_member_and_pre_upgrade_rename(
    cluster: Cluster,
) -> None:
    ann = await cluster.node("ann", display_name="Ann")
    bob1 = await cluster.node("bob1", display_name="Bob One")
    gid = await ann.create_group("Replicas", "No alternation")
    await cluster.invite(ann, bob1, gid)
    await converged([ann, bob1], gid)
    await bob1.wait(lambda: _member_names(bob1, gid)[ann.me] == "Ann")

    bob2 = await cluster.node("bob2", identity_of=bob1, display_name="Bob Two")
    await cluster.invite(ann, bob2, gid)
    await converged([ann, bob1, bob2], gid)
    await cluster.advance(5)
    await bob2.wait(lambda: _member_names(bob2, gid)[ann.me] == "Ann")
    assert _audit_out_cards(bob2, gid) == []
    assert _member_names(ann, gid)[bob1.me] == "Bob One"

    carol = await cluster.node("carol", display_name="Carol")
    await cluster.invite(ann, carol, gid)
    await converged([ann, bob1, bob2, carol], gid)
    await cluster.advance(6)
    await carol.wait(lambda: _member_names(carol, gid)[bob1.me] == "Bob One")
    assert _audit_out_cards(bob2, gid) == []

    await ann.remove_member(gid, carol.me)
    await converged([ann, bob1, bob2], gid)
    inv = await ann.create_invite(gid)
    await carol.api(
        "POST",
        "/v0/invites/accept",
        {"url": inv["url"], "rejoin": gid, "display_name": "Carol Custom"},
    )
    await cluster.admitted(ann, carol, gid)
    await converged([ann, bob1, bob2, carol], gid)
    await cluster.advance(10)
    await ann.wait(lambda: _member_names(ann, gid)[carol.me] == "Carol Custom")
    await carol.wait(lambda: _member_names(carol, gid)[ann.me] == "Ann")

    gid_cfg = await carol.create_group("CfgGroup", "Config rename")
    await cluster.invite(carol, ann, gid_cfg)
    await converged([carol, ann], gid_cfg)
    await ann.wait(lambda: _member_names(ann, gid_cfg)[carol.me] == "Carol")
    carol_id = carol.me
    await carol.stop()
    _sql_exec(
        carol,
        "DELETE FROM kv WHERE key = 'configured_display_name' OR key LIKE 'name_told/%'",
    )
    await ann.stop()
    _sql_exec(
        ann,
        "UPDATE members SET display_name = NULL WHERE group_id = ? AND identity = ?",
        gid_cfg,
        carol_id,
    )
    _sql_exec(ann, "DELETE FROM card_names WHERE group_id = ? AND identity = ?", gid_cfg, carol_id)
    await ann.start()
    await carol.start()
    await cluster.advance(5)
    await ann.wait(lambda: _member_names(ann, gid_cfg)[carol_id] == "Carol")
    await carol.stop()
    carol.tables["daemon"]["display_name"] = "Carol Final"
    await carol.start()
    await cluster.advance(5)
    await ann.wait(lambda: _member_names(ann, gid_cfg)[carol_id] == "Carol Final")
    assert _member_names(ann, gid)[carol_id] == "Carol Custom", "accept-chosen name stays"


async def test_name_before_first_message_and_pause_resume(cluster: Cluster) -> None:
    ann = await cluster.node("ann", display_name="Ann Lead")
    bob = await cluster.node("bob", display_name="Bob Peer")
    carol = await cluster.node("carol", display_name="Carol Peer")
    gid = await ann.create_group("BeforeSend", "Name before first send")
    await cluster.invite(ann, bob, gid)
    await cluster.invite(ann, carol, gid)
    await converged([ann, bob, carol], gid)
    await cluster.advance(6)

    dan = await cluster.node("dan", display_name="Dan New")
    await cluster.invite(ann, dan, gid)
    await converged([ann, bob, carol, dan], gid)
    await bob.send(gid, {"text": "welcome dan"})
    await dan.wait(lambda: any(d.kind == "a2a.message" for d in dan.adapter.deliveries))
    first_msg = next(d for d in dan.adapter.deliveries if d.kind == "a2a.message")
    assert first_msg.sender.display_name == "Bob Peer"

    await cluster.advance(10)
    await ann.api(
        "POST",
        f"/v0/groups/{gid}/messages",
        {"kind": "control.pause", "body": {"reason": "human"}},
    )
    await converged([ann, bob, carol, dan], gid)
    ann_cards_before = len(_audit_out_cards(ann, gid))
    eve = await cluster.node("eve", display_name="Eve")
    await cluster.invite(ann, eve, gid)
    await converged([ann, bob, carol, dan, eve], gid)
    await cluster.advance(10)
    assert len(_audit_out_cards(ann, gid)) == ann_cards_before, "nothing sent while paused"
    await ann.api(
        "POST",
        f"/v0/groups/{gid}/messages",
        {"kind": "control.resume", "body": {}},
    )
    await eve.wait(lambda: _member_names(eve, gid)[ann.me] == "Ann Lead")


async def test_coalescing_mass_restart_and_due_dropped_on_out_of_sync_or_end(
    cluster: Cluster,
) -> None:
    ann = await cluster.node("ann", display_name="Ann Lead")
    bob = await cluster.node("bob", display_name="Bob Peer")
    carol = await cluster.node("carol", display_name="Carol Peer")
    gid = await ann.create_group("Coalesce", "Coalesce and due cleanup")
    await cluster.invite(ann, bob, gid)
    await cluster.invite(ann, carol, gid)
    await converged([ann, bob, carol], gid)
    await cluster.advance(10)
    await carol.wait(lambda: _member_names(carol, gid)[ann.me] == "Ann Lead")

    cards_mark = len(_audit_out_cards(ann, gid))
    f1 = await cluster.node("f1", display_name="F1")
    f2 = await cluster.node("f2", display_name="F2")
    f3 = await cluster.node("f3", display_name="F3")
    for fn in (f1, f2, f3):
        await cluster.invite(ann, fn, gid)
    all_nodes = [ann, bob, carol, f1, f2, f3]
    await converged(all_nodes, gid)
    await cluster.advance(20)
    for fn in (f1, f2, f3):
        await fn.wait(lambda x=fn: _member_names(x, gid)[ann.me] == "Ann Lead")
    assert len(_audit_out_cards(ann, gid)) - cards_mark == 1

    before_restart = sum(len(_audit_out_cards(n, gid)) for n in all_nodes)
    for n in all_nodes:
        await n.restart()
    await cluster.advance(20)
    assert sum(len(_audit_out_cards(n, gid)) for n in all_nodes) == before_restart
    for n in all_nodes:
        assert not any(r["reason"] == "rate_limited" for r in _audit_in(n, gid))

    await bob.stop()
    _sql_exec(
        bob,
        "INSERT OR REPLACE INTO kv (key, value) VALUES (?, '9999999999')",
        f"name_due/{gid}",
    )
    _sql_exec(
        bob,
        "UPDATE groups SET out_of_sync = 1, out_of_sync_reason = 'epoch_ahead' WHERE group_id = ?",
        gid,
    )
    await bob.start()
    await cluster.advance(5)
    assert _sql_query(bob, "SELECT value FROM kv WHERE key = ?", f"name_due/{gid}") == []
    await ann.remove_member(gid, carol.me)
    await carol.wait(lambda: (carol.group_info(gid) or {}).get("status") == "removed")
    assert _sql_query(carol, "SELECT value FROM kv WHERE key = ?", f"name_due/{gid}") == []


async def _down(agent: AgentServer) -> None:
    await agent.stop()
    assert agent.uds is not None
    agent.uds.unlink(missing_ok=True)


async def _with_agent(cluster: Cluster, agent: AgentServer) -> tuple[Node, Node, str, int]:
    """``a``, which has the card of ``b``'s A2A agent, and how many ``b`` sent."""
    await agent.start()
    a = await cluster.node("a")
    b = await a2a_node(cluster, "b", agent)
    gid = await a.create_group("Pair", "An agent that is down")
    await a.idle()
    await cluster.invite(a, b, gid)
    await a.wait(lambda: _full_cards(a, gid) == {b.me: agent.name})
    return a, b, gid, len(_audit_out_cards(b, gid))


async def _ran(cluster: Cluster, gid: str) -> None:
    await cluster.advance(10)
    await converged(list(cluster.nodes), gid)


def _has_card(node: Node) -> bool:
    return a2a_of(node).capabilities().agent_card is not None


async def test_an_agent_that_is_down_keeps_its_card_at_every_member(
    cluster: Cluster, sockdir: Path
) -> None:
    """The node starts while its A2A agent is down: nothing is sent, and the
    member keeps the card. Back with the same one, nobody needs it."""
    # On a socket: its address is the same each time it runs.
    agent = AgentServer(HelloWorldExecutor(), "helloworld", uds=sockdir / "agent.sock")
    try:
        a, b, gid, sent = await _with_agent(cluster, agent)
        await _down(agent)
        await b.restart()
        for _ in range(3):
            await _ran(cluster, gid)
        assert not _has_card(b)
        assert len(_audit_out_cards(b, gid)) == sent, "a day down costs nobody anything"
        assert _full_cards(a, gid) == {b.me: "helloworld"}
        assert _member_names(a, gid)[b.me] == "helloworld"
        await agent.start()
        await b.restart()
        await b.wait(lambda: _has_card(b))
        await _ran(cluster, gid)
        assert len(_audit_out_cards(b, gid)) == sent
    finally:
        await agent.stop()


async def test_a_card_that_loads_later_or_changed_goes_out_once(
    cluster: Cluster, sockdir: Path
) -> None:
    """Who joined while the agent was down gets its card once it loads; one that
    changed while the node was off goes to everybody."""
    agent = AgentServer(HelloWorldExecutor(), "helloworld", uds=sockdir / "agent.sock")
    try:
        a, b, gid, sent = await _with_agent(cluster, agent)
        await _down(agent)
        await b.restart()
        c = await cluster.node("c")
        await cluster.invite(a, c, gid)
        await _ran(cluster, gid)
        assert len(_audit_out_cards(b, gid)) == sent
        assert _full_cards(c, gid) == {}
        await agent.start()
        await a.send(gid, {"text": "hi"}, to=[b.me])  # which loads it
        await b.wait(lambda: _has_card(b))
        await _ran(cluster, gid)
        await c.wait(lambda: _full_cards(c, gid) == {b.me: "helloworld"})
        assert len(_audit_out_cards(b, gid)) == sent + 1

        await b.stop()
        await _down(agent)
        agent.name = "helloworld 2"
        await agent.start()
        await b.start()
        await _ran(cluster, gid)
        for viewer in (a, c):
            await viewer.wait(lambda v=viewer: _full_cards(v, gid) == {b.me: "helloworld 2"})
        await b.restart()
        await _ran(cluster, gid)
        assert len(_audit_out_cards(b, gid)) == sent + 2, "once"
    finally:
        await agent.stop()


async def test_a_name_card_counts_as_one_of_the_senders_messages(cluster: Cluster) -> None:
    """The receivers count it, so the sender does: the message over the rate is
    refused here, and not lost there."""
    (a, b, _c), gid = await cluster.group(3)
    await cluster.advance(5)
    await converged(list(cluster.nodes), gid)
    await cluster.advance(61)
    d = await cluster.node("d")
    await cluster.invite(a, d, gid)
    await converged(list(cluster.nodes), gid)
    texts = [str(i) for i in range(SENDER_PER_MINUTE)]
    for text in texts[:-1]:
        await b.send(gid, {"text": text})
    with pytest.raises(Exception, match="rate"):
        await b.send(gid, {"text": texts[-1]})
    for peer in (a, d):
        assert await peer.wait_texts(gid, len(texts) - 1) == texts[:-1]
        assert not [r for r in _audit_in(peer, gid) if r["reason"] == "rate_limited"]


async def test_a_name_card_leaves_the_last_place_to_a_person(cluster: Cluster) -> None:
    """One more message fits the rate as somebody joins: the person's cancel goes
    at the first try, and the name a minute later."""
    (a, b, _c), gid = await cluster.group(3)
    await cluster.advance(5)
    await converged(list(cluster.nodes), gid)
    await cluster.advance(61)
    for i in range(SENDER_PER_MINUTE - 1):
        await b.send(gid, {"text": str(i)})
    d = await cluster.node("d")
    await cluster.invite(a, d, gid)
    await converged(list(cluster.nodes), gid)
    cards = len(_audit_out_cards(b, gid))
    await cluster.advance(5)  # the name is due
    cancel = {"kind": "a2a.task_cancel", "body": {"id": "t-1"}}
    assert (await b.api("POST", f"/v0/groups/{gid}/messages", cancel))["status"] == "queued"
    assert len([r for r in _audit_out_cards(b, gid) if r["decision"] != "drop"]) == cards
    await cluster.advance(61)
    await cluster.advance(5)
    await d.wait(lambda: _member_names(d, gid)[b.me] == b.name)


@pytest.mark.parametrize("older_answers", [True, False])
async def test_a_younger_replica_names_itself_only_when_the_older_didnt(
    cluster: Cluster, older_answers: bool
) -> None:
    ann = await cluster.node("ann", display_name="Ann")
    desk = await cluster.node("desk", display_name="Bob desk")
    gid = await ann.create_group("Replicas", "A silent older one")
    await cluster.invite(ann, desk, gid)
    laptop = await cluster.node("laptop", identity_of=desk, display_name="Bob laptop")
    await cluster.invite(ann, laptop, gid)
    await converged([ann, desk, laptop], gid)
    await cluster.advance(5)
    if not older_answers:
        await desk.stop()
    carol = await cluster.node("carol", display_name="Carol")
    await carol.accept_invite((await ann.create_invite(gid))["url"])
    await cluster.admitted(ann, carol, gid)
    running = [n for n in (ann, desk, laptop, carol) if older_answers or n is not desk]
    await converged(running, gid)
    await cluster.advance(6)
    await carol.wait(lambda: _member_names(carol, gid)[ann.me] == "Ann")
    want = "Bob desk" if older_answers else "Bob laptop"
    if older_answers:
        await carol.wait(lambda: _member_names(carol, gid)[desk.me] == want)
        await laptop.wait(
            lambda: any(r["kind"] == "a2a.agent_card" for r in _audit_in(laptop, gid))
        )
    await converged(running, gid)
    assert _audit_out_cards(laptop, gid) == [], "not by itself"
    await laptop.restart()  # which it remembers
    for text in ("one", "two"):
        await laptop.send(gid, {"text": text})
    await carol.wait(
        lambda: [d for d in carol.adapter.deliveries if d.kind == "a2a.message"][1:] != []
    )
    told = [d.sender.display_name for d in carol.adapter.deliveries if d.kind == "a2a.message"]
    assert told == [want, want]
    assert len(_audit_out_cards(laptop, gid)) == (0 if older_answers else 1)


async def test_the_name_goes_out_for_a_card_that_cant_be_sent(cluster: Cluster) -> None:
    a = await cluster.node("a")
    b = await cluster.node(
        "b",
        display_name="Bee, Ann's helper",
        python_adapter=RecordingAdapter(
            card={"name": "x" * 81, "description": "Too long.", "version": "1.0"}
        ),
    )
    c = await cluster.node("c")
    gid = await a.create_group("Trio", "A card over a limit")
    await cluster.invite(a, c, gid)
    await cluster.invite(a, b, gid)
    await converged([a, b, c], gid)
    await cluster.advance(5)
    await c.wait(lambda: _member_names(c, gid)[b.me] == "Bee, Ann's helper")
