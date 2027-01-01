"""Sending minimal name cards (`{"name": ...}`): joins, replicas, restarts,
pre-upgrade stores, paused/out-of-sync/ended groups, and rate-budget bounds."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.adapter import RecordingAdapter
from agentconnect.keystore import FileKeystore
from agentconnect_harness.cluster import Cluster, Node, converged

pytestmark = pytest.mark.hosts("rust")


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
