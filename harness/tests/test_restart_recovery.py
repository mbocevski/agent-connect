"""What a crash left half done is settled as the node starts again: a commit
built and never recorded for sending is discarded (SPEC §8.3), and a rejoin
the core finished and the node never recorded goes on."""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest

import agentconnect_core as ac
from agentconnect.keystore import FileKeystore
from agentconnect_harness.cluster import WAIT, Cluster, Node, advance_until
from agentconnect_harness.rust_node import RustNode

pytestmark = pytest.mark.rust_wired


def _data_dir(node: Node) -> Path:
    return node.data_dir if isinstance(node, RustNode) else node.config.data_dir


def _status(node: Node, group_id: str) -> str | None:
    if isinstance(node, RustNode):
        info = node.group_info(group_id)
        return None if info is None else str(info["status"])
    group = node.daemon.store.group(group_id)
    return None if group is None else group.status


def _core_of(node: Node) -> ac.Client:
    """The stopped ``node``'s core, opened from its files and keys."""
    keys = FileKeystore(_data_dir(node) / "keys")
    instance, db_key = keys.get("instance"), keys.get("db_key")
    assert instance is not None
    assert db_key is not None
    return ac.Client(str(_data_dir(node) / "mls.sqlite3"), instance, db_key)


async def test_a_commit_built_and_never_recorded_blocks_nothing_after_a_restart(
    cluster: Cluster,
) -> None:
    a = await cluster.node("a", host="daemon")
    b = await cluster.node("b")
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, b, gid)
    raw = base64.urlsafe_b64decode(gid + "==")
    await b.stop()
    core = _core_of(b)
    core.update(raw)
    assert core.has_pending_commit(raw)
    del core  # its file is the node's again
    await b.start()
    # The core can't seal in a group that has a commit pending.
    await b.send(gid, {"text": "after the crash"}, to=[a.me])
    assert await a.wait_texts(gid, 1) == ["after the crash"]
    # And the group's commits go on: b takes a's.
    epoch = a.epoch(gid)
    a.daemon.update(gid)
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    await a.send(gid, {"text": "still here"}, to=[b.me])
    assert (await b.wait_texts(gid, 1))[-1] == "still here"


def _pending_welcomes(node: Node) -> int:
    """The Welcomes the stopped ``node``'s core has joined by and its host
    hasn't recorded."""
    return sum(1 for e in _core_of(node).journal_pending() if e["welcome"])


def _on_the_store(node: Node, sql: str, *params: str) -> None:
    db_key = FileKeystore(_data_dir(node) / "keys").get("db_key")
    assert db_key is not None
    store = ac.Database(str(_data_dir(node) / "daemon.sqlite3"), db_key)
    store.execute(sql, params)
    store.close()


async def _stopped_with_a_welcome(node: Node, advance: Callable[[float], Awaitable[None]]) -> None:
    """Stop ``node`` once its core has joined. The core is only read while
    the node is stopped: another client on its file could lock it out."""

    async def loop() -> None:
        await node.stop()
        # Idle says nothing about a Welcome still on its way or being
        # handled, and the stop cuts that off: each run is left longer.
        linger = 0.05
        while _pending_welcomes(node) == 0:
            # A connection that breaks is tried again after a backoff on
            # the test clock, which has to move for the start to end.
            await node.proxy.wait_no_sessions()
            starting = asyncio.ensure_future(node.start())
            await advance_until(advance, 1, starting.done)
            await starting
            await node.idle()
            await asyncio.sleep(linger)
            linger *= 2
            await node.stop()

    await asyncio.wait_for(loop(), WAIT)
    assert _pending_welcomes(node) == 1


@pytest.mark.parametrize("mismatch", [False, True], ids=["ended", "mismatch-unfinished"])
async def test_a_rejoin_cut_off_before_its_record_is_finished_after_a_restart(
    cluster: Cluster, *, mismatch: bool
) -> None:
    """The core joins the group again, and the node goes down before its
    record of the group, still ``removed``, says so. The restart finishes
    the rejoin: it doesn't take the group for one that ended. Nor does the
    end of a mismatch the stop cut off, which still tells the human."""
    a = await cluster.node("a", host="daemon")
    b = await cluster.node("b")
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, b, gid)
    a.daemon.remove_member(gid, b.me)
    await b.wait(lambda: _status(b, gid) == "removed")
    await b.idle()
    await b.stop()
    # The store refuses the record: where a crash right before it leaves it.
    for change in ("UPDATE", "INSERT"):
        _on_the_store(
            b,
            f"CREATE TRIGGER cut_off_{change} BEFORE {change} ON groups "
            "WHEN NEW.status = 'active' BEGIN SELECT RAISE(ABORT, 'cut off'); END",
        )
    await b.start()
    url = (await a.daemon.create_invite(gid))["url"]
    if isinstance(b, RustNode):
        await b.api("POST", "/v0/invites/accept", {"url": url, "rejoin": gid})
    else:
        await b.daemon.accept_invite(url, rejoin=gid)
    # The join request's answer is recorded before the node goes down: sent
    # again after the restart, it would find the single-use invite used up.
    await b.idle()
    await _stopped_with_a_welcome(b, cluster.advance)
    for change in ("UPDATE", "INSERT"):
        _on_the_store(b, f"DROP TRIGGER cut_off_{change}")
    if mismatch:
        told = {"epoch": 1, "transfer": {"new_owner": a.me, "confirmed": False}}
        _on_the_store(
            b,
            "INSERT INTO kv (key, value) VALUES (?, ?)",
            f"sas_mismatch/{gid}",
            json.dumps(told),
        )
    await b.start()
    await b.wait(lambda: _status(b, gid) == "active")
    if mismatch:
        await b.wait(lambda: len(b.adapter.of_type("sas_mismatch")) == 1)
    await a.send(gid, {"text": "welcome back"}, to=[b.me])
    assert (await b.wait_texts(gid, 1))[-1] == "welcome back"
    await b.send(gid, {"text": "thanks"}, to=[a.me])
    assert await a.wait_texts(gid, 1) == ["thanks"]
    await b.stop()
    assert _pending_welcomes(b) == 0
