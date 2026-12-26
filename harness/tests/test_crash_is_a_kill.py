"""The crash scenarios cut a node off with a panic. Here two copies of a node
come to the same step: one crashes there that way, the other's process is
killed (SIGKILL). Both leave the same databases behind."""

from __future__ import annotations

import asyncio
import base64
import json
import shutil
import signal
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.keystore import FileKeystore
from agentconnect_harness.cluster import WAIT, Cluster, Node
from agentconnect_harness.killed_node import opened
from agentconnect_harness.rust_node import RustNode

STEPS = ("before_core", "after_core", "in_tx", "after_tx", "after_consume")
REPEATS = 5
LEAVE_TIMEOUT = 3600  # the lowest groups.leave_timeout_secs


def _left_behind(data_dir: Path, group: bytes) -> dict[str, object]:
    """What the stopped node's databases hold: every row of its own, and the
    core's journal and view of ``group``. All but whether an event was told
    yet, and when a group's key is due to be renewed: workers of their own do
    that, at the same time as the step, so neither a crash nor a kill leaves the
    same every time."""
    keys = FileKeystore(data_dir / "keys")
    instance, db_key = keys.get("instance"), keys.get("db_key")
    assert instance is not None
    assert db_key is not None
    held: dict[str, object] = {}
    db = ac.Database(str(data_dir / "daemon.sqlite3"), db_key)
    db.execute("UPDATE events SET notified = 0")
    for (table,) in db.query("SELECT name FROM sqlite_master WHERE type = 'table'"):
        rows = db.query(f'SELECT * FROM "{table}"')  # noqa: S608 - a name the store gave
        if table == "kv":
            rows = [row for row in rows if not str(row[0]).startswith("key-renewal/")]
        held[table] = sorted(rows, key=repr)
    # Nor the time counted for a leave that is over: the next count drops it.
    leaving = f"leaving/{base64.urlsafe_b64encode(group).decode().rstrip('=')}"
    kv = held["kv"]
    assert isinstance(kv, list)
    if (leaving, "1") not in kv:
        held["kv"] = [row for row in kv if row[0] != "leaves-ran"]
    db.close()
    core = ac.Client(str(data_dir / "mls.sqlite3"), instance, db_key)
    held["core journal"] = core.journal_pending()
    try:
        held["core group"] = (core.epoch(group), core._state_fingerprint_for_testing(group))
    except ac.AgentConnectError as e:
        held["core group"] = str(e)  # none: the group is gone
    return held


def _noted(held: dict[str, object]) -> list[object]:
    """The note of the groups whose keys are still to erase, if there is one."""
    rows = held["kv"]
    assert isinstance(rows, list)
    return [row for row in rows if row[0] == "groups_to_erase"]


def _on_a_copy(c: RustNode, copy: Path) -> dict[str, Any]:
    """What ``killed_node`` needs to open the stopped ``c`` on ``copy`` of its data."""
    return {
        "tables": {
            **c.tables,
            "daemon": {**c.tables["daemon"], "data_dir": str(copy)},
            "api": {"socket": str(copy / "api.sock")},
        },
        "config_path": str(copy / "config.toml"),
        "seed": c.seed + c.starts,
        "now_secs": c.clock.now().timestamp(),
        "rest_url": c.rest_url,
    }


async def _cut_off(c: RustNode, copy: Path, point: str, action: str) -> None:
    """Start the stopped ``c`` on ``copy`` of its data in a process of its
    own, cut off at ``point``."""
    asked = {**_on_a_copy(c, copy), "failpoint": point, "action": action}
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "agentconnect_harness.killed_node", stdin=asyncio.subprocess.PIPE
    )
    try:
        await asyncio.wait_for(process.communicate(json.dumps(asked).encode()), WAIT)
        assert process.returncode == (-signal.SIGKILL if action == "kill" else 0)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    await asyncio.wait_for(c.proxy.wait_no_sessions(), WAIT)


async def _erased_once_restarted(c: RustNode, copy: Path, gid: str) -> None:
    """Start the node on ``copy`` again, cut off nowhere: it erases the keys
    of the group it left."""
    node = opened(_on_a_copy(c, copy))
    node.start(deliveries=True)
    try:
        async with asyncio.timeout(WAIT):
            while node._state_fingerprint_for_testing(gid) is not None:  # noqa: ASYNC110
                await asyncio.sleep(0.001)
    finally:
        await node.stop(flush=0)
    await asyncio.wait_for(c.proxy.wait_no_sessions(), WAIT)


async def _all_handled(c: RustNode, joiner: Node) -> None:
    """Wait until ``c`` has handled what ``joiner`` sent as it joined: a
    delivery still pending would go on next to the step under test."""

    def handled() -> bool:
        envs = [f["env"] for f in c.proxy.delivered if f["env"].get("kind") == "application"]
        return bool(envs) and all(
            c.inbox_state(env["sender"], env["msg_id"]) == "done" for env in envs
        )

    await joiner.idle()
    await c.wait(handled)
    await c.idle()


async def _stopped(c: RustNode) -> None:
    await c.stop()
    await asyncio.wait_for(c.proxy.wait_no_sessions(), WAIT)


async def _a_commit_to_receive(cluster: Cluster) -> tuple[RustNode, str]:
    """``c``, stopped, and another member's commit waiting for it."""
    a = await cluster.node("a")
    b = await cluster.node("b")
    c = await cluster.node("c")
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.invite(a, c, gid)
    await c.idle()
    await _stopped(c)
    await a.set_role(gid, b.me, "admin")
    await a.idle()
    return c, gid


def _answer_after_the_replay(c: RustNode, msg_id: str) -> None:
    """Hold each ``accepted`` of the commit ``msg_id`` until ``c`` is through
    with replaying its journal. It does that once more when its link connects,
    at its own time: during the confirm it could finish the commit next to the
    step under test, and no two runs would leave the same.

    The worker that replays also handles what the relay delivers, one at a
    time but in either order. So ``c`` gets a message it has handled before,
    which changes nothing, and the next only once it acked the last: a replay
    still due goes ahead, for want of another frame, long before that one."""
    known = c.proxy.last_delivered("application")
    acks: asyncio.Queue[str] = asyncio.Queue()
    answers: set[asyncio.Task[None]] = set()

    async def answer(accepted: dict[str, Any]) -> None:
        for _ in range(REPEATS):
            await c.proxy.replay(known)
            while await acks.get() != known["env"]["msg_id"]:
                pass
        await c.proxy.inject(accepted)

    def client(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "ack":
            acks.put_nowait(frame["msg_id"])
        return [frame]

    def server(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") != "accepted" or frame.get("msg_id") != msg_id:
            return [frame]
        task = asyncio.create_task(answer(frame))
        answers.add(task)
        task.add_done_callback(answers.discard)
        return []

    c.proxy.client_filters.append(client)
    c.proxy.server_filters.append(server)


async def _a_commit_to_confirm(cluster: Cluster) -> tuple[RustNode, str]:
    """``c``, stopped, and its own commit, stored and not sent: both copies
    send the same one, and the relay accepts it from both."""
    c = await cluster.node("c")
    b = await cluster.node("b")
    gid = await c.create_group("Trip", "Plan the offsite")
    await c.idle()
    await cluster.invite(c, b, gid)
    await _all_handled(c, b)
    held: list[dict[str, Any]] = []

    def hold(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "send" and (frame.get("env") or {}).get("kind") == "commit":
            held.append(frame)
            return []
        return [frame]

    # Only the relay's `accepted` confirms it, never the fan-out copy.
    mailbox = c.mailbox
    c.proxy.drop_deliveries(
        lambda env: env.get("kind") == "commit" and env.get("sender") == mailbox
    )
    c.proxy.client_filters.append(hold)
    await c.set_role(gid, b.me, "admin")
    await c.wait(lambda: bool(held))
    await _stopped(c)
    c.proxy.client_filters.remove(hold)
    _answer_after_the_replay(c, held[0]["env"]["msg_id"])
    return c, gid


async def _a_leave_to_time_out(cluster: Cluster) -> tuple[RustNode, str]:
    """``c``, stopped, and its leave, which nobody commits, past its timeout."""
    a = await cluster.node("a")
    c = await cluster.node("c")
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, c, gid)
    await c.idle()
    a.proxy.drop_deliveries(lambda env: env.get("kind") == "proposal")
    await c.leave(gid)
    await c.idle()
    # Counted while it runs, still under the default timeout.
    await cluster.advance(LEAVE_TIMEOUT)
    await c.idle()
    await _stopped(c)
    c.tables["groups"] = {**c.tables.get("groups", {}), "leave_timeout_secs": LEAVE_TIMEOUT}
    return c, gid


Prepare = Callable[[Cluster], Awaitable[tuple[RustNode, str]]]
POINTS: list[tuple[Prepare, str]] = [
    *((_a_commit_to_receive, f"receive.{s}") for s in STEPS),
    *((_a_commit_to_confirm, f"confirm.{s}") for s in STEPS),
    *((_a_leave_to_time_out, f"leave_timeout.{s}") for s in ("in_tx", "after_tx")),
]


@pytest.mark.parametrize(("prepare", "point"), POINTS, ids=[p for _, p in POINTS])
async def test_a_crash_leaves_what_a_kill_leaves(
    cluster: Cluster, tmp_path: Path, prepare: Prepare, point: str
) -> None:
    c, gid = await prepare(cluster)
    raw = base64.urlsafe_b64decode(gid + "==")
    before = _left_behind(c.data_dir, raw)
    left = {}
    for action in ("crash", "kill"):
        copy = tmp_path / action
        shutil.copytree(c.data_dir, copy)
        await _cut_off(c, copy, point, action)
        left[action] = _left_behind(copy, raw)
    crashed, killed = left["crash"], left["kill"]
    assert {k for k in killed if crashed[k] != killed[k]} == set()
    if point.endswith((".after_core", ".after_tx", ".after_consume")):
        assert killed != before  # it did get as far as that
    if point == "leave_timeout.after_tx":
        for action, held in left.items():
            # Cut off before the keys went: a note says that they still have to.
            assert gid in str(_noted(held))
            assert isinstance(held["core group"], tuple)
            copy = tmp_path / action
            await _erased_once_restarted(c, copy, gid)
            after = _left_behind(copy, raw)
            assert _noted(after) == []
            assert isinstance(after["core group"], str)
