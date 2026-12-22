"""The daemon's stop cancels each worker once and waits for it, so a
cancellation a worker loses keeps the stop waiting for good."""

from __future__ import annotations

import asyncio
import contextvars
from typing import Any

import pytest
from anyio._backends._asyncio import AsyncIOBackend

from agentconnect.runtime.groups import GroupService
from agentconnect_harness.cluster import WAIT, Cluster

pytestmark = pytest.mark.hosts("daemon")


async def test_the_group_timer_cancelled_as_its_relay_connection_opens_ends(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """anyio before 4.16 took a cancellation that arrived as a TCP connection
    opened for its own: the request to the relay went through, and the timer
    went on to its next round."""
    owner = await cluster.node("owner")
    gid = owner.daemon.create_group("Ops", "Deploys")
    await owner.daemon.create_invite(gid)
    await owner.idle()

    # The group timer's task, while it revokes the invites closed meanwhile.
    revoking: contextvars.ContextVar[asyncio.Task[Any] | None] = contextvars.ContextVar(
        "revoking", default=None
    )
    cancelled: asyncio.Future[asyncio.Task[Any]] = asyncio.get_running_loop().create_future()
    revoke = GroupService.revoke_closed_invites
    connect = AsyncIOBackend.connect_tcp

    async def marked(self: GroupService) -> float | None:
        token = revoking.set(asyncio.current_task())
        try:
            return await revoke(self)
        finally:
            revoking.reset(token)

    async def cancel_as_it_opens(_: type, *args: Any, **kwargs: Any) -> Any:
        stream = await connect(*args, **kwargs)
        timer = revoking.get()
        if timer is not None and not cancelled.done():
            # Runs right after anyio has cancelled its other attempts, in the
            # same turn of the event loop.
            asyncio.get_running_loop().call_soon(timer.cancel)
            cancelled.set_result(timer)
        return stream

    monkeypatch.setattr(GroupService, "revoke_closed_invites", marked)
    monkeypatch.setattr(AsyncIOBackend, "connect_tcp", classmethod(cancel_as_it_opens))

    # The sole member leaves: the invite is closed and the timer revokes it.
    assert await owner.daemon.leave(gid) == "left"
    timer = await asyncio.wait_for(cancelled, WAIT)
    ended, _ = await asyncio.wait({timer}, timeout=5)
    assert ended, "the group timer went on after its cancellation"
