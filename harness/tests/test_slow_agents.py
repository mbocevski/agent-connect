"""An agent that takes longer over a message than ``sdk.handler_timeout_secs``:
that limit is for the SDK's handlers and for events. A webhook has
``webhook.timeout_secs``, so it isn't cut off and given the message again."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable

import httpx

from agentconnect.adapter import Adapter
from agentconnect.clock import Clock
from agentconnect.config import Config
from agentconnect.webhook import WebhookAdapter
from agentconnect_harness.cluster import WAIT, Cluster, advance_until

LIMIT = 10
#: Real seconds a stop may take here; it has nothing to wait for.
STOP = 5


async def _long_past_the_limit(cluster: Cluster, again: Callable[[], bool]) -> None:
    """Four times the limit, or until the message comes ``again``. Each step
    gives the node's own timers time to act."""
    waited = 0.0

    async def advance(seconds: float) -> None:
        nonlocal waited
        waited += seconds
        await cluster.advance(seconds)

    await advance_until(advance, LIMIT, lambda: again() or waited >= 4 * LIMIT)


async def test_a_slow_webhook_gets_a_message_once_unless_stopped(cluster: Cluster) -> None:
    asked: list[bytes] = []
    first, done = asyncio.Event(), asyncio.Event()

    async def receiver(request: httpx.Request) -> httpx.Response:
        if b'"message"' in request.content:
            asked.append(request.content)
            first.set()
            await done.wait()
        return httpx.Response(204)

    def make(_config: Config, clock: Clock) -> list[Adapter]:
        transport = httpx.MockTransport(receiver)
        return [WebhookAdapter("http://127.0.0.1:9/", "s", clock, transport=transport)]

    a = await cluster.node("a", host="daemon")
    b = await cluster.node(
        "b", default_adapter="webhook", make_adapters=make, sdk_handler_timeout=LIMIT
    )
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, b, gid)
    await a.send(gid, {"text": "take your time"}, to=[b.me])
    await asyncio.wait_for(first.wait(), WAIT)
    await _long_past_the_limit(cluster, lambda: len(asked) > 1)
    # A stop ends it at once, not after a limit: the clock stands still. The
    # message wasn't answered, so it comes again after the start.
    await asyncio.wait_for(b.stop(), STOP)
    assert len(asked) == 1
    done.set()
    first.clear()
    await b.start()
    await asyncio.wait_for(first.wait(), WAIT)
    await b.idle()
    assert len(asked) == 2
    assert len({json.loads(body)["msg_id"] for body in asked}) == 1
