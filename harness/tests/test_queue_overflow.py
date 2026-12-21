"""A member's relay queue overflows while it is offline (SPEC 8.3, ADR-013 B):
the relay keeps every commit in its handshake reserve and says only
application messages were lost, so the member stays in step and is told of
the gap, with no rejoin. A relay that says so while withholding a commit
doesn't trap it: traffic from an epoch it never reached puts it out of sync.

The module's relay has a small group queue, so a few messages overflow it."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterator
from typing import Any

import pytest

from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.proxy import RelayProxy
from agentconnect_harness.relay import RelayProcess, run_relay

Proxy = Callable[[Node], RelayProxy]
Cut = Callable[[Node], Awaitable[None]]
Advance = Callable[[float], Awaitable[None]]

# A group holds at most half of a part: 32 KiB, about 20 application
# messages of the smallest padded size.
QUEUE_BYTES = 64 * 1024

pytestmark = pytest.mark.rust_wired


def held(node: Node, gid: str) -> dict[str, Any]:
    """The group as ``node`` holds it: it must hold it."""
    info = node.group_info(gid)
    assert info is not None
    return info


@pytest.fixture(scope="module")
def relay(tmp_path_factory: pytest.TempPathFactory) -> Iterator[RelayProcess]:
    with run_relay(
        tmp_path_factory.mktemp("relay"), {"AC_RELAY_QUEUE_BYTES": str(QUEUE_BYTES)}
    ) as r:
        yield r


# The member is cut off and reconnects: a Rust node waits out its reconnect
# backoff on timers the test clock doesn't move yet.
@pytest.mark.rust_pending("the test node's timers don't follow the test clock yet")
async def test_a_member_that_lost_only_application_messages_stays_in_step(
    cluster: Cluster, partition: Cut, heal: Cut, advance: Advance
) -> None:
    (a, b), gid = await cluster.group(2, first_host=cluster.python_host)
    await partition(b)
    epoch = a.epoch(gid)
    # Within the sender's own rate (SPEC 10.2: 30 a minute).
    for batch in range(2):
        for i in range(20):
            a.daemon.send_message(gid, {"text": f"while away {batch}.{i}"})
        await a.idle()
        await advance(61)
    a.daemon.update(gid)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await heal(b)
    # The commit was kept, after the messages that fit.
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("application_gap")))
    (gap,) = b.adapter.of_type("application_gap")
    assert gap.data["epoch"] == epoch
    assert not held(b, gid)["out_of_sync"]
    missed = b.adapter.texts(gid)
    assert 0 < len(missed) < 40
    # It reads what comes next, in the new epoch.
    a.daemon.send_message(gid, {"text": "after the gap"})
    await b.adapter.wait_for(lambda: "after the gap" in b.adapter.texts(gid))


async def test_a_relay_claiming_only_application_messages_while_withholding_a_commit(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    (a, b), gid = await cluster.group(2, first_host=cluster.python_host)
    proxy = malicious_relay(b)
    proxy.drop_deliveries(lambda env: env.get("kind") == "commit")
    epoch = b.epoch(gid)
    a.daemon.update(gid)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await proxy.inject(
        {
            "t": "queue_overflow",
            "group_id": gid,
            "msg_id": "A" * 22,
            "epoch": epoch,
            "lost": "application",
        }
    )
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("application_gap")))
    assert not held(b, gid)["out_of_sync"]
    # The next message is sealed in an epoch b never reached: it missed a
    # commit, whatever the relay said.
    a.daemon.send_message(gid, {"text": "in the new epoch"})
    await b.wait(lambda: held(b, gid)["out_of_sync"])
    assert held(b, gid)["out_of_sync_reason"] == "epoch_ahead"
    assert b.adapter.texts(gid) == []
