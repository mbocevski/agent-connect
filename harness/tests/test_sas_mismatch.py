"""SPEC §11: when the human says the codes differ, the instance leaves the
group and raises ``sas_mismatch``. Human-only, like verification."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect.runtime.api import ApiError, ApiServer
from agentconnect.runtime.engine import TRANSFER_TIMEOUT_SECS, DaemonError
from agentconnect_harness.cluster import Cluster, Node, advance_until, api_token, status
from agentconnect_harness.proxy import RelayProxy

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Proxy = Callable[[Node], RelayProxy]

pytestmark = pytest.mark.rust_wired


def _info(node: Node, gid: str) -> dict[str, Any]:
    """The group as ``node`` holds it, or an empty one."""
    return node.group_info(gid) or {"status": None, "members": [], "policy": {}}


def _members(node: Node, gid: str) -> set[str]:
    return {m["identity"] for m in _info(node, gid)["members"]}


# The fork is shown by each member's view fingerprint.
@pytest.mark.rust_pending("a rust node's view fingerprint isn't readable yet")
async def test_a_mismatch_leaves_and_alerts(group: GroupFixture, malicious_relay: Proxy) -> None:
    (a, _b, c), gid = await group(3)
    # A fork: c's next commit reaches only c, so c's code differs.
    malicious_relay(c).fork_own_commits()
    c.daemon.update(gid)
    await c.wait(lambda: c.epoch(gid) == a.epoch(gid) + 1)
    assert c.state(gid) != a.state(gid)
    epoch = c.epoch(gid)
    # "Differ" is always accepted (SPEC 11.5), for an unknown run too.
    assert await c.daemon.sas_mismatch(gid, "no-such-run") == "left"
    await c.wait(lambda: bool(c.adapter.of_type("sas_mismatch")))
    (alert,) = c.adapter.of_type("sas_mismatch")
    assert alert.data == {"epoch": epoch, "run": "no-such-run"}
    assert "sas" not in alert.data
    assert status(c, gid) == "left"
    assert c.daemon.group_info(gid)["out_of_sync_reason"] == "sas_mismatch"
    with pytest.raises(DaemonError):
        c.daemon.send_message(gid, {"text": "gone"})


async def test_a_non_owner_mismatch_removes_its_leaf(cluster: Cluster, group: GroupFixture) -> None:
    (a, b, _c), gid = await group(3)
    assert await b.sas_mismatch(gid) == {"status": "left"}
    # The leave proposal went out; the remaining members commit it from
    # their group timer, on the test clock.
    await advance_until(cluster.advance, 1, lambda: b.me not in _members(a, gid))
    assert _info(b, gid)["status"] == "left"


def owner(node: Node, gid: str) -> str | None:
    info = node.group_info(gid)
    return None if info is None else str(info["policy"].get("owner"))


async def test_the_owner_hands_over_then_deletes(cluster: Cluster, group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    assert await a.sas_mismatch(gid) == {"status": "left"}
    assert _info(a, gid)["status"] == "left"
    await a.wait(lambda: bool(a.adapter.of_type("sas_mismatch")))
    (alert,) = a.adapter.of_type("sas_mismatch")
    # b has the lowest leaf after a (no admins): it is the new owner.
    assert alert.data["transfer"] == {"new_owner": b.me, "confirmed": True}
    for n in (b, c):
        await n.wait(lambda n=n: owner(n, gid) == b.me)
    # No longer the owner, the old leaf is removed under the normal rules
    # (here through the leave proposal it sent after the transfer).
    for n in (b, c):
        await advance_until(cluster.advance, 1, lambda n=n: a.me not in _members(n, gid))
    assert _info(b, gid)["status"] == _info(c, gid)["status"] == "active"


# The admin is named through a policy change.
@pytest.mark.rust_pending("the policy change needs a helper on both node kinds")
async def test_the_owner_hands_over_to_an_admin_first(group: GroupFixture) -> None:
    # b has the lower leaf, but c is an admin: an admin takes over first.
    (a, b, c), gid = await group(3)
    assert a.daemon.set_policy(gid, admins=[c.me]) == "committing"

    def admins(n: Node) -> list[str]:
        g = n.daemon.store.group(gid)
        return [] if g is None else list(g.policy.get("admins", []))

    for n in (a, b, c):
        await n.wait(lambda n=n: c.me in admins(n))
    assert await a.daemon.sas_mismatch(gid) == "left"
    await a.wait(lambda: bool(a.adapter.of_type("sas_mismatch")))
    (alert,) = a.adapter.of_type("sas_mismatch")
    assert alert.data["transfer"] == {"new_owner": c.me, "confirmed": True}
    for n in (b, c):
        await n.wait(lambda n=n: owner(n, gid) == c.me)


async def test_an_unconfirmed_transfer_still_deletes(
    cluster: Cluster, group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await group(2)

    def swallow(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        return [] if frame.get("t") == "send" and env.get("kind") == "commit" else [frame]

    malicious_relay(a).client_filters.append(swallow)
    task = asyncio.ensure_future(a.sas_mismatch(gid))
    # The transfer's wait runs on the test clock.
    for _ in range(10):
        await cluster.advance(TRANSFER_TIMEOUT_SECS)
        await asyncio.wait([task], timeout=0.5)
        if task.done():
            break
    assert await task == {"status": "left"}
    assert _info(a, gid)["status"] == "left"
    await a.wait(lambda: bool(a.adapter.of_type("sas_mismatch")))
    (alert,) = a.adapter.of_type("sas_mismatch")
    assert alert.data["transfer"] == {"new_owner": b.me, "confirmed": False}
    # Nothing reached b: the group stays as it was there.
    assert owner(b, gid) == a.me


async def test_a_sole_owner_just_deletes(cluster: Cluster) -> None:
    a = await cluster.node("solo")
    gid = await a.create_group("Alone", "")
    await a.idle()
    assert await a.sas_mismatch(gid) == {"status": "left"}
    assert _info(a, gid)["status"] == "left"
    await a.wait(lambda: bool(a.adapter.of_type("sas_mismatch")))
    (alert,) = a.adapter.of_type("sas_mismatch")
    assert "transfer" not in alert.data


# The route is called with each token through the Python API server.
@pytest.mark.rust_pending("the local API's calls need a helper on both node kinds")
async def test_the_api_operation_is_human_only(group: GroupFixture) -> None:
    (a, _b), gid = await group(2)
    server = ApiServer(a.daemon)
    agent = {"authorization": f"Bearer {api_token(server, 'agent')}"}
    human = {"authorization": f"Bearer {api_token(server, 'human')}"}
    path = f"/v0/groups/{gid}/sas/mismatch"
    with pytest.raises(ApiError, match="human token"):
        await server.handle("POST", path, agent, b"{}")
    # Never refused for its body: an old `epoch` is ignored (SPEC 11.5).
    assert await server.handle("POST", path, human, b'{"epoch": "1"}') == (
        200,
        {"status": "left"},
    )
