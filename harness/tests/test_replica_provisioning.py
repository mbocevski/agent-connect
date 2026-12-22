"""Provisioning a replica on the real relay (docs/groups.md#replicas): the
identity key moves with `agentconnect identity export` and `identity import`
(never by copying the keystore), the replica gets an instance of its own, and
joins each group through a replica invite, which only its identity can use
and which its human creates whatever the group's invite policy says."""

from __future__ import annotations

import asyncio
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from agentconnect.cli_json import SCHEMAS
from agentconnect.shapes import conforms
from agentconnect_harness.cli import run_cli
from agentconnect_harness.cluster import WAIT, Cluster, Node, converged, status
from agentconnect_harness.rust_node import ApiCallError

pytestmark = pytest.mark.rust_wired


def config_for(data_dir: Path, relay_url: str, socket: Path | None = None) -> Path:
    """A config.toml for the CLI on ``data_dir`` (file keystore, as the
    harness), and on the local API at ``socket``."""
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = data_dir.parent / f"{data_dir.name}.toml"
    api = "" if socket is None else f'[api]\nsocket = "{socket}"\n'
    path.write_text(
        f'[relay]\nurl = "{relay_url}"\n'
        f'[daemon]\ndata_dir = "{data_dir}"\nkeystore = "file"\n{api}',
        encoding="utf-8",
    )
    return path


def cli(config: Path, *args: str, input: str | None = None) -> tuple[int, Any]:
    """`agentconnect <args> --json --config <config>`: the exit code and the
    JSON it printed."""
    result = run_cli([*args, "--json", "--config", str(config)], input=input)
    lines = result.stdout.strip().splitlines()
    return result.exit_code, json.loads(lines[-1]) if lines else None


async def group(cluster: Cluster, n: int) -> tuple[list[Node], str]:
    """``n`` members, fully joined, each serving its local API."""
    first, *others = [await cluster.node(serve_api=True) for _ in range(n)]
    gid = await first.create_group("Harness", "Provision a replica")
    await first.idle()
    for joiner in others:
        await cluster.invite(first, joiner, gid)
    return [first, *others], gid


def data(node: Node, kind: str) -> list[dict[str, Any]]:
    return [e.data for e in node.adapter.unique_events() if e.type == kind]


async def instance_of(node: Node) -> str:
    return str((await node.status())["instance_id"])


async def told(node: Node, kind: str, *expected: dict[str, Any]) -> None:
    """Wait until ``node``'s events of ``kind`` are exactly ``expected``."""
    await node.wait(lambda: data(node, kind) == list(expected))


async def gone(joiner: Node, url: str) -> None:
    """Wait until the relay no longer has the invite open; ``joiner``'s join
    by it is then refused."""

    async def still_open() -> bool:
        seen = await joiner.api("POST", "/v0/invites/inspect", {"url": url})
        return bool(seen["meta"]["status"] == "open")

    async with asyncio.timeout(WAIT):
        while await still_open():  # noqa: ASYNC110 - only the relay says it
            await asyncio.sleep(0.02)
    with pytest.raises(ApiCallError) as refused:
        await joiner.api("POST", "/v0/invites/accept", {"url": url})
    assert (refused.value.status, refused.value.body["code"]) == (409, "invite_not_open")


async def stopped(node: Node) -> None:
    await node.stop()
    await asyncio.wait_for(node.proxy.wait_no_sessions(), WAIT)


async def test_a_replica_provisioned_by_the_cli_joins_by_a_replica_invite_and_is_removed(  # noqa: PLR0915
    cluster: Cluster,
) -> None:
    """Scenario 11: under `invite: "owner"`, plain member X provisions a
    replica X2 (export, import), creates a replica invite with the human
    token, and X2 joins: every member reports `instance_joined`. X then
    removes X2 with `remove --instance`: `instance_removed`."""
    (a, x, c), gid = await group(cluster, 3)
    me, relay_url = x.me, x.proxy.url
    with pytest.raises(ApiCallError, match="does not let this identity invite"):
        await x.api("POST", f"/v0/groups/{gid}/invites", {})
    source = config_for(x.data_dir, relay_url)
    export = cluster.tmp / "x.export"

    # The runtime holds the data directory: nothing is exported.
    code, out = await asyncio.to_thread(cli, source, "identity", "export", "--out", str(export))
    assert (code, out["error"]["code"]) == (2, "runtime_running")
    assert not export.exists()

    first = await instance_of(x)
    await stopped(x)
    code, made = await asyncio.to_thread(cli, source, "identity", "export", "--out", str(export))
    assert code == 0, made
    assert conforms(made, SCHEMAS["identity export"])
    assert (made["identity"], made["file"]) == (me, str(export))
    assert export.stat().st_mode & 0o777 == 0o600
    assert made["code"] not in export.read_text(encoding="utf-8")
    # A copied data directory is not a replica: the import refuses it.
    copy = cluster.tmp / "x-copy"
    shutil.copytree(x.data_dir, copy)
    copied = config_for(copy, relay_url)
    code, out = await asyncio.to_thread(
        cli, copied, "identity", "import", str(export), "--code", made["code"]
    )
    assert (code, out["error"]["code"]) == (2, "not_empty")
    await x.start()

    target = cluster.tmp / "x2"
    fresh = config_for(target, relay_url)
    code, imported = await asyncio.to_thread(
        cli, fresh, "identity", "import", str(export), "--code", made["code"]
    )
    assert code == 0, imported
    assert conforms(imported, SCHEMAS["identity import"])
    assert imported["identity"] == me
    second = imported["instance_id"]
    assert second != first
    x2 = await cluster.node("x2", data_dir=target, serve_api=True)
    assert (x2.me, await instance_of(x2)) == (me, second)

    invites = f"/v0/groups/{gid}/invites"
    with pytest.raises(ApiCallError) as refused:
        await x.api("POST", invites, {"replica": True}, scope="agent")
    assert (refused.value.status, refused.value.body["code"]) == (403, "human_only")
    with pytest.raises(ApiCallError) as refused:
        await x.api("POST", invites, {"replica": 1}, scope="agent")
    assert (refused.value.status, refused.value.body["code"]) == (400, "bad_request")
    # The normal flow pins the invite to the instance the import printed.
    x_cli = config_for(x.data_dir, relay_url, x.socket)
    code, invite = await asyncio.to_thread(
        cli, x_cli, "invite", "create", "--group", gid, "--replica", "--instance", second
    )
    assert code == 0, invite
    assert conforms(invite, SCHEMAS["invite create"])
    assert (invite["replica"], invite["instance"]) == (True, second)

    await x2.accept_invite(invite["url"])
    await converged([a, x, c, x2], gid)
    change = {"identity": me, "instance_id": second, "by": me}
    for n in (a, x, c):
        await told(n, "instance_joined", change)
        assert [d["identity"] for d in data(n, "member_joined")].count(me) <= 1

    code, removed = await asyncio.to_thread(
        cli, x_cli, "remove", gid, me, "--instance", second, "--yes"
    )
    assert code == 0, removed
    await x2.wait(lambda: status(x2, gid) == "removed")
    await converged([a, x, c], gid)
    for n in (a, x, c):
        await told(n, "instance_removed", change)
        assert data(n, "member_removed") == []


async def test_an_unpinned_replica_invite_drops_other_identities_and_waits_for_the_human(
    cluster: Cluster,
) -> None:
    """Other identities are dropped; the replica's own request is not
    approved automatically (auto_approve is on), and the human tells it
    from any other instance of the identity by its instance id."""
    (a, x), gid = await group(cluster, 2)
    made = await x.create_invite(gid, max_uses=2, replica=True)
    outsider = await cluster.node("outsider", serve_api=True)
    await outsider.accept_invite(made["url"])

    def dropped() -> list[tuple[str, str]]:
        return [
            (r["sender"], r["decision"]) for r in x.audit() if r["reason"] == "join_not_replica"
        ]

    await x.wait(lambda: dropped() == [(outsider.me, "drop")])
    assert x.approvals() == []
    assert x.human_events(gid, "pending_approval") == []

    x2 = await cluster.node("x2", identity_of=x, serve_api=True)
    second = await instance_of(x2)
    await x2.accept_invite(made["url"])
    await x.wait(lambda: len(x.approvals()) == 1)
    (waiting,) = x.approvals()
    assert (waiting["identity"], waiting["instance_id"]) == (x.me, second)
    assert waiting["mailbox_id"] == x2.mailbox
    await x.approve(waiting["request_id"])
    await converged([a, x, x2], gid)
    assert not outsider.has_group(gid)
    await told(a, "instance_joined", {"identity": x.me, "instance_id": second, "by": x.me})


async def test_a_replica_invite_stays_open_when_its_creator_may_no_longer_invite(
    cluster: Cluster,
) -> None:
    (a, b), gid = await group(cluster, 2)
    assert await a.change_policy(gid, {"invite": "members"}) == "committing"
    await converged([a, b], gid)
    plain = await b.create_invite(gid)
    b2 = await cluster.node("b2", identity_of=b, serve_api=True)
    second = await instance_of(b2)
    replica = await b.create_invite(gid, replica=True, instance=second)
    assert await a.change_policy(gid, {"invite": "owner"}) == "committing"
    await converged([a, b], gid)
    # The relay has no plain invite any more, and the replica's still works.
    late = await cluster.node("late", serve_api=True)
    await gone(late, plain["url"])

    await b2.accept_invite(replica["url"])
    await converged([a, b, b2], gid)
    await told(a, "instance_joined", {"identity": b.me, "instance_id": second, "by": b.me})
    # Removed from the group, its replica invites close too.
    another = await b.create_invite(gid, replica=True)
    await a.remove_member(gid, b.me)
    await b.wait(lambda: status(b, gid) == "removed")
    b3 = await cluster.node("b3", identity_of=b, serve_api=True)
    await gone(b3, another["url"])
