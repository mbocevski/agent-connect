"""Provisioning a replica on the real relay (docs/groups.md#replicas): the
identity key moves with `agentconnect identity export` and `identity import`
(never by copying the keystore), the replica gets an instance of its own, and
joins each group through a replica invite, which only its identity can use
and which its human creates whatever the group's invite policy says."""

from __future__ import annotations

import asyncio
import json
import shutil
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio

from agentconnect.apiclient import ApiClient, ApiClientError
from agentconnect.cli_json import SCHEMAS
from agentconnect.config import load_config
from agentconnect.runtime.api import ApiServer
from agentconnect.shapes import conforms
from agentconnect_harness.cli import run_cli
from agentconnect_harness.cluster import WAIT, Cluster, Node, converged, status
from agentconnect_harness.hosted_node import HostedNode
from agentconnect_harness.relay import on_free_port

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]


def config_for(data_dir: Path, relay_url: str, api: str = "") -> Path:
    """A config.toml for the CLI on ``data_dir`` (file keystore, as the harness)."""
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = data_dir.parent / f"{data_dir.name}.toml"
    path.write_text(
        f'[relay]\nurl = "{relay_url}"\n'
        f'[daemon]\ndata_dir = "{data_dir}"\nkeystore = "file"\n'
        f"[api]\n{api}\n",
        encoding="utf-8",
    )
    return path


def cli(config: Path, *args: str, input: str | None = None) -> tuple[int, Any]:
    """`agentconnect <args> --json --config <config>`: the exit code and the
    JSON it printed."""
    result = run_cli([*args, "--json", "--config", str(config)], input=input)
    lines = result.stdout.strip().splitlines()
    return result.exit_code, json.loads(lines[-1]) if lines else None


def data(node: Node, kind: str) -> list[dict[str, Any]]:
    return [e.data for e in node.adapter.unique_events() if e.type == kind]


async def instance(node: Node) -> str:
    if isinstance(node, HostedNode):
        return str((await node.status())["instance_id"])
    return instance_of(node)


def instance_of(node: Node) -> str:
    return node.daemon.instance.instance_id_hex


@pytest_asyncio.fixture
async def serve() -> AsyncIterator[Callable[[Node], Awaitable[Path]]]:
    """Serve a node's local API on a loopback port; the config for its CLI."""
    servers: list[ApiServer] = []

    async def start(node: Node) -> Path:
        if isinstance(node, HostedNode):  # it serves its API itself
            return config_for(
                node.config.data_dir, node.config.relay_url, f'socket = "{node.socket}"'
            )

        async def tcp_api(port: int) -> ApiServer:
            node.daemon.config = node.config.with_overrides(api_tcp_port=port)
            server = ApiServer(node.daemon)
            await server.start()
            return server

        server = await on_free_port(tcp_api)
        servers.append(server)
        port = node.daemon.config.api_tcp_port
        return config_for(node.config.data_dir, node.config.relay_url, f"tcp_port = {port}")

    yield start
    for s in servers:
        await s.stop()


async def stopped(node: Node) -> None:
    await node.stop()
    await asyncio.wait_for(node.proxy.wait_no_sessions(), WAIT)


async def test_a_replica_provisioned_by_the_cli_joins_by_a_replica_invite_and_is_removed(  # noqa: PLR0915
    cluster: Cluster, group: GroupFixture, serve: Callable[[Node], Awaitable[Path]]
) -> None:
    """Scenario 11: under `invite: "owner"`, plain member X provisions a
    replica X2 (export, import), creates a replica invite with the human
    token, and X2 joins: every member reports `instance_joined`. X then
    removes X2 with `remove --instance`: `instance_removed`."""
    (a, x, c), gid = await group(3)
    source = config_for(x.config.data_dir, x.config.relay_url)
    export = cluster.tmp / "x.export"

    # The runtime holds the data directory: nothing is exported.
    code, out = await asyncio.to_thread(cli, source, "identity", "export", "--out", str(export))
    assert (code, out["error"]["code"]) == (2, "runtime_running")
    assert not export.exists()

    me = x.me
    await stopped(x)
    code, made = await asyncio.to_thread(cli, source, "identity", "export", "--out", str(export))
    assert code == 0, made
    assert conforms(made, SCHEMAS["identity export"])
    assert (made["identity"], made["file"]) == (me, str(export))
    assert export.stat().st_mode & 0o777 == 0o600
    assert made["code"] not in export.read_text(encoding="utf-8")
    # A copied data directory is not a replica: the import refuses it.
    copy = cluster.tmp / "x-copy"
    shutil.copytree(x.config.data_dir, copy)
    copied = config_for(copy, x.config.relay_url)
    code, out = await asyncio.to_thread(
        cli, copied, "identity", "import", str(export), "--code", made["code"]
    )
    assert (code, out["error"]["code"]) == (2, "not_empty")
    await x.start()

    target = cluster.tmp / "x2"
    fresh = config_for(target, x.config.relay_url)
    code, imported = await asyncio.to_thread(
        cli, fresh, "identity", "import", str(export), "--code", made["code"]
    )
    assert code == 0, imported
    assert conforms(imported, SCHEMAS["identity import"])
    assert imported["identity"] == x.me
    assert imported["instance_id"] != await instance(x)
    x2 = await cluster.node("x2", data_dir=target)
    assert (x2.me, await instance(x2)) == (x.me, imported["instance_id"])

    x_cli = await serve(x)
    code, out = await asyncio.to_thread(cli, x_cli, "invite", "create", "--group", gid)
    assert code != 0
    assert "does not let this identity invite" in out["error"]["message"]
    agent = ApiClient(load_config(x_cli), human=False)
    with pytest.raises(ApiClientError) as refused:
        await asyncio.to_thread(
            agent.request, "POST", f"/v0/groups/{gid}/invites", {"replica": True}
        )
    assert (refused.value.status, refused.value.code) == (403, "human_only")
    with pytest.raises(ApiClientError) as refused:
        await asyncio.to_thread(agent.request, "POST", f"/v0/groups/{gid}/invites", {"replica": 1})
    assert (refused.value.status, refused.value.code) == (400, "bad_request")
    # The normal flow pins the invite to the instance the import printed.
    code, invite = await asyncio.to_thread(
        cli,
        x_cli,
        "invite",
        "create",
        "--group",
        gid,
        "--replica",
        "--instance",
        imported["instance_id"],
    )
    assert code == 0, invite
    assert conforms(invite, SCHEMAS["invite create"])
    assert (invite["replica"], invite["instance"]) == (True, imported["instance_id"])

    await x2.accept_invite(invite["url"])
    await converged([a, x, c, x2], gid)
    joined = [{"identity": x.me, "instance_id": imported["instance_id"], "by": x.me}]
    for n in (a, x, c):  # told once the change is in, so after the group agrees
        await n.wait(lambda n=n: data(n, "instance_joined") == joined)
        assert [d["identity"] for d in data(n, "member_joined")].count(x.me) <= 1

    code, removed = await asyncio.to_thread(
        cli, x_cli, "remove", gid, x.me, "--instance", imported["instance_id"], "--yes"
    )
    assert code == 0, removed
    await x2.wait(lambda: status(x2, gid) == "removed")
    await converged([a, x, c], gid)
    gone = [{"identity": x.me, "instance_id": imported["instance_id"], "by": x.me}]
    for n in (a, x, c):
        await n.wait(lambda n=n: data(n, "instance_removed") == gone)
        assert data(n, "member_removed") == []


async def test_an_unpinned_replica_invite_drops_other_identities_and_waits_for_the_human(
    cluster: Cluster, group: GroupFixture
) -> None:
    """Other identities are dropped; the replica's own request is not
    approved automatically (auto_approve is on), and the human tells it
    from any other instance of the identity by its instance id."""
    (a, x), gid = await group(2)
    made = await x.daemon.create_invite(gid, max_uses=2, replica=True)
    outsider = await cluster.node("outsider")
    await outsider.daemon.accept_invite(made["url"])
    await x.wait(lambda: any(r["reason"] == "join_not_replica" for r in x.daemon.store.audit(gid)))
    (row,) = [r for r in x.daemon.store.audit(gid) if r["reason"] == "join_not_replica"]
    assert (row["sender"], row["decision"]) == (outsider.me, "drop")
    assert x.daemon.approvals() == []
    assert not [e for e in x.daemon.store.events() if e["type"] == "pending_approval"]

    x2 = await cluster.node("x2", identity_of=x)
    await x2.daemon.accept_invite(made["url"])
    await x.wait(lambda: len(x.daemon.approvals()) == 1)
    (waiting,) = x.daemon.approvals()
    assert (waiting["identity"], waiting["instance_id"]) == (x.me, instance_of(x2))
    assert waiting["mailbox_id"] == x2.daemon.instance.mailbox_id
    x.daemon.approve(waiting["request_id"])
    await converged([a, x, x2], gid)
    assert outsider.daemon.store.group(gid) is None
    assert data(a, "instance_joined") == [
        {"identity": x.me, "instance_id": instance_of(x2), "by": x.me}
    ]


async def test_a_replica_invite_stays_open_when_its_creator_may_no_longer_invite(
    cluster: Cluster, group: GroupFixture
) -> None:
    (a, b), gid = await group(2)
    assert a.daemon.change_policy(gid, {"invite": "members"}) == "committing"
    await converged([a, b], gid)
    plain = await b.daemon.create_invite(gid)
    b2 = await cluster.node("b2", identity_of=b)
    replica = await b.daemon.create_invite(gid, replica=True, instance=instance_of(b2))
    assert a.daemon.change_policy(gid, {"invite": "owner"}) == "committing"
    await converged([a, b], gid)
    await b.wait(lambda: b.daemon.store.invite(plain["invite_id"])["status"] == "revoked")  # ty: ignore[not-subscriptable]
    assert b.daemon.store.invite(replica["invite_id"])["status"] == "open"  # ty: ignore[not-subscriptable]

    await b2.daemon.accept_invite(replica["url"])
    await converged([a, b, b2], gid)
    assert data(a, "instance_joined") == [
        {"identity": b.me, "instance_id": instance_of(b2), "by": b.me}
    ]
    # Removed from the group, its replica invites close too.
    another = await b.daemon.create_invite(gid, replica=True)
    a.daemon.remove_member(gid, b.me)
    await b.wait(lambda: status(b, gid) == "removed")
    # Revoked at the relay, then forgotten with the group it was for.
    await b.wait(lambda: b.daemon.store.invite(another["invite_id"]) is None)
