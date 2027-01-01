"""Provisioning a replica on the real relay (docs/groups.md#replicas): the
identity key moves with `agentconnect identity export` and `identity import`
(never by copying the keystore), the replica gets an instance of its own, and
joins each group through a replica invite, which only its identity can use
and which its human creates whatever the group's invite policy says."""

from __future__ import annotations

import asyncio
import base64
import json
import shutil
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import agentconnect_core as ac
from agentconnect.apiclient import ApiClient, ApiClientError
from agentconnect.cli_json import SCHEMAS
from agentconnect.config import load_config
from agentconnect.keystore import FileKeystore
from agentconnect.shapes import conforms
from agentconnect_harness.cli import run_cli
from agentconnect_harness.cluster import WAIT, Cluster, Node, converged, status
from agentconnect_harness.stored import kept_until, stored

Kept = dict[str, list[dict[str, Any]]]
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


@pytest.fixture
def serve() -> Callable[[Node], Awaitable[Path]]:
    """The config for a node's CLI, over its socket."""

    async def start(node: Node) -> Path:
        return config_for(node.data_dir, node.proxy.url, f'socket = "{node.socket}"')

    return start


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
    source = config_for(x.data_dir, x.proxy.url)
    export = cluster.tmp / "x.export"

    # The runtime holds the data directory: nothing is exported.
    code, out = await asyncio.to_thread(cli, source, "identity", "export", "--out", str(export))
    assert (code, out["error"]["code"]) == (2, "runtime_running")
    assert not export.exists()

    identity = x.me
    await stopped(x)
    code, made = await asyncio.to_thread(cli, source, "identity", "export", "--out", str(export))
    assert code == 0, made
    assert conforms(made, SCHEMAS["identity export"])
    assert (made["identity"], made["file"]) == (identity, str(export))
    assert export.stat().st_mode & 0o777 == 0o600
    assert made["code"] not in export.read_text(encoding="utf-8")
    # A copied data directory is not a replica: the import refuses it.
    copy = cluster.tmp / "x-copy"
    shutil.copytree(x.data_dir, copy)
    copied = config_for(copy, x.proxy.url)
    code, out = await asyncio.to_thread(
        cli, copied, "identity", "import", str(export), "--code", made["code"]
    )
    assert (code, out["error"]["code"]) == (2, "not_empty")
    await x.start()

    target = cluster.tmp / "x2"
    fresh = config_for(target, x.proxy.url)
    code, imported = await asyncio.to_thread(
        cli, fresh, "identity", "import", str(export), "--code", made["code"]
    )
    assert code == 0, imported
    assert conforms(imported, SCHEMAS["identity import"])
    assert imported["identity"] == identity
    assert imported["instance_id"] != x.instance_id
    x2 = await cluster.node("x2", data_dir=target)
    assert (x2.me, x2.instance_id) == (x.me, imported["instance_id"])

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
        imported["device_key"],
    )
    assert code == 0, invite
    assert conforms(invite, SCHEMAS["invite create"])
    assert (invite["replica"], invite["instance"]) == (True, imported["device_key"])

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
    invites = {i["invite_id"]: i for i in (await stored(x, "invites"))["invites"]}
    assert invites[invite["invite_id"]]["replica"] == 1


async def test_an_unpinned_replica_invite_drops_other_identities_and_waits_for_the_human(
    cluster: Cluster, group: GroupFixture
) -> None:
    """Other identities are dropped; the replica's own request is not
    approved automatically (auto_approve is on), and the human tells it
    from any other instance of the identity by its device key."""
    (a, x), gid = await group(2)
    made = await x.create_invite(gid, max_uses=2, replica=True)
    outsider = await cluster.node("outsider")
    await outsider.accept_invite(made["url"])
    await x.wait(lambda: any(r["reason"] == "join_not_replica" for r in x.audit()))
    (row,) = [r for r in x.audit() if r["reason"] == "join_not_replica"]
    assert (row["sender"], row["decision"]) == (outsider.me, "drop")
    assert x.approvals() == []
    assert x.human_events(gid, "pending_approval") == []

    x2 = await cluster.node("x2", identity_of=x)
    await x2.accept_invite(made["url"])
    await x.wait(lambda: len(x.approvals()) == 1)
    (waiting,) = x.approvals()
    assert (waiting["identity"], waiting["instance_id"]) == (x.me, x2.instance_id)
    assert waiting["mailbox_id"] == x2.mailbox
    assert waiting["device_key"] == x2.device_key != x.device_key
    await x.approve(waiting["request_id"])
    await converged([a, x, x2], gid)
    assert not outsider.has_group(gid)
    assert data(a, "instance_joined") == [
        {"identity": x.me, "instance_id": x2.instance_id, "by": x.me}
    ]


def jcs(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def take_the_id_of(victim: Node, data_dir: Path, identity: bytes | None = None) -> str:
    """Give the node of ``data_dir``, before its first start, an instance of
    ``victim``'s identity with ``victim``'s instance id and a signing key of
    its own, as anyone with a copy of the identity key can. Its device key.
    With the key ``identity``, an instance of that one: an id is unique only
    within an identity."""
    ik = identity or FileKeystore(victim.data_dir / "keys").get("identity")
    if identity is not None:
        FileKeystore(data_dir / "keys").put("identity", identity)
    assert ik is not None
    own = json.loads(ac.Identity.from_secret_bytes(ik).create_instance().to_secret_bytes())
    cert = json.loads(own["cert"]) | {"instance_id": victim.instance_id}
    del cert["sig"]
    signed = b"agentconnect/v0/instance-cert" + jcs(cert).encode()
    sig = Ed25519PrivateKey.from_private_bytes(ik).sign(signed)
    cert["sig"] = base64.urlsafe_b64encode(sig).decode().rstrip("=")
    instance = jcs(own | {"cert": jcs(cert)}).encode()
    FileKeystore(data_dir / "keys").put("instance", instance)
    return ac.Instance.from_secret_bytes(instance).device_key


@pytest.mark.parametrize("auto_approve", [True, False])
async def test_a_pinned_replica_invite_drops_a_copy_that_took_the_replicas_id(
    cluster: Cluster, group: GroupFixture, auto_approve: bool
) -> None:
    """The pin is the replica's signing key: another host with the same identity
    key and the same instance id is dropped and never shown to the human, and
    the replica then joins with the same one-use link."""
    (a, _), gid = await group(2)
    b = await cluster.node("b", auto_approve=auto_approve)
    await cluster.invite(a, b, gid)
    assert await a.change_policy(gid, {"invite": "members"}) == "committing"
    await converged([*cluster.nodes], gid)
    others = [*cluster.nodes]
    replica = await cluster.node("replica", identity_of=b)
    made = await b.create_invite(gid, replica=True, instance=replica.device_key)

    copy_key = take_the_id_of(replica, cluster.tmp / "copy")
    copy = await cluster.node("copy", identity_of=b)
    assert (copy.me, copy.instance_id) == (b.me, replica.instance_id)
    assert copy.device_key == copy_key != replica.device_key
    await copy.accept_invite(made["url"])
    await b.wait(lambda: any(r["reason"] == "join_not_replica" for r in b.audit()))
    assert b.approvals() == []
    assert b.human_events(gid, "pending_approval") == []

    await replica.accept_invite(made["url"])
    if not auto_approve:
        await b.wait(lambda: len(b.approvals()) == 1)
        (waiting,) = b.approvals()
        assert waiting["device_key"] == replica.device_key
        assert "warning" not in waiting  # b's human named this device
        await b.approve(waiting["request_id"])
    await converged([*others, replica], gid)
    assert not copy.has_group(gid)
    joined = {"identity": b.me, "instance_id": replica.instance_id, "by": b.me}
    assert data(a, "instance_joined") == [joined]


async def test_an_ordinary_invite_lets_no_device_of_the_inviter_in_unasked(
    cluster: Cluster, group: GroupFixture
) -> None:
    """The inviter approves joins by itself (auto_approve is on), but not that
    of a device which has its own identity (SPEC 6.2): its human is asked, and
    the group stays as it is until then."""
    (a, b), gid = await group(2)
    assert await a.change_policy(gid, {"invite": "members"}) == "committing"
    await converged([a, b], gid)
    epoch = b.epoch(gid)
    invite = await b.create_invite(gid, max_uses=2)
    copy = await cluster.node("copy", identity_of=b)
    await copy.accept_invite(invite["url"])
    await b.wait(lambda: len(b.approvals()) == 1)
    (waiting,) = b.approvals()
    assert (waiting["identity"], waiting["instance_id"]) == (b.me, copy.instance_id)
    assert waiting["claims"] == "own_identity"
    (told,) = b.human_events(gid, "pending_approval")
    assert (told["claims"], told["warning"]) == (waiting["claims"], waiting["warning"])

    # A stranger on the same invite, later: approved, so the copy's request
    # had its turn and was left alone.
    stranger = await cluster.node("stranger")
    await stranger.accept_invite(invite["url"])
    await converged([a, b, stranger], gid)
    assert b.epoch(gid) == epoch + 1
    assert not copy.has_group(gid)
    assert [w["request_id"] for w in b.approvals()] == [waiting["request_id"]]
    assert data(a, "instance_joined") == []


@pytest.mark.parametrize("role", ["owner", "admin"])
async def test_a_new_device_of_the_owner_or_an_admin_waits_for_the_inviter(
    cluster: Cluster, group: GroupFixture, role: str
) -> None:
    """Another member's invite, with auto_approve on: its human is asked about a
    new device of the group's owner or of an admin (SPEC 6.2), and one that a
    replica invite of the owner's or admin's own names gets in unasked."""
    (a, b, c), gid = await group(3)
    assert await a.change_policy(gid, {"invite": "members"}) == "committing"
    await converged([a, b, c], gid)
    assert await a.set_role(gid, c.me, "admin") == "committing"
    await converged([a, b, c], gid)
    holder = a if role == "owner" else c
    epoch = b.epoch(gid)
    invite = await b.create_invite(gid, max_uses=2)
    device = await cluster.node("device", identity_of=holder)
    await device.accept_invite(invite["url"])
    await b.wait(lambda: len(b.approvals()) == 1)
    (waiting,) = b.approvals()
    assert (waiting["identity"], waiting["device_key"]) == (holder.me, device.device_key)
    assert waiting["claims"] == f"group_{role}"
    (told,) = b.human_events(gid, "pending_approval")
    assert (told["claims"], told["warning"]) == (waiting["claims"], waiting["warning"])

    # A stranger on the same invite, later, is approved: the device's request
    # had its turn and was left alone.
    stranger = await cluster.node("stranger")
    await stranger.accept_invite(invite["url"])
    await converged([a, b, c, stranger], gid)
    assert b.epoch(gid) == epoch + 1
    assert not device.has_group(gid)

    await b.approve(waiting["request_id"])
    await converged([a, b, c, stranger, device], gid)

    named = await cluster.node("named", identity_of=holder)
    own = await holder.create_invite(gid, replica=True, instance=named.device_key)
    await named.accept_invite(own["url"])
    await converged([a, b, c, stranger, device, named], gid)


async def test_a_replica_invite_stays_open_when_its_creator_may_no_longer_invite(
    cluster: Cluster, group: GroupFixture
) -> None:
    (a, b), gid = await group(2)
    assert await a.change_policy(gid, {"invite": "members"}) == "committing"
    await converged([a, b], gid)
    plain = await b.create_invite(gid)
    b2 = await cluster.node("b2", identity_of=b)
    replica = await b.create_invite(gid, replica=True, instance=b2.device_key)
    assert await a.change_policy(gid, {"invite": "owner"}) == "committing"
    await converged([a, b], gid)

    def status_of(kept: Kept, invite: dict[str, Any]) -> str:
        return next(r["status"] for r in kept["invites"] if r["invite_id"] == invite["invite_id"])

    kept = await kept_until(b, lambda kept: status_of(kept, plain) == "revoked", "invites")
    assert status_of(kept, replica) == "open"
    await b.start()

    await b2.accept_invite(replica["url"])
    await converged([a, b, b2], gid)
    assert data(a, "instance_joined") == [
        {"identity": b.me, "instance_id": b2.instance_id, "by": b.me}
    ]
    # Removed from the group, its replica invites close too.
    await b.create_invite(gid, replica=True)
    await a.remove_member(gid, b.me)
    await b.wait(lambda: status(b, gid) == "removed")
    # Revoked at the relay, then forgotten with the group it was for.
    await kept_until(b, lambda kept: kept["invites"] == [], "invites")
