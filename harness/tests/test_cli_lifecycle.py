"""The `agentconnect` invite lifecycle end to end: real relay, real daemons,
the CLI talking to each daemon's local API."""

from __future__ import annotations

import asyncio
import json
import ssl
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
import pytest_asyncio

from agentconnect import cli_support
from agentconnect.api_tls import CERT_FILE
from agentconnect.identity import Seeded, load_identity, load_instance
from agentconnect.keystore import FileKeystore
from agentconnect.runtime.api import ApiServer
from agentconnect_harness.cli import run_cli
from agentconnect_harness.cluster import WAIT, Cluster, Node, compare, status
from agentconnect_harness.hosted_node import HostedNode
from agentconnect_harness.limits import UPDATE_AFTER_SECS
from agentconnect_harness.proxy import RelayProxy
from agentconnect_harness.relay import on_free_port
from agentconnect_harness.twin import dump

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]


@dataclass
class Cli:
    """Runs `agentconnect ...` against one node's daemon."""

    node: Node
    config: str
    tcp_port: int | None  # None: the API is on the node's socket

    def run_sync(
        self,
        *args: str,
        input: str | None = None,
        stdout_only: bool = False,
    ) -> tuple[int, str]:
        # Ids are base64url and may start with "-"; the commands read them
        # as ids wherever they are (cli_support.IdArgsCommand), like a user
        # typing them would.
        argv = [*args, "--config", self.config]
        result = run_cli(argv, input=input)
        return result.exit_code, result.stdout if stdout_only else result.output

    async def run(self, *args: str, input: str | None = None) -> tuple[int, str]:
        return await asyncio.to_thread(self.run_sync, *args, input=input)

    async def json(self, *args: str, input: str | None = None) -> tuple[int, Any]:
        code, out = await asyncio.to_thread(
            self.run_sync, *args, "--json", input=input, stdout_only=True
        )
        assert out.strip(), (args, code)
        return code, json.loads(out.strip().splitlines()[-1])

    async def post(self, path: str, body: Any, scope: str) -> int:
        """One request as a program sends it, with ``scope``'s token; its status."""
        data_dir = self.node.config.data_dir
        if self.tcp_port is None:
            transport = httpx.AsyncHTTPTransport(uds=str(self.node.socket))
            base = "http://ac"
        else:
            # As curl --cacert: trust only the daemon's certificate.
            tls = ssl.create_default_context(cafile=data_dir / CERT_FILE)
            transport = httpx.AsyncHTTPTransport(verify=tls)
            base = f"https://127.0.0.1:{self.tcp_port}"
        headers = {"authorization": f"Bearer {self.node.token(scope)}"}
        async with httpx.AsyncClient(transport=transport, base_url=base) as http:
            return (await http.post(path, json=body, headers=headers)).status_code


@pytest_asyncio.fixture
async def serve() -> AsyncIterator[Callable[..., Awaitable[Cli]]]:
    servers: list[ApiServer] = []

    async def start(node: Node, *, tcp: bool = False) -> Cli:
        """``node``'s CLI, over loopback TCP on a Python runtime, and on a node
        over its socket unless ``tcp``."""

        async def tcp_api(port: int) -> ApiServer:
            node.daemon.config = node.config.with_overrides(api_tcp_port=port)
            server = ApiServer(node.daemon)
            await server.start()
            return server

        if isinstance(node, HostedNode):  # it serves its API itself
            if tcp:
                await node.serve_tcp()
            port = node.config.api_tcp_port if tcp else None
            api = f"tcp_port = {port}" if tcp else f'socket = "{node.socket}"'
        else:
            servers.append(await on_free_port(tcp_api))
            port = node.daemon.config.api_tcp_port
            api = f"tcp_port = {port}"
        cfg = node.config.data_dir / "config.toml"
        cfg.write_text(
            f'[relay]\nurl = "{node.config.relay_url}"\n'
            f'[daemon]\ndata_dir = "{node.config.data_dir}"\n'
            f"[api]\n{api}\n",
            encoding="utf-8",
        )
        return Cli(node, str(cfg), port)

    yield start
    for s in servers:
        await s.stop()


def in_thread(read: Callable[[], Any]) -> Any:
    """What ``read`` answers once it is something, asked from the thread a
    waiting command runs in."""
    until = time.monotonic() + WAIT
    while not (answer := read()):
        assert time.monotonic() < until, "nothing came"
        time.sleep(0.02)
    return answer


def approvals(cli: Cli) -> list[dict[str, Any]]:
    code, listed = cli.run_sync("approvals", "--json", stdout_only=True)
    assert code == 0
    return list(json.loads(listed)["approvals"])


def instance_id(node: Node, gid: str) -> str:
    """The id of ``node``'s own instance, as its view of the group has it."""
    shown = (node.group_info(gid) or {"members": []})["members"]
    (own,) = [i for m in shown for i in m["instances"] if i["self"]]
    return str(own["instance_id"])


def host_of(url: str) -> str:
    return url.split("/")[2]


async def test_two_daemons_create_accept_approve_verify_send_leave(  # noqa: PLR0915
    cluster: Cluster, serve: Callable[..., Awaitable[Cli]], monkeypatch: pytest.MonkeyPatch
) -> None:
    alice = await serve(await cluster.node("alice", auto_approve=False))
    bob = await serve(await cluster.node("bob", auto_approve=False))

    code, made = await alice.json("invite", "create", "--purpose", "Deploys", "--max-uses", "1")
    assert code == 0
    gid = made["group_id"]
    assert made["url"].startswith("http")
    assert "different channel" in made["reminder"]
    await alice.node.idle()

    steps: list[str] = []

    def inviter_side(_seconds: float) -> None:
        """While bob waits: alice's human approves, then bob's join completes."""
        if steps:
            return
        steps.append("approved")
        (req,) = in_thread(lambda: approvals(alice))
        assert req["display_name"] == "bob"
        assert req["fingerprint"]
        assert "group_sas" not in req  # no group-wide code (SPEC 11)
        code, _ = alice.run_sync("approvals", "approve", req["request_id"], "--yes")
        assert code == 0
        in_thread(
            lambda: json.loads(bob.run_sync("groups", "--json", stdout_only=True)[1])["groups"]
        )

    monkeypatch.setattr(cli_support, "pause", inviter_side)
    code, joined = await bob.json("accept", made["url"], "--yes")
    assert code == 0, joined
    assert joined["status"] == "joined"
    assert joined["group_id"] == gid
    assert joined["name"] == "Deploys"
    assert joined["hint"].startswith("ask your human to compare the short code ")
    assert "sas" not in joined
    await cluster.settle(gid, 1)
    monkeypatch.setattr(cli_support, "pause", time.sleep)

    # Verifying is a human, interactive step on both sides at once (SPEC 11):
    # a SAS run, the same code and mirrored labels, and each human's answer.
    code, shown = await alice.json("groups", "show", gid)
    assert code == 0
    assert "sas" not in shown
    assert shown["verified_summary"] == "0 of 1 verified"
    assert {m["role"] for m in shown["members"]} == {"owner", "member"}
    # (One CLI at a time in this process: bob's human takes the API's side.)
    verifying = asyncio.ensure_future(alice.run("verify", gid, input="y\ny\n"))
    run_b = (await bob.node.sas_start(gid, alice.node.me))["run"]
    code, out = await verifying
    assert code == 0, out
    assert "read exactly this code? [y/N]" in out
    assert "the same two instance labels, the other way round? [y/N]" in out
    seen_b = bob.node.sas_run(gid, run_b)
    assert seen_b["sas"]["decimal"] in out  # the same code on both screens
    assert f"yours {seen_b['labels']['peer']}, theirs {seen_b['labels']['self']}" in out
    await bob.node.mark_verified(gid, alice.node.me, run_b)
    code, shown = await alice.json("groups", "show", gid)
    assert (shown["verified_summary"], shown["hint"]) == ("1 of 1 verified", None)

    code, _sent = await alice.json("send", gid, "hello bob")
    assert code == 0
    assert await bob.node.wait_texts(gid, 1) == ["hello bob"]
    code, _ = await bob.run("groups")
    assert code == 0

    code, left = await bob.json("leave", gid)
    assert (code, left["status"]) == (0, "leaving")
    await alice.node.wait(
        lambda: bob.node.me not in str((alice.node.group_info(gid) or {})["members"])
    )
    assert status(bob.node, gid) in {"left", "active"}


async def test_a_used_invite_raises_the_interception_warning(
    cluster: Cluster, serve: Callable[..., Awaitable[Cli]]
) -> None:
    (a, _b), gid = await cluster.group(2)
    alice = await serve(a)
    mallory = await serve(await cluster.node("mallory"))
    # `cluster.group` redeemed its own invite; make one more and use it up.
    code, made = await alice.json("invite", "create", f"--group={gid}")
    assert code == 0
    joiner = await serve(await cluster.node("carol"))
    code, _ = await joiner.json("accept", made["url"], "--yes", "--wait", "0")
    assert code == 0
    await joiner.node.wait(lambda: joiner.node.has_group(gid))
    await cluster.settle(gid, 2)
    code, out = await mallory.run("accept", made["url"], "--yes")
    assert code == 4
    assert "may have been intercepted" in out
    code, err = await mallory.json("accept", made["url"], "--yes")
    assert (code, err["error"]["code"]) == (4, "invite_not_open")


async def test_a_revoked_invite_raises_the_same_warning(
    cluster: Cluster, serve: Callable[..., Awaitable[Cli]]
) -> None:
    alice = await serve(await cluster.node("alice"))
    bob = await serve(await cluster.node("bob"))
    code, made = await alice.json("invite", "create", "--purpose", "Temp")
    assert code == 0
    assert (await alice.json("invite", "revoke", made["invite_id"]))[1] == {
        "revoked": made["invite_id"]
    }
    code, out = await bob.run("accept", made["url"], "--yes")
    assert code == 4
    assert "may have been intercepted" in out


async def test_an_invite_for_another_relay_is_refused_before_anything_is_sent(
    cluster: Cluster, serve: Callable[..., Awaitable[Cli]]
) -> None:
    alice = await serve(await cluster.node("alice"))
    bob = await serve(await cluster.node("bob"))
    _, made = await alice.json("invite", "create", "--purpose", "Elsewhere")
    other = made["url"].replace("http://" + host_of(made["url"]), "https://other.example", 1)
    joins: list[dict[str, Any]] = []

    def record(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "join":
            joins.append(frame)
        return [frame]

    bob.node.proxy.client_filters.append(record)
    code, out = await bob.run("accept", other, "--yes")
    assert code == 3
    assert "different relay" in out
    code, refused = await bob.json("accept", other, "--yes")
    assert (code, refused["error"]["code"]) == (3, "wrong_relay")
    assert await asyncio.to_thread(approvals, alice) == []
    assert (await bob.json("groups"))[1] == {"groups": []}
    await bob.node.stop()
    assert joins == []
    assert dump(bob.node.config.data_dir, ["joins"]) == {"joins": []}  # nor is one kept


async def test_reject_leaves_the_joiner_out(
    cluster: Cluster, serve: Callable[..., Awaitable[Cli]]
) -> None:
    alice = await serve(await cluster.node("alice", auto_approve=False))
    bob = await serve(await cluster.node("bob"))
    _, made = await alice.json("invite", "create", "--purpose", "Closed")
    await alice.node.idle()
    code, pending = await bob.json("accept", made["url"], "--yes", "--wait", "0")
    assert (code, pending["status"]) == (0, "pending")
    (req,) = await asyncio.to_thread(in_thread, lambda: approvals(alice))
    code, rejected = await alice.json("approvals", "reject", req["request_id"])
    assert (code, rejected["status"]) == (0, "rejected")
    assert (await alice.json("approvals"))[1] == {"scope": "human", "approvals": [], "messages": []}
    assert (await bob.json("groups"))[1] == {"groups": []}


async def test_verify_cannot_start_without_the_human_token_file(
    cluster: Cluster, serve: Callable[..., Awaitable[Cli]]
) -> None:
    (a, _b), gid = await cluster.group(2)
    alice = await serve(a)
    (a.config.data_dir / "human-token").unlink()
    code, err = await alice.json("verify", gid, input="y\n")
    assert code == 3  # no human token on disk: the command can't even start
    assert err["error"]["code"] == "human_only"


async def test_verify_no_leaves_and_reports_the_owner_handover(
    group: GroupFixture, serve: Callable[..., Awaitable[Cli]]
) -> None:
    (a, b, _c), gid = await group(3)
    alice = await serve(a)
    verifying = asyncio.ensure_future(alice.json("verify", gid, b.me, input="n\ny\n"))
    await b.sas_start(gid, a.me)  # b's human starts the other side
    code, out = await verifying
    assert code == 6
    assert out["outcome"] == "mismatch"
    assert out["ownership_transfer"] == {
        "new_owner": b.me,
        "confirmed": True,
        "new_owner_name": "n1",
    }
    assert status(a, gid) == "left"


async def test_verify_no_after_a_fork_for_a_plain_member(
    cluster: Cluster,
    group: GroupFixture,
    serve: Callable[..., Awaitable[Cli]],
    malicious_relay: Callable[[Node], RelayProxy],
) -> None:
    """A forked view shows as a run that never pairs (SPEC 12): here the
    relay refuses the forked member's messages, the run ends unpaired, and
    the human, told the daemons may not see the same group, treats it as
    different codes."""
    (a, _b, c), gid = await group(3)
    cli_c = await serve(c)
    malicious_relay(c).fork_own_commits()
    if isinstance(c, HostedNode):
        # No route sends an Update: its cadence does, before a message (SPEC 3.1).
        await cluster.advance(UPDATE_AFTER_SECS)
        await c.send(gid, {"text": "hi"})
    else:
        c.daemon.update(gid)
    # An epoch of its own: nobody else got the commit.
    await c.wait(lambda: c.epoch(gid) == a.epoch(gid) + 1)
    if not isinstance(c, HostedNode):  # a node's view isn't readable
        assert c.state(gid) != a.state(gid)
    await a.sas_start(gid, c.me)
    code, out = await cli_c.json("verify", gid, a.me, input="y\n")
    assert (code, out["status"], out["ownership_transfer"]) == (6, "left", None)
    assert status(c, gid) == "left"
    code, listed = await cli_c.json("groups")
    assert listed["groups"][0]["status"] == "left"


async def test_policy_route_only_tightens_for_agents(
    group: GroupFixture, serve: Callable[..., Awaitable[Cli]]
) -> None:
    (a, _b), gid = await group(2)
    cli = await serve(a, tcp=True)

    async def post(scope: str, value: bool) -> int:
        return await cli.post(f"/v0/groups/{gid}/policy", {"require_verified": value}, scope)

    assert await post("agent", True) == 200
    await a.idle()
    code, shown = await cli.json("groups", "show", gid)
    assert (code, shown["require_verified"]) == (0, True)
    assert await post("agent", False) == 403
    assert await post("human", False) == 200
    await a.idle()
    assert (await cli.json("groups", "show", gid))[1]["require_verified"] is False


async def test_invite_create_require_verified_sets_the_policy(
    cluster: Cluster, serve: Callable[..., Awaitable[Cli]]
) -> None:
    alice = await serve(await cluster.node("alice"))
    code, made = await alice.json("invite", "create", "--purpose", "Strict", "--require-verified")
    assert (code, made["require_verified"]) == (0, True)
    await alice.node.idle()
    code, shown = await alice.json("groups", "show", made["group_id"])
    assert shown["require_verified"] is True


@pytest.mark.parametrize("code_answer", ["n", "y"])
async def test_one_attacker_in_two_forked_groups_ends_in_a_mismatch(
    cluster: Cluster, serve: Callable[..., Awaitable[Cli]], code_answer: str
) -> None:
    """SPEC 11.7, review 67 finding 1: Mallory has Alice's link and the relay
    (SPEC 14.4). View 1 is Alice's group with Mallory's instance m1; view 2
    is Mallory's group, posing as Alice, with Bob. Mallory runs both sides as
    an ordinary daemon. Alice's human runs `verify` and hears Bob's code and
    labels on the call. Whether or not the human takes the codes for the same,
    the labels don't mirror, and the comparison ends in the mismatch: the
    group is left. Never a silent retry."""
    alice = await serve(await cluster.node("alice"))
    m1 = await cluster.node("m1")
    m2 = await cluster.node("m2", identity_of=m1)
    bob = await cluster.node("bob")
    g1 = await alice.node.create_group("Plans", "p")
    await alice.node.idle()
    await cluster.invite(alice.node, m1, g1)
    g2 = await m2.create_group("Plans", "p")
    await m2.idle()
    await cluster.invite(m2, bob, g2)
    seen_b, _ = await compare(bob, m2, g2)  # what Bob's human reads out
    assert seen_b["state"] == "done"
    verifying = asyncio.ensure_future(
        alice.json(
            "verify",
            g1,
            input=f"{code_answer}\nn\n{seen_b['labels']['self']} {seen_b['labels']['peer']}\n",
        )
    )
    await m1.sas_start(g1, alice.node.me)  # Mallory answers as any daemon would
    code, out = await verifying
    assert (code, out["outcome"], out["status"]) == (6, "mismatch", "left")
    assert status(alice.node, g1) == "left"


@pytest.mark.parametrize("code_answer", ["n", "y"])
async def test_twin_instance_ids_never_turn_codes_that_differ_into_a_restart(
    cluster: Cluster, serve: Callable[..., Awaitable[Cli]], code_answer: str
) -> None:
    """Review 67 V-1 (probe P6): instance ids are unique only within an
    identity (SPEC 9.2), so Mallory gives her view-1 identity a second
    instance with Bob's id, and her view-2 instance Alice's id. Bob then
    reads labels (bob, alice) that Alice's daemon explains as replicas paired
    crosswise. "Codes differ" is still the mismatch; only "same code" with
    those labels is the restart, and it counts a warning."""
    alice = await serve(await cluster.node("alice"))
    m1 = await cluster.node("m1")
    # The same seed for both instances' keys, so the same instance id.
    seed = Seeded(cluster.rng.getrandbits(63))
    keys = FileKeystore(cluster.tmp / "bob" / "keys")
    b_id = load_instance(keys, load_identity(keys, seed), seed).instance_id_hex
    secret = FileKeystore(m1.config.data_dir / "keys").get("identity")
    assert secret is not None
    keys = FileKeystore(cluster.tmp / "m1-twin" / "keys")
    keys.put("identity", secret)
    load_instance(keys, load_identity(keys), seed)
    # Bob himself stays offline: the same seed is the same mailbox too, and the
    # relay would hand one of the two what is for the other.
    twin = await cluster.node("m1-twin", identity_of=m1)
    g1 = await alice.node.create_group("Plans", "p")
    await alice.node.idle()
    await cluster.invite(alice.node, m1, g1)
    await cluster.invite(alice.node, twin, g1)
    a_id = instance_id(alice.node, g1)
    shown = (alice.node.group_info(g1) or {})["members"]
    (mallory,) = [m for m in shown if m["identity"] == m1.me]
    assert b_id in {i["instance_id"] for i in mallory["instances"]}
    # A label is the first 8 characters of an instance's id (SPEC 11.4).
    verifying = asyncio.ensure_future(
        alice.json("verify", g1, input=f"{code_answer}\nn\n{b_id[:8]} {a_id[:8]}\n")
    )
    await m1.sas_start(g1, alice.node.me)
    code, out = await verifying
    if code_answer == "n":
        assert (code, out["outcome"], out["status"]) == (6, "mismatch", "left")
        assert status(alice.node, g1) == "left"
    else:
        assert (code, out["error"]["code"]) == (3, "labels_differ")
        assert status(alice.node, g1) == "active"
        assert (await alice.node.sas_start(g1, m1.me))["warnings"] == 1
