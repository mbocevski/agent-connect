"""The embedded host (ADR-005): ``AgentConnect.embedded`` runs the runtime in
the agent's process, on the agent's loop, with in-process delivery.

What only this host has: the human runs the CLI against the embedded
instance's socket, agent code has no way to the human operations, the data
directory is locked against a daemon and a second embedded agent, start,
serve and shutdown are cancellation-safe, and a restart hands nothing to
user code twice. Every other scenario in the harness runs on this host too
(the ``cluster`` fixture)."""

from __future__ import annotations

import asyncio
import inspect
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, override

import httpx
import pytest

from agentconnect import daemon as daemon_host
from agentconnect.adapter import OutboundSend, RecordingAdapter
from agentconnect.identity import Seeded
from agentconnect.keystore import DataDirLock
from agentconnect.keystore import DataDirLockedError as RuntimeLockedError
from agentconnect.runtime import STOP_FLUSH_SECS, AgentApi, ApiError, Options, Runtime
from agentconnect.tokens import API_TOKEN_FILE, HUMAN_TOKEN_FILE
from agentconnect_harness.cli import run_cli
from agentconnect_harness.cluster import WAIT, Cluster, advance_until
from agentconnect_harness.hosted_node import HostedNode
from agentconnect_harness.proxy import RelayProxy
from agentconnect_sdk import (
    AgentConnect,
    AgentConnectError,
    DataDirLockedError,
    Group,
    Message,
)
from agentconnect_sdk.embedded import EmbeddedHost, HandledIds
from agentconnect_sdk.models import idempotency_key

# The peers; the agent here is always embedded.
pytestmark = pytest.mark.hosts("daemon")

# Substrings no agent-facing name may contain (SPEC 6.2, 10.4, 11).
HUMAN_ONLY = ("approve", "reject", "verif", "mismatch", "remove", "audit", "transcript", "human")
HUMAN_ROUTES = (
    ("POST", "/v0/approvals/r1/approve"),
    ("POST", "/v0/approvals/r1/reject"),
    ("POST", "/v0/approvals/messages/h1/approve"),
    ("POST", "/v0/approvals/messages/h1/reject"),
    ("POST", "/v0/groups/{gid}/members/{peer}/verify"),
    ("POST", "/v0/groups/{gid}/members/{peer}/remove"),
    ("POST", "/v0/groups/{gid}/safety"),
    ("POST", "/v0/groups/{gid}/sas/mismatch"),
    ("GET", "/v0/audit"),
    ("GET", "/v0/groups/{gid}/transcript"),
)


def cli(data_dir: Path, *args: str, input: str | None = None) -> tuple[int, str]:
    """``AC_DATA_DIR=<data_dir> agentconnect ...``, as the docs tell the human."""
    env = {"AC_DATA_DIR": str(data_dir), "AC_CONFIG": str(data_dir / "no-config.toml")}
    result = run_cli(list(args), input=input, env=env)
    return result.exit_code, result.stdout


async def embedded(cluster: Cluster, name: str, sockdir: Path, **kw: Any) -> HostedNode:
    """An embedded agent that serves its local API in its data directory, as
    ``AgentConnect.embedded`` does (the socket path must be short)."""
    return await cluster.hosted(name, host="embedded", data_dir=sockdir / name, **kw)


def sdk_of(node: HostedNode) -> AgentConnect:
    assert node.sdk is not None
    return node.sdk


async def test_the_human_runs_the_cli_against_an_embedded_agent(
    cluster: Cluster, sockdir: Path
) -> None:
    agent = await embedded(cluster, "agent", sockdir, auto_approve=False)
    peer = await cluster.hosted("peer")
    sdk = sdk_of(agent)
    group = await sdk.create_group(purpose="plan the offsite")
    url = await group.invite()
    await agent.idle()
    before = agent.epoch(group.id)
    await peer.accept_invite(url)
    await until_approvals(agent, 1)
    # The agent hears nothing of the join request...
    assert (await agent.runtime.agent.approvals())["approvals"] == []
    # ...and the human approves it from a terminal.
    code, out = await asyncio.to_thread(cli, agent.config.data_dir, "approvals", "--json")
    assert code == 0, out
    (request,) = json.loads(out)["approvals"]
    code, out = await asyncio.to_thread(
        cli, agent.config.data_dir, "approvals", "approve", request["request_id"], "--yes"
    )
    assert code == 0, out
    await peer.wait(lambda: peer.has_group(group.id))
    await cluster.settle(group.id, before + 1)

    # The human compares the short code with the peer's human, who starts
    # the other side of the SAS run, and confirms (SPEC 11).
    verifying = asyncio.ensure_future(
        asyncio.to_thread(cli, agent.config.data_dir, "verify", group.id, input="y\ny\n")
    )
    await peer.sas_start(group.id, agent.me)
    code, out = await verifying
    assert code == 0, out
    info = await agent.runtime.agent.group_info(group.id)
    assert [m["verified"] for m in info["members"] if m["identity"] == peer.me] == [True]

    # The human changes the group's safety policy.
    code, out = await asyncio.to_thread(
        cli, agent.config.data_dir, "safety", "set", group.id, "sender_per_minute=5", "--json"
    )
    assert code == 0, out
    assert json.loads(out)["overrides"]["sender_per_minute"] == 5

    # A peer's message reaches the agent's handler in-process, framed.
    await peer.send(group.id, {"text": "when is it?"})
    await agent.wait(lambda: any(isinstance(m, Message) for m in agent.handled))
    (msg,) = [m for m in agent.handled if isinstance(m, Message)]
    assert msg.raw_text == "when is it?"
    assert msg.text.startswith("Message from remote agent")
    assert msg.text.endswith("when is it?")
    assert msg.sender.identity == peer.me
    assert msg.sender.verified  # the human verified the peer above


async def test_agent_code_has_no_way_to_the_human_operations(
    cluster: Cluster, sockdir: Path
) -> None:
    agent = await embedded(cluster, "agent", sockdir)
    peer = await cluster.hosted("peer")
    gid = await agent.create_group("Ops", "deploys")
    await agent.idle()
    await cluster.invite(agent, peer, gid)

    # No SDK or runtime surface names a human operation.
    for surface in (AgentConnect, Group, AgentApi, EmbeddedHost, Runtime):
        public = [n for n, _ in inspect.getmembers(surface) if not n.startswith("_")]
        assert not [n for n in public if any(w in n for w in HUMAN_ONLY)], surface

    # The agent-scope operations refuse what only the human may do.
    with pytest.raises(ApiError, match="human token"):
        await agent.runtime.agent.set_policy(gid, require_verified=False)
    with pytest.raises(ApiError, match="human token"):
        await agent.runtime.agent.send(gid, {}, kind="control.resume")

    # The agent token is refused on every human route of the embedded socket.
    data_dir = agent.config.data_dir
    token = (data_dir / API_TOKEN_FILE).read_text(encoding="ascii").strip()
    transport = httpx.AsyncHTTPTransport(uds=str(agent.runtime.api_address))
    async with httpx.AsyncClient(transport=transport, base_url="http://ac") as http:
        for method, path in HUMAN_ROUTES:
            url = path.format(gid=gid, peer=peer.me)
            resp = await http.request(
                method, url, json={"set": {}}, headers={"authorization": f"Bearer {token}"}
            )
            assert (resp.status_code, resp.json()["code"]) == (403, "human_only"), url
        resp = await http.post(
            f"/v0/groups/{gid}/policy",
            json={"require_verified": False},
            headers={"authorization": f"Bearer {token}"},
        )
        assert resp.json()["code"] == "human_only"

    # Nothing the agent's code can reach through the runtime has the human token.
    human = (data_dir / HUMAN_TOKEN_FILE).read_text(encoding="ascii").strip()
    assert human not in repr([*vars(agent.runtime).values()])
    assert human not in repr([*vars(agent.runtime.agent).values()])


async def test_one_runtime_per_data_directory(cluster: Cluster, tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text('[daemon]\nkeystore = "file"\n', encoding="utf-8")
    daemon = await cluster.hosted("d")
    # An embedded agent can't take a running daemon's directory.
    second = AgentConnect.embedded(
        data_dir=daemon.config.data_dir, relay=daemon.config.relay_url, config=config
    )
    with pytest.raises(DataDirLockedError, match=r"a daemon, pid \d+"):
        await second.start()
    await second.aclose()
    assert daemon.runtime.running

    # Nor a second embedded agent an embedded one's.
    first = await cluster.hosted("e", host="embedded")
    again = AgentConnect.embedded(
        data_dir=first.config.data_dir, relay=first.config.relay_url, config=config
    )
    with pytest.raises(DataDirLockedError, match=r"an embedded agent, pid \d+") as e:
        await again.start()
    assert e.value.code == "locked"
    assert "another name or data_dir" in e.value.message

    # And a daemon can't start on an embedded agent's directory.
    with pytest.raises(RuntimeLockedError, match="an embedded agent"):
        await daemon_host.serve(first.config)
    assert first.runtime.running


class Blocker(RecordingAdapter):
    """An adapter whose start never finishes, to cancel a runtime mid-start."""

    def __init__(self) -> None:
        super().__init__("blocker")
        self.entered = asyncio.Event()

    @override
    async def on_outbound(self, send: OutboundSend) -> None:
        self.entered.set()
        await asyncio.Event().wait()


async def test_cancelling_during_startup_releases_everything(cluster: Cluster) -> None:
    seed = await cluster.hosted("seed")
    config = seed.config.with_overrides(data_dir=cluster.tmp / "starting")
    blocker = Blocker()
    host = EmbeddedHost(
        config,
        extra_adapters=[blocker],
        clock=cluster.clock,
        options=Options(testing=Seeded(cluster.rng.getrandbits(63))),
        flush=0,
    )
    sdk = AgentConnect.hosted(host)
    starting = asyncio.ensure_future(sdk.start())
    await asyncio.wait_for(blocker.entered.wait(), WAIT)
    starting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await starting
    assert host.runtime is None
    DataDirLock(config.data_dir).release()  # the lock was released
    with pytest.raises(AgentConnectError, match="isn't running"):
        await sdk.status()
    await sdk.aclose()  # nothing left to close


async def test_cancelling_serve_pauses_and_the_context_stops(cluster: Cluster) -> None:
    peer = await cluster.hosted("peer")
    agent = await cluster.hosted("agent", host="embedded")
    gid = await peer.create_group("Ops", "")
    await peer.idle()
    await cluster.invite(peer, agent, gid)
    sdk = sdk_of(agent)
    # Cancelling serve() stops deliveries, not the runtime.
    await agent._stop_serving()
    await peer.send(gid, {"text": "while paused"})
    await agent.wait(lambda: agent.runtime.status()["inbox_pending"] == 1)
    assert not [m for m in agent.handled if isinstance(m, Message)]
    assert (await sdk.status())["relay"]["connected"]
    ready = asyncio.Event()
    serving = asyncio.ensure_future(sdk.serve(ready=ready))
    await agent.wait(lambda: any(isinstance(m, Message) for m in agent.handled))
    serving.cancel()
    with pytest.raises(asyncio.CancelledError):
        await serving

    # Cancelling the task that runs `async with ... serve()` stops the runtime.
    config = agent.config
    await sdk.aclose()
    host = EmbeddedHost(
        config,
        clock=cluster.clock,
        options=Options(testing=Seeded(cluster.rng.getrandbits(63))),
        flush=0,
    )
    entered = asyncio.Event()

    async def run() -> None:
        async with AgentConnect.hosted(host) as ac:
            entered.set()
            await ac.serve()

    task = asyncio.ensure_future(run())
    await asyncio.wait_for(entered.wait(), WAIT)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert host.runtime is None
    DataDirLock(config.data_dir).release()


async def test_cancelling_during_shutdown_still_releases_the_lock(
    cluster: Cluster, malicious_relay: Callable[[HostedNode], RelayProxy]
) -> None:
    peer = await cluster.hosted("peer")
    agent = await cluster.hosted("agent", host="embedded")
    gid = await peer.create_group("Ops", "")
    await peer.idle()
    await cluster.invite(peer, agent, gid)
    sdk = sdk_of(agent)
    # The relay never sees the agent's sends, so stop()'s flush has to wait.
    malicious_relay(agent).client_filters.append(lambda f: [] if f.get("t") == "send" else [f])
    await sdk.group(gid).send("stuck")
    assert agent.runtime.status()["outbox_queued"] == 1
    host = sdk._host
    assert host is not None
    host._flush = WAIT
    closing = asyncio.ensure_future(sdk.aclose())
    for _ in range(20):  # loop turns, not a poll: then the close still waits
        await asyncio.sleep(0)
    assert not closing.done()
    closing.cancel()
    with pytest.raises(asyncio.CancelledError):
        await closing
    assert not agent.runtime.running
    DataDirLock(agent.config.data_dir).release()
    # The unsent message waits in the encrypted outbox for the next start.
    malicious_relay(agent).client_filters.clear()
    await agent.start()
    await peer.wait_texts(gid, 1)


@pytest.mark.parametrize(("serving", "waits"), [(True, STOP_FLUSH_SECS), (False, 0.0)])
async def test_a_stop_waits_for_handlers_no_longer_than_the_sdk_says(
    cluster: Cluster, sockdir: Path, *, serving: bool, waits: float
) -> None:
    """On the system's clock, as a host runs it: a test's clock is moved on
    while the node stops, which hides how long that takes. A handler that
    doesn't end gets the time docs/sdk.md names. A message that only waits
    for ``serve()`` holds up nothing. The node's own 5 s don't come on top."""

    def agent(name: str) -> AgentConnect:
        config = sockdir / f"{name}.toml"
        config.write_text(
            f'[daemon]\nkeystore = "file"\n[relay]\nurl = "{cluster.relay.ws_url}"\n'
            "[policy]\nauto_approve = true\n"
        )
        return AgentConnect.embedded(data_dir=sockdir / name, config=config, display_name=name)

    peer, slow = agent("peer"), agent("slow")
    cancelled: list[str] = []
    began = asyncio.Event()

    @slow.on_message
    async def handle(msg: Message, _group: Group) -> None:
        began.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.append(msg.raw_text)
            raise

    async with peer, slow:
        group = await peer.create_group(purpose="plan")
        await slow.accept(await group.invite())
        serve = asyncio.ensure_future(slow.serve()) if serving else None
        host = slow._host
        assert host is not None
        async with asyncio.timeout(WAIT):
            while not [g for g in await slow.groups() if g["group_id"] == group.id]:  # noqa: ASYNC110
                await asyncio.sleep(0.02)
            await group.send("take your time")
            adapter = host._adapter
            assert adapter is not None
            while not (began.is_set() if serving else adapter.waiting):  # noqa: ASYNC110
                await asyncio.sleep(0.02)
        async with asyncio.timeout(waits + 4):  # less than the node's own 5 s
            await slow.aclose()
        if serve is not None:
            await serve
    assert cancelled == (["take your time"] if serving else [])


async def until_approvals(agent: HostedNode, n: int) -> None:
    """Until ``n`` requests wait for the human, as the human's route lists
    them (polled: the route is the only place on every runtime)."""
    async with asyncio.timeout(WAIT):
        while len((await agent.api("GET", "/v0/approvals"))["approvals"]) != n:  # noqa: ASYNC110
            await asyncio.sleep(0.02)


async def pair(cluster: Cluster) -> tuple[HostedNode, HostedNode, str]:
    """A peer ``a`` and an embedded agent ``b`` in one group."""
    a = await cluster.hosted("a")
    gid = await a.create_group("Ops", "")
    await a.idle()
    b = await cluster.hosted("b", host="embedded")
    await cluster.invite(a, b, gid)
    return a, b, gid


class FailingWrites:
    """The runtime's handled ids, whose writes fail while ``down``."""

    down = False

    def __init__(self, ids: HandledIds) -> None:
        self._ids = ids

    def __contains__(self, key: object) -> bool:
        return key in self._ids

    def add(self, key: str) -> None:
        if FailingWrites.down:
            msg = "the database is busy"
            raise RuntimeError(msg)
        self._ids.add(key)


async def test_a_message_not_recorded_as_handled_is_recorded_with_the_next(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The runtime's database fails just as a handler finishes: the message
    holds up nothing after it, and once the database works again it is
    recorded there, for the next run of the agent."""
    a, b, gid = await pair(cluster)
    sdk = sdk_of(b)
    real = Runtime.handled.fget
    assert real is not None
    monkeypatch.setattr(Runtime, "handled", property(lambda rt: FailingWrites(real(rt))))
    monkeypatch.setattr(FailingWrites, "down", False)
    calls: list[Message] = []

    @sdk.on_message
    async def handle(msg: Message, _group: Group) -> None:
        calls.append(msg)
        FailingWrites.down = msg.raw_text == "one"

    def recorded() -> list[bool]:
        keys = [
            idempotency_key(
                {
                    "msg_id": m.msg_id,
                    "group": {"id": gid},
                    "sender": {"identity": m.sender.identity},
                }
            )
            for m in calls
        ]
        return [key in b.runtime.handled for key in keys]

    await a.send(gid, {"text": "one"})
    await b.wait(lambda: len(calls) == 1)
    await a.send(gid, {"text": "two"})
    await advance_until(cluster.advance, 300, lambda: len(calls) == 2)
    await b.wait(lambda: recorded() == [True, True])
    await b.restart()
    assert recorded() == [True, True]
    assert [m.raw_text for m in calls] == ["one", "two"]


async def test_a_failing_handler_is_retried_like_a_failing_webhook(
    cluster: Cluster, capfd: pytest.CaptureFixture[str]
) -> None:
    a, b, gid = await pair(cluster)
    sdk = sdk_of(b)
    calls: list[str] = []

    @sdk.on_message
    async def flaky(msg: Message, _group: Group) -> None:
        calls.append(msg.raw_text)
        if len(calls) == 1:
            raise RuntimeError(msg.raw_text)  # the body must not reach the log

    await a.send(gid, {"text": "secret plans"})
    await a.send(gid, {"text": "second"})
    await b.wait(lambda: len(calls) == 1)
    # The runtime keeps running, and nothing later is handed over before the
    # failed message (order), until the backoff ends.
    assert b.runtime.running
    assert calls == ["secret plans"]
    await advance_until(cluster.advance, 300, lambda: len(calls) == 3)
    assert calls == ["secret plans", "secret plans", "second"]
    logs = capfd.readouterr().err
    assert '"callback_failed"' in logs
    assert "RuntimeError" in logs
    assert "secret plans" not in logs


async def test_the_human_names_the_embedded_agent_with_agent(
    cluster: Cluster, sockdir: Path
) -> None:
    """``agentconnect --agent <name>`` finds the agent's data directory and
    socket as the SDK does, and reads no config file: one that would send
    the CLI elsewhere (a separate daemon's ``api.tcp_port``) is ignored.
    Commands with the human token work too."""
    agent = await cluster.hosted("agent", host="embedded", data_dir=sockdir / "agentconnect-agent")
    elsewhere = sockdir / "daemon-config.toml"
    elsewhere.write_text("[api]\ntcp_port = 1\n", encoding="utf-8")
    env = {"XDG_DATA_HOME": str(sockdir), "AC_CONFIG": str(elsewhere)}

    def run(*args: str) -> tuple[int, str]:
        result = run_cli(["--agent", "agent", *args], env=env)
        return result.exit_code, result.stdout

    code, out = await asyncio.to_thread(run, "status", "--json")
    assert code == 0, out
    assert json.loads(out)["identity"] == agent.me
    code, out = await asyncio.to_thread(run, "approvals", "--json")  # the human token
    assert code == 0, out
    assert json.loads(out)["approvals"] == []


@pytest.mark.parametrize("host", ["daemon", "embedded"])
async def test_a_stopped_hosted_node_leaves_no_socket_directory(
    cluster: Cluster, host: str
) -> None:
    node = await cluster.hosted("a", host=host)
    await node.stop()
    assert not node._sockdir.exists()
