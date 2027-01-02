"""N in-process nodes against one real relay, each behind its own proxy.

Every node is the Rust node, in one of these hosts:

* ``rust``: the node itself, through core-py
  (:class:`~agentconnect_harness.rust_node.RustNode`): what a scenario of the
  protocol or of the local API runs on;
* ``daemon``: as ``agentconnectd`` runs it, with the node's adapters
  (:class:`~agentconnect_harness.hosted_node.HostedNode`);
* ``embedded``: as ``AgentConnect.embedded`` runs it, the SDK's
  :class:`~agentconnect_sdk.embedded.EmbeddedHost` with its in-process
  callback adapter, its stored deduplication and the SDK's dispatch to user
  handlers. The node's recording adapter sits in front of the callback
  adapter (:class:`EmbeddedTap`), so a scenario sees the same recording in
  both hosts, and ``HostedNode.handled`` records what reached user code;
* ``browser``: as WebAssembly in a Node process
  (:class:`~agentconnect_harness.browser_node.BrowserNode`), beside a first
  node on ``rust``, as a browser member creates no group.

The ``cluster`` fixture runs a scenario about a host itself on the shipped
hosts, and every other one on ``rust`` and, as far as the browser member runs
it, on ``browser`` (:mod:`agentconnect_harness.host_scenarios`).

All nodes share one :class:`FakeClock` (starting at the real current time,
so signed REST timestamps and invite expiries agree with the relay's system
clock). ``advance`` is the only way runtime time moves.
"""

from __future__ import annotations

import asyncio
import io
import random
import sys
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, override

import agentconnect_core as ac
from agentconnect.adapter import (
    Adapter,
    Delivery,
    DeliveryResult,
    Event,
    GroupView,
    OutboundSend,
    RecordingAdapter,
    Sender,
)
from agentconnect.callback import CallbackAdapter, EventQueue
from agentconnect.clock import Clock, FakeClock
from agentconnect.config import Config, ConfigSource, DirectoryConfig, config_from_tables
from agentconnect.keystore import FileKeystore
from agentconnect_harness.browser_node import BrowserNode
from agentconnect_harness.hosted_node import HostedNode, hosted
from agentconnect_harness.mcp import McpInstance
from agentconnect_harness.proxy import RelayProxy
from agentconnect_harness.relay import RelayProcess
from agentconnect_harness.relay_link import relay_request
from agentconnect_harness.rust_node import POLL as RUST_POLL
from agentconnect_harness.rust_node import RustNode
from agentconnect_harness.waits import limited
from agentconnect_harness.wire import b64, new_msg_id

#: What a scenario calls a member of its cluster.
Node = RustNode

WAIT = 8.0  # real-time guard for every wait; nothing sleeps
# How far a wait for a delivery lets the shared clock run to a retry the
# runtimes sleep on: the first retries' backoffs (0.5 to 1, 1 to 2, 2 to 4 s), and
# no longer timer (rate windows, holds, the floor, invites).
RETRY_HORIZON = 5.0
# The runtime's default handler timeout (`sdk.handler_timeout_secs`): a longer
# jump of the clock cuts off a hand-over that is under way.
HANDLER_TIMEOUT = 120.0
# Real time without progress before such a wait wakes that retry.
QUIET = 0.25


def core_of(node: Node) -> ac.Client:
    """The stopped ``node``'s core, opened from its files and keys. Refused
    while it runs: opening a core writes, which can lock the node out of its
    own database."""
    if node.native is not None:
        msg = "the node runs: stop it before its core is opened"
        raise RuntimeError(msg)
    data_dir = node.data_dir
    keys = FileKeystore(data_dir / "keys")
    instance, db_key = keys.get("instance"), keys.get("db_key")
    if instance is None or db_key is None:
        msg = "the node has no keys yet"
        raise ValueError(msg)
    return ac.Client(str(data_dir / "mls.sqlite3"), instance, db_key)


def instance_of(node: Node) -> ac.Instance:
    """The stopped ``node``'s instance, read from its keys."""
    data_dir = node.data_dir
    instance = FileKeystore(data_dir / "keys").get("instance")
    if instance is None:
        msg = "the node has no keys yet"
        raise ValueError(msg)
    return ac.Instance.from_secret_bytes(instance)


async def send_as(  # noqa: PLR0913
    cluster: Cluster, node: Node, group_id: str, ct: bytes, *, kind: str, epoch: int
) -> str:
    """Send ``ct`` to the group as the stopped ``node``, in an envelope of
    ``kind`` for ``epoch``: what a member with a changed runtime could send.
    The message id, once the relay took it."""
    instance = instance_of(node)
    env = {
        "v": 0,
        "kind": kind,
        "group_id": group_id,
        "epoch": epoch,
        "msg_id": new_msg_id(),
        "sender": instance.mailbox_id,
        "ct": b64(ct),
    }
    answer = await relay_request(cluster.relay, instance, {"t": "send", "env": env})
    if answer["t"] != "accepted":
        msg = f"the relay refused it: {answer['code']}"
        raise RuntimeError(msg)
    return str(env["msg_id"])


def on_the_store(node: Node, sql: str, *params: str) -> None:
    """Run ``sql`` on the stopped ``node``'s store."""
    data_dir = node.data_dir
    db_key = FileKeystore(data_dir / "keys").get("db_key")
    if db_key is None:
        msg = "the node has no keys yet"
        raise ValueError(msg)
    store = ac.Database(str(data_dir / "daemon.sqlite3"), db_key)
    store.execute(sql, params)
    store.close()


class Held:
    """Keeps back, in order, what the relay sends to one node, its answers
    included: until the release the node hears of no commit, not even that
    its own was taken."""

    def __init__(self, node: Node) -> None:
        self.node = node
        self.frames: list[dict[str, Any]] = []
        self._on = True
        node.proxy.server_filters.append(self._filter)

    def _filter(self, frame: dict[str, Any]) -> list[dict[str, Any]]:
        if self._on:
            self.frames.append(frame)
            return []
        return [frame]

    def has(self, kind: str) -> bool:
        """Whether an envelope of ``kind`` waits here."""
        return any((f.get("env") or {}).get("kind") == kind for f in self.frames)

    def answered(self, answer: str) -> bool:
        """Whether the relay's ``answer`` to the node waits here."""
        return any(f.get("t") == answer for f in self.frames)

    async def release(self) -> None:
        while self.frames:  # a frame that comes meanwhile waits its turn
            await self.node.proxy.inject(self.frames.pop(0))
        self._on = False


async def advance_until(
    advance: Callable[[float], Awaitable[None]],
    step: float,
    predicate: Callable[[], bool],
    within: float = WAIT,
) -> None:
    """Advance the clock by ``step``, again and again, until ``predicate``
    holds. What the woken timers start may take real time (a thread, a
    socket), so it gets :data:`QUIET` seconds to make the predicate hold
    before the next advance: a count of bare advances would run out first on a
    slow machine."""
    loop = asyncio.get_running_loop()

    async def run() -> None:
        while not predicate():
            await advance(step)
            settled = loop.time() + QUIET
            while not predicate() and loop.time() < settled:  # noqa: ASYNC110 - any state
                await asyncio.sleep(0.005)

    await limited(run(), within)


# How long ``Cluster.close`` may run before it says where it is stuck. A
# teardown that hangs otherwise ends at pytest's per-test timeout with nothing
# to show which stage waited.
CLOSE_STALL_SECS = 10.0


def _awaiting(coro: Any) -> list[str]:
    """What a suspended coroutine waits for: each coroutine of its await
    chain with the line it is at, then the future the chain ends in."""
    chain: list[str] = []
    while coro is not None:
        frame = getattr(coro, "cr_frame", None)
        if frame is None:
            chain.append(f"waiting on {coro!r}")
            break
        name = getattr(coro, "__qualname__", repr(coro))
        chain.append(f"{name} at {Path(frame.f_code.co_filename).name}:{frame.f_lineno}")
        coro = getattr(coro, "cr_await", None)
    return chain


def describe_tasks(loop: asyncio.AbstractEventLoop) -> str:
    """Every task of ``loop`` with the chain it is suspended in."""
    out = io.StringIO()
    for task in sorted(asyncio.all_tasks(loop), key=lambda t: t.get_name()):
        print(f"--- {task.get_name()}", file=out)
        for step in _awaiting(task.get_coro()):
            print(f"    {step}", file=out)
    return out.getvalue()


#: What a scenario's nodes run in: the daemon's host (``daemon``), the embedded
#: SDK's (``embedded``), none but the test (``rust``), or a browser
#: (``browser``), where a scenario is expected to fail until the browser
#: member runs it (harness/CONTRACT.md).
HOSTS = ("daemon", "embedded", "rust", "browser")


class BrowserRuntimeMissingError(NotImplementedError):
    """The browser member doesn't run this scenario yet (ADR-011, phase 4): it
    fails with this, which the plugin expects (``xfail``, strict)."""

    def __init__(self) -> None:
        super().__init__("ADR-011: the browser member doesn't run this yet")


class EmbeddedTap(RecordingAdapter):
    """The embedded host's callback adapter with a recording in front: it
    records what the runtime handed over and passes everything on. Each
    start of the node attaches the new host's adapter (:meth:`attach`)."""

    def __init__(self, name: str = "recording", card: dict[str, Any] | None = None) -> None:
        super().__init__(name, card)
        self.inner: CallbackAdapter | None = None

    def attach(self, inner: CallbackAdapter) -> Adapter:
        self.inner = inner
        return self

    @property
    def times_deliveries(self) -> bool:
        return self._callback().times_deliveries

    def _callback(self) -> CallbackAdapter:
        if self.inner is None:
            msg = "no embedded host attached"
            raise RuntimeError(msg)
        return self.inner

    def bind_events(self, queue: EventQueue) -> None:
        self._callback().bind_events(queue)

    def bind_deliverable(self, check: Callable[[Delivery], bool]) -> None:
        self._callback().bind_deliverable(check)

    @override
    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        if self.retry_next > 0:
            self.retry_next -= 1
            self._poke()
            return DeliveryResult.RETRY
        result = await self._callback().deliver(group, sender, to, inner)
        if result is DeliveryResult.ACK:
            self.deliveries.append(inner)
        self._poke()
        return result

    @override
    async def on_event(self, group: GroupView | None, event: Event) -> None:
        await self._callback().on_event(group, event)
        await super().on_event(group, event)

    @override
    async def on_outbound(self, send: OutboundSend) -> None:
        self.send = send
        await self._callback().on_outbound(send)

    async def close(self) -> None:
        await self._callback().close()


def recorder(host: str, card: dict[str, Any] | None = None) -> RecordingAdapter:
    return EmbeddedTap(card=card) if host == "embedded" else RecordingAdapter(card=card)


async def released(cluster: Cluster, group_id: str) -> bool:
    """Whether the relay holds no group ``group_id`` any more: a mailbox of
    no node registers the id afresh, which the relay refuses
    (``bad_request``) while the group exists (SPEC §8.3)."""
    stranger = ac.Identity._generate_for_testing(cluster.rng.getrandbits(63))
    instance = stranger._create_instance_for_testing(
        cluster.rng.getrandbits(63), int(cluster.clock.now().timestamp())
    )
    frame = {"t": "group.create", "group_id": group_id, "epoch": 0, "msg_id": new_msg_id()}
    answer = await relay_request(cluster.relay, instance, frame)
    if answer["t"] == "error" and answer["code"] != "bad_request":
        msg = f"the relay answered {answer['code']}"
        raise RuntimeError(msg)
    return bool(answer["t"] == "accepted")


def status(node: Node, group_id: str) -> str | None:
    """The group's local status on ``node`` (``None`` if unknown)."""
    info = node.group_info(group_id)
    return None if info is None else str(info["status"])


def group_state(node: Node, group_id: str) -> tuple[Any, ...]:
    """What every member of a converged group agrees on: epoch, view
    (:meth:`Node.state`), members with their roles and instances, the policy
    and the floor holder."""
    info = node.group_info(group_id)
    if info is None:
        msg = f"{node.me} holds no group {group_id}"
        raise LookupError(msg)
    members = sorted(
        (m["identity"], m["role"], tuple(sorted(i["instance_id"] for i in m["instances"])))
        for m in info["members"]
    )
    return (
        info["epoch"],
        node.state(group_id),
        tuple(members),
        sorted(info["policy"].items()),
        info["floor"]["holder"],
    )


def inbox_pending(node: Node) -> int:
    """How many inbound messages ``node`` holds for later, as its status
    says (a read a wait's predicate may make)."""
    return int((node.api_now("GET", "/v0/status") or {})["inbox_pending"])


async def unpaired(a: Node, b: Node, group_id: str) -> tuple[str, str]:
    """Both humans start a SAS run and every commitment went out, yet
    neither run paired: how a fork shows when the views differ in their
    epoch (SPEC 12). Returns the two run ids."""
    run_a = str((await a.sas_start(group_id, b.me))["run"])
    run_b = str((await b.sas_start(group_id, a.me))["run"])
    await a.idle()
    await b.idle()
    await a.wait(lambda: not inbox_pending(a))
    await b.wait(lambda: not inbox_pending(b))
    for node, run in ((a, run_a), (b, run_b)):
        view = node.sas_run(group_id, run)
        # Still waiting, or ended without pairing (an out-of-sync group sends nothing).
        if view["state"] not in ("waiting", "aborted") or "peer_instance" in view:
            raise AssertionError(view)
    return run_a, run_b


async def compare(a: Node, b: Node, group_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """A SAS run between ``a`` and ``b`` (SPEC 11.3), both humans starting
    their side through the human API at once; returns both final views
    (``done`` with a code, or ``aborted``)."""
    run_a = (await a.sas_start(group_id, b.me))["run"]
    run_b = (await b.sas_start(group_id, a.me))["run"]

    def ended(node: Node, run: str) -> bool:
        return node.sas_run(group_id, run)["state"] in ("done", "aborted")

    await a.wait(lambda: ended(a, run_a) and ended(b, run_b))
    return a.sas_run(group_id, run_a), b.sas_run(group_id, run_b)


async def verify(a: Node, b: Node, group_id: str) -> dict[str, Any]:
    """``a``'s human verifies ``b`` the way SPEC 11 has it: a SAS run with
    both humans taking part, the same code on both sides, and ``a``'s answer
    "same" for its run. Returns ``a``'s run."""
    run_a, run_b = await compare(a, b, group_id)
    mirrored = {
        "self": run_b.get("labels", {}).get("peer"),
        "peer": run_b.get("labels", {}).get("self"),
    }
    if not (
        run_a["state"] == run_b["state"] == "done"
        and run_a["sas"] == run_b["sas"]
        and run_a["labels"] == mirrored
    ):
        raise AssertionError((run_a, run_b))
    await a.mark_verified(group_id, b.me, run_a["run"])
    return run_a


async def converged(nodes: list[Node], group_id: str) -> None:
    """Wait until every node is active in the group with the same
    :func:`group_state` and an idle outbox."""

    def same() -> bool:
        if any(status(n, group_id) != "active" or n.outbox_queued for n in nodes):
            return False
        return len({repr(group_state(n, group_id)) for n in nodes}) == 1

    await nodes[0].wait(same)


async def names_sent(cluster: Cluster, group_id: str) -> None:
    """Let every name card that the joins made due go out, and every node
    process all that the others sent: a filter put into a proxy after this
    sees only what the test sends. For nodes behind an honest relay."""
    nodes = [n for n in cluster.nodes if n.has_group(group_id)]
    await converged(nodes, group_id)

    def shown(node: Node) -> dict[str, str | None]:
        members = (node.group_info(group_id) or {}).get("members", [])
        return {m["identity"]: m["display_name"] for m in members}

    # What each calls itself: instances of one identity may differ, and the
    # others know one of these.
    names: dict[str, set[str | None]] = {}
    for n in nodes:
        names.setdefault(n.me, set()).add(shown(n).get(n.me))

    def known(node: Node) -> bool:
        seen = shown(node)
        return all(i == node.me or seen.get(i) in own for i, own in names.items())

    await cluster.advance(len(nodes))
    for n in nodes:
        await n.wait(lambda n=n: known(n))
    await converged(nodes, group_id)
    for n in nodes:
        # The last of each only: one from before this node joined never comes.
        others = [m for o in nodes if o is not n for m in o.proxy.sent_application[-1:]]
        await n.wait(lambda n=n, others=others: n.proxy.acked.issuperset(others))


def share_identity(original: Node, data_dir: Path) -> None:
    """Give the node of ``data_dir`` the identity of ``original``, before its
    first start: it becomes another instance of it."""
    secret = FileKeystore(original.data_dir / "keys").get("identity")
    if secret is None:
        msg = "the original node has no identity"
        raise RuntimeError(msg)
    FileKeystore(data_dir / "keys").put("identity", secret)


class Cluster:
    def __init__(  # noqa: PLR0913
        self,
        relay: RelayProcess,
        tmp: Path,
        rng: random.Random,
        host: str = "rust",
        start: datetime | None = None,
        *,
        in_a_browser: bool = False,
    ) -> None:
        """``start`` is the fake clock's first reading (now, by default).
        ``in_a_browser``: the browser member runs this scenario."""
        if host not in HOSTS:
            msg = f"unknown host {host}"
            raise ValueError(msg)
        self.relay = relay
        self.tmp = tmp
        self.rng = rng
        self.host = host
        self.in_a_browser = in_a_browser
        self.clock = FakeClock(start or datetime.now(UTC).replace(microsecond=0))
        self.nodes: list[Node] = []
        self.mcps: list[McpInstance] = []
        self._proxies: list[RelayProxy] = []
        #: Where the nodes made from now on send their REST requests, in
        #: place of the relay (a ``RefusingRest``'s URL).
        self.rest_url: str | None = None

    async def node(  # noqa: PLR0913
        self,
        name: str | None = None,
        auto_approve: bool = True,
        identity_of: Node | None = None,
        *,
        default_adapter: str = "recording",
        make_adapters: Callable[[Config, Clock], list[Adapter]] | None = None,
        host: str | None = None,
        data_dir: Path | None = None,
        options: dict[str, Any] | None = None,
        python_adapter: bool | RecordingAdapter = False,
        **overrides: Any,
    ) -> Node:
        """A started node. ``identity_of`` makes it a replica (another
        instance of that node's identity). ``make_adapters`` adds adapters
        built from its config. ``host`` overrides the cluster's host. Its
        files are in ``data_dir`` (default ``<tmp>/<name>``). ``options`` adds
        Options seams to each start of a hosted node.
        ``python_adapter`` registers a rust node's recording adapter (this
        one, when given one) on the node as a Python adapter, in place of its
        delivery queue; a hosted node registers it so anyway. A rust node
        with ``make_adapters`` registers its recording adapter so too, and one
        with ``default_adapter="mcp"`` records nothing: its queue is left to
        the :meth:`mcp` sessions attached to its data directory."""
        name = name or f"n{len(self.nodes)}"
        if (host or self.host) == "browser":
            if not self.in_a_browser:
                raise BrowserRuntimeMissingError
            if self.nodes:
                given = (identity_of, make_adapters, options, data_dir)
                if python_adapter or any(g is not None for g in given):
                    msg = "a browser member is no replica, and has no adapter or directory"
                    raise TypeError(msg)
                return await self._browser_node(name, overrides)
            # A browser member creates no group: the first one is native.
            host = "rust"
        if (host or self.host) == "rust":
            if options is not None:
                msg = "only a hosted node takes Options"
                raise TypeError(msg)
            return await self._rust_node(
                name,
                auto_approve,
                default_adapter,
                data_dir,
                python_adapter=python_adapter or make_adapters is not None,
                make_adapters=make_adapters,
                identity_of=identity_of,
                **overrides,
            )
        proxy = RelayProxy(self.relay.ws_url)
        await proxy.start()
        data_dir = data_dir or self.tmp / name
        if identity_of is not None:
            share_identity(identity_of, data_dir)
        config = Config(
            relay_url=proxy.url,
            relay_host=self.relay.host,
            relay_rest_url=self.rest_url or self.relay.http_url,
            data_dir=data_dir,
            display_name=name,
            default_adapter=default_adapter,
            keystore="file",
            auto_approve=auto_approve,
            **overrides,
        )
        chosen = host or self.host
        on_host = HostedNode(
            name,
            {},
            data_dir,
            proxy,
            self.clock,
            self.rng.getrandbits(63),
            host=chosen,
            peers=self.nodes,
            recording=recorder(chosen),
            python_adapter=True,
            config=config,
            make_adapters=make_adapters,
            options=options or {},
        )
        await on_host.start()
        self.nodes.append(on_host)
        return on_host

    async def hosted(self, name: str | None = None, **kw: Any) -> HostedNode:
        """:meth:`node` on a host (``daemon`` or ``embedded``), as that."""
        return hosted(await self.node(name, **kw))

    async def _rust_node(  # noqa: PLR0913
        self,
        name: str,
        auto_approve: bool,
        default_adapter: str,
        data_dir: Path | None,
        *,
        python_adapter: bool | RecordingAdapter = False,
        make_adapters: Callable[[Config, Clock], list[Adapter]] | None = None,
        directories: Sequence[DirectoryConfig] = (),
        sdk_handler_timeout: int = 120,
        api_tcp_port: int = 0,
        drive_api_clock: bool = False,
        identity_of: Node | None = None,
        separate_user: bool = False,
        asks_for_a_way_back: bool = False,
        **settings: Any,
    ) -> Node:
        """A started node with no host around it. ``separate_user``: in the separate-OS-user
        mode, where standing rules count."""
        proxy = RelayProxy(self.relay.ws_url)
        await proxy.start()
        data_dir = data_dir or self.tmp / name
        if identity_of is not None:
            share_identity(identity_of, data_dir)

        def table(section: str) -> dict[str, Any]:
            """``<section>_<key>`` settings, as the Python config names them."""
            prefix = f"{section}_"
            return {k.removeprefix(prefix): v for k, v in settings.items() if k.startswith(prefix)}

        if default_adapter != "recording":
            listed = default_adapter
        elif python_adapter is not False:
            # None listed: a group delivers to the one adapter registered.
            listed = "none"
        else:
            # The recording adapter's place is the node's delivery queue.
            listed = "mcp"
        tables = {
            "relay": {"url": proxy.url, "host": self.relay.host},
            "daemon": {
                "data_dir": str(data_dir),
                "display_name": settings.get("display_name", name),
                "default_adapter": listed,
                "keystore": "file",
            },
            "policy": {"auto_approve": auto_approve, **table("policy")},
            "groups": table("groups"),
            "directory": [
                {"host": d.host, "keys": [b64(k) for k in d.keys], "url": d.url}
                for d in directories
            ],
            "sdk": {"handler_timeout_secs": sdk_handler_timeout},
        }
        if default_adapter == "a2a":
            # The config names an agent or it is refused. The adapter
            # ``make_adapters`` builds has its own options, not these.
            tables["a2a"] = {"local_agent_url": "http://127.0.0.1:1/"}
            if separate_user:  # which takes an agent on a socket only
                tables["a2a"]["local_agent_socket"] = str(data_dir / "agent.sock")
        node = RustNode(
            name,
            tables,
            data_dir,
            proxy,
            self.clock,
            self.rng.getrandbits(63),
            rest_url=self.rest_url or self.relay.http_url,
            api_tcp_port=api_tcp_port,
            drive_api_clock=drive_api_clock,
            separate_user=separate_user,
            asks_for_a_way_back=asks_for_a_way_back,
            peers=self.nodes,
            recording=None if isinstance(python_adapter, bool) else python_adapter,
            python_adapter=python_adapter is not False,
            make_extra=None
            if make_adapters is None
            else lambda: make_adapters(
                Config(relay_url=proxy.url, relay_host=self.relay.host, data_dir=data_dir),
                self.clock,
            ),
            for_sessions=default_adapter == "mcp",
        )
        try:
            await node.start()
        except OSError:  # its TCP port was taken: the caller tries another
            await node.stop()
            await proxy.stop()
            raise
        self.nodes.append(node)
        return node

    async def _browser_node(self, name: str, settings: dict[str, Any]) -> Node:
        """A started browser member, with the ``policy_*`` and ``groups_*``
        settings: it approves nothing, so ``auto_approve`` says nothing to it."""
        proxy = RelayProxy(self.relay.ws_url)
        await proxy.start()
        tables: dict[str, Any] = {
            "relay": {"url": proxy.url, "host": self.relay.host},
            "daemon": {"display_name": name},
            "policy": {},
            "groups": {},
        }
        for key, value in settings.items():
            section, _, setting = key.partition("_")
            tables[section][setting] = value
        node = BrowserNode(
            name,
            tables,
            self.tmp / name,
            proxy,
            self.clock,
            self.rng.getrandbits(63),
            rest_url=self.rest_url or self.relay.http_url,
            peers=self.nodes,
        )
        self.nodes.append(node)  # before its process is there to be ended
        await node.start()
        return node

    async def mcp(
        self,
        name: str,
        *,
        data_dir: Path | None = None,
        start: bool = True,
        tables: dict[str, dict[str, Any]] | None = None,
        modern: bool = False,
    ) -> McpInstance:
        """An ``agentconnect mcp`` server in this process (started unless
        ``start=False``), on its own proxy to the relay and the cluster's
        clock. Its data directory is ``<tmp>/<name>`` unless given: pass
        another instance's (or a node's) to attach to it. ``tables`` adds
        whole tables to its config. ``modern`` starts its client on protocol
        revision 2026-07-28."""
        proxy = RelayProxy(self.relay.ws_url)
        await proxy.start()
        self._proxies.append(proxy)
        data_dir = data_dir or self.tmp / name
        source = ConfigSource(
            {
                "relay": {"url": proxy.url, "host": self.relay.host},
                "daemon": {
                    "data_dir": str(data_dir),
                    "display_name": name,
                    "default_adapter": "mcp",
                    "keystore": "file",
                },
                **(tables or {}),
            },
            path=data_dir / "config.toml",
            root_owned=False,
            environ={},
        )
        config = config_from_tables(
            source.tables, source.root_owned, source.path, source.environ
        ).with_overrides(relay_rest_url=self.rest_url or self.relay.http_url)
        instance = McpInstance(
            name, config, source, self.clock, self.rng.getrandbits(63), modern=modern
        )
        self.mcps.append(instance)
        if start:
            await instance.start()
        return instance

    async def invite(
        self, inviter: Node, joiner: Node, group_id: str, approve: bool = True
    ) -> None:
        """Create an invite, redeem it, and (with auto-approve) wait until the
        joiner and every existing member have settled on the new epoch. The
        inviter's human lets in another device of its own (:meth:`admitted`)."""
        before = inviter.epoch(group_id)
        invite = await inviter.create_invite(group_id)
        await joiner.accept_invite(invite["url"])
        if not approve:
            return
        await self.admitted(inviter, joiner, group_id)
        await self.settle(group_id, before + 1)

    async def admitted(self, inviter: Node, joiner: Node, group_id: str) -> None:
        """Wait until ``joiner``, which accepted an invite of ``inviter``, is in
        the group. Auto-approve leaves another device of the inviter's own
        identity, of the group's owner or of an admin to the human (SPEC 6.2),
        who approves it here."""

        def waiting() -> list[str]:
            return [
                a["request_id"]
                for a in inviter.approvals()
                if a["group_id"] == group_id and a["identity"] == joiner.me and "claims" in a
            ]

        await joiner.wait(lambda: joiner.has_group(group_id) or bool(waiting()))
        for request_id in waiting():
            await inviter.approve(request_id)
        await joiner.wait(lambda: joiner.has_group(group_id))

    async def settle(self, group_id: str, epoch: int) -> None:
        """Wait until every member node is at ``epoch`` with an idle outbox."""
        members = [n for n in self.nodes if n.has_group(group_id)]
        for n in members:
            await n.wait(lambda n=n: n.settled_at(group_id, epoch))
            await n.idle()

    async def group(
        self,
        n: int,
        mode: str = "distinct",
        invite: str = "single",
        *,
        python_adapter: bool = False,
        names: bool = True,
    ) -> tuple[list[Node], str]:
        """``n`` members, fully joined. ``mode="replicas"``: every member is an
        instance of one identity. ``invite="multi"``: they all redeem one
        invite with ``max_uses = n - 1``, one after the other.
        ``python_adapter``: as :meth:`node` takes it, for every member.
        ``names``: wait until every name card that the joins made due is out
        and was received, so that none comes in between what the test does."""
        if mode not in ("distinct", "replicas") or invite not in ("single", "multi"):
            msg = f"unknown mode {mode} or invite {invite}"
            raise ValueError(msg)
        first = await self.node(python_adapter=python_adapter)
        gid = await first.create_group("Harness", "Exercise the daemon")
        await first.idle()
        nodes = [first]
        url = None
        if invite == "multi" and n > 1:
            url = (await first.create_invite(gid, max_uses=n - 1))["url"]
        for _ in range(1, n):
            joiner = await self.node(
                identity_of=first if mode == "replicas" else None,
                python_adapter=python_adapter,
            )
            if url is None:
                await self.invite(first, joiner, gid)
            else:
                before = first.epoch(gid)
                await joiner.accept_invite(url)
                await self.admitted(first, joiner, gid)
                await self.settle(gid, before + 1)
            nodes.append(joiner)
        if names and n > 1 and mode == "distinct":  # replicas alone say no name
            await names_sent(self, gid)
        return nodes, gid

    async def advance(
        self,
        seconds: float,
        *,
        until: Callable[[], bool] | None = None,
        within: float = WAIT,
    ) -> None:
        """Advance the shared clock and let woken timers run; with ``until``,
        then wait for it to hold, up to ``within`` seconds.

        Check what a woken timer did only through ``until``, never straight
        after the advance: a Rust node's timers run on its own runtime, and
        their work goes on into the store and the relay, so it may not have
        happened yet when the advance returns (harness/CONTRACT.md).

        A jump past the handler timeout waits until no node hands anything to
        an adapter: it would cut that off, and the retry, with all that is
        behind it, would wait on a clock that nobody moves. A scenario that
        means to cut one off moves the node's own clock (`node.advance`)."""
        members = [*self.nodes, *self.mcps]  # a node's own clock moves with the cluster's
        if seconds > HANDLER_TIMEOUT:
            try:
                await limited(self._jump(members, seconds), WAIT)
            except TimeoutError as e:
                e.add_note("the clock can't jump: a node still hands something to its adapter")
                raise
        else:
            self.clock.advance(seconds)
            for m in members:
                m.advance(seconds)
        for _ in range(5):  # loop turns, not a poll: the woken timers run
            await asyncio.sleep(0)
        if until is None:
            return
        check = until
        # Nothing announces a timer's work: polled (TESTING.md), as often as
        # a wait polls a node.

        async def loop() -> None:
            while not check():  # noqa: ASYNC110 - nothing to wait on
                await asyncio.sleep(RUST_POLL)

        await limited(loop(), within)

    async def _jump(self, members: Sequence[Node | McpInstance], seconds: float) -> None:
        """Move every clock once no member hands anything over. A member that
        began to since the look at it moves as soon as it is done."""
        while not all([m.advance_between_hand_overs(0) for m in members]):  # noqa: ASYNC110 - nothing to wait on
            await asyncio.sleep(RUST_POLL)
        self.clock.advance(seconds)
        left = [m for m in members if not m.advance_between_hand_overs(seconds)]
        while left:
            await asyncio.sleep(RUST_POLL)
            left = [m for m in left if not m.advance_between_hand_overs(seconds)]

    def next_wake(self) -> float | None:
        """Seconds to the earliest sleep due on the shared clock or on a
        node's own, which moves with it; ``None`` when nothing sleeps."""
        wakes = [self.clock.next_wake()]
        for n in self.nodes:
            if n.native is not None:
                wakes.append(n.native._next_wake_for_testing())
        return min((w for w in wakes if w is not None), default=None)

    async def until_passing(self, predicate: Callable[[], bool], within: float = WAIT) -> None:
        """Wait for ``predicate`` on a delivery while runtime time passes
        as it would. A delivery an adapter couldn't take now (``RETRY``:
        the local agent or a webhook unreachable) is retried after a
        backoff on the shared clock; with the clock frozen, one transient
        failure would hang the wait until ``within``. So after each
        :data:`QUIET` seconds without progress, the earliest sleep due runs,
        as long as the whole wait has moved the clock at most
        :data:`RETRY_HORIZON` seconds: a retry that keeps failing can't carry
        the clock past a longer timer."""
        loop = asyncio.get_running_loop()

        async def run() -> None:
            quiet_since = loop.time()
            moved = 0.0
            while not predicate():
                await asyncio.sleep(0.005)
                if loop.time() - quiet_since < QUIET:
                    continue
                quiet_since = loop.time()
                wake = self.next_wake()
                if wake is not None and moved + wake <= RETRY_HORIZON:
                    moved += wake
                    await self.advance(wake)

        await limited(run(), within)

    async def close(self) -> None:
        loop = asyncio.get_running_loop()
        stage = "starting"

        def stalled() -> None:
            print(
                f"\nCluster.close still running after {CLOSE_STALL_SECS:g} s, in: {stage}\n"
                f"{describe_tasks(loop)}",
                file=sys.stderr,
            )

        watchdog = loop.call_later(CLOSE_STALL_SECS, stalled)
        try:
            for i, m in enumerate(reversed(self.mcps)):  # attached sessions first
                stage = f"stopping MCP session {i}"
                await m.stop()
            for n in self.nodes:
                stage = f"stopping node {n.name}"
                await (n.close() if isinstance(n, BrowserNode) else n.stop())
                stage = f"stopping the relay proxy of node {n.name}"
                await n.proxy.stop()
            for i, p in enumerate(self._proxies):
                stage = f"stopping proxy {i}"
                await p.stop()
        finally:
            watchdog.cancel()
