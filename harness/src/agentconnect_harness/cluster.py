"""N in-process runtimes against one real relay, each behind its own proxy.

Every node is a :class:`~agentconnect.runtime.Runtime`, hosted the way one
of the two hosts hosts it (ADR-005):

* ``daemon``: what ``agentconnectd`` runs, the runtime with the node's
  adapters;
* ``embedded``: what ``AgentConnect.embedded`` runs, the SDK's
  :class:`~agentconnect_sdk.embedded.EmbeddedHost` with its in-process
  callback adapter, its stored deduplication and the SDK's dispatch to user
  handlers. The node's recording adapter sits in front of the callback
  adapter (:class:`EmbeddedTap`), so a scenario sees the same recording in
  both hosts, and :attr:`Node.handled` records what reached user code.

The ``cluster`` fixture runs every scenario once per host.

All nodes share one :class:`FakeClock` (starting at the real current time,
so signed REST timestamps and invite expiries agree with the relay's system
clock). ``advance`` is the only way runtime time moves.
"""

from __future__ import annotations

import asyncio
import io
import random
import sys
from collections.abc import Awaitable, Callable, Collection, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http import HTTPStatus
from pathlib import Path
from typing import Any, cast, override

import agentconnect.runtime as shipped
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
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore
from agentconnect.relay import b64, unb64
from agentconnect.runtime.agent import a2a_text
from agentconnect.runtime.api import ApiServer
from agentconnect.runtime.engine import Engine, Options, new_msg_id
from agentconnect.runtime.errors import error_reply
from agentconnect.sockets import bind_path
from agentconnect.tasks import cancel_and_wait
from agentconnect.tokens import API_TOKEN_FILE, HUMAN_TOKEN_FILE
from agentconnect_harness.hosted_node import HostedNode
from agentconnect_harness.mcp import McpInstance
from agentconnect_harness.proxy import RelayProxy
from agentconnect_harness.python_nodes import PythonEmbeddedHost, PythonRuntime
from agentconnect_harness.relay import RelayProcess, on_free_port
from agentconnect_harness.relay_link import relay_request
from agentconnect_harness.rust_node import POLL as RUST_POLL
from agentconnect_harness.rust_node import ApiCallError, RustNode, socket_request
from agentconnect_sdk import AgentConnect, Group, Message
from agentconnect_sdk import Event as SdkEvent

WAIT = 8.0  # real-time guard for every wait; nothing sleeps
# How far a wait for a delivery lets the shared clock run to a retry the
# runtimes sleep on: the first retries' backoffs (0.5 to 1, 1 to 2, 2 to 4 s), and
# no longer timer (rate windows, holds, the floor, invites).
RETRY_HORIZON = 5.0
# Real time without progress before such a wait wakes that retry.
QUIET = 0.25
# Loop turns a wait gives the adapters' event workers once its predicate
# holds: enough for every healthy adapter that does no I/O, bounded for one
# that fails.
HANDOVER_TURNS = 100
# Real-time guard for an adapter that must not fail and is still working on an
# event after those turns, such as the A2A adapter fetching the agent card over
# HTTP when the group is joined: the wait is for the handover, not for a count
# of loop turns, and ends when the daemon says an event was handed over.
HANDOVER_GUARD = 5.0


def core_of(node: Node | RustNode) -> ac.Client:
    """The stopped ``node``'s core, opened from its files and keys."""
    data_dir = node.data_dir if isinstance(node, RustNode) else node.config.data_dir
    keys = FileKeystore(data_dir / "keys")
    instance, db_key = keys.get("instance"), keys.get("db_key")
    if instance is None or db_key is None:
        msg = "the node has no keys yet"
        raise ValueError(msg)
    return ac.Client(str(data_dir / "mls.sqlite3"), instance, db_key)


def instance_of(node: Node | RustNode) -> ac.Instance:
    """The stopped ``node``'s instance, read from its keys."""
    data_dir = node.data_dir if isinstance(node, RustNode) else node.config.data_dir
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


def on_the_store(node: Node | RustNode, sql: str, *params: str) -> None:
    """Run ``sql`` on the stopped ``node``'s store."""
    data_dir = node.data_dir if isinstance(node, RustNode) else node.config.data_dir
    db_key = FileKeystore(data_dir / "keys").get("db_key")
    if db_key is None:
        msg = "the node has no keys yet"
        raise ValueError(msg)
    store = ac.Database(str(data_dir / "daemon.sqlite3"), db_key)
    store.execute(sql, params)
    store.close()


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

    await asyncio.wait_for(run(), within)


async def handed_over(nodes: list[Node]) -> None:
    """Let the event workers hand over what was recorded: until no running
    node has an event an adapter hasn't accepted. If an event worker is
    still stuck after the guard, that fails the test, unless the scenario
    lets the node's adapters fail (``Node.events_may_fail``: an adapter that
    is down, a held group, a failpoint)."""

    def waiting() -> list[Node]:
        return [
            n
            for n in nodes
            if getattr(n.daemon, "running", False) and n.daemon.store.unnotified_events()
        ]

    for _ in range(HANDOVER_TURNS):  # bounded by loop turns (HANDOVER_TURNS), not a poll
        if not waiting():
            return
        await asyncio.sleep(0)

    def strict() -> list[Node]:
        return [n for n in waiting() if not n.events_may_fail]

    async def settled() -> None:
        while True:
            pulses = [n.daemon._changed for n in nodes if hasattr(n.daemon, "_changed")]
            for pulse in pulses:  # clear before checking: no pulse is lost
                pulse.clear()
            if not strict():
                return
            waits = [asyncio.ensure_future(p.wait()) for p in pulses]
            try:
                await asyncio.wait(waits, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for w in waits:
                    w.cancel()

    try:
        await asyncio.wait_for(settled(), HANDOVER_GUARD)
    except TimeoutError:
        stuck = strict()
        if stuck:
            kinds = sorted({e["type"] for n in stuck for e in n.daemon.store.unnotified_events()})
            msg = f"an event worker is stuck on {[n.name for n in stuck]}: {kinds}"
            raise AssertionError(msg) from None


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


#: The runtimes a scenario runs on: the Python runtime under ``agentconnectd``
#: (``daemon``) and under the embedded SDK (``embedded``), the Rust runtime
#: ADR-011 ports it to (``rust``), and that runtime as WebAssembly, a browser
#: member (``browser``). A scenario runs on ``rust`` once its file is wired
#: to the Rust node, and is expected to fail on ``browser`` until the browser
#: member runs it (harness/CONTRACT.md).
HOSTS = ("daemon", "embedded", "rust", "browser")


class RustRuntimeMissingError(NotImplementedError):
    """The ``rust`` host doesn't run this yet (ADR-011): a scenario in a file
    not wired to the Rust node, or one that asks the node for what it doesn't
    take yet, fails with this, which the plugin expects (``xfail``, strict)."""

    def __init__(self) -> None:
        super().__init__("ADR-011: not run on the Rust node yet")


class BrowserRuntimeMissingError(NotImplementedError):
    """The ``browser`` host has no runtime yet (ADR-011, phase 4): a scenario
    on it fails with this, which the plugin expects (``xfail``, strict)."""

    def __init__(self) -> None:
        super().__init__("ADR-011: the browser member isn't built yet")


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


@dataclass
class Node:
    name: str
    config: Config
    proxy: RelayProxy
    adapter: RecordingAdapter
    clock: FakeClock
    seed: int
    host: str = "daemon"
    #: Built on the Python runtime by the harness, not as the shipped host
    #: builds it (:mod:`agentconnect_harness.python_nodes`).
    on_python: bool = False
    # Serve the local API as the hosts do (scenarios usually build their own).
    serve_api: bool = False
    starts: int = 0
    # Its adapters may fail to take events (handed_over doesn't fail the test).
    events_may_fail: bool = False
    make_adapters: Callable[[Config, Clock], list[Adapter]] | None = None
    # Extra Options seams for every start (e.g. a short door lifetime).
    options: dict[str, Any] = field(default_factory=dict)
    runtime: shipped.Runtime = field(init=False)
    # The node's protocol engine (the runtime's), which scenarios drive.
    daemon: Engine = field(init=False)
    # Embedded host only: the SDK client, and what reached its handlers.
    sdk: AgentConnect | None = None
    handled: list[Message | SdkEvent] = field(default_factory=list)
    # The cluster's nodes (shared): their changes wake this node's waits too.
    peers: list[Node] = field(default_factory=list, repr=False, compare=False)
    _serving: asyncio.Task[None] | None = None

    def _options(self) -> Options:
        # A fresh seed per start: a restarted runtime must not replay the
        # randomness (keys, msg_ids) of its previous run.
        self.starts += 1
        seed = self.seed + self.starts
        return Options(
            testing=Seeded(seed),
            backoff_rng=random.Random(seed),  # noqa: S311
            **self.options,
        )

    def recorder(self, card: dict[str, Any] | None = None) -> RecordingAdapter:
        """A fresh recording adapter for this node's host (set it as
        ``adapter`` and restart), e.g. to send an Agent Card."""
        return recorder(self.host, card)

    def _make(self) -> shipped.Runtime:
        """A runtime on this node's state, constructed but not started (it
        holds the lock and the databases until stopped)."""
        runtime = PythonRuntime if self.on_python else shipped.Runtime
        return runtime(
            self.config,
            adapters=[self.adapter, *self._extra_adapters()],
            clock=self.clock,
            keystore=FileKeystore(self.config.data_dir / "keys"),
            options=self._options(),
            serve_api=self.serve_api,
        )

    def _extra_adapters(self) -> list[Adapter]:
        # Fresh per start: a restarted runtime gets a fresh adapter.
        if self.make_adapters is None:
            return []
        return self.make_adapters(self.config, self.clock)

    async def start(self, *, offline: bool = False) -> None:
        """Start; ``offline``: without waiting for the relay, which is cut."""
        await self._stop_serving()
        if self.host == "embedded":
            await self._start_embedded()
        else:
            self.runtime = self._make()
            await self.runtime.start()
        self.daemon = self.runtime._engine
        if not offline:
            await self.connected()

    async def _start_embedded(self) -> None:
        tap = self.adapter
        if not isinstance(tap, EmbeddedTap):
            msg = "an embedded node records through an EmbeddedTap"
            raise TypeError(msg)
        host = PythonEmbeddedHost(
            self.config,
            extra_adapters=self._extra_adapters(),
            wrap=tap.attach,
            clock=self.clock,
            options=self._options(),
            serve_api=self.serve_api,
            flush=0,
        )
        sdk = AgentConnect.hosted(host)

        async def record(item: Message | SdkEvent, _group: Group | None) -> None:
            self.handled.append(item)

        sdk.on_message(record)
        sdk.on_task(record)
        sdk.on_event(record)
        await sdk.start()
        if host.runtime is None:  # pragma: no cover - start sets it
            msg = "the embedded runtime did not start"
            raise RuntimeError(msg)
        self.sdk, self.runtime = sdk, cast("shipped.Runtime", host.runtime)
        ready = asyncio.Event()
        self._serving = asyncio.ensure_future(sdk.serve(ready=ready))
        await asyncio.wait_for(ready.wait(), WAIT)

    async def _stop_serving(self) -> None:
        if self._serving is not None:
            serving, self._serving = self._serving, None
            await cancel_and_wait(serving)

    async def stop(self) -> None:
        """Stop without any flush (a crash, for the journal)."""
        await self._stop_serving()
        if self.sdk is not None:
            await self.sdk.aclose()
        else:
            await self.runtime.stop(flush=0)
        if self.daemon.running:  # a scenario swapped in an engine of its own
            await self.daemon.stop()

    async def connected(self) -> None:
        await asyncio.wait_for(self.daemon.link.wait_connected(), WAIT)

    async def restart(self) -> None:
        """Kill (stop without any flush) and start again on the same state."""
        await self.stop()
        await asyncio.wait_for(self.proxy.wait_no_sessions(), WAIT)
        await self.start()

    async def wait(self, predicate: Any, within: float = WAIT) -> None:
        """Wait until ``predicate`` holds. It may read any node's state, so
        any node's change pulse wakes it, not only this node's, and so does a
        frame through any node's proxy (what a filter recorded). Then wait
        until the adapters have the events recorded so far (each adapter's
        own worker hands them over), as far as they take them."""

        async def loop() -> None:
            while True:
                nodes = list({id(n): n for n in (self, *self.peers)}.values())
                # A rust host's node in the cluster has no daemon and no
                # pulse: its state is polled (TESTING.md).
                python = [n for n in nodes if not isinstance(n, RustNode)]
                poll = None if len(python) == len(nodes) else RUST_POLL
                engines = [n.daemon for n in python]
                pulses = [e._changed for e in engines if hasattr(e, "_changed")]
                pulses += [n.proxy.changed for n in nodes]
                for pulse in pulses:  # clear before checking: no pulse is lost
                    pulse.clear()
                if predicate():
                    await handed_over(python)
                    return
                waits = [asyncio.ensure_future(p.wait()) for p in pulses]
                try:
                    await asyncio.wait(waits, timeout=poll, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    for w in waits:
                        w.cancel()

        await asyncio.wait_for(loop(), within)

    async def wait_texts(self, group_id: str, n: int) -> list[str]:
        await self.adapter.wait_for(lambda: len(self.adapter.texts(group_id)) >= n, WAIT)
        return self.adapter.texts(group_id)

    async def idle(self) -> None:
        """Wait until the outbox has nothing queued."""
        await self.wait(lambda: not self.daemon.store.outbox())

    @property
    def me(self) -> str:
        return self.daemon.me

    def state(self, group_id: str) -> str:
        """A fingerprint of this node's view of the group (its epoch
        authenticator, through a test-only hook): equal on two nodes that
        share a view. Never a short code; those come from SAS runs
        (:func:`compare`)."""
        return bytes(self.daemon.client._state_fingerprint_for_testing(unb64(group_id))).hex()

    def epoch(self, group_id: str) -> int:
        return int(self.daemon.group_info(group_id)["epoch"])

    @property
    def mailbox(self) -> str:
        """This instance's mailbox id."""
        return str(self.daemon.mailbox)

    def audit(self) -> list[dict[str, Any]]:
        """The audit log's rows, as the human reads them."""
        return self.daemon.store.audit(limit=10_000)

    async def introduce(
        self, group_id: str, identity: str, *, scope: str = "human"
    ) -> dict[str, Any]:
        """Introduce ``identity`` to the other member of this group of two,
        as the human or the agent; a refusal raises :class:`ApiCallError`,
        as the rust host's node does."""
        try:
            return self.daemon.introductions.introduce(group_id, identity, origin=scope)
        except Exception as e:
            raise _api_call_error(e) from e

    async def remove_member(self, group_id: str, identity: str) -> dict[str, Any]:
        """The human removes another member, as the local API's route does;
        a refusal raises :class:`ApiCallError`."""
        members = {m.identity for m in self.daemon.store.members(group_id)}
        if identity not in members or identity == self.daemon.me:
            raise ApiCallError(404, {"code": "not_found", "message": "no such other member"})
        try:
            self.daemon.remove_member(group_id, identity)
        except Exception as e:
            raise _api_call_error(e) from e
        return {"status": "removing"}

    async def set_safety(
        self, group_id: str, changes: dict[str, Any], sender: str | None = None
    ) -> None:
        """The human changes the group's safety policy, for ``sender`` only
        when one is given; a refusal raises :class:`ApiCallError`."""
        try:
            self.daemon.update_safety(group_id, changes, sender)
        except Exception as e:
            raise _api_call_error(e) from e

    async def set_adapters(self, group_id: str, names: list[str]) -> None:
        """The human chooses the adapters the group delivers to; a refusal
        raises :class:`ApiCallError`."""
        try:
            self.daemon.set_adapters(group_id, names)
        except Exception as e:
            raise _api_call_error(e) from e

    def held_messages(self) -> list[dict[str, Any]]:
        """The messages held for this node's human, metadata only."""
        return self.daemon.held_messages()

    async def approve_message(self, hold_id: str) -> None:
        """The human approves a held message; a refusal raises
        :class:`ApiCallError`."""
        try:
            self.daemon.approve_message(hold_id)
        except Exception as e:
            raise _api_call_error(e) from e

    async def reject_message(self, hold_id: str) -> None:
        """The human rejects a held message; a refusal raises
        :class:`ApiCallError`."""
        try:
            await self.daemon.reject_message(hold_id)
        except Exception as e:
            raise _api_call_error(e) from e

    async def remove_instances(
        self, group_id: str, identity: str, instances: list[str]
    ) -> dict[str, Any]:
        """The human removes these instances of a member, one's own replicas
        included; a refusal raises :class:`ApiCallError`."""
        try:
            self.daemon.remove_instances(group_id, identity, instances)
        except Exception as e:
            raise _api_call_error(e) from e
        return {"status": "removing"}

    # SAS is the human's (SPEC 11): these are the human's calls, as the
    # local API's human routes make them.

    async def sas_start(self, group_id: str, identity: str) -> dict[str, Any]:
        """The human starts a SAS run with ``identity``."""
        return self.daemon.sas_start(group_id, identity)

    def sas_run(self, group_id: str, run: str) -> dict[str, Any]:
        """The human's view of a SAS run."""
        return self.daemon.sas_run(group_id, run)

    async def mark_verified(self, group_id: str, identity: str, run: str) -> dict[str, Any]:
        """The human answers "same" for the run it compared."""
        self.daemon.mark_verified(group_id, identity, True, run)
        return {"verified": True}

    async def sas_mismatch(self, group_id: str, run: str | None = None) -> dict[str, Any]:
        """The human says the codes differ."""
        return {"status": await self.daemon.sas_mismatch(group_id, run)}

    async def leave(self, group_id: str, *, scope: str = "human") -> dict[str, Any]:
        """Leave the group as the human or the agent, as the local API's route
        does; a refusal raises :class:`ApiCallError`, as the rust host's node
        does."""
        try:
            return await self.runtime.agent.leave(group_id, human=scope == "human")
        except Exception as e:
            raise _api_call_error(e) from e

    def inbox_state(self, sender: str, msg_id: str) -> str | None:
        """The state of the inbox row under ``(sender, msg_id)``, or ``None``."""
        return self.daemon.store.inbox_state(sender, msg_id)

    def queue_inner(self, group_id: str, kind: str, body: dict[str, Any], **fields: Any) -> str:
        """Queue an inner message past the sender's own checks, with
        ``fields`` replacing the inner message's own: a peer that doesn't
        enforce them. Its ``msg_id``."""
        inner = self.daemon.inner(kind, body, ["*"]) | fields
        msg_id = new_msg_id()
        self.daemon._enqueue("app", group_id, {"inner": inner, "msg_id": msg_id})
        return msg_id

    # What the rust host's node offers too (rust_node.py), so a scenario and
    # the cluster's helpers run on every host.

    @property
    def data_dir(self) -> Path:
        return self.config.data_dir

    @property
    def socket(self) -> Path:
        """Where the node serves its local API (``serve_api``): a configured
        path over the platform's limit is served at a short one derived from
        it, as the CLI and SDK derive it."""
        return bind_path(self.config.socket_path)

    def token(self, scope: str = "human") -> str:
        """The scope's token, read from its file as a client reads it."""
        name = HUMAN_TOKEN_FILE if scope == "human" else API_TOKEN_FILE
        return (self.config.data_dir / name).read_text(encoding="ascii").strip()

    async def request(
        self, method: str, path: str, body: Any = None, *, token: str | None
    ) -> tuple[int, dict[str, Any]]:
        """One request over the node's socket, as a client sends it: the
        answer's status and JSON. The node must serve its local API
        (``serve_api``); it is served on this test's own loop, so a read
        that blocks on it would never be answered."""
        if not self.serve_api:
            msg = f"node {self.name} doesn't serve its local API: start it with serve_api=True"
            raise RuntimeError(msg)
        return await socket_request(self.socket, method, path, body, token=token)

    async def api(
        self, method: str, path: str, body: Any = None, *, scope: str = "human"
    ) -> dict[str, Any]:
        """Call the node's local API with the scope's token; an error
        answer raises :class:`ApiCallError`."""
        status, answer = await self.request(method, path, body, token=self.token(scope))
        if status != HTTPStatus.OK:
            raise ApiCallError(status, answer)
        return answer

    async def status(self) -> dict[str, Any]:
        return await self.api("GET", "/v0/status")

    def approvals(self) -> list[dict[str, Any]]:
        """The join requests and knocks that wait for this node's human."""
        return self.daemon.approvals()

    async def approve(self, request_id: str) -> dict[str, Any]:
        """The human approves a request; a refusal raises :class:`ApiCallError`."""
        try:
            return self.daemon.approve(request_id)
        except Exception as e:
            raise _api_call_error(e) from e

    async def reject(self, request_id: str) -> dict[str, Any]:
        """The human rejects a request; a refusal raises :class:`ApiCallError`."""
        try:
            return self.daemon.reject(request_id)
        except Exception as e:
            raise _api_call_error(e) from e

    async def create_group(
        self, name: str, purpose: str = "", policy: dict[str, Any] | None = None
    ) -> str:
        return self.daemon.create_group(name, purpose, policy)

    async def create_invite(self, group_id: str, **kwargs: Any) -> dict[str, Any]:
        try:
            return await self.daemon.create_invite(group_id, **kwargs)
        except Exception as e:
            raise _api_call_error(e) from e

    async def accept_invite(
        self, url: str, display_name: str | None = None, *, rejoin: str | None = None
    ) -> dict[str, Any]:
        """The human accepts an invite; ``rejoin`` names the group it may
        bring this instance back into."""
        return await self.daemon.accept_invite(url, display_name, rejoin=rejoin)

    async def send(self, group_id: str, body: dict[str, Any], to: list[str] | None = None) -> str:
        """Send ``body`` to the group as the agent; its ``msg_id``."""
        return self.daemon.send_message(group_id, body, to=to)

    @property
    def instance_id(self) -> str:
        """This instance's id."""
        return self.daemon.instance.instance_id_hex

    async def post(self, group_id: str, *, scope: str = "agent", **fields: Any) -> str:
        """Send a message as the agent or the human, with the fields the local
        API's route takes (``text`` or ``body``, ``to``, ``kind``,
        ``reply_to``, ``addressee``, ``instance``); its ``msg_id``. A refusal
        raises :class:`ApiCallError`."""
        try:
            if scope == "agent":
                return str((await self.runtime.agent.send(group_id, **fields))["msg_id"])
            text, body = fields.pop("text", None), fields.pop("body", None)
            if body is None:
                body = a2a_text(group_id, text, human=True)
            msg_id, _ = self.daemon.queue_message(group_id, body, origin="human", **fields)
        except Exception as e:
            raise _api_call_error(e) from e
        return msg_id

    async def grant_floor(
        self, group_id: str, holder: str | None, *, scope: str = "agent"
    ) -> dict[str, Any]:
        """Grant the floor, or release it, as the agent or the human; a
        refusal raises :class:`ApiCallError`."""
        try:
            if scope == "agent":
                return await self.runtime.agent.grant_floor(group_id, holder)
            return self.daemon.grant_floor(group_id, holder, origin="human")
        except Exception as e:
            raise _api_call_error(e) from e

    def has_group(self, group_id: str) -> bool:
        return self.daemon.store.group(group_id) is not None

    def group_info(self, group_id: str) -> dict[str, Any] | None:
        """The group as this node holds it, or ``None``."""
        if not self.has_group(group_id):
            return None
        return self.daemon.group_info(group_id)

    @property
    def link_connected(self) -> bool:
        """Whether the relay link is up, as the daemon's status says it."""
        return bool(self.daemon.link.connected)

    @property
    def outbox_queued(self) -> int:
        """How many outbox rows wait to go, as the daemon's status counts them."""
        return len(self.daemon.store.outbox())

    def settled_at(self, group_id: str, epoch: int) -> bool:
        """At ``epoch`` or past it in the group, or no longer active in it."""
        g = self.daemon.store.group(group_id)
        return g is not None and (g.epoch >= epoch or g.status != "active")

    async def change_policy(self, group_id: str, fields: dict[str, Any]) -> str:
        """The human's policy change: the commit's status."""
        try:
            return self.daemon.change_policy(group_id, fields)
        except Exception as e:
            raise _api_call_error(e) from e

    async def set_role(self, group_id: str, identity: str, role: str) -> str:
        """The human's role change for a member: the commit's status."""
        try:
            return self.daemon.set_role(group_id, identity, role)
        except Exception as e:
            raise _api_call_error(e) from e

    async def transfer_ownership(
        self, group_id: str, identity: str, *, keep_admin: bool = True
    ) -> str:
        """The owner's human hands the group to ``identity``: the commit's status."""
        try:
            return self.daemon.transfer_ownership(group_id, identity, keep_admin=keep_admin)
        except Exception as e:
            raise _api_call_error(e) from e

    def human_events(self, group_id: str, kind: str) -> list[dict[str, Any]]:
        """The data of the human's events of ``kind`` in the group, as
        ``GET /v0/events?group=`` reads them with the human token: a read
        by group never marks them read, so retention is left as it was."""
        return [dict(e["data"]) for e in self.event_rows(group_id) if e["type"] == kind]

    def event_rows(self, group_id: str) -> list[dict[str, Any]]:
        """All the group's events for the human, in order."""
        rows: list[dict[str, Any]] = []
        after = 0
        while batch := self.daemon.store.events(after, group_id=group_id):
            rows += batch
            after = int(batch[-1]["seq"])
        return rows

    def succession(self, group_id: str) -> dict[str, Any]:
        """The group's owner succession as the human reads it."""
        return self.daemon.succession.status(group_id)

    async def succession_vote(
        self, group_id: str, new_owner: str, old_owner: str | None = None
    ) -> dict[str, Any]:
        """The human's vote to replace the owner with ``new_owner``."""
        return self.daemon.succession.vote(group_id, new_owner, old_owner)

    async def succession_withdraw(self, group_id: str) -> str:
        """The human's withdrawal of its votes: the commit's status."""
        return self.daemon.succession.withdraw(group_id)

    async def succession_present(self, group_id: str) -> str:
        """The owner's present commit: its status."""
        return self.daemon.succession.present(group_id)

    def unchecked_commit(
        self,
        group_id: str,
        *,
        adds: list[bytes] | None = None,
        remove_leaves: list[int] | None = None,
        policy: bytes | None = None,
        meta: bytes | None = None,
    ) -> dict[str, Any]:
        """Build a commit with none of the core's checks
        (``Client._commit_unchecked_for_testing``: what a malicious member
        could send) and send it through this node's outbox to the real
        relay. The node's own core merges it; honest members must not."""
        gid = unb64(group_id)
        out = self.daemon.client._commit_unchecked_for_testing(
            gid, adds or [], remove_leaves or [], policy, meta
        )
        self._send_unchecked(group_id, out)
        return out

    def unchecked_succession(
        self, group_id: str, votes: list[bytes], remove_leaves: list[int], policy: bytes
    ) -> dict[str, Any]:
        """A succession commit with none of the core's checks, carrying
        ``votes`` (each a vote's JCS) as its ``ac_succession_votes``, sent
        like :meth:`unchecked_commit`."""
        out = self.daemon.client._succession_commit_unchecked_for_testing(
            unb64(group_id), votes, remove_leaves, policy
        )
        self._send_unchecked(group_id, out)
        return out

    def _send_unchecked(self, group_id: str, out: dict[str, Any]) -> None:
        env = {
            "v": 0,
            "kind": "commit",
            "group_id": group_id,
            "epoch": out["epoch"],
            "msg_id": out["msg_id"],
            "sender": self.daemon.mailbox,
            "routing": out["routing"],
            "ct": b64(out["commit"]),
        }
        self.daemon._enqueue(
            "frame", None, {"frame": {"t": "send", "env": env}, "msg_id": out["msg_id"]}
        )


async def serve_api(node: Node, sockdir: Path) -> ApiServer:
    """Serve ``node``'s runtime on a Unix socket in ``sockdir``. Its tokens
    are in ``node.config.data_dir`` (``api-token``, ``human-token``)."""
    node.config = node.config.with_overrides(api_socket=sockdir / f"{node.name}.sock")
    node.daemon.config = node.config
    server = ApiServer(node.daemon)
    await server.start()
    return server


async def serve_api_tcp(node: Node) -> ApiServer:
    """Serve ``node``'s runtime on a free loopback port, over TLS with the
    certificate it pins in ``node.config.data_dir`` (``server.port``)."""

    async def start(port: int) -> ApiServer:
        node.config = node.config.with_overrides(api_tcp_port=port)
        node.daemon.config = node.config
        server = ApiServer(node.daemon)
        await server.start()
        return server

    return await on_free_port(start)


def api_token(server: ApiServer, scope: str) -> str:
    """The token a caller with ``scope`` presents, read from its file as the
    CLI and agents do (the server keeps only hashes). Any other ``scope`` is
    returned as is, a wrong token."""
    files = {"agent": API_TOKEN_FILE, "human": HUMAN_TOKEN_FILE}
    if scope not in files:
        return scope
    path = server.daemon.config.data_dir / files[scope]
    return path.read_text(encoding="ascii").strip()


def _api_call_error(e: Exception) -> Exception:
    """A Python daemon's refusal as the local API would answer it
    (:class:`ApiCallError`), so a scenario reads a refusal the same way on
    every host; an unexpected error as it is."""
    reply = error_reply(e)
    if reply is None:
        return e
    status, code, message = reply
    return ApiCallError(status, {"code": code, "message": message})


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
    if isinstance(node, RustNode):
        return int((node.api_now("GET", "/v0/status") or {})["inbox_pending"])
    return int(node.daemon.status()["inbox_pending"])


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
        host: str = "daemon",
        start: datetime | None = None,
        *,
        rust_wired: bool = False,
        python_nodes: bool = False,
    ) -> None:
        """``start`` is the fake clock's first reading (now, by default).
        ``rust_wired``: the scenario's file runs on the Rust node; in any
        other, a node on ``rust`` raises :class:`RustRuntimeMissingError`.
        ``python_nodes``: the ``daemon`` and ``embedded`` nodes run the Python
        runtime whatever the shipped hosts run, which every scenario takes
        but the ones about a host itself
        (:mod:`agentconnect_harness.python_nodes`)."""
        if host not in HOSTS:
            msg = f"unknown host {host}"
            raise ValueError(msg)
        self.relay = relay
        self.tmp = tmp
        self.rng = rng
        self.host = host
        self.rust_wired = rust_wired
        self.python_nodes = python_nodes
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
        serve_api: bool = False,
        data_dir: Path | None = None,
        options: dict[str, Any] | None = None,
        python_adapter: bool | RecordingAdapter = False,
        **overrides: Any,
    ) -> Node:
        """A started node. ``identity_of`` makes it a replica (another
        instance of that node's identity). ``make_adapters`` adds adapters
        built from its config. ``host`` overrides the cluster's host;
        ``serve_api`` serves the local API on the node's socket, in
        ``data_dir`` (default ``<tmp>/<name>``) unless ``api_socket`` says
        otherwise. ``options`` adds Options seams to each start.
        ``python_adapter`` registers a rust node's recording adapter (this
        one, when given one) on the node as a Python adapter, in place of its
        delivery queue; a Python host registers it so anyway. A rust node
        with ``make_adapters`` registers its recording adapter so too, and one
        with ``default_adapter="mcp"`` records nothing: its queue is left to
        the :meth:`mcp` sessions attached to its data directory."""
        if (host or self.host) == "browser":
            raise BrowserRuntimeMissingError
        name = name or f"n{len(self.nodes)}"
        if (host or self.host) == "rust":
            if (
                not self.rust_wired
                or options is not None
                or {k for k in overrides if not k.startswith(("policy_", "groups_"))}
                - {
                    "directories",
                    "sdk_handler_timeout",
                    "api_tcp_port",
                    "drive_api_clock",
                    "separate_user",
                }
            ):
                # Not on the rust node yet: a file not wired to it, and
                # Options seams and other config.
                # It always serves its local API, so ``serve_api`` asks for
                # nothing more there.
                raise RustRuntimeMissingError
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
        if not self.python_nodes:
            hosted = HostedNode(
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
            await hosted.start()
            self.nodes.append(cast("Node", hosted))
            return cast("Node", hosted)
        node = Node(
            name,
            config,
            proxy,
            recorder(chosen),
            self.clock,
            self.rng.getrandbits(63),
            host=chosen,
            on_python=self.python_nodes,
            serve_api=serve_api,
            make_adapters=make_adapters,
            options=options or {},
            peers=self.nodes,
        )
        await node.start()
        self.nodes.append(node)
        return node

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
        **settings: Any,
    ) -> Node:
        """A started node on the Rust runtime. Scenarios hold it as a
        ``Node``: it offers the part of one that the wired scenarios use
        (harness/CONTRACT.md). ``separate_user``: in the separate-OS-user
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
                "display_name": name,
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
        self.nodes.append(cast("Node", node))
        return cast("Node", node)

    async def mcp(
        self,
        name: str,
        *,
        data_dir: Path | None = None,
        start: bool = True,
        tables: dict[str, dict[str, Any]] | None = None,
    ) -> McpInstance:
        """An ``agentconnect mcp`` server in this process (started unless
        ``start=False``), on its own proxy to the relay and the cluster's
        clock. Its data directory is ``<tmp>/<name>`` unless given: pass
        another instance's (or a node's) to attach to it. ``tables`` adds
        whole tables to its config."""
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
        instance = McpInstance(name, config, source, self.clock, self.rng.getrandbits(63))
        self.mcps.append(instance)
        if start:
            await instance.start()
        return instance

    async def invite(
        self, inviter: Node, joiner: Node, group_id: str, approve: bool = True
    ) -> None:
        """Create an invite, redeem it, and (with auto-approve) wait until the
        joiner and every existing member have settled on the new epoch."""
        before = inviter.epoch(group_id)
        invite = await inviter.create_invite(group_id)
        await joiner.accept_invite(invite["url"])
        if not approve:
            return
        await joiner.wait(lambda: joiner.has_group(group_id))
        await self.settle(group_id, before + 1)

    async def settle(self, group_id: str, epoch: int) -> None:
        """Wait until every member node is at ``epoch`` with an idle outbox."""
        members = [n for n in self.nodes if n.has_group(group_id)]
        for n in members:
            await n.wait(lambda n=n: n.settled_at(group_id, epoch))
            await n.idle()

    @property
    def python_host(self) -> str | None:
        """The host of a member a scenario drives through the Python
        daemon's own calls, which no local API route offers: ``daemon`` on
        ``rust``, the cluster's own host (``None``) elsewhere.

        None of those calls is behaviour a node lacks; each is test plumbing
        or waits for a harness helper:

        - an Update or a beacon sent now (``daemon.update``, an internal
          ``send_message``): a node sends both on its own timers (the
          cadence Update, freshness's beacons), which a scenario drives
          with ``advance`` once the test node's timers follow the test
          clock; Python has no route for either, so the call goes with the
          Python runtime;
        - a policy change (``daemon.set_policy``): the local API's policy
          route, once both node kinds have a helper for it;
        - standing rules set up through the daemon: a node started with its
          rules on, once the rust host starts one.
        """
        return "daemon" if self.host == "rust" else None

    async def group(  # noqa: PLR0913
        self,
        n: int,
        mode: str = "distinct",
        invite: str = "single",
        *,
        first_host: str | None = None,
        python: Collection[int] = (),
        python_adapter: bool = False,
        serve_api: bool = False,
    ) -> tuple[list[Node], str]:
        """``n`` members, fully joined. ``mode="replicas"``: every member is an
        instance of one identity. ``invite="multi"``: they all redeem one
        invite with ``max_uses = n - 1``, one after the other.
        ``first_host``: the host of the first member, which creates the
        group and invites the others (:attr:`python_host` for one the
        scenario drives through the Python daemon). ``python``: the members,
        by their place in the list, that are on :attr:`python_host`.
        ``python_adapter`` and ``serve_api``: as :meth:`node` takes them, for
        every member."""
        if mode not in ("distinct", "replicas") or invite not in ("single", "multi"):
            msg = f"unknown mode {mode} or invite {invite}"
            raise ValueError(msg)
        first = await self.node(
            host=self.python_host if 0 in python else first_host,
            python_adapter=python_adapter,
            serve_api=serve_api,
        )
        gid = await first.create_group("Harness", "Exercise the daemon")
        await first.idle()
        nodes = [first]
        url = None
        if invite == "multi" and n > 1:
            url = (await first.create_invite(gid, max_uses=n - 1))["url"]
        for i in range(1, n):
            joiner = await self.node(
                identity_of=first if mode == "replicas" else None,
                host=self.python_host if i in python else None,
                python_adapter=python_adapter,
                serve_api=serve_api,
            )
            if url is None:
                await self.invite(first, joiner, gid)
            else:
                before = first.epoch(gid)
                await joiner.accept_invite(url)
                await joiner.wait(lambda j=joiner: j.has_group(gid))
                await self.settle(gid, before + 1)
            nodes.append(joiner)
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
        happened yet when the advance returns (harness/CONTRACT.md)."""
        self.clock.advance(seconds)
        rust = [n for n in self.nodes if isinstance(n, RustNode)]
        for n in rust:
            n.advance(seconds)  # its own clock, moved with the cluster's
        for m in self.mcps:
            m.advance(seconds)  # the same, for the node it hosts
        for _ in range(5):  # loop turns, not a poll: the woken timers run
            await asyncio.sleep(0)
        if until is None:
            return
        check = until
        # Nothing announces a timer's work on every host: polled
        # (TESTING.md), as often as a wait polls a Rust node.
        poll = RUST_POLL if rust else 0.001

        async def loop() -> None:
            while not check():  # noqa: ASYNC110 - nothing to wait on
                await asyncio.sleep(poll)

        await asyncio.wait_for(loop(), within)

    def next_wake(self) -> float | None:
        """Seconds to the earliest sleep due on the shared clock or on a Rust
        node's own, which moves with it; ``None`` when nothing sleeps."""
        wakes = [self.clock.next_wake()]
        for n in self.nodes:
            if isinstance(n, RustNode) and n.native is not None:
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

        await asyncio.wait_for(run(), within)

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
                await n.stop()
                stage = f"stopping the relay proxy of node {n.name}"
                await n.proxy.stop()
            for i, p in enumerate(self._proxies):
                stage = f"stopping proxy {i}"
                await p.stop()
        finally:
            watchdog.cancel()
