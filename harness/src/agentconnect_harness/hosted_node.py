"""The hosts in a cluster as they ship, the daemon and the embedded SDK, on the Rust node
(harness/CONTRACT.md).

It offers scenarios what :class:`~agentconnect_harness.rust_node.RustNode`
does, over the node's local API, and nothing of the Python engine: a
scenario that needs that can't run on it.
"""

from __future__ import annotations

import asyncio
import random
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, override

from agentconnect.adapter import Adapter
from agentconnect.clock import Clock
from agentconnect.config import Config
from agentconnect.deliveries import DeliveryQueue
from agentconnect.identity import Seeded
from agentconnect.runtime import NodeRuntime, Options
from agentconnect.sockets import bind_path
from agentconnect.sse import SseAdapter
from agentconnect.tasks import cancel_and_wait
from agentconnect_harness.relay import on_free_port
from agentconnect_harness.rust_node import RustNode, _wait
from agentconnect_sdk import AgentConnect
from agentconnect_sdk.embedded import EmbeddedHost


@dataclass
class HostedNode(RustNode):
    """A node of the daemon or of the embedded SDK (``host``)."""

    config: Config = field(kw_only=True)
    make_adapters: Callable[[Config, Clock], list[Adapter]] | None = None
    options: dict[str, Any] = field(default_factory=dict)
    #: The adapters :attr:`make_adapters` built for the running host, by name.
    extra: dict[str, Adapter] = field(default_factory=dict)
    starts: int = 0
    runtime: NodeRuntime = field(init=False)
    #: Embedded host only: the SDK client, and what reached its handlers.
    sdk: AgentConnect | None = None
    handled: list[Any] = field(default_factory=list)
    _serving: asyncio.Task[None] | None = None

    @override
    def __post_init__(self) -> None:
        if self.recording is None:
            msg = "a hosted node records through its recording adapter"
            raise TypeError(msg)
        self.adapter = self.recording

    @property
    @override
    def socket(self) -> Path:
        return bind_path(self.config.socket_path)

    async def serve_tcp(self) -> None:
        """Start again with the local API on a free loopback port, over TLS
        (``config.api_tcp_port``), as the host reads it from its config."""
        await self.stop()
        await asyncio.wait_for(self.proxy.wait_no_sessions(), _wait())

        async def start(port: int) -> None:
            self.config = self.config.with_overrides(api_tcp_port=port)
            self.api_tcp_port = port
            await self.start()

        await on_free_port(start)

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

    def _extra_adapters(self) -> list[Adapter]:
        made = [] if self.make_adapters is None else self.make_adapters(self.config, self.clock)
        # Those are the Python runtime's: the node runs its own, as the config lists them.
        made = [a for a in made if not isinstance(a, (DeliveryQueue, SseAdapter))]
        self.extra = {a.name: a for a in made}
        return made

    @override
    async def start(self, *, offline: bool = False) -> None:
        """Start; ``offline``: without waiting for the relay, which is cut."""
        if self.host == "embedded":
            await self._start_embedded()
        else:
            self.runtime = NodeRuntime(
                self.config,
                adapters=[self.adapter, *self._extra_adapters()],
                clock=self.clock,
                options=self._options(),
            )
            await self.runtime.start()
        self.native = self.runtime._node
        if not offline:
            await self.connected()

    async def _start_embedded(self) -> None:
        from agentconnect_harness.cluster import EmbeddedTap  # noqa: PLC0415 (a cycle)

        tap = self.adapter
        if not isinstance(tap, EmbeddedTap):
            msg = "an embedded node records through an EmbeddedTap"
            raise TypeError(msg)
        host = EmbeddedHost(
            self.config,
            extra_adapters=self._extra_adapters(),
            wrap=tap.attach,
            clock=self.clock,
            options=self._options(),
            flush=0,
        )
        sdk = AgentConnect.hosted(host)

        async def record(item: Any, _group: Any) -> None:
            self.handled.append(item)

        sdk.on_message(record)
        sdk.on_task(record)
        sdk.on_event(record)
        await sdk.start()
        runtime = host.runtime
        if runtime is None:  # pragma: no cover - start sets it
            msg = "the embedded runtime did not start"
            raise RuntimeError(msg)
        self.sdk, self.runtime = sdk, runtime
        ready = asyncio.Event()
        self._serving = asyncio.ensure_future(sdk.serve(ready=ready))
        await asyncio.wait_for(ready.wait(), _wait())

    async def _stop_serving(self) -> None:
        if self._serving is not None:
            serving, self._serving = self._serving, None
            await cancel_and_wait(serving)

    @override
    async def stop(self) -> None:
        """Stop without any flush."""
        self.native = None
        await self._stop_serving()
        if self.sdk is not None:
            await self.sdk.aclose()
        elif hasattr(self, "runtime"):
            await self.runtime.stop(flush=0)

    @override
    async def restart(self) -> None:
        """Stop without any flush and start again on the same state."""
        await self.stop()
        await asyncio.wait_for(self.proxy.wait_no_sessions(), _wait())
        await self.start()
