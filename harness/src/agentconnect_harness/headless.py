"""A daemon node with the SDK in front of it, for headless-agent tests.

``headless(cluster, name, sockdir)`` starts a daemon that delivers to a webhook
(or its event stream), and returns an :class:`~agentconnect_sdk.AgentConnect`
on its local API with the API token only.
The SDK reads the cluster's fake clock, so signature skew tracks daemon time.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, cast

from agentconnect.adapter import Adapter
from agentconnect.clock import Clock
from agentconnect.config import Config
from agentconnect.sockets import receiver_async_transport
from agentconnect.webhook import SOCKET_URL, WebhookAdapter
from agentconnect_harness.cluster import Cluster
from agentconnect_harness.hosted_node import HostedNode
from agentconnect_sdk import AgentConnect
from agentconnect_sdk.receiver import WebhookReceiver

UNREACHABLE = "http://127.0.0.1:1/"  # nothing listens: the webhook is "down"


@dataclass
class Headless:
    node: HostedNode
    sdk: AgentConnect
    mode: str
    receiver: WebhookReceiver | None = None
    hook_socket: Path | None = None  # the receiver's Unix socket, if on one

    @property
    def socket(self) -> Path:
        """The Unix socket the daemon's local API is served on."""
        return self.node.socket

    async def stop(self) -> None:
        """Stop the daemon and its API; the SDK's client stays."""
        await self.node.stop()

    async def start(self) -> None:
        """Start the daemon and its API again on the same state."""
        await self.node.start()

    async def up(self) -> None:
        """Start the SDK's webhook server and point the daemon at it."""
        if self.hook_socket is not None:
            self.receiver = self.sdk.webhook_receiver(path=self.hook_socket)
            await self.receiver.start()
            return
        self.receiver = self.sdk.webhook_receiver(port=0)
        await self.receiver.start()
        self.hook.url = f"http://127.0.0.1:{self.receiver.address[1]}/"

    async def down(self) -> None:
        """Stop the webhook server (the daemon sees connection refused)."""
        if self.receiver is not None:
            if self.hook_socket is None:
                self.hook.url = UNREACHABLE  # nothing new reaches the receiver while it closes
            await self.hook.drain()  # requests already sent finish first
            await self.receiver.close()
            self.receiver = None

    @property
    def hook(self) -> WebhookAdapter:
        return cast("WebhookAdapter", self.node.runtime.adapters["webhook"])

    async def close(self) -> None:
        await self.down()
        await self.sdk.aclose()


async def headless(  # noqa: PLR0913
    cluster: Cluster,
    name: str,
    sockdir: Path,
    mode: Literal["webhook", "sse"] = "webhook",
    *,
    auto_approve: bool = True,
    started: bool = True,
    hook_socket: bool = False,
    tcp: bool = False,
    **config: Any,
) -> Headless:
    """``started=False`` leaves the webhook unreachable until :meth:`Headless.up`.
    ``hook_socket=True`` puts the webhook receiver on a Unix socket in
    ``sockdir``, checked by its server's user. ``tcp=True`` serves the API on a
    loopback port (TLS) instead of a socket."""
    secret = secrets.token_urlsafe(16)
    hook_path = sockdir / f"{name}-hook.sock" if hook_socket else None

    def adapters(config: Config, clock: Clock) -> list[Adapter]:
        if mode == "sse":
            return []  # the node streams its own
        if hook_path is not None:
            transport = receiver_async_transport(hook_path, {os.geteuid()})
            return [WebhookAdapter(SOCKET_URL, secret, clock, transport=transport)]
        if config.webhook_url is None:
            msg = "the webhook adapter needs a callback_url"
            raise ValueError(msg)
        return [WebhookAdapter(config.webhook_url, secret, clock)]

    node = await cluster.node(
        name,
        auto_approve=auto_approve,
        default_adapter=mode,
        make_adapters=adapters,
        webhook_url=UNREACHABLE if mode == "webhook" else None,
        **config,
    )
    if not isinstance(node, HostedNode):
        msg = "a headless agent is a scenario about a host itself"
        raise TypeError(msg)
    if tcp:
        await node.serve_tcp()
    sdk = AgentConnect(
        data_dir=node.config.data_dir,
        tcp_port=node.config.api_tcp_port if tcp else None,
        webhook_secret=secret,
        clock=lambda: cluster.clock.unix_millis() / 1000,
    )
    out = Headless(node, sdk, mode, hook_socket=hook_path)
    if started and mode == "webhook":
        await out.up()
    return out
