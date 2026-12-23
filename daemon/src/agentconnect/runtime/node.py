"""The runtime's surface over the Rust node (ADR-011, phase 3): the same
:class:`Runtime` and :class:`AgentApi` as the Python runtime's, for a host
that builds one from a :class:`~agentconnect.config.Config`.

The node owns the data directory, the protocol, the policy and the local
API. :class:`AgentApi` calls the node's routes with the agent token, through
the router the socket's clients go through, so what an agent may do is
decided there and nowhere here.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

import agentconnect_core as ac
from agentconnect._node import open_node, to_its_end
from agentconnect._node_adapter import NodeAdapter
from agentconnect.adapter import Adapter
from agentconnect.clock import Clock, SystemClock
from agentconnect.config import ADAPTER_NAMES, Config, ConfigError, ConfigSource, config_tables
from agentconnect.deliveries import DeliveryQueue
from agentconnect.isolation import IsolationError
from agentconnect.keystore import FileKeystore, Keystore, SchemaTooNewError
from agentconnect.runtime.errors import ApiError, error_reply
from agentconnect.runtime.options import STOP_FLUSH_SECS, Options, host_options
from agentconnect.runtime.registry import AdapterRegistry
from agentconnect.sse import SseAdapter
from agentconnect.tokens import API_TOKEN_FILE

__all__ = [
    "STOP_FLUSH_SECS",
    "AdapterRegistry",
    "AgentApi",
    "ApiError",
    "Options",
    "Runtime",
    "error_reply",
    "host_options",
]


#: Calls of the agent under way at once; more wait their turn. A call to a
#: relay that never answers lasts 30 s, so this isn't Python's own number,
#: which is six on two CPUs. A thread starts only when it is needed.
CALLS = 64


def _given(**fields: Any) -> dict[str, Any]:
    """The fields that were given: a route tells one left out from null."""
    return {k: v for k, v in fields.items() if v is not None}


class AgentApi:
    """The agent-scope operations of one node. Every answer has the shape of
    the route's JSON (``docs/api.md``), and a refusal is an
    :class:`ApiError` with the route's status and code. There is no
    human-scope operation: this holds the agent token only."""

    def __init__(self, node: ac.Node, token: str, threads: ThreadPoolExecutor) -> None:
        self._node, self._token, self._threads = node, token, threads

    def _call(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        status, answer = self._node.call(
            method,
            path,
            token=self._token,
            restricted_socket=False,
            body=None if body is None else json.dumps(body).encode(),
        )
        data = json.loads(answer)
        if status != 200:  # noqa: PLR2004
            raise ApiError(status, str(data["code"]), str(data["message"]))
        return data

    async def _request(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """In a thread, as the call blocks until the node answers. A caller that
        is cancelled stops waiting; the node may still do what it asked."""
        if not self._node.is_open:  # and the threads may be gone
            # The loop's turn first: a caller that tries again at once would
            # keep it from everything else, its own cancellation included.
            await asyncio.sleep(0)
            return self._call(method, path, body)  # which the node refuses at once
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._threads, self._call, method, path, body)

    async def status(self) -> dict[str, Any]:
        return await self._request("GET", "/v0/status")

    async def list_groups(self) -> dict[str, Any]:
        return await self._request("GET", "/v0/groups")

    async def create_group(
        self, name: str, purpose: str = "", *, require_verified: bool = False
    ) -> dict[str, Any]:
        """A group this identity owns, with the default policy; the agent may
        only ask for ``require_verified``, which tightens the gate."""
        body: dict[str, Any] = {"name": name, "purpose": purpose}
        if require_verified:
            body["policy"] = {"require_verified": True}
        return await self._request("POST", "/v0/groups", body)

    async def group_info(self, group_id: str) -> dict[str, Any]:
        return await self._request("GET", _group(group_id))

    async def create_invite(
        self,
        group_id: str,
        *,
        ttl_secs: int = 86_400,
        max_uses: int = 1,
        inviter_name: str | None = None,
    ) -> dict[str, Any]:
        body = _given(ttl_secs=ttl_secs, max_uses=max_uses, inviter_name=inviter_name)
        return await self._request("POST", _group(group_id, "invites"), body)

    async def revoke_invite(self, invite_id: str) -> dict[str, Any]:
        return await self._request("DELETE", f"/v0/invites/{quote(invite_id, safe='')}")

    async def inspect_invite(self, url: str) -> dict[str, Any]:
        return await self._request("POST", "/v0/invites/inspect", {"url": url})

    async def accept_invite(self, url: str, display_name: str | None = None) -> dict[str, Any]:
        body = _given(url=url, display_name=display_name)
        return await self._request("POST", "/v0/invites/accept", body)

    async def set_policy(self, group_id: str, *, require_verified: bool) -> dict[str, Any]:
        """Only ``require_verified``, and only on: turning it off is refused
        with ``403 human_only`` (SPEC 10.4)."""
        body = {"require_verified": require_verified}
        return await self._request("POST", _group(group_id, "policy"), body)

    async def grant_floor(self, group_id: str, holder: str | None) -> dict[str, Any]:
        """Grant the floor of a ``moderated`` group to a member, or release
        it (``None``), as the agent (SPEC 9.3)."""
        return await self._request("POST", _group(group_id, "floor"), {"holder": holder})

    async def send(  # noqa: PLR0913
        self,
        group_id: str,
        body: dict[str, Any] | None = None,
        *,
        text: str | None = None,
        to: Sequence[str] = ("*",),
        kind: str = "a2a.message",
        reply_to: Sequence[str] | None = None,
        addressee: Sequence[str] | None = None,
        instance: str | None = None,
    ) -> dict[str, Any]:
        """Send as the agent (SPEC 7.2/10.3)."""
        if body is None and text is None:
            raise ApiError(400, "bad_request", "give text or body")
        fields = _given(
            body=body,
            # ``body`` wins over ``text``, as the Python runtime takes them.
            text=text if body is None else None,
            to=list(to),
            kind=kind,
            reply_to=None if reply_to is None else list(reply_to),
            addressee=None if addressee is None else list(addressee),
            instance=instance,
        )
        return await self._request("POST", _group(group_id, "messages"), fields)

    async def leave(self, group_id: str) -> dict[str, Any]:
        """Leave a group; ``409 human_decides`` while the owner's close waits
        for the human's answer (SPEC 7.3)."""
        return await self._request("POST", _group(group_id, "leave"))

    async def approvals(self) -> dict[str, Any]:
        """The agent's own held sends."""
        return await self._request("GET", "/v0/approvals")

    async def safety(self, group_id: str) -> dict[str, Any]:
        """The group's safety settings (read only)."""
        return await self._request("GET", _group(group_id, "safety"))

    async def listing_status(self) -> dict[str, Any]:
        return await self._request("GET", "/v0/listing")

    async def withdraw_listing(self) -> dict[str, Any]:
        """Allowed to the agent: it only reduces exposure (SPEC 13.2.3)."""
        return await self._request("POST", "/v0/listing/withdraw", {})

    async def directory_search(
        self, directory: str | None = None, q: str | None = None, skill: str | None = None
    ) -> dict[str, Any]:
        body = _given(directory=directory, q=q, skill=skill)
        return await self._request("POST", "/v0/listings/search", body)

    async def knock_inspect(
        self, listing: str, *, domain_check: bool | None = None
    ) -> dict[str, Any]:
        body = _given(listing=listing, domain_check=domain_check)
        return await self._request("POST", "/v0/knocks/inspect", body)

    async def knock(
        self,
        listing: str,
        *,
        listing_sha256: str | None = None,
        display_name: str | None = None,
        note: str | None = None,
        domain_check: bool | None = None,
    ) -> dict[str, Any]:
        """Knock on a listing (SPEC 6.6.2); ``403 human_only`` when
        ``knock.agent_may_knock`` is off."""
        body = _given(
            listing=listing,
            listing_sha256=listing_sha256,
            display_name=display_name,
            note=note,
            domain_check=domain_check,
        )
        return await self._request("POST", "/v0/knocks", body)

    async def knocks(self) -> dict[str, Any]:
        return await self._request("GET", "/v0/knocks")

    async def events(self, after: int = 0, group_id: str | None = None) -> dict[str, Any]:
        """Events in order, as the agent sees them (SPEC 10.2)."""
        query = urlencode(_given(after=after, group=group_id))
        return await self._request("GET", f"/v0/events?{query}")


def _group(group_id: str, what: str = "") -> str:
    path = f"/v0/groups/{quote(group_id, safe='')}"
    return f"{path}/{what}" if what else path


def _source(config: Config) -> ConfigSource:
    """What the node reads ``config`` from. Adapters it doesn't set up (an
    in-process host's own) are left out, with the list they are in: the node
    is told them as it starts (:func:`_delivers_to`)."""
    if not _in_config(config):
        config = config.with_overrides(default_adapter="none", adapters=())
    # No key says it; open_node hands it to a test node by itself.
    tables, environ = config_tables(config.with_overrides(relay_rest_url=None))
    # Every path in the tables is absolute, so the file's own only names it.
    path = config.data_dir / "config.toml"
    return ConfigSource(tables, path, config.config_root_owned, environ)


#: The adapters the node has of its own: the delivery queue and the event
#: stream. The config's list says whether they run.
NODES_OWN = ("mcp", "sse")


def _faces(adapters: AdapterRegistry) -> list[NodeAdapter]:
    """The host's adapters as the node takes them. ``ValueError`` for one it
    can't run, the Python runtime's delivery queue and event stream among
    them: the node would never deliver to those."""
    for name, adapter in adapters.items():
        if isinstance(adapter, (DeliveryQueue, SseAdapter)):
            listed = "sse" if isinstance(adapter, SseAdapter) else "mcp"
            msg = (
                f"adapter {name!r} can't be passed in: the node runs its own "
                f"when daemon.adapters lists {listed!r}"
            )
            raise ValueError(msg)
    return [NodeAdapter(a) for a in adapters.values()]


def _in_config(config: Config) -> bool:
    """Whether ``config`` sets up every adapter it lists, as a config file
    has to. It doesn't set up a webhook or A2A adapter that the host brings,
    with options of its own."""
    known = set(ADAPTER_NAMES)
    if config.webhook_url is None and config.webhook_socket is None:
        known.discard("webhook")
    if not config.a2a_enabled:
        known.discard("a2a")
    return set(config.adapter_names) <= known


def _delivers_to(config: Config, adapters: AdapterRegistry) -> list[str] | None:
    """Where a group delivers unless pinned, for what the config the node
    reads can't say; ``None`` where it does. Listed adapters that don't run
    are the node's to skip, and a group none of whose adapters runs is held
    there, never sent elsewhere. A list with a host's own name in it must
    have one that runs (``ValueError``)."""
    listed = config.adapter_names
    if not listed:
        # The first the host registered: with no list, the node runs none of its own.
        return [n for n, a in adapters.items() if not getattr(a, "restricted", False)][:1]
    if _in_config(config):
        return None
    if not (runs := [n for n in listed if n in adapters or n in NODES_OWN]):
        msg = f"none of the adapters a group delivers to is registered: {', '.join(listed)}"
        raise ValueError(msg)
    return runs


def _check_keystore(config: Config, keystore: Keystore | None) -> None:
    """The node opens the keystore the config names. One handed over is
    accepted only when it is that one, never quietly left unused."""
    if keystore is None:
        return
    named = config.data_dir / "keys"
    if (
        config.keystore == "file"
        and isinstance(keystore, FileKeystore)
        and keystore._dir.resolve() == named.resolve()
    ):
        return
    msg = "the node opens the keystore the config names (daemon.keystore), no other"
    raise ValueError(msg)


class Runtime:
    """One runtime on the Rust node. ``async with Runtime(config) as rt:`` or
    :meth:`start` and :meth:`stop`.

    Construction takes the data-directory lock (``DataDirLockedError`` if
    another runtime holds it) and opens the keys and both databases;
    :meth:`start` starts the node, then serves the local API.
    """

    def __init__(  # noqa: PLR0913
        self,
        config: Config,
        *,
        adapters: Iterable[Adapter] = (),
        clock: Clock | None = None,
        keystore: Keystore | None = None,
        options: Options | None = None,
        serve_api: bool = True,
    ) -> None:
        self.config = config
        self.adapters = AdapterRegistry(adapters)
        _faces(self.adapters)  # what the node refuses, before it opens
        options = host_options(options)
        clock = clock or SystemClock()
        if options.testing is None and not isinstance(clock, SystemClock):
            msg = "a clock of the host's own is for tests only: the node reads the system's"
            raise ValueError(msg)
        _check_keystore(config, keystore)
        try:
            self._node = open_node(
                config, _source(config), clock, options, holder=options.lock_owner
            )
        except ac.IsolationError as e:
            raise IsolationError(str(e)) from None
        except ac.SchemaTooNewError as e:
            raise SchemaTooNewError(e.path, e.found, e.known) from None
        except ValueError as e:
            raise ConfigError(str(e)) from None
        token = (config.data_dir / API_TOKEN_FILE).read_text(encoding="ascii").strip()
        # Not the loop's default threads: the host's own blocking work may
        # keep all of those busy.
        self._calls = ThreadPoolExecutor(CALLS, thread_name_prefix="agentconnect-api")
        self.agent = AgentApi(self._node, token, self._calls)
        self._serve_api = serve_api
        self._address: Path | str | None = None
        self._started = False
        self._stopped = False
        self._loop_ends = self._at_the_loops_end()

    @property
    def running(self) -> bool:
        return self._started and self._node.is_open

    @property
    def api_address(self) -> Path | str | None:
        """The local API's socket path (or ``https://127.0.0.1:<port>``)
        once started; ``None`` before, or when the API isn't served."""
        return self._address

    @property
    def handled(self) -> ac.HandledIds:
        """The ids an in-process agent's handlers finished with. Take it
        while the runtime is open: it answers until the databases close."""
        return self._node.handled

    def status(self) -> dict[str, Any]:
        """The agent-scope status (what ``GET /v0/status`` answers the agent
        token)."""
        return self.agent._call("GET", "/v0/status")

    async def start(self) -> None:
        """Start the node, then serve the local API. If this fails,
        everything is released again and the error propagates."""
        if self._started:
            msg = "a runtime starts once"
            raise RuntimeError(msg)
        self._started = True
        self.adapters.close()
        try:
            await anext(self._loop_ends)
            listed = self.config.adapter_names
            await self._node.start_with_adapters(
                _faces(self.adapters),
                deliveries="mcp" in listed,
                sse="sse" in listed,
                deliver_to=_delivers_to(self.config, self.adapters),
            )
            if self._serve_api:
                self._node.serve()
                address = self._node.address
                if address is not None:
                    self._address = address if address.startswith("https://") else Path(address)
        except BaseException:
            await self.stop(flush=0)
            raise

    async def _at_the_loops_end(self) -> AsyncGenerator[None]:
        """Stops a runtime its host left open: ``asyncio.run`` closes the
        generators still open on its loop as it ends. Python's exit then
        doesn't wait for a call that waits for a relay, as it does for the
        call's thread, before any ``atexit`` hook."""
        try:
            yield
        finally:
            await self.stop(flush=0, grace=0)

    async def stop(self, *, flush: float = STOP_FLUSH_SECS, grace: float | None = None) -> None:
        """Stop the local API and the node, and release the lock. What hasn't
        gone out stays in the encrypted outbox for the next start. Deliveries
        still running after the flush get ``grace`` seconds to finish
        (``None``: the node's own 5) before they are cancelled. Idempotent.
        It stops even if the caller is cancelled meanwhile; that cancellation
        propagates once the lock is released. A time that is no number of
        seconds is a ``ValueError``, and the runtime goes on."""
        if self._stopped:
            return
        ended = self._node.stop(flush=flush, grace=grace)  # refuses it first
        self._stopped = True
        try:
            await to_its_end(ended)
        finally:
            self._address = None
            if not self._node.is_open:
                self._calls.shutdown(wait=False)

    async def __aenter__(self) -> Runtime:
        await self.start()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.stop()
