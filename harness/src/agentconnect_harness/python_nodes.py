"""Nodes the harness builds on the Python runtime itself, whichever runtime
the shipped hosts run (the daemon, ``AgentConnect.embedded``).

Most scenarios drive the Python runtime's engine and read its store. They
keep checking the Python runtime while the hosts move to the Rust node one by
one, so the harness doesn't take the runtime from the hosts there. This module
goes away with the Python runtime.

It is part of the harness only: nothing here, and no setting a scenario
makes, can choose the runtime of an installed host.

A scenario about a host itself (its start and stop, its configuration, the
CLI against it, the README quickstart, the SDK's calls) must run on what
ships. :data:`HOST_SCENARIOS` lists those: their nodes are built as the
shipped hosts build theirs, and their names say ``[daemon]`` or
``[embedded]``, where every other scenario says ``[python-daemon]`` or
``[python-embedded]``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, cast, override

from agentconnect.runtime import (
    STOP_FLUSH_SECS,
    CallbackAdapter,
    DataDirLockedError,
    NodeRuntime,
    SchemaTooNewError,
)

# Not the package's name for it, which is what the shipped hosts run.
from agentconnect.runtime.runtime import Runtime as PythonRuntime
from agentconnect_sdk.embedded import (
    ADAPTER_NAME,
    Dispatch,
    EmbeddedHost,
    LockedError,
    Release,
    TooNewError,
    _BusyError,
)

#: The scenarios about a host itself: a file (without ``test_`` and ``.py``),
#: and its tests, or ``None`` for all of them.
HOST_SCENARIOS: Mapping[str, tuple[str, ...] | None] = {
    "api": (
        "test_daemon_run_serves_until_signalled",
        "test_daemon_run_starts_the_a2a_adapter",
    ),
    "cli_lifecycle": None,
    "embedded": None,
    "embedded_killed": None,
    "embedded_lifecycle": None,
    "examples": None,
    "headless": None,
    "instance_hint": ("test_an_sdk_reply_triggers_only_the_instance_that_asked",),
    "readme": None,
    "replica_provisioning": (
        "test_a_replica_provisioned_by_the_cli_joins_by_a_replica_invite_and_is_removed",
    ),
    "safety_policy": (
        "test_scope_and_framing_reach_the_webhook_and_the_sdk",
        "test_scope_and_framing_reach_the_event_stream",
    ),
    "sdk_attach_fallback": None,
    "sdk_modes": None,
    "sdk_task_followup": None,
    "slow_agents": None,
    "sdk_stop": None,
}


def on_shipped_hosts(module: str, test: str) -> bool:
    """Whether the scenario ``test`` of the file ``module`` (``test_api``) is
    about a host itself."""
    name = module.rpartition(".")[2].removeprefix("test_")
    if name not in HOST_SCENARIOS:
        return False
    tests = HOST_SCENARIOS[name]
    return tests is None or test in tests


def host_label(host: str, *, shipped: bool) -> str:
    """How a scenario's name gives its host: a node the harness builds on the
    Python runtime says so."""
    return host if shipped or host not in {"daemon", "embedded"} else f"python-{host}"


class PythonEmbeddedRuntime(PythonRuntime):
    """The Python runtime, stopped as the host stops the node."""

    @override
    async def stop(self, *, flush: float = STOP_FLUSH_SECS, grace: float | None = None) -> None:
        """It gives no delivery a grace: it cancels them after the flush."""
        await super().stop(flush=flush)


class PythonEmbeddedHost(EmbeddedHost):
    """The SDK's embedded host with the Python runtime under it. Its start is
    a copy of the host's, since the host gives no choice of runtime."""

    @override
    async def _start(self, dispatch: Dispatch, release: Release | None) -> None:
        async def on_payload(payload: dict[str, Any]) -> None:
            if await dispatch(payload) == "busy":
                raise _BusyError

        adapter = CallbackAdapter(
            on_payload,
            on_payload,
            self._clock,
            name=ADAPTER_NAME,
            timeout=self.config.sdk_handler_timeout,
            on_abandon=release,
            rng=self._options.backoff_rng,
        )
        registered = adapter if self._wrap is None else self._wrap(adapter)
        # Single-adapter: its groups deliver to one adapter, in-process unless
        # the config names one of the extra adapters, whatever it lists for a
        # separate daemon (another extra adapter only where pinned).
        names = {registered.name, *(a.name for a in self._extra)}
        one = self.config.default_adapter
        config = self.config.with_overrides(
            default_adapter=one if one in names else registered.name, adapters=()
        )
        try:
            runtime = PythonEmbeddedRuntime(
                config,
                adapters=[registered, *self._extra],
                clock=self._clock,
                options=self._options,
                serve_api=self._serve_api,
            )
        except DataDirLockedError as e:
            msg = f"{e}. Use another name or data_dir for a second agent."
            raise LockedError(msg, e.holder) from None
        except SchemaTooNewError as e:
            raise TooNewError(str(e)) from None
        await runtime.start()  # stops it again itself if this fails
        self._runtime, self._adapter = cast(NodeRuntime, runtime), adapter
        self._stopped.clear()
