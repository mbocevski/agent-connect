"""Which scenarios are about a host itself: its start and stop, its
configuration, the CLI against it, the README quickstart, the SDK's calls.
They run on what ships, the daemon's host and the embedded SDK's
(:class:`~agentconnect_harness.hosted_node.HostedNode`); every other scenario
runs on the node with no host around it."""

from __future__ import annotations

from collections.abc import Mapping

#: Those scenarios: a file (without ``test_`` and ``.py``), and its tests, or
#: ``None`` for all of them.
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


#: The scenarios a browser member runs so far, as above. Every other one is
#: expected to fail on the ``browser`` host (harness/CONTRACT.md).
BROWSER_SCENARIOS: Mapping[str, tuple[str, ...]] = {
    "dead_connection": ("test_a_member_that_joined_notices_it_too",),
    "scenarios": (
        "test_one_to_one_lifecycle",
        "test_restart_mid_conversation_loses_nothing",
    ),
}


def in_a_browser(module: str, test: str) -> bool:
    """Whether the browser member runs the scenario ``test`` of ``module``."""
    name = module.rpartition(".")[2].removeprefix("test_")
    return test in BROWSER_SCENARIOS.get(name, ())


def on_shipped_hosts(module: str, test: str) -> bool:
    """Whether the scenario ``test`` of the file ``module`` (``test_api``) is
    about a host itself."""
    name = module.rpartition(".")[2].removeprefix("test_")
    if name not in HOST_SCENARIOS:
        return False
    tests = HOST_SCENARIOS[name]
    return tests is None or test in tests
