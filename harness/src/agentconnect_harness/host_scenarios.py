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
#: expected to fail on the ``browser`` host (harness/CONTRACT.md). Only one in
#: which that member, and not the native first one, does what is tested belongs
#: here: the rest would pass without saying anything about it.
BROWSER_SCENARIOS: Mapping[str, tuple[str, ...]] = {
    "browser_host": (
        "test_its_person_answers_an_owner_who_asks_everyone_to_leave",
        "test_what_only_a_person_sees_is_never_taken_for_absent",
    ),
    "dead_connection": ("test_a_member_that_joined_notices_it_too",),
    "freshness": (
        "test_a_beacon_dated_ahead_doesnt_count_and_the_human_is_told",
        "test_a_member_that_joins_starts_stale_and_beacons",
        "test_a_restart_doesnt_make_a_lapsed_group_fresh",
        "test_a_withheld_removal_makes_the_held_member_stale",
        "test_an_honest_group_stays_fresh_across_a_commit",
        "test_an_offline_peer_makes_a_small_group_stale_until_it_returns",
        "test_hoarded_beacons_released_late_dont_count",
    ),
    "group_leave_safety": (
        "test_a_commit_during_the_proposal_send_still_ends_the_leave",
        "test_a_leave_goes_before_a_due_update",
        "test_a_leave_proposes_once_behind_an_update_that_was_sent",
        "test_a_leave_proposes_once_when_a_commit_lands_first",
        "test_a_leavers_agent_has_nothing_more_to_do_with_the_group",
        "test_a_removal_racing_a_leave_is_a_removal_for_the_leaver_too",
        "test_a_sleeping_leaver_times_out_only_once_it_caught_up",
    ),
    "inbox_retention": ("test_a_redelivery_inside_the_horizon_is_still_deduplicated",),
    "invite_uses": (
        "test_a_join_expires_on_a_connection_that_stays_quiet",
        "test_a_joiner_back_after_the_invites_expiry_takes_its_waiting_welcome",
    ),
    "leave_with_queue": ("test_another_members_commit_ends_the_wait",),
    "mismatch_leave": (
        "test_a_commit_the_member_cant_follow_ends_the_leave",
        "test_a_limit_that_passed_while_stopped_ends_the_leave_at_start",
        "test_a_relabelled_commit_isnt_followed_and_the_real_one_is",
        "test_a_taken_commit_whose_answer_was_lost_isnt_dropped",
        "test_an_old_commit_delivered_again_ends_nothing",
        "test_nothing_passes_while_the_leave_is_pending",
        "test_the_limit_counts_from_the_report_through_a_restart",
    ),
    "queue_overflow": (
        "test_a_member_that_lost_only_application_messages_stays_in_step",
        "test_a_relay_claiming_only_application_messages_while_withholding_a_commit",
    ),
    "rust_host": ("test_rust_nodes_make_receive_and_finish_each_kind_of_commit",),
    "sas_restart": ("test_what_ended_the_commitment_meanwhile_counts_first",),
    "sas_runs": (
        "test_a_cancel_after_the_relay_took_the_answer_warns_nobody",
        "test_a_cancel_and_a_new_start_at_once_warn_nobody",
        "test_a_pending_proposal_holds_a_run_until_it_is_committed",
        "test_a_run_started_after_a_cancel_waits_and_then_finishes",
        "test_a_timeout_and_the_human_cancel_before_the_reveal",
        "test_agents_never_see_a_run_or_a_code",
        "test_commitments_for_other_members_are_ignored",
    ),
    "scenarios": (
        "test_five_member_group_exchanges_messages",
        "test_one_to_one_lifecycle",
        "test_partition_and_heal_drains_in_order",
        "test_queue_overflow_marks_out_of_sync",
        "test_restart_mid_conversation_loses_nothing",
        "test_routing_hint_mismatch_raises_relay_misbehaviour",
    ),
    "sender_binding": ("test_a_relabelled_commit_is_refused_unmerged_and_the_real_one_merged",),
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
