"""Merging goes through GitHub's merge queue: the ruleset has the queue, CI runs
on the queue's `merge_group` event, and the heavy optional jobs don't."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
RULESET = json.loads((REPO / ".github" / "rulesets" / "main.json").read_text(encoding="utf-8"))
CI = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

# The parameters of the `merge_queue` rule in GitHub's REST API: all are required.
QUEUE_PARAMETERS = {
    "check_response_timeout_minutes",
    "grouping_strategy",
    "max_entries_to_build",
    "max_entries_to_merge",
    "merge_method",
    "min_entries_to_merge",
    "min_entries_to_merge_wait_minutes",
}


def _rule(kind: str) -> dict[str, Any]:
    (rule,) = [r for r in RULESET["rules"] if r["type"] == kind]
    parameters = rule.get("parameters", {})
    assert isinstance(parameters, dict)
    return dict(parameters)


def _jobs() -> dict[str, str]:
    body = CI.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([a-z][a-z-]*):\n", body, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def test_the_ruleset_has_a_merge_queue_that_squashes_one_pull_request_at_a_time() -> None:
    queue = _rule("merge_queue")
    assert set(queue) == QUEUE_PARAMETERS
    assert queue["merge_method"] == "SQUASH"
    assert queue["grouping_strategy"] == "ALLGREEN"
    assert queue["min_entries_to_merge"] == queue["max_entries_to_merge"] == 1
    assert queue["min_entries_to_merge_wait_minutes"] == 0
    # Long enough for the slowest required job and a wait for its runner.
    assert isinstance(queue["check_response_timeout_minutes"], int)
    assert 45 <= queue["check_response_timeout_minutes"] <= 360


def test_the_queue_replaces_requiring_an_up_to_date_branch() -> None:
    checks = _rule("required_status_checks")
    assert checks["strict_required_status_checks_policy"] is False
    assert checks["required_status_checks"] == [{"context": "ci-ok"}]


def test_signed_commits_and_squash_only_still_hold() -> None:
    kinds = {r["type"] for r in RULESET["rules"]}
    assert {"required_signatures", "required_linear_history", "non_fast_forward"} <= kinds
    assert _rule("pull_request")["allowed_merge_methods"] == ["squash"]
    assert RULESET["bypass_actors"] == []


def test_ci_runs_on_the_merge_group_event() -> None:
    assert re.search(r"^  merge_group:\n    types: \[checks_requested\]\n", CI, flags=re.MULTILINE)


def test_the_heavy_optional_jobs_skip_in_the_queue_and_ci_ok_doesnt_need_them() -> None:
    jobs = _jobs()
    for name in ("platforms", "image", "integration"):
        assert "github.event_name != 'merge_group'" in jobs[name], name
    needs = re.search(r"needs: \[([^\]]*)\]", jobs["ci-ok"])
    assert needs is not None
    assert not {"platforms", "image", "integration"} & {
        n.strip() for n in needs.group(1).split(",")
    }


def test_ci_ok_in_the_queue_is_gated_by_the_commit_the_run_is_built_on() -> None:
    body = _jobs()["ci-ok"]
    assert "BASE_SHA: ${{ github.event.merge_group.base_sha }}" in body
    assert 'git show "$BASE_SHA:scripts/changes.py"' in body
    # Never the pull request's own copy, which is what a push to main runs.
    queue_branch = body.split('if [ "$EVENT" = merge_group ]; then', 1)[1].split("fi\n", 1)[0]
    assert "python3 scripts/changes.py" not in queue_branch


def test_the_pull_request_only_checks_skip_themselves_in_the_queue() -> None:
    body = _jobs()["quick-checks"]
    for step in ("changelog", "docs", "hygiene"):
        block = body.split(f"- name: {step}\n", 1)[1].split("- name:", 1)[0]
        assert "github.event_name == 'pull_request'" in block, step


def test_the_queue_checks_the_message_it_will_merge_with_the_base_copy_of_the_script() -> None:
    body = _jobs()["quick-checks"]
    block = body.split("- name: hygiene of the queued commit message\n", 1)[1].split("- name:", 1)[
        0
    ]
    assert "github.event_name == 'merge_group'" in block
    # The value comes in through env and is quoted, never pasted into the script.
    assert "MESSAGE: ${{ github.event.merge_group.head_commit.message }}" in block
    run = block.split("run: |\n", 1)[1]
    assert "${{" not in run
    assert 'git show "$BASE_SHA:scripts/hygiene.py"' in run
    assert 'python3 "$RUNNER_TEMP/hygiene.py" pr merge-queue' in run
    assert "scripts/hygiene.py pr" not in run
    assert "Conventional Commit" in run


def test_the_squash_commit_is_the_pr_title_and_an_empty_body() -> None:
    text = (REPO / "scripts" / "apply-ruleset.sh").read_text(encoding="utf-8")
    assert "squash_merge_commit_title=PR_TITLE" in text
    assert "squash_merge_commit_message=BLANK" in text
    assert "delete_branch_on_merge=true" in text
