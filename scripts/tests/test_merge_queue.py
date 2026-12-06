"""Merging works with or without a GitHub merge queue. The ruleset has no queue
rule (GitHub offers merge queues to organisation-owned repositories only, and
rejects the rule on a personal one) and doesn't require an up-to-date branch,
which a batch could not merge under: `just merge` refuses a stale branch that
isn't part of a tested batch. CI still
runs on the queue's `merge_group` event, with the heavy optional jobs skipped,
for a repository that has one."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
RULESET = json.loads((REPO / ".github" / "rulesets" / "main.json").read_text(encoding="utf-8"))
CI = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")


def _rule(kind: str) -> dict[str, Any]:
    (rule,) = [r for r in RULESET["rules"] if r["type"] == kind]
    parameters = rule.get("parameters", {})
    assert isinstance(parameters, dict)
    return dict(parameters)


def _jobs() -> dict[str, str]:
    body = CI.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([a-z][a-z-]*):\n", body, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def test_the_ruleset_has_no_merge_queue_rule() -> None:
    """GitHub answers 422 "Invalid rule 'merge_queue'" for a personal repository."""
    assert "merge_queue" not in {r["type"] for r in RULESET["rules"]}


def test_the_ruleset_requires_the_check_but_not_an_up_to_date_branch() -> None:
    """Under that rule GitHub refuses every PR of a batch but the first. What keeps
    main tested is `just merge`, the only way to merge: it refuses a branch behind
    main unless the tree that lands is one a train branch's run has tested."""
    checks = _rule("required_status_checks")
    assert checks["strict_required_status_checks_policy"] is False
    assert checks["required_status_checks"] == [{"context": "ci-ok"}]
    merge = (REPO / "scripts" / "merge.sh").read_text(encoding="utf-8")
    assert 'compare/$base...$head" --jq .behind_by' in merge
    assert '[[ "$behind" == 0 ]] || fail "branch is behind $base' in merge
    assert "check_train" in merge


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


def test_a_push_to_main_doesnt_cancel_the_run_in_progress_but_other_refs_do() -> None:
    """Merges follow each other on main: cancelling the running one each time left
    main without a finished verification. A waiting run is still replaced by a newer."""
    block = CI.split("\nconcurrency:\n", 1)[1].split("\n\n", 1)[0]
    assert "group: ci-${{ github.ref }}" in block
    # Nor does a batch's train branch, which is pushed once, or a release
    # branch (test_train_ci.py).
    assert (
        "cancel-in-progress: ${{ github.ref != 'refs/heads/main'"
        " && !startsWith(github.ref, 'refs/heads/train/')"
        " && !startsWith(github.ref, 'refs/heads/release/') }}"
    ) in block


# -- release branches: the same rules as main ------------------------------------------


def test_the_ruleset_covers_main_and_the_release_branches_and_nothing_else() -> None:
    """A release is cut on `release/<version>` (CONTRIBUTING.md, Releases): what
    ships is a commit of that branch, so it is protected as main is. One level
    only: `*` doesn't cross a `/`, and `just merge` takes no deeper name."""
    assert RULESET["target"] == "branch"
    assert RULESET["enforcement"] == "active"
    assert RULESET["conditions"] == {
        "ref_name": {"include": ["~DEFAULT_BRANCH", "refs/heads/release/*"], "exclude": []}
    }
    assert RULESET["bypass_actors"] == []


def test_every_rule_holds_for_both() -> None:
    """One ruleset, so no rule can be on main and missing from a release branch:
    signed commits, linear history, a pull request, the required check, and no
    force-push or deletion."""
    assert [r["type"] for r in RULESET["rules"]] == [
        "deletion",
        "non_fast_forward",
        "required_linear_history",
        "required_signatures",
        "pull_request",
        "required_status_checks",
    ]
    assert _rule("pull_request")["allowed_merge_methods"] == ["squash"]
    # The check is asked for when a release branch is created too: it is made
    # at a commit of main, which has passed it.
    assert "do_not_enforce_on_create" not in _rule("required_status_checks")
    # The one ruleset for branches; the other is for release tags.
    targets = {
        p.name: json.loads(p.read_text(encoding="utf-8"))["target"]
        for p in (REPO / ".github" / "rulesets").glob("*.json")
    }
    assert targets == {"main.json": "branch", "tags.json": "tag"}


def test_the_merge_script_takes_the_branches_the_ruleset_protects() -> None:
    merge = (REPO / "scripts" / "merge.sh").read_text(encoding="utf-8")
    assert "release_base='^release/([0-9]+\\.[0-9]+\\.[0-9]+((a|b|rc)[0-9]+)?)$'" in merge
