"""Tests for the early refusals in scripts/merge.sh, with a fake `gh` on PATH.

The gates before the title/hygiene/checks stages are covered (with a merge
queue, being behind main is not refused; without one it is; the
signature-verification gate is, either way), and the last step: with a queue the
PR is put in it and never merged by the script; without one it is squash-merged
bound to the head that was checked, with an empty body.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "merge.sh"
pytestmark = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("git", "jq", "bash")), reason="needs git, jq and bash"
)

FAKE_GH = """#!/usr/bin/env bash
case "$1 $2" in
    "pr view") printf '%s\\n' "$FAKE_PR_JSON" ;;
    "repo view") echo "octo/repo" ;;
    "pr checks") printf '%s\\n' "${FAKE_CHECKS_JSON:-[]}" ;;
    "pr list") printf '%s\\n' "${FAKE_OPEN_PRS:-[]}" ;;
    "pr merge")
        echo "merge $*" >>"$FAKE_LOG"
        if [ -n "${FAKE_MERGE_FAIL:-}" ]; then
            echo "Head branch was modified" >&2
            exit 1
        fi ;;
    "api repos/{owner}/{repo}/compare/main..."*)
        if [ -n "${FAKE_COMPARE_FAIL:-}" ]; then
            echo "HTTP 502" >&2
            exit 1
        fi
        echo "${FAKE_BEHIND:-0}" ;;
    "api graphql")
        case "$*" in
            *"mergeQueue(branch"*)
                if [ -n "${FAKE_QUEUE_UNREADABLE:-}" ]; then
                    echo "HTTP 502" >&2
                    exit 1
                fi
                if [ -z "${FAKE_QUEUE_JSON:-}" ]; then
                    echo '{"data":{"repository":{"mergeQueue":{"id":"MQ_1"}}}}'
                else
                    printf '%s\\n' "$FAKE_QUEUE_JSON"
                fi ;;
            *enqueuePullRequest*)
                echo "enqueue $*" >>"$FAKE_LOG"
                if [ -n "${FAKE_ENQUEUE_FAIL:-}" ]; then
                    echo "Pull request is not mergeable" >&2
                    exit 1
                fi
                printf '%s\\n' "${FAKE_ENQUEUE_JSON:-{}}" ;;
            *) printf '%s\\n' "$FAKE_SIG_JSON" ;;
        esac ;;
    *) echo "unexpected gh call: $*" >&2; exit 99 ;;
esac
"""


def _pr(
    state: str = "CLEAN",
    title: str = "nonsense title",
    body: str = "",
    author: str = "octocat",
) -> str:
    return json.dumps(
        {
            "state": "OPEN",
            "isDraft": False,
            "baseRefName": "main",
            "mergeStateStatus": state,
            "labels": [],
            "title": title,
            "body": body,
            "author": {"login": author},
        }
    )


def _sigs(*commits: tuple[str, dict[str, object] | None]) -> str:
    nodes = [{"commit": {"abbreviatedOid": oid, "signature": sig}} for oid, sig in commits]
    return json.dumps(
        {
            "data": {
                "repository": {
                    "pullRequest": {"commits": {"totalCount": len(nodes), "nodes": nodes}}
                }
            }
        }
    )


def _run(
    tmp_path: Path, pr_json: str, sig_json: str, **extra: str
) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text(FAKE_GH, encoding="utf-8")
    gh.chmod(0o755)
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "FAKE_PR_JSON": pr_json,
        "FAKE_SIG_JSON": sig_json,
        "FAKE_LOG": str(tmp_path / "calls.log"),
        **extra,
    }
    return subprocess.run(
        ["bash", str(SCRIPT), "7"], cwd=REPO, env=env, capture_output=True, text=True, check=False
    )


GOOD: dict[str, object] = {"isValid": True, "state": "VALID"}


def test_a_branch_behind_main_is_not_refused(tmp_path: Path) -> None:
    """The queue tests the PR on top of main, so being behind is no reason to
    rebase; the next gate (the bad title here) is what stops it."""
    result = _run(tmp_path, _pr("BEHIND"), _sigs(("aaa1111", GOOD)))
    assert result.returncode != 0
    assert "behind" not in result.stderr
    assert "not a Conventional Commit" in result.stderr


def test_a_branch_with_conflicts_points_to_the_signed_update(tmp_path: Path) -> None:
    result = _run(tmp_path, _pr("DIRTY"), _sigs(("aaa1111", GOOD)))
    assert result.returncode != 0
    assert "just update-branch 7" in result.stderr
    assert "gh pr update-branch" not in result.stderr


def test_unsigned_commit_is_refused(tmp_path: Path) -> None:
    result = _run(tmp_path, _pr(), _sigs(("aaa1111", GOOD), ("bbb2222", None)))
    assert result.returncode != 0
    assert "bbb2222: UNSIGNED" in result.stderr
    assert "aaa1111" not in result.stderr
    assert "just update-branch 7" in result.stderr


def test_invalid_signature_is_refused(tmp_path: Path) -> None:
    result = _run(tmp_path, _pr(), _sigs(("ccc3333", {"isValid": False, "state": "UNKNOWN_KEY"})))
    assert result.returncode != 0
    assert "ccc3333: UNKNOWN_KEY" in result.stderr


def test_verified_commits_pass_the_signature_gate(tmp_path: Path) -> None:
    # The bad title is the next gate; reaching it shows the signature gate passed.
    result = _run(tmp_path, _pr(), _sigs(("aaa1111", GOOD)))
    assert result.returncode != 0
    assert "not a Conventional Commit" in result.stderr


FLAGGED = "Merge pull request #1 from someone/cl" + "aude/branch"


def test_a_flagged_body_on_a_human_pr_is_refused(tmp_path: Path) -> None:
    pr = _pr(title="build(deps): bump x", body=FLAGGED)
    result = _run(tmp_path, pr, _sigs(("aaa1111", GOOD)))
    assert result.returncode != 0
    assert "AI-tool attribution" in result.stderr


@pytest.mark.parametrize("login", ["app/dependabot", "dependabot[bot]"])
def test_a_flagged_body_on_a_dependabot_pr_is_not_checked(tmp_path: Path, login: str) -> None:
    pr = _pr(title="build(deps): bump x", body=FLAGGED, author=login)
    result = _run(tmp_path, pr, _sigs(("aaa1111", GOOD)))
    assert "AI-tool attribution" not in result.stderr


def test_a_flagged_title_on_a_dependabot_pr_is_refused(tmp_path: Path) -> None:
    pr = _pr(title="build(deps): bump x for " + "cl" + "aude", author="app/dependabot")
    result = _run(tmp_path, pr, _sigs(("aaa1111", GOOD)))
    assert result.returncode != 0
    assert "AI-tool attribution" in result.stderr


CHECKS = json.dumps([{"name": "ci-ok", "bucket": "pass"}])
QUEUED = json.dumps(
    {"data": {"enqueuePullRequest": {"mergeQueueEntry": {"state": "QUEUED", "position": 1}}}}
)


def _pr_with_ids(**kwargs: str) -> str:
    return json.dumps(
        {
            **json.loads(_pr(title="fix(core): a title", **kwargs)),
            "id": "PR_node",
            "headRefOid": "abc123",
        }
    )


def test_a_green_pr_is_put_in_the_merge_queue_and_not_merged(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_ENQUEUE_JSON=QUEUED,
    )
    assert result.returncode == 0, result.stderr
    assert "in the merge queue: QUEUED, position 1" in result.stdout
    calls = (tmp_path / "calls.log").read_text(encoding="utf-8")
    assert calls.count("enqueue ") == 1
    # With the head that was checked, so a push in between is refused by GitHub.
    assert "id=PR_node" in calls
    assert "oid=abc123" in calls


def test_a_pr_the_queue_refuses_is_reported(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_ENQUEUE_FAIL="1",
    )
    assert result.returncode != 0
    assert "not mergeable" in result.stderr
    assert "did not add #7 to the merge queue" in result.stderr


def test_required_checks_must_have_passed_on_the_pr_before_it_is_queued(tmp_path: Path) -> None:
    pending = json.dumps([{"name": "ci-ok", "bucket": "pending"}])
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=pending,
        FAKE_ENQUEUE_JSON=QUEUED,
    )
    assert result.returncode != 0
    assert "required check 'ci-ok': pending" in result.stderr
    assert not (tmp_path / "calls.log").exists()


# -- without a merge queue: the repository belongs to a personal account --------------

NO_QUEUE = json.dumps({"data": {"repository": {"mergeQueue": None}}})


def _calls(tmp_path: Path) -> str:
    log = tmp_path / "calls.log"
    return log.read_text(encoding="utf-8") if log.exists() else ""


def test_without_a_queue_a_green_pr_is_squash_merged_bound_to_its_head(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_QUEUE_JSON=NO_QUEUE,
    )
    assert result.returncode == 0, result.stderr
    assert "squash-merging #7" in result.stdout
    calls = _calls(tmp_path)
    assert "enqueue " not in calls
    (merge,) = [line for line in calls.splitlines() if line.startswith("merge ")]
    assert "--squash" in merge
    assert "--delete-branch" in merge
    # The title with the PR number, and an empty body.
    assert "--subject fix(core): a title (#7)" in merge
    assert "--body  " in merge or merge.rstrip().endswith("--body")
    # Bound to the head that was checked, so a push in between is refused.
    assert "--match-head-commit abc123" in merge


def test_without_a_queue_a_branch_behind_main_is_refused(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_QUEUE_JSON=NO_QUEUE,
    )
    assert result.returncode == 0  # not behind: the control for the next one
    behind = json.loads(_pr_with_ids())
    behind["mergeStateStatus"] = "BEHIND"
    second = tmp_path / "second"
    second.mkdir()
    result = _run(
        second,
        json.dumps(behind),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_QUEUE_JSON=NO_QUEUE,
    )
    assert result.returncode != 0
    assert "behind main" in result.stderr
    assert "just update-branch 7" in result.stderr
    assert "merge " not in _calls(second)


def test_without_a_queue_the_other_gates_still_hold(tmp_path: Path) -> None:
    pending = json.dumps([{"name": "ci-ok", "bucket": "pending"}])
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=pending,
        FAKE_QUEUE_JSON=NO_QUEUE,
    )
    assert result.returncode != 0
    assert "required check 'ci-ok': pending" in result.stderr
    assert "merge " not in _calls(tmp_path)


def test_a_direct_merge_that_github_refuses_is_reported(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_QUEUE_JSON=NO_QUEUE,
        FAKE_MERGE_FAIL="1",
    )
    assert result.returncode != 0
    assert "Head branch was modified" in result.stderr


def test_a_queue_that_cant_be_read_about_is_not_guessed(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_QUEUE_UNREADABLE="1",
    )
    assert result.returncode != 0
    assert "couldn't find out whether main has a merge queue" in result.stderr
    calls = _calls(tmp_path)
    assert "enqueue " not in calls
    assert "merge " not in calls


def test_with_a_queue_nothing_is_merged_directly(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_ENQUEUE_JSON=QUEUED,
    )
    assert result.returncode == 0, result.stderr
    assert "merge " not in "\n".join(
        line for line in _calls(tmp_path).splitlines() if not line.startswith("enqueue")
    )


def test_a_pr_with_another_open_prs_title_is_refused(tmp_path: Path) -> None:
    others = json.dumps(
        [
            {"number": 7, "title": "fix(core): a title", "isCrossRepository": False},
            {"number": 12, "title": "fix(core): a title", "isCrossRepository": False},
            {"number": 13, "title": "fix(core): another", "isCrossRepository": False},
        ]
    )
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_OPEN_PRS=others,
        FAKE_ENQUEUE_JSON=QUEUED,
    )
    assert result.returncode != 0
    assert "PR #7 has the same title as #12" in result.stderr
    assert "enqueue " not in _calls(tmp_path)


def test_a_title_no_other_open_pr_has_is_not_refused(tmp_path: Path) -> None:
    others = json.dumps([{"number": 7, "title": "fix(core): a title", "isCrossRepository": False}])
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_OPEN_PRS=others,
        FAKE_ENQUEUE_JSON=QUEUED,
    )
    assert result.returncode == 0, result.stderr


def test_a_fork_prs_copied_title_doesnt_block_a_merge(tmp_path: Path) -> None:
    others = json.dumps(
        [
            {"number": 7, "title": "fix(core): a title", "isCrossRepository": False},
            {"number": 99, "title": "fix(core): a title", "isCrossRepository": True},
        ]
    )
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_OPEN_PRS=others,
        FAKE_ENQUEUE_JSON=QUEUED,
    )
    assert result.returncode == 0, result.stderr


def test_a_listing_that_may_be_cut_off_refuses_the_merge(tmp_path: Path) -> None:
    many = json.dumps(
        [
            {"number": n, "title": f"fix(core): t{n}", "isCrossRepository": False}
            for n in range(100, 300)
        ]
    )
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_OPEN_PRS=many,
        FAKE_ENQUEUE_JSON=QUEUED,
    )
    assert result.returncode != 0
    assert "200 or more open PRs" in result.stderr
    assert "enqueue " not in _calls(tmp_path)


def test_without_a_queue_a_stale_branch_is_refused_even_if_github_calls_it_clean(
    tmp_path: Path,
) -> None:
    """GitHub reports BEHIND only while the ruleset requires an up-to-date branch."""
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_QUEUE_JSON=NO_QUEUE,
        FAKE_BEHIND="2",
    )
    assert result.returncode != 0
    assert "branch is behind main" in result.stderr
    assert "just merge-train --batch" in result.stderr
    assert "merge " not in _calls(tmp_path)


def test_without_a_queue_a_comparison_that_cant_be_read_is_not_guessed_from(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_QUEUE_JSON=NO_QUEUE,
        FAKE_COMPARE_FAIL="1",
    )
    assert result.returncode != 0
    assert "couldn't compare the branch with main" in result.stderr
    assert "merge " not in _calls(tmp_path)
