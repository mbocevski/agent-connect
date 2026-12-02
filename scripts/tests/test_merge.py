"""Tests for the early refusals in scripts/merge.sh, with a fake `gh` on PATH.

The gates before the title/hygiene/checks stages are covered (being behind
main is not refused; the signature-verification gate is), and the last step:
the PR is put in the merge queue, never merged by the script.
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
    "api graphql")
        case "$*" in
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
