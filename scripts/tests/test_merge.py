"""Tests for the early refusals in scripts/merge.sh, with a fake `gh` on PATH.

The gates before the title/hygiene/checks stages are covered (with a merge
queue, being behind main is not refused; without one it is; the
signature-verification gate is, either way), and the last step: with a queue the
PR is put in it and never merged by the script; without one it is squash-merged
bound to the head that was checked, with an empty body.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "merge.sh"
pytestmark = [
    pytest.mark.skipif(
        not all(shutil.which(t) for t in ("git", "jq", "bash")), reason="needs git, jq and bash"
    ),
    # The limit is for a test's own work, not for the fixture below, which may
    # have a Python environment to build.
    pytest.mark.timeout(func_only=True),
]

# The script checks a PR's title and body with `uv run --frozen python
# scripts/hygiene.py`, from the repository. In a checkout without a Python
# environment the first such call builds one, the native module included, which
# takes longer than a test may: the first tests to get there timed out, and the
# build they were killed in could be left half done. So the environment is built
# before any test here runs, once for the whole run however many workers it has,
# and a build that fails says what to run instead of timing tests out.
BUILD_HINT = "run `uv sync --all-packages` in this checkout, then run the tests again"


def _environment_problem(repo: Path = REPO, uv: str = "uv") -> str:
    """Build the project's environment as the script's `uv run` would; why that
    failed, or the empty string."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    try:
        done = subprocess.run(
            [uv, "run", "--frozen", "python", "-c", "pass"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=1800,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"the project's Python environment could not be built ({error}): {BUILD_HINT}"
    if done.returncode != 0:
        last = (done.stderr.strip().splitlines() or ["no output"])[-1]
        return f"the project's Python environment could not be built (uv: {last}): {BUILD_HINT}"
    return ""


def _once_for_the_run(shared: Path, build: Callable[[], str]) -> str:
    """What `build` returned, calling it at most once among every process that
    names the same directory: the first one in builds, the others wait and read."""
    result = shared / "merge-tests-environment.result"
    with (shared / "merge-tests-environment.lock").open("w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not result.exists():
            result.write_text(build(), encoding="utf-8")
        return result.read_text(encoding="utf-8")


@pytest.fixture(scope="session", autouse=True)
def project_environment(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> None:
    base = tmp_path_factory.getbasetemp()
    # Under xdist each worker has a directory of its own inside the run's.
    shared = base.parent if hasattr(request.config, "workerinput") else base
    problem = _once_for_the_run(shared, _environment_problem)
    if problem:
        pytest.fail(problem, pytrace=False)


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
    "api repos/{owner}/{repo}/compare/"*)
        echo "$2" >>"$FAKE_LOG.compare"
        if [ -n "${FAKE_COMPARE_FAIL:-}" ]; then
            echo "HTTP 502" >&2
            exit 1
        fi
        echo "${FAKE_BEHIND:-0}" ;;
    "api -X")
        echo "$*" >>"$FAKE_LOG"
        if [ -n "${FAKE_DELETE_FAIL:-}" ]; then
            echo "HTTP 422: Reference does not exist" >&2
            exit 1
        fi ;;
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


# The macOS tests run as two jobs, and both have to have passed.
MACOS_RUST = "platforms / test (macos-arm64-rust)"
MACOS = "platforms / test (macos-arm64-python)"
MACOS_PASSED = [{"name": name, "bucket": "pass"} for name in (MACOS_RUST, MACOS)]
LINUX_ARM = "platforms / test (linux-arm64)"
CI_OK = {"name": "ci-ok", "bucket": "pass"}
CHECKS = json.dumps([CI_OK, *MACOS_PASSED])
QUEUED = json.dumps(
    {"data": {"enqueuePullRequest": {"mergeQueueEntry": {"state": "QUEUED", "position": 1}}}}
)


def _pr_with_ids(**kwargs: str) -> str:
    return json.dumps(
        {
            **json.loads(_pr(title="fix(core): a title", **kwargs)),
            "id": "PR_node",
            "headRefOid": "abc123",
            "headRefName": "feat/a-change",
            "isCrossRepository": False,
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
    assert "--delete-branch" not in merge
    # The title with the PR number, and an empty body.
    assert "--subject fix(core): a title (#7)" in merge
    assert "--body  " in merge or merge.rstrip().endswith("--body")
    # Bound to the head that was checked, so a push in between is refused.
    assert "--match-head-commit abc123" in merge


# -- macOS: a pull request merged by itself has passed there ---------------------------
#
# CI leaves the macOS job out of a pull request's run when a batch can test it
# (TESTING.md). Merged without a batch, the pull request's own run is all there
# is, so it has to include macOS, or to have needed no platform job at all.


def _merge_with(tmp_path: Path, checks: list[dict[str, str]]) -> subprocess.CompletedProcess[str]:
    return _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=json.dumps(checks),
        FAKE_QUEUE_JSON=NO_QUEUE,
    )


def _not_merged(tmp_path: Path) -> bool:
    return not [line for line in _calls(tmp_path).splitlines() if line.startswith("merge ")]


def test_a_pr_whose_run_left_macos_out_is_not_merged_by_itself(tmp_path: Path) -> None:
    result = _merge_with(tmp_path, [CI_OK, {"name": LINUX_ARM, "bucket": "pass"}])
    assert result.returncode == 1
    assert "merge refused: #7 has no macOS result" in result.stderr
    # The way out, as it is typed.
    assert "'just merge-train --batch 7'" in result.stderr
    assert "the 'macos' label" in result.stderr
    assert _not_merged(tmp_path)


def test_a_pr_with_no_platform_check_at_all_is_not_merged_by_itself(tmp_path: Path) -> None:
    result = _merge_with(tmp_path, [CI_OK])
    assert result.returncode == 1
    assert "#7 has no macOS result" in result.stderr
    assert _not_merged(tmp_path)


@pytest.mark.parametrize("bucket", ["pending", "fail", "cancel", "skipping", "", "passed"])
def test_a_macos_job_that_hasnt_passed_refuses_the_merge(tmp_path: Path, bucket: str) -> None:
    result = _merge_with(
        tmp_path,
        [
            CI_OK,
            MACOS_PASSED[0],
            {"name": MACOS, "bucket": bucket},
            {"name": "platforms", "bucket": "pass"},
        ],
    )
    assert result.returncode == 1
    assert f"the macOS job of #7 ('{MACOS}') has not passed (it is: {bucket})" in result.stderr
    assert _not_merged(tmp_path)


def test_a_pr_that_needed_no_platform_job_merges_without_one(tmp_path: Path) -> None:
    """A change to documents alone: `changes` skipped the platform jobs."""
    result = _merge_with(tmp_path, [CI_OK, {"name": "platforms", "bucket": "skipping"}])
    assert result.returncode == 0, result.stderr
    assert "macOS: not needed, the platform jobs were skipped for this change" in result.stdout
    assert not _not_merged(tmp_path)


@pytest.mark.parametrize("bucket", ["pass", "pending", "fail", "cancel", ""])
def test_only_a_skip_of_the_platform_jobs_stands_in_for_macos(tmp_path: Path, bucket: str) -> None:
    result = _merge_with(tmp_path, [CI_OK, {"name": "platforms", "bucket": bucket}])
    assert result.returncode == 1
    assert "#7 has no macOS result" in result.stderr
    assert _not_merged(tmp_path)


@pytest.mark.parametrize(
    "name",
    [
        "platforms / test (macos-arm64) ",
        "platforms / test (macos-arm64)x",
        "x platforms / test (macos-arm64)",
        "test (macos-arm64)",
        # The one job macOS had before it was split: its result doesn't count.
        "platforms / test (macos-arm64)",
        "Platforms / test (macos-arm64)",
        "nightly / platforms / test (macos-arm64)",
    ],
)
def test_no_other_checks_name_counts_as_the_macos_job(tmp_path: Path, name: str) -> None:
    result = _merge_with(tmp_path, [CI_OK, {"name": name, "bucket": "pass"}])
    assert result.returncode == 1
    assert "#7 has no macOS result" in result.stderr
    assert _not_merged(tmp_path)


def test_a_skipped_platform_job_doesnt_excuse_a_macos_job_that_failed(tmp_path: Path) -> None:
    result = _merge_with(
        tmp_path,
        [CI_OK, {"name": MACOS, "bucket": "fail"}, {"name": "platforms", "bucket": "skipping"}],
    )
    assert result.returncode == 1
    assert "has not passed (it is: fail)" in result.stderr
    assert _not_merged(tmp_path)


# -- two checks of one name -------------------------------------------------------------
#
# A name can be listed twice (a re-run, a second workflow with a job of that
# name). Every check of the name has to say the same: the first one listed is
# not the answer.


def _both_orders(*checks: dict[str, str]) -> list[list[dict[str, str]]]:
    return [list(checks), list(reversed(checks))]


@pytest.mark.parametrize("other", ["fail", "pending", "skipping", "cancel", ""])
@pytest.mark.parametrize("order", [0, 1])
def test_a_required_check_listed_twice_has_to_have_passed_both_times(
    tmp_path: Path, other: str, order: int
) -> None:
    twice = _both_orders(CI_OK, {"name": "ci-ok", "bucket": other})[order]
    result = _merge_with(tmp_path, [*twice, *MACOS_PASSED])
    assert result.returncode == 1
    assert f"required check 'ci-ok': {other}" in result.stderr
    assert "required checks are not all green" in result.stderr
    assert _not_merged(tmp_path)


@pytest.mark.parametrize("other", ["fail", "pending", "skipping", "cancel", ""])
@pytest.mark.parametrize("order", [0, 1])
def test_a_macos_job_listed_twice_has_to_have_passed_both_times(
    tmp_path: Path, other: str, order: int
) -> None:
    twice = _both_orders({"name": MACOS, "bucket": "pass"}, {"name": MACOS, "bucket": other})
    result = _merge_with(tmp_path, [CI_OK, MACOS_PASSED[0], *twice[order]])
    assert result.returncode == 1
    assert f"has not passed (it is: {other})" in result.stderr
    assert _not_merged(tmp_path)


@pytest.mark.parametrize("other", ["pass", "fail", "pending", "cancel", ""])
@pytest.mark.parametrize("order", [0, 1])
def test_the_platform_jobs_count_as_skipped_only_when_every_such_check_is(
    tmp_path: Path, other: str, order: int
) -> None:
    twice = _both_orders(
        {"name": "platforms", "bucket": "skipping"}, {"name": "platforms", "bucket": other}
    )
    result = _merge_with(tmp_path, [CI_OK, *twice[order]])
    assert result.returncode == 1
    assert "#7 has no macOS result" in result.stderr
    assert _not_merged(tmp_path)


def test_checks_listed_twice_that_agree_are_taken(tmp_path: Path) -> None:
    passed = [CI_OK, CI_OK, *MACOS_PASSED, *MACOS_PASSED]
    assert _merge_with(tmp_path, passed).returncode == 0
    again = tmp_path / "again"
    again.mkdir()
    skipped = {"name": "platforms", "bucket": "skipping"}
    result = _merge_with(again, [CI_OK, skipped, skipped])
    assert result.returncode == 0, result.stderr


def test_a_macos_pass_is_said_in_the_output(tmp_path: Path) -> None:
    result = _merge_with(tmp_path, [CI_OK, *MACOS_PASSED])
    assert result.returncode == 0, result.stderr
    for name in (MACOS_RUST, MACOS):
        assert f"macOS: '{name}' passed on this head" in result.stdout


@pytest.mark.parametrize("passed", [0, 1])
def test_one_macos_job_is_not_enough(tmp_path: Path, passed: int) -> None:
    result = _merge_with(
        tmp_path, [CI_OK, MACOS_PASSED[passed], {"name": "platforms", "bucket": "skipping"}]
    )
    assert result.returncode == 1
    assert "#7 has no macOS result" in result.stderr
    assert _not_merged(tmp_path)


def test_with_a_merge_queue_the_macos_rule_is_not_applied(tmp_path: Path) -> None:
    """A queue takes no batch, so there would be no way in; the repository has
    none, and CONTRIBUTING.md says what to settle before it gets one."""
    result = _run(
        tmp_path,
        _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=json.dumps([CI_OK]),
        FAKE_ENQUEUE_JSON=QUEUED,
    )
    assert result.returncode == 0, result.stderr


def test_the_macos_checks_name_is_the_one_ci_gives_it() -> None:
    workflows = REPO / ".github" / "workflows"
    ci = (workflows / "ci.yml").read_text(encoding="utf-8")
    platforms = (workflows / "platform-tests.yml").read_text(encoding="utf-8")
    assert "\n  platforms:\n" in ci
    assert "    name: test (${{ matrix.name }})\n" in platforms
    for name in (MACOS_RUST, MACOS):
        job = name.removeprefix("platforms / test (").removesuffix(")")
        assert f'"name":"{job}"' in platforms
    assert '"name":"linux-arm64"' in platforms
    for script in ("merge.sh", "merge-train.sh"):
        text = (REPO / "scripts" / script).read_text(encoding="utf-8")
        assert f"macos_checks=('{MACOS_RUST}' '{MACOS}')" in text, script
        assert "platforms_job='platforms'" in text, script
    assert f"linux_arm_check='{LINUX_ARM}'" in (REPO / "scripts" / "merge-train.sh").read_text(
        encoding="utf-8"
    )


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


# -- the PR's branch after a merge -------------------------------------------------

DELETE = "api -X DELETE repos/{owner}/{repo}/git/refs/heads/feat/a-change"


def _merged_directly(
    tmp_path: Path, pr_json: str | None = None, **extra: str
) -> subprocess.CompletedProcess[str]:
    return _run(
        tmp_path,
        pr_json or _pr_with_ids(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=CHECKS,
        FAKE_QUEUE_JSON=NO_QUEUE,
        **extra,
    )


def test_the_merge_never_asks_gh_to_delete_the_branch(tmp_path: Path) -> None:
    """`gh pr merge --delete-branch` deletes the local branch as well, and removes
    the worktree that has it checked out: someone's checkout went from under them
    when their PR merged. Only the branch on GitHub is ours to remove."""
    result = _merged_directly(tmp_path)
    assert result.returncode == 0, result.stderr
    (merge,) = [line for line in _calls(tmp_path).splitlines() if line.startswith("merge ")]
    assert "--delete-branch" not in merge
    assert " -d" not in merge
    assert "--squash" in merge
    assert "--match-head-commit abc123" in merge


def test_after_the_merge_the_branch_on_github_is_deleted_through_the_api(tmp_path: Path) -> None:
    result = _merged_directly(tmp_path)
    assert result.returncode == 0, result.stderr
    calls = _calls(tmp_path).splitlines()
    assert calls[-1] == DELETE
    assert calls.index(DELETE) > next(i for i, c in enumerate(calls) if c.startswith("merge "))


def test_a_branch_github_already_deleted_is_no_failure(tmp_path: Path) -> None:
    """The repository deletes a merged PR's branch itself when it is set to."""
    result = _merged_directly(tmp_path, FAKE_DELETE_FAIL="1")
    assert result.returncode == 0, result.stderr
    assert DELETE in _calls(tmp_path)


def test_a_forks_branch_is_not_ours_to_delete(tmp_path: Path) -> None:
    """Its name is a branch name in the fork: here it could be anyone's branch."""
    fork = json.dumps({**json.loads(_pr_with_ids()), "isCrossRepository": True})
    result = _merged_directly(tmp_path, fork)
    assert result.returncode == 0, result.stderr
    assert "api -X DELETE" not in _calls(tmp_path)


def test_nothing_is_deleted_when_the_merge_fails(tmp_path: Path) -> None:
    result = _merged_directly(tmp_path, FAKE_MERGE_FAIL="1")
    assert result.returncode != 0
    assert "api -X DELETE" not in _calls(tmp_path)


@pytest.mark.parametrize(
    "name",
    ["main", "", "null", "refs/heads/x", "a b", "a..b", "-x", "feat/", "feat//x", "a//", "/x"],
)
def test_only_a_plain_branch_name_other_than_main_is_deleted(tmp_path: Path, name: str) -> None:
    odd = json.dumps({**json.loads(_pr_with_ids()), "headRefName": name})
    result = _merged_directly(tmp_path, odd)
    assert result.returncode == 0, result.stderr
    assert "api -X DELETE" not in _calls(tmp_path)


def test_the_script_touches_no_local_branch_and_no_worktree() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    for banned in (
        "--delete-branch",
        "git branch -D",
        "git branch -d",
        "worktree remove",
        "worktree prune",
    ):
        assert banned not in code


@pytest.mark.parametrize(
    "name", ["feat/x", "a/b/c", "fix-1.2", "releases/0.1", "x/release/0.1", "mainline", "x/main"]
)
def test_an_ordinary_branch_name_is_deleted(tmp_path: Path, name: str) -> None:
    """Among them names that only contain `main`: the exclusion is the name itself."""
    pr = json.dumps({**json.loads(_pr_with_ids()), "headRefName": name})
    result = _merged_directly(tmp_path, pr)
    assert result.returncode == 0, result.stderr
    assert f"api -X DELETE repos/{{owner}}/{{repo}}/git/refs/heads/{name}" in _calls(tmp_path)


def test_a_pr_into_another_base_never_gets_as_far_as_a_merge_or_a_delete(tmp_path: Path) -> None:
    """Only PRs into main merge here, so main is the one base a head could name."""
    other = json.dumps(
        {**json.loads(_pr_with_ids()), "headRefName": "main", "baseRefName": "release"}
    )
    result = _merged_directly(tmp_path, other)
    assert result.returncode != 0
    assert "targets release, not main" in result.stderr
    assert _calls(tmp_path) == ""


# -- a release branch as the base ------------------------------------------------------
#
# A release is cut on `release/<version>`: a branch made from a commit of main,
# which takes one pull request, the release's own (CONTRIBUTING.md, Releases).
# `just merge` merges it with the checks it makes for main.


def _release_pr(base: str = "release/0.1.0a8", title: str = "chore: release 0.1.0a8") -> str:
    return json.dumps(
        {
            **json.loads(_pr_with_ids()),
            "baseRefName": base,
            "title": title,
            "headRefName": "release-prep/0.1.0a8",
        }
    )


def _release_merge(
    tmp_path: Path, pr_json: str | None = None, **extra: str
) -> subprocess.CompletedProcess[str]:
    """Without a merge queue, and with a macOS result of the PR's own."""
    return _run(
        tmp_path,
        pr_json or _release_pr(),
        _sigs(("aaa1111", GOOD)),
        **{"FAKE_CHECKS_JSON": CHECKS, "FAKE_QUEUE_JSON": NO_QUEUE, **extra},
    )


def test_a_release_pr_merges_into_its_release_branch(tmp_path: Path) -> None:
    result = _release_merge(tmp_path)
    assert result.returncode == 0, result.stderr
    assert "squash-merging #7" in result.stdout
    (merge,) = [line for line in _calls(tmp_path).splitlines() if line.startswith("merge ")]
    assert "--squash" in merge
    assert "--subject chore: release 0.1.0a8 (#7)" in merge
    assert "--match-head-commit abc123" in merge


def test_it_is_compared_with_its_release_branch_not_with_main(tmp_path: Path) -> None:
    result = _release_merge(tmp_path)
    assert result.returncode == 0, result.stderr
    asked = (tmp_path / "calls.log.compare").read_text(encoding="utf-8").splitlines()
    assert asked == ["repos/{owner}/{repo}/compare/release/0.1.0a8...abc123"]


def test_a_release_pr_behind_its_branch_is_refused(tmp_path: Path) -> None:
    result = _release_merge(tmp_path, FAKE_BEHIND="1")
    assert result.returncode == 1
    assert "branch is behind release/0.1.0a8" in result.stderr
    assert _not_merged(tmp_path)


def test_a_comparison_that_cant_be_read_refuses_a_release_pr(tmp_path: Path) -> None:
    result = _release_merge(tmp_path, FAKE_COMPARE_FAIL="1")
    assert result.returncode == 1
    assert "couldn't compare the branch with release/0.1.0a8" in result.stderr
    assert _not_merged(tmp_path)


def test_the_required_checks_hold_for_a_release_pr(tmp_path: Path) -> None:
    pending = json.dumps([{"name": "ci-ok", "bucket": "pending"}])
    result = _release_merge(tmp_path, FAKE_CHECKS_JSON=pending)
    assert result.returncode == 1
    assert "required check 'ci-ok': pending" in result.stderr
    assert _not_merged(tmp_path)


def test_unsigned_commits_refuse_a_release_pr(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        _release_pr(),
        _sigs(("aaa1111", None)),
        FAKE_CHECKS_JSON=json.dumps([CI_OK]),
        FAKE_QUEUE_JSON=NO_QUEUE,
    )
    assert result.returncode == 1
    assert "not verified on GitHub" in result.stderr
    assert _not_merged(tmp_path)


@pytest.mark.parametrize(
    "checks",
    [
        [CI_OK],
        [CI_OK, {"name": LINUX_ARM, "bucket": "pass"}],
        [CI_OK, {"name": "platforms", "bucket": "pass"}],
    ],
)
def test_a_release_pr_needs_a_macos_result_of_its_own_like_any_other(
    tmp_path: Path, checks: list[dict[str, str]]
) -> None:
    """Nothing else tests it there before it merges: no batch takes it."""
    result = _release_merge(tmp_path, FAKE_CHECKS_JSON=json.dumps(checks))
    assert result.returncode == 1
    assert "#7 has no macOS result" in result.stderr
    # The label is its one way: the batch is not offered.
    assert "No batch takes a release PR: add the 'macos' label" in result.stderr
    assert "merge-train --batch" not in result.stderr
    assert _not_merged(tmp_path)


@pytest.mark.parametrize("bucket", ["pending", "fail", "cancel", "skipping", ""])
def test_a_release_prs_macos_job_has_to_have_passed(tmp_path: Path, bucket: str) -> None:
    checks = [CI_OK, MACOS_PASSED[0], {"name": MACOS, "bucket": bucket}]
    result = _release_merge(tmp_path, FAKE_CHECKS_JSON=json.dumps(checks))
    assert result.returncode == 1
    assert f"has not passed (it is: {bucket})" in result.stderr
    assert _not_merged(tmp_path)


def test_a_release_pr_with_its_macos_result_says_so(tmp_path: Path) -> None:
    result = _release_merge(tmp_path)
    assert result.returncode == 0, result.stderr
    assert f"macOS: '{MACOS}' passed on this head" in result.stdout
    assert "not asked of a release PR" not in result.stdout


def test_nothing_in_the_script_excuses_a_release_pr_from_macos() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "not asked of a release PR" not in text
    assert "release-tag" not in text
    # One condition decides whether the rule applies, and it doesn't name the base.
    assert text.count('if [[ "$queue" == 0 && -z "$train" ]]; then\n    # Both jobs') == 1


@pytest.mark.parametrize(
    "title",
    [
        "chore: release 0.1.0a9",
        "chore: release 0.1.0a8 and a fix",
        "fix(core): a title",
        "chore: release",
        "chore(deps): release 0.1.0a8",
        "chore: release 0.1.0a8 ",
    ],
)
def test_only_the_release_pr_of_that_version_merges_into_a_release_branch(
    tmp_path: Path, title: str
) -> None:
    result = _release_merge(tmp_path, _release_pr(title=title))
    assert result.returncode == 1
    assert "a release branch takes one pull request, titled 'chore: release 0.1.0a8'" in (
        result.stderr
    )
    assert _not_merged(tmp_path)


@pytest.mark.parametrize(
    "base",
    [
        "release",
        "release/",
        "releases/0.1.0a8",
        "release/0.1.0a8/x",
        "release/../main",
        "release/v0.1.0a8",
        "release/0.1",
        "release/0.1.0a8 ",
        "release/0.1.0a8\nmain",
        "release/0.1.0-rc1",
        "release/0.1.0a8.dev0",
        "x/release/0.1.0a8",
        "train/release/0.1.0a8",
        "Release/0.1.0a8",
    ],
)
def test_a_base_that_isnt_main_or_a_release_branch_is_refused(tmp_path: Path, base: str) -> None:
    result = _release_merge(tmp_path, _release_pr(base=base))
    assert result.returncode == 1
    assert "not main or a release branch (release/<version>)" in result.stderr
    assert _calls(tmp_path) == ""


@pytest.mark.parametrize(
    "version", ["0.1.0a8", "0.1.0", "1.2.3", "0.2.0b1", "0.2.0rc2", "10.20.30"]
)
def test_the_versions_a_release_branch_can_name(tmp_path: Path, version: str) -> None:
    pr = _release_pr(base=f"release/{version}", title=f"chore: release {version}")
    result = _release_merge(tmp_path, pr)
    assert result.returncode == 0, result.stderr


def test_a_release_pr_is_never_merged_as_part_of_a_batch(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text(FAKE_GH, encoding="utf-8")
    gh.chmod(0o755)
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "FAKE_PR_JSON": _release_pr(),
        "FAKE_SIG_JSON": _sigs(("aaa1111", GOOD)),
        "FAKE_LOG": str(tmp_path / "calls.log"),
        "FAKE_CHECKS_JSON": json.dumps([CI_OK]),
        "FAKE_QUEUE_JSON": NO_QUEUE,
    }
    result = subprocess.run(
        ["bash", str(SCRIPT), "7", "train/t"],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert "a batch is for main; #7 targets release/0.1.0a8" in result.stderr
    assert _calls(tmp_path) == ""


def test_a_release_pr_is_refused_where_main_has_a_merge_queue(tmp_path: Path) -> None:
    result = _run(
        tmp_path,
        _release_pr(),
        _sigs(("aaa1111", GOOD)),
        FAKE_CHECKS_JSON=json.dumps([CI_OK]),
        FAKE_ENQUEUE_JSON=QUEUED,
    )
    assert result.returncode == 1
    assert "main has a merge queue" in result.stderr
    assert "release/0.1.0a8" in result.stderr
    assert _calls(tmp_path) == ""


def test_the_release_prs_own_branch_is_deleted_and_the_release_branch_is_not(
    tmp_path: Path,
) -> None:
    result = _release_merge(tmp_path)
    assert result.returncode == 0, result.stderr
    deletes = [line for line in _calls(tmp_path).splitlines() if "DELETE" in line]
    assert deletes == ["api -X DELETE repos/{owner}/{repo}/git/refs/heads/release-prep/0.1.0a8"]


@pytest.mark.parametrize("head", ["release/0.1.0a8", "release/0.1.0a7", "release/x"])
def test_a_merged_head_that_is_a_release_branch_is_never_deleted(tmp_path: Path, head: str) -> None:
    """Whatever it merged into: a release branch is the record of what shipped."""
    assert _delete_merged_branch(tmp_path, head, "main") == ""
    again = tmp_path / "again"
    again.mkdir()
    assert _delete_merged_branch(again, head, "release/0.1.0a8") == ""


def test_a_pr_into_main_still_needs_its_macos_result(tmp_path: Path) -> None:
    result = _merge_with(tmp_path, [CI_OK])
    assert result.returncode == 1
    assert "#7 has no macOS result" in result.stderr


# -- the function that deletes the branch, on its own ---------------------------------


def _delete_merged_branch(tmp_path: Path, head: str, base: str, *, fork: bool = False) -> str:
    """Run `delete_merged_branch` as the script defines it, with the PR's fields
    given and `gh` standing in: what it asked GitHub to delete, if anything.

    The script refuses a PR whose base isn't main before it gets here, so the
    checks on the base can only be reached this way."""
    text = SCRIPT.read_text(encoding="utf-8")
    match = re.search(r"^delete_merged_branch\(\) \{\n.*?^\}\n", text, flags=re.M | re.S)
    assert match is not None
    log = tmp_path / "gh.log"
    program = (
        "set -euo pipefail\n"
        'field() { case "$1" in\n'
        '  .headRefName) printf "%s\\n" "$HEAD_NAME" ;;\n'
        '  .baseRefName) printf "%s\\n" "$BASE_NAME" ;;\n'
        '  .isCrossRepository) printf "%s\\n" "$FORK" ;;\n'
        "  *) exit 97 ;;\n"
        "esac; }\n"
        'gh() { printf "%s\\n" "$*" >>"$GH_LOG"; }\n' + match.group(0) + "delete_merged_branch\n"
    )
    env = {
        **os.environ,
        "HEAD_NAME": head,
        "BASE_NAME": base,
        "FORK": "true" if fork else "false",
        "GH_LOG": str(log),
    }
    done = subprocess.run(
        ["bash", "-c", program], env=env, capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr
    return log.read_text(encoding="utf-8") if log.exists() else ""


def test_on_its_own_the_function_deletes_an_ordinary_branch(tmp_path: Path) -> None:
    asked = _delete_merged_branch(tmp_path, "feat/x", "release")
    assert asked == "api -X DELETE repos/{owner}/{repo}/git/refs/heads/feat/x\n"


def test_the_base_branch_is_never_deleted_whatever_it_is_called(tmp_path: Path) -> None:
    """Head and base both `release`: the check on main says nothing here."""
    assert _delete_merged_branch(tmp_path, "release", "release") == ""


def test_main_is_never_deleted_even_when_it_isnt_the_base(tmp_path: Path) -> None:
    """Head `main` into base `release`: the check on the base says nothing here."""
    assert _delete_merged_branch(tmp_path, "main", "release") == ""


def test_on_its_own_the_function_leaves_a_forks_branch(tmp_path: Path) -> None:
    assert _delete_merged_branch(tmp_path, "feat/x", "main", fork=True) == ""


# -- the environment the script's hygiene check runs in -------------------------------


def test_the_environment_is_built_once_however_many_ask(tmp_path: Path) -> None:
    built: list[int] = []

    def build() -> str:
        built.append(1)
        return ""

    assert [_once_for_the_run(tmp_path, build) for _ in range(5)] == [""] * 5
    assert len(built) == 1


def test_a_build_that_failed_is_not_tried_again_and_everyone_hears_why(tmp_path: Path) -> None:
    built: list[int] = []

    def build() -> str:
        built.append(1)
        return "it broke"

    assert [_once_for_the_run(tmp_path, build) for _ in range(3)] == ["it broke"] * 3
    assert len(built) == 1


def test_processes_that_ask_at_the_same_time_build_once(tmp_path: Path) -> None:
    """As xdist's workers do: each its own process, all at the start of the run."""
    count = tmp_path / "builds.txt"
    program = (
        "import sys, importlib.util, pathlib\n"
        f"spec = importlib.util.spec_from_file_location('m', {str(Path(__file__))!r})\n"
        "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
        "def build():\n"
        f"    with open({str(count)!r}, 'a') as f: f.write('x')\n"
        "    import time; time.sleep(0.3)\n"
        "    return ''\n"
        f"print(repr(m._once_for_the_run(pathlib.Path({str(tmp_path)!r}), build)))\n"
    )
    running = [
        subprocess.Popen([sys.executable, "-c", program], stdout=subprocess.PIPE, text=True)
        for _ in range(4)
    ]
    assert [process.communicate(timeout=8)[0].strip() for process in running] == ["''"] * 4
    assert count.read_text(encoding="utf-8") == "x"


def test_a_build_that_fails_says_what_to_run(tmp_path: Path) -> None:
    uv = tmp_path / "uv"
    uv.write_text("#!/bin/sh\necho 'error: failed to build agentconnect-core' >&2\nexit 2\n")
    uv.chmod(0o755)
    problem = _environment_problem(tmp_path, str(uv))
    assert "could not be built" in problem
    assert "failed to build agentconnect-core" in problem
    assert "run `uv sync --all-packages`" in problem


def test_a_uv_that_isnt_there_says_what_to_run_too(tmp_path: Path) -> None:
    problem = _environment_problem(tmp_path, str(tmp_path / "no-such-uv"))
    assert "could not be built" in problem
    assert "run `uv sync --all-packages`" in problem


def test_a_build_that_works_is_no_problem(tmp_path: Path) -> None:
    uv = tmp_path / "uv"
    uv.write_text("#!/bin/sh\nexit 0\n")
    uv.chmod(0o755)
    assert _environment_problem(tmp_path, str(uv)) == ""


def test_the_time_limit_here_is_for_the_tests_not_for_building_the_environment() -> None:
    text = Path(__file__).read_text(encoding="utf-8")
    assert "pytest.mark.timeout(func_only=True)" in text
