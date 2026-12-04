"""Tests for scripts/rerun-unstarted.sh and its workflow, with a fake `gh` on PATH.

A push-to-main `ci` run that failed only because a job never got a runner is
re-run (at most 3 times); a job that ran, any other failure, and any run that
isn't this repository's push to main are left alone."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "rerun-unstarted.sh"
WORKFLOW = REPO / ".github" / "workflows" / "rerun-unstarted.yml"
pytestmark = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("jq", "bash")), reason="needs jq and bash"
)

FAKE_GH = """#!/usr/bin/env bash
echo "gh $*" >>"$FAKE_LOG"
case "$1 $2" in
    "api repos/octo/repo/actions/runs/"*)
        if [ -n "${FAKE_API_FAIL:-}" ]; then echo "HTTP 502" >&2; exit 1; fi
        case "$2" in
            */jobs*) printf '%s\\n' "$FAKE_JOBS" ;;
            *) printf '%s\\n' "$FAKE_RUN" ;;
        esac ;;
    "run rerun") ;;
    *) echo "unexpected gh call: $*" >&2; exit 99 ;;
esac
"""

NEVER_STARTED: dict[str, Any] = {
    "name": "platforms / test (macos-arm64)",
    "conclusion": "cancelled",
    "runner_name": "",
    "steps": [],
}
GOOD: dict[str, Any] = {"name": "rust", "conclusion": "success", "runner_name": "GitHub Actions 1"}


def _run(**overrides: Any) -> dict[str, Any]:
    run: dict[str, Any] = {
        "path": ".github/workflows/ci.yml",
        "event": "push",
        "head_branch": "main",
        "head_repository": {"full_name": "octo/repo"},
        "status": "completed",
        "conclusion": "failure",
        "run_attempt": 1,
    }
    return run | overrides


def _jobs(*jobs: dict[str, Any], total: int | None = None) -> dict[str, Any]:
    return {"total_count": len(jobs) if total is None else total, "jobs": list(jobs)}


def _call(
    tmp_path: Path, run: dict[str, Any], jobs: dict[str, Any], **env: str
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    gh = bin_dir / "gh"
    gh.write_text(FAKE_GH, encoding="utf-8")
    gh.chmod(0o755)
    log = tmp_path / "calls.log"
    full = {
        **{k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "GH_"))},
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "GH_REPO": "octo/repo",
        "FAKE_RUN": json.dumps(run),
        "FAKE_JOBS": json.dumps(jobs),
        "FAKE_LOG": str(log),
        **env,
    }
    result = subprocess.run(
        ["bash", str(SCRIPT), "123"], env=full, capture_output=True, text=True, check=False
    )
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return result, [c for c in calls if c.startswith("gh run rerun")]


def test_a_run_that_failed_only_for_a_job_with_no_runner_is_rerun(tmp_path: Path) -> None:
    result, reruns = _call(tmp_path, _run(), _jobs(GOOD, NEVER_STARTED))
    assert result.returncode == 0, result.stderr
    assert reruns == ["gh run rerun 123 --repo octo/repo --failed"]
    assert "platforms / test (macos-arm64)" in result.stdout


@pytest.mark.parametrize(
    "bad",
    [
        {**NEVER_STARTED, "steps": [{"name": "Set up job"}]},  # it ran a step
        {**NEVER_STARTED, "runner_name": "GitHub Actions 7"},  # it had a runner
        {**NEVER_STARTED, "conclusion": "failure"},  # it failed
        {**NEVER_STARTED, "conclusion": "timed_out"},
        {"name": "rust", "conclusion": "failure", "runner_name": "GitHub Actions 2", "steps": [{}]},
    ],
)
def test_a_job_that_ran_or_failed_for_its_own_reason_is_never_rerun(
    tmp_path: Path, bad: dict[str, Any]
) -> None:
    result, reruns = _call(tmp_path, _run(), _jobs(GOOD, bad))
    assert result.returncode == 0, result.stderr
    assert reruns == []


def test_one_real_failure_next_to_one_that_never_started_is_left_red(tmp_path: Path) -> None:
    real = {
        "name": "rust",
        "conclusion": "failure",
        "runner_name": "GitHub Actions 2",
        "steps": [{}],
    }
    result, reruns = _call(tmp_path, _run(), _jobs(NEVER_STARTED, real))
    assert result.returncode == 0
    assert reruns == []


@pytest.mark.parametrize(
    "run",
    [
        _run(path=".github/workflows/repro.yml"),  # another workflow
        _run(event="pull_request"),
        _run(event="merge_group"),
        _run(event="workflow_dispatch"),
        _run(head_branch="feat/x"),
        _run(head_branch="gh-readonly-queue/main/pr-3-abc"),
        _run(head_repository={"full_name": "stranger/repo"}),  # a fork's commit
        _run(status="in_progress"),
        _run(conclusion="success"),
        _run(conclusion="cancelled"),
    ],
)
def test_only_this_repositories_push_to_main_of_its_ci_workflow_is_acted_on(
    tmp_path: Path, run: dict[str, Any]
) -> None:
    result, reruns = _call(tmp_path, run, _jobs(NEVER_STARTED))
    assert result.returncode == 0, result.stderr
    assert reruns == []


@pytest.mark.parametrize(
    ("attempt", "rerun"), [(1, True), (2, True), (3, True), (4, False), (9, False)]
)
def test_a_run_is_rerun_at_most_three_times(tmp_path: Path, attempt: int, rerun: bool) -> None:
    result, reruns = _call(tmp_path, _run(run_attempt=attempt), _jobs(NEVER_STARTED))
    assert result.returncode == 0, result.stderr
    assert bool(reruns) is rerun


def test_the_cap_can_be_lowered_but_the_default_is_three(tmp_path: Path) -> None:
    _, reruns = _call(tmp_path, _run(run_attempt=2), _jobs(NEVER_STARTED), MAX_RERUNS="1")
    assert reruns == []


def test_a_job_list_that_may_be_cut_off_is_not_guessed_from(tmp_path: Path) -> None:
    result, reruns = _call(tmp_path, _run(), _jobs(NEVER_STARTED, total=150))
    assert result.returncode != 0
    assert reruns == []


def test_an_api_error_reruns_nothing_and_fails(tmp_path: Path) -> None:
    result, reruns = _call(tmp_path, _run(), _jobs(NEVER_STARTED), FAKE_API_FAIL="1")
    assert result.returncode != 0
    assert reruns == []


@pytest.mark.parametrize("bad", ["", "0", "12; rm -rf x", "-1", "abc"])
def test_a_run_id_that_isnt_a_number_is_refused(tmp_path: Path, bad: str) -> None:
    env = {**os.environ, "GH_REPO": "octo/repo"}
    result = subprocess.run(
        ["bash", str(SCRIPT), bad], env=env, capture_output=True, text=True, check=False
    )
    assert result.returncode != 0


# -- the workflow --------------------------------------------------------------------

TEXT = WORKFLOW.read_text(encoding="utf-8")


def test_the_workflow_runs_after_ci_on_main_and_nothing_else() -> None:
    assert re.search(
        r"^on:\n  workflow_run:\n    workflows: \[ci\]\n    types: \[completed\]\n"
        r"    branches: \[main\]\n",
        TEXT,
        flags=re.MULTILINE,
    )
    assert "pull_request" not in TEXT.split("jobs:")[0].replace("a pull request", "")
    assert "workflow_dispatch" not in TEXT


def test_the_workflow_has_least_privilege() -> None:
    assert "\npermissions: {}\n" in TEXT
    job = TEXT.split("\njobs:\n", 1)[1]
    perms = re.findall(r"^      (\w[\w-]*): (read|write)", job, flags=re.MULTILINE)
    assert sorted(perms) == [("actions", "write"), ("contents", "read")]
    assert "write-all" not in TEXT


def test_the_workflow_only_acts_on_this_repositories_pushes_to_main() -> None:
    cond = TEXT.split("    if: >-\n", 1)[1].split("    runs-on:", 1)[0]
    for part in (
        "conclusion == 'failure'",
        "event == 'push'",
        "head_branch == 'main'",
        "head_repository.full_name == github.repository",
    ):
        assert part in cond


def test_every_action_is_pinned_by_a_full_commit_sha() -> None:
    uses = re.findall(r"uses: (\S+)", TEXT)
    assert uses
    for u in uses:
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u), u


def test_no_expression_is_pasted_into_a_run_line_and_the_checkout_keeps_no_token() -> None:
    run = TEXT.split("        run: ", 1)[1].splitlines()[0]
    assert "${{" not in run
    assert "persist-credentials: false" in TEXT
    assert 'MAX_RERUNS: "3"' in TEXT
