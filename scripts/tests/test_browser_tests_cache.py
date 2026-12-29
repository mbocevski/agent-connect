"""The browser-tests job writes no caches.

It runs a browser build Playwright downloads with no digest check, a
third-party binary. A cache it saved on main would be restored by other jobs,
a release among them, so it restores and saves none: setup-uv's cache off,
rust-cache never saving, no actions/cache.

And it runs every engine: one job for each, side by side, with the run failing
if any does."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO / ".github" / "workflows"
WORKFLOW = WORKFLOWS / "browser-tests.yml"
# rust-cache keys its cache by the job's id: no other job may have it.
JOB = "browsers"


def _job_ids_in(text: str) -> list[str]:
    """The ids of the jobs a workflow's `text` defines, with `jobs` a block
    mapping (test_workflows_keep_the_shape_the_job_ids_are_read_in)."""
    jobs = re.search(r"^jobs:\n(.*)", text, re.M | re.S)
    if not jobs:
        return []
    # Bare or quoted, with or without a comment after it.
    ids = re.findall(r"""^  (["']?)([A-Za-z0-9_-]+)\1:[ \t]*(?:#.*)?$""", str(jobs[1]), re.M)
    return [str(j) for _, j in ids]


def _job_ids(path: Path) -> list[str]:
    return _job_ids_in(path.read_text(encoding="utf-8"))


def _steps() -> list[str]:
    text = WORKFLOW.read_text(encoding="utf-8")
    return [str(s) for s in re.split(r"^(?= {6}- )", text, flags=re.M)[1:]]


def test_setup_uv_keeps_no_cache() -> None:
    steps = [s for s in _steps() if "uses: astral-sh/setup-uv@" in s]
    assert steps
    for step in steps:
        assert re.search(r"^ {10}enable-cache: false$", step, re.M), step


def test_rust_cache_never_saves() -> None:
    for step in (s for s in _steps() if "uses: Swatinem/rust-cache@" in s):
        assert re.search(r"^ {10}save-if: false$", step, re.M), step


def test_no_other_cache_action() -> None:
    for step in _steps():
        assert "uses: actions/cache" not in step, step


def test_its_job_id_is_its_own() -> None:
    """A job elsewhere with the same id would share its Rust cache key."""
    assert _job_ids(WORKFLOW) == [JOB]
    for path in sorted(WORKFLOWS.glob("*.yml")):
        if path != WORKFLOW:
            assert JOB not in _job_ids(path), path.name


@pytest.mark.parametrize(
    "line",
    ["  browsers:", "  browsers:  # a comment", '  "browsers":', "  'browsers':"],
)
def test_a_job_id_is_read_however_it_is_written(line: str) -> None:
    """GitHub reads each of these as the job id `browsers`."""
    text = f"on: push\njobs:\n{line}\n    runs-on: ubuntu-24.04\n"
    assert _job_ids_in(text) == [JOB]


def _shape_problems(text: str) -> list[str]:
    """What in a workflow's `text` would hide a job id from `_job_ids_in`: a
    `jobs` that isn't a block mapping (`jobs: {...}`), an anchor or alias, or
    a merge key."""
    problems = []
    if not re.search(r"^jobs:[ \t]*(#.*)?$", text, re.M):
        problems.append("jobs isn't a block mapping")
    if re.search(r"(:|^\s*-)\s+[&*][A-Za-z0-9_-]+(\s|$)", text, re.M):
        problems.append("an anchor or alias")
    if re.search(r"^\s*<<:", text, re.M):
        problems.append("a merge key")
    return problems


@pytest.mark.parametrize(
    "text",
    [
        "jobs: {browsers: {runs-on: x}}\n",
        "jobs:\n  a: &shared\n    runs-on: x\n  browsers: *shared\n",
        "jobs:\n  a:\n    env: &e {X: 1}\n",
        "jobs:\n  a:\n    <<: {runs-on: x}\n",
    ],
)
def test_the_shape_check_sees_what_would_hide_a_job_id(text: str) -> None:
    assert _shape_problems(text)


def test_workflows_keep_the_shape_the_job_ids_are_read_in() -> None:
    """The job ids are read as the keys of a block mapping; this checks the
    workflows are written that way, rather than assuming it."""
    for path in sorted(WORKFLOWS.glob("*.yml")):
        assert not _shape_problems(path.read_text(encoding="utf-8")), path.name


def test_each_engine_of_the_set_has_its_job() -> None:
    """The train reads the run's result, so an engine left out would pass."""
    tests = (REPO / "harness/src/agentconnect_harness/browsers.py").read_text(encoding="utf-8")
    engines = re.search(r"^ENGINES = \((.*)\)$", tests, re.M)
    assert engines
    text = WORKFLOW.read_text(encoding="utf-8")
    matrix = re.search(r"^ {8}engine: \[(.*)\]$", text, re.M)
    assert matrix
    assert matrix[1].split(", ") == re.findall(r'"(\w+)"', engines[1])
    assert "AC_BROWSERS: ${{ matrix.engine }}" in text
    assert "fail-fast: false" in text
    assert "continue-on-error" not in text
    # A job that an `if` skips leaves the run a success.
    assert not re.search(r"^ {4}if:", text, re.M)
    # The train asks for each engine's job by name.
    train = (REPO / "scripts/merge-train.sh").read_text(encoding="utf-8")
    asked = re.search(r"all\(\((.*)\) as \$engine$", train, re.M)
    assert asked
    assert re.findall(r'"(\w+)"', asked[1]) == re.findall(r'"(\w+)"', engines[1])
    assert not re.search(r"^ {8}(include|exclude):", text, re.M)


@pytest.mark.parametrize("engines", ["", "chrome", "firefox,", "chromium firefox", "webkit,edge"])
def test_the_script_refuses_what_would_skip_every_test(engines: str) -> None:
    result = subprocess.run(
        ["sh", str(REPO / "scripts/browser-tests.sh")],
        env={"PATH": os.environ["PATH"], "AC_BROWSERS": engines},
        cwd=REPO / "scripts",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2, result.stderr
    assert "isn't a list of" in result.stderr
