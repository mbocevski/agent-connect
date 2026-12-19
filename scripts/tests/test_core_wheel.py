"""The core wheel build is tried up to three times, and nothing is added to the
container that builds it."""

from __future__ import annotations

import re
from pathlib import Path

ACTIONS = Path(__file__).resolve().parents[2] / ".github" / "actions"
WHEEL = (ACTIONS / "core-wheel" / "action.yml").read_text(encoding="utf-8")
ATTEMPT = (ACTIONS / "core-wheel-attempt" / "action.yml").read_text(encoding="utf-8")
FAILED = "if: steps.{}.outcome == 'failure'"


def _steps() -> list[str]:
    body = WHEEL.split("\n  steps:\n", 1)[1]
    return [s for s in re.split(r"^(?=    - )", body, flags=re.M) if s.startswith("    - ")]


def _attempts() -> list[str]:
    return [s for s in _steps() if "uses: ./.github/actions/core-wheel-attempt" in s]


def test_there_are_three_attempts_each_run_only_after_the_one_before_failed() -> None:
    first, second, third = _attempts()
    assert "id: first" in first
    assert "if:" not in first
    assert "id: second" in second
    assert FAILED.format("first") in second
    assert "id: third" in third
    assert FAILED.format("second") in third


def test_only_the_last_attempt_can_fail_the_action() -> None:
    first, second, third = _attempts()
    assert "continue-on-error: true" in first
    assert "continue-on-error: true" in second
    assert "continue-on-error" not in third


def test_there_is_a_pause_before_each_further_attempt() -> None:
    steps = _steps()
    assert len(steps) == 5
    for index, before in ((1, "first"), (3, "second")):
        assert FAILED.format(before) in steps[index]
        assert re.search(r"^ +sleep [1-9][0-9]+$", steps[index], flags=re.M)


def test_every_attempt_builds_the_same_thing() -> None:
    inputs = {s.split("      with:\n", 1)[1] for s in _attempts()}
    assert inputs == {
        "        out-dir: ${{ inputs.out-dir }}\n"
        "        manylinux: ${{ inputs.manylinux }}\n"
        "        binaries: ${{ inputs.binaries }}\n"
    }


def test_maturin_runs_only_in_the_attempt_and_nothing_else_is_mounted_into_it() -> None:
    """The workspace at its own path and the tmpfs HOME, and nothing else: no
    other volume, env file or curl configuration."""
    assert "uses:" not in ATTEMPT
    assert "continue-on-error" not in ATTEMPT
    run = ATTEMPT.split("docker run ", 1)[1].split("||", 1)[0]
    mounts = re.findall(r"(?:^|\s)(-v|--volume|--mount|--env-file|--tmpfs)\s+(\S+)", run)
    assert mounts == [
        ("-v", '"$GITHUB_WORKSPACE:$GITHUB_WORKSPACE"'),
        ("--tmpfs", '"${home}:exec"'),
    ]
    assert "CURL_HOME" not in run


def test_both_builds_install_the_pinned_maturin() -> None:
    """In the container and on the macOS host: never an unchecked download."""
    container = (ACTIONS / "core-wheel-attempt" / "build-in-container.sh").read_text(
        encoding="utf-8"
    )
    assert '"$root/scripts/install-maturin.sh" /usr/local/bin' in container
    assert 'scripts/install-maturin.sh "$bin"' in ATTEMPT
    for text in (container, ATTEMPT):
        assert "releases/download" not in text
