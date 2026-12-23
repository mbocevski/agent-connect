"""The pull-request pipeline: which Python version measures coverage, and which
runs stop early (TESTING.md)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"
#: Workflows a pull request runs. ``platform-tests`` is called by ``ci`` and by
#: the nightly run; ``repro`` by pull requests, pushes and releases.
PULL_REQUEST = ("ci.yml", "platform-tests.yml", "repro.yml", "isolation-hosts.yml")


def _text(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def _python_job() -> str:
    return _text("ci.yml").split("\n  python:\n", 1)[1].split("\n  quick-checks:", 1)[0]


def test_a_pull_request_runs_two_pythons_and_every_other_run_all_four() -> None:
    (matrix,) = re.findall(r"^ +python: (\$\{\{.*\}\})$", _python_job(), re.MULTILINE)
    chosen = re.fullmatch(
        r"\$\{\{ fromJSON\(github\.event_name == 'pull_request'"
        r" && '(\[.*?\])' \|\| '(\[.*?\])'\) \}\}",
        matrix,
    )
    assert chosen is not None, matrix
    pull_request, otherwise = (json.loads(chosen[n]) for n in (1, 2))
    assert pull_request == ["3.12", "3.14"]
    assert otherwise == ["3.12", "3.13", "3.14", "3.15"]


def test_no_required_check_names_a_version_a_pull_request_may_not_run() -> None:
    """``ci-ok`` judges the ``python`` job as a whole; a required check naming
    one of its versions would wait for ever where that version doesn't run."""
    required = [
        line
        for line in (WORKFLOWS.parent / "required-checks.txt").read_text("utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    assert required == ["ci-ok"]
    ci = _text("ci.yml")
    ruleset = json.loads((WORKFLOWS.parent / "rulesets" / "main.json").read_text("utf-8"))
    contexts = [
        check["context"]
        for rule in ruleset["rules"]
        if rule["type"] == "required_status_checks"
        for check in rule["parameters"]["required_status_checks"]
    ]
    assert contexts == ["ci-ok"]
    needs = re.search(r"\n  ci-ok:\n(?:.*\n)*?    needs: \[(.*)\]\n", ci)
    assert needs is not None
    assert "python" in needs[1].split(", ")


def test_coverage_is_measured_on_one_python_version_and_the_others_only_test() -> None:
    job = _text("ci.yml").split("\n  python:\n", 1)[1].split("\n  quick-checks:", 1)[0]
    assert "- if: matrix.python == '3.14'\n        run: just cov-py\n" in job
    assert "- if: matrix.python != '3.14'\n        run: just test-py\n" in job


@pytest.mark.parametrize("name", PULL_REQUEST)
def test_a_matrix_stops_early_only_in_a_pull_requests_run(name: str) -> None:
    settings = re.findall(r"^ +fail-fast: (.*)$", _text(name), re.MULTILINE)
    assert settings
    assert set(settings) == {"${{ github.event_name == 'pull_request' }}"}


@pytest.mark.parametrize("name", ["nightly.yml", "release.yml"])
def test_nightly_and_release_matrices_run_to_the_end(name: str) -> None:
    assert set(re.findall(r"^ +fail-fast: (.*)$", _text(name), re.MULTILINE)) == {"false"}


@pytest.mark.parametrize("name", ["ci.yml", "isolation-hosts.yml"])
def test_a_newer_push_cancels_a_pull_requests_run_and_nothing_cancels_main(name: str) -> None:
    block = re.search(r"^concurrency:\n((?:  .*\n)+)", _text(name), re.MULTILINE)
    assert block, name
    cancel = re.search(r"cancel-in-progress: (.*)", block[1])
    assert cancel
    expected = (
        "${{ github.ref != 'refs/heads/main' && !startsWith(github.ref, 'refs/heads/train/')"
        " && !startsWith(github.ref, 'refs/heads/release/') }}"
        if name == "ci.yml"
        else "${{ github.event_name == 'pull_request' }}"
    )
    assert cancel[1] == expected
    if name != "ci.yml":
        # Outside pull requests every run has its own group: none waits for another.
        assert "|| github.run_id }}" in block[1]


def test_a_newer_push_cancels_the_older_repro_run_of_a_pull_request_or_of_main() -> None:
    block = re.search(r"^concurrency:\n((?:  .*\n)+)", _text("repro.yml"), re.MULTILINE)
    assert block
    superseded = (
        "github.event_name == 'pull_request'"
        " || (github.event_name == 'push' && github.ref == 'refs/heads/main')"
    )
    # Every other run has a group of its own. A release calls this workflow, and
    # its call carries the release's event and ref: a push of a tag, or a dispatch.
    assert f"group: repro-${{{{ ({superseded}) && github.ref || github.run_id }}}}" in block[1]
    assert f"cancel-in-progress: ${{{{ {superseded} }}}}" in block[1]
    push = re.search(r"^on:\n  push:\n((?:    .*\n)+)", _text("release.yml"), re.MULTILINE)
    assert push
    assert "tags:" in push[1]
    assert "branches" not in push[1]


def test_the_lint_job_reports_every_failing_hook() -> None:
    """A ``fail_fast`` in the config is for the local loop; the job runs a
    copy without it, made beside the config."""
    job = _text("ci.yml").split("\n  lint:\n", 1)[1].split("\n  rust:\n", 1)[0]
    assert "grep -v '^fail_fast:' .pre-commit-config.yaml > .prek-ci.yaml\n" in job
    assert "prek run --config .prek-ci.yaml --all-files --show-diff-on-failure\n" in job
