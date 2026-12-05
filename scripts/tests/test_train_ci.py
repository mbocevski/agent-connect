"""A train branch's CI run: what starts it and what it may not do.

`just merge-train --batch` pushes `train/<name>`, a batch of pull requests on top
of main, and `ci.yml` runs every job on it. That run has a pull request's
permissions and leaves nothing behind: no cache, no scan results, no image."""

from __future__ import annotations

import re
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"
CI = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
TRAIN = "startsWith(github.ref, 'refs/heads/train/')"


def test_ci_runs_on_a_push_to_a_train_branch() -> None:
    assert '  push:\n    branches: [main, "train/**"]\n' in CI


def test_no_other_workflow_runs_on_a_train_branch() -> None:
    """A push trigger elsewhere names its branches, and none of them is a train's."""
    for path in sorted(WORKFLOWS.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        if path.name == "ci.yml":
            continue
        assert '"train/' not in text, path.name
        for match in re.finditer(r"^  push:\n((?:    .*\n)*)", text, flags=re.M):
            assert "branches: [main]" in match.group(1) or "tags:" in match.group(1), path.name


def test_a_train_run_is_never_cancelled_by_another() -> None:
    assert "  group: ci-${{ github.ref }}\n" in CI
    assert (
        "  cancel-in-progress: ${{ github.ref != 'refs/heads/main' && !" + TRAIN + " }}\n"
    ) in CI


def test_the_run_has_read_only_permissions_unless_a_job_says_otherwise() -> None:
    assert "\npermissions:\n  contents: read\n\n" in CI
    # The jobs that ask for more: reading the PR's labels, and the image scan's
    # upload, which a train run doesn't do (below).
    asked = re.findall(r"^      ([a-z-]+): (write|read)$", CI, flags=re.M)
    assert sorted(set(asked)) == [
        ("contents", "read"),
        ("pull-requests", "read"),
        ("security-events", "write"),
    ]
    assert "id-token" not in CI
    assert "packages:" not in CI


def test_a_train_run_uploads_no_scan_results() -> None:
    (upload,) = re.findall(r"^          upload: (.*)$", CI, flags=re.M)
    assert upload.startswith("${{ (github.event_name != 'pull_request' && !" + TRAIN + ") || ")


def test_a_train_run_pushes_no_image() -> None:
    assert "--push" not in CI
    assert "docker push" not in CI
    assert "docker login" not in CI


def test_a_train_run_saves_no_cache() -> None:
    """Rust and hook caches are saved on main alone (test_rust_cache.py,
    test_prek_cache.py); uv's is told not to on a train branch."""
    for path in (WORKFLOWS / "ci.yml", WORKFLOWS / "platform-tests.yml"):
        steps = re.split(r"^(?= {6}- )", path.read_text(encoding="utf-8"), flags=re.M)
        caching = [s for s in steps if "enable-cache: true" in s]
        assert caching, path.name
        for step in caching:
            assert "save-cache: ${{ !" + TRAIN + " }}" in step, f"{path.name}: {step}"


def test_mains_gate_judges_a_train_branch() -> None:
    """The batch carries pull requests' code, scripts/changes.py included."""
    gate = CI[CI.index("  ci-ok:") :]
    train = gate.index('[[ "$GITHUB_REF" == refs/heads/train/* ]]')
    own = gate.index("python3 scripts/changes.py gate")
    assert train < own
    assert 'git show "origin/main:scripts/changes.py"' in gate[train:own]
