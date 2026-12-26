"""The nightly link check reads links to the version's own tag from the checkout
until that tag exists: scripts/link_check_before_tag.py."""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "link_check_before_tag.py"
BLOB = "https://github.com/mbocevski/agent-connect/blob"


def git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.org", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    origin, work = tmp_path / "origin.git", tmp_path / "work"
    git(tmp_path, "init", "--bare", "-q", str(origin))
    git(tmp_path, "init", "-q", str(work))
    git(work, "remote", "add", "origin", str(origin))
    (work / "daemon").mkdir()
    (work / "daemon" / "pyproject.toml").write_text('[project]\nversion = "1.2.3"\n')
    (work / "lychee.toml").write_text((REPO / "lychee.toml").read_text())
    git(work, "add", ".")
    git(work, "-c", "commit.gpgsign=false", "commit", "-qm", "release")
    return work


def run(cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT)], cwd=cwd, capture_output=True, text=True, check=False
    )


def first_match(work: Path, url: str) -> str:
    """Where lychee takes ``url``: the first remap rule that matches it."""
    for rule in tomllib.loads((work / "lychee.toml").read_text())["remap"]:
        pattern, to = rule.split(" ", 1)
        if re.match(pattern, url):
            return re.sub(pattern, re.sub(r"\$(\d)", r"\\\1", to), url)
    return url


def test_before_the_tag_its_links_are_read_from_the_checkout(checkout: Path) -> None:
    done = run(checkout)
    assert done.returncode == 0, done.stderr
    local = f"{checkout.as_uri()}/docs/api.md#event-stream"
    assert first_match(checkout, f"{BLOB}/v1.2.3/docs/api.md#event-stream") == local


@pytest.mark.parametrize("ref", ["v1.2.2", "v1x2x3", "main"])
def test_links_to_any_other_ref_stay_on_github(checkout: Path, ref: str) -> None:
    run(checkout)
    assert first_match(checkout, f"{BLOB}/{ref}/docs/api.md").startswith(
        "https://raw.githubusercontent.com/"
    )


def test_once_the_tag_exists_nothing_changes(checkout: Path) -> None:
    git(checkout, "push", "-q", "origin", "HEAD:refs/tags/v1.2.3")
    before = (checkout / "lychee.toml").read_text()
    done = run(checkout)
    assert done.returncode == 0, done.stderr
    assert (checkout / "lychee.toml").read_text() == before


def test_an_origin_that_cant_be_asked_is_an_error(checkout: Path, tmp_path: Path) -> None:
    git(checkout, "remote", "set-url", "origin", str(tmp_path / "nowhere"))
    before = (checkout / "lychee.toml").read_text()
    done = run(checkout)
    assert done.returncode != 0
    assert "git ls-remote failed" in done.stderr
    assert (checkout / "lychee.toml").read_text() == before


def test_the_nightly_runs_it_before_the_link_check() -> None:
    job = (REPO / ".github" / "workflows" / "nightly.yml").read_text().split("\n  links:\n")[1]
    job = job.split("\n  notify:")[0]
    assert job.index("scripts/link_check_before_tag.py") < job.index("lycheeverse/lychee-action")
