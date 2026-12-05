"""A release needs a green nightly: scripts/check_nightly.py, `just release-tag`
(scripts/release-tag.sh) and the step in release.yml. `gh` is a fake on PATH,
and the tagging runs in a throwaway repository with its own bare `origin`;
nothing talks to GitHub and no real key signs anything."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
CHECK = REPO / "scripts" / "check_nightly.py"
TAG = REPO / "scripts" / "release-tag.sh"
RELEASE_YML = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
JUSTFILE = (REPO / "justfile").read_text(encoding="utf-8")
needs_tools = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("git", "bash")), reason="needs git and bash"
)

HEAD, BASE, OLDER = "a" * 40, "b" * 40, "c" * 40
FAKE_GH = """#!/usr/bin/env python3
import json, os, sys
replies = json.loads(os.environ["FAKE_REPLIES"])
path = sys.argv[2].removeprefix("repos/{owner}/{repo}/")
if sys.argv[1] != "api" or path not in replies:
    sys.exit("HTTP 404: " + path)
print(json.dumps(replies[path]))
"""


def run_of(number: int, sha: str, conclusion: str, started: str) -> dict[str, Any]:
    return {
        "id": number,
        "head_sha": sha,
        "conclusion": conclusion,
        "created_at": f"2026-01-{started}Z",
        "html_url": f"https://example.test/runs/{number}",
    }


def listing(sha: str) -> str:
    return f"actions/workflows/nightly.yml/runs?head_sha={sha}&status=completed&per_page=100"


def replies(
    *runs: dict[str, Any], head: str = HEAD, base: str = BASE, tagged: str | None = None
) -> dict[str, Any]:
    out: dict[str, Any] = {
        f"commits/{head}": {"sha": head, "parents": [{"sha": base}, {"sha": OLDER}]},
    }
    for sha in (head, base):
        out[listing(sha)] = {"workflow_runs": [r for r in runs if r["head_sha"] == sha]}
    if tagged is not None:
        out["git/ref/tags/v1.0.0"] = {"object": {"type": "tag", "sha": "d" * 40}}
        out[f"git/tags/{'d' * 40}"] = {"tagger": {"date": f"2026-01-{tagged}Z"}}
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
    }


def check(tmp_path: Path, found: dict[str, Any], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECK), HEAD, *args],
        env=fake_gh(tmp_path, found),
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("sha", [HEAD, BASE])
def test_a_green_nightly_on_the_commit_or_its_base_passes(tmp_path: Path, sha: str) -> None:
    out = check(tmp_path, replies(run_of(1, sha, "success", "02T03:00:00")))
    assert out.returncode == 0, out.stderr
    assert "https://example.test/runs/1" in out.stdout


def test_no_nightly_on_either_commit_fails_and_says_how_to_run_one(tmp_path: Path) -> None:
    # A green run further back, or on the second parent, doesn't count.
    out = check(tmp_path, replies())
    assert out.returncode == 1
    assert "no completed nightly" in out.stderr
    assert "gh workflow run nightly.yml --ref main" in out.stderr


@pytest.mark.parametrize("conclusion", ["failure", "cancelled", "timed_out"])
def test_the_latest_run_decides(tmp_path: Path, conclusion: str) -> None:
    older = run_of(1, BASE, "success", "02T03:00:00")
    newer = run_of(2, HEAD, conclusion, "03T03:00:00")
    out = check(tmp_path, replies(older, newer))
    assert out.returncode == 1
    assert f"did not succeed ({conclusion})" in out.stderr
    assert "runs/2" in out.stderr
    # And a later success on either commit clears it.
    again = run_of(3, BASE, "success", "04T03:00:00")
    assert check(tmp_path, replies(older, newer, again)).returncode == 0


def test_a_nightly_started_after_the_tag_doesnt_count(tmp_path: Path) -> None:
    """After the tag, the post-release check fails every nightly on the tagged
    commit; re-running the release must not depend on one."""
    before = run_of(1, BASE, "success", "02T03:00:00")
    after = run_of(2, HEAD, "failure", "03T03:00:00")
    found = replies(before, after, tagged="02T12:00:00")
    out = check(tmp_path, found, "--tag", "v1.0.0")
    assert out.returncode == 0, out.stderr
    # A tag made with only a later green run has none to go by.
    late = replies(run_of(3, BASE, "success", "03T03:00:00"), tagged="02T12:00:00")
    out = check(tmp_path, late, "--tag", "v1.0.0")
    assert out.returncode == 1
    assert "from before v1.0.0" in out.stderr
    assert "delete the tag" in out.stderr


def test_a_lightweight_tag_is_refused(tmp_path: Path) -> None:
    found = replies(run_of(1, HEAD, "success", "02T03:00:00"))
    found["git/ref/tags/v1.0.0"] = {"object": {"type": "commit", "sha": HEAD}}
    out = check(tmp_path, found, "--tag", "v1.0.0")
    assert out.returncode == 1
    assert "not an annotated tag" in out.stderr


def test_a_gate_that_cant_ask_github_fails(tmp_path: Path) -> None:
    out = check(tmp_path, {})
    assert out.returncode == 1
    assert "HTTP 404" in out.stderr


@pytest.mark.parametrize("args", [["--tag"], ["--nope", "x"], ["extra"]])
def test_wrong_arguments_are_a_usage_error(tmp_path: Path, args: list[str]) -> None:
    assert check(tmp_path, {}, *args).returncode == 2


# -- just release-tag ---------------------------------------------------------


class Checkout:
    """A repository with a bare origin, the two scripts, stand-ins for the
    version and changelog checks, and a signer that signs nothing."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.work = tmp_path / "work"
        self.origin = tmp_path / "origin.git"
        scripts = self.work / "scripts"
        scripts.mkdir(parents=True)
        for script in (CHECK, TAG):
            shutil.copy2(script, scripts / script.name)
        (scripts / "check_version.py").write_text(
            "import sys\nsys.exit(0 if sys.argv[-1] == '1.0.0' else 1)\n", encoding="utf-8"
        )
        section = scripts / "changelog-section.sh"
        section.write_text('#!/bin/sh\n[ "$1" = 1.0.0 ] && echo "- notes"\n', encoding="utf-8")
        section.chmod(0o755)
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
        }.items():
            self.git("config", key, value)
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        self.git("commit", "-qm", "release", "--allow-empty")
        self.git("remote", "add", "origin", str(self.origin))
        self.git("push", "-q", "origin", "main")
        self.head = self.git("rev-parse", "HEAD")
        self.base = self.git("rev-parse", "HEAD^")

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
        self, version: str = "1.0.0", conclusion: str = "success", **env: str
    ) -> subprocess.CompletedProcess[str]:
        run = run_of(1, self.base, conclusion, "02T03:00:00")
        found = replies(run, head=self.head, base=self.base)
        full = fake_gh(self.tmp, found)
        full |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", **env}
        return subprocess.run(
            ["bash", "scripts/release-tag.sh", version],
            cwd=self.work,
            env=full,
            capture_output=True,
            text=True,
            check=False,
        )

    def tags(self) -> tuple[str, str]:
        return self.git("tag", "--list"), self.git("ls-remote", "--tags", "origin")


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
    again = repo.tag()
    assert again.returncode == 1
    assert "exists" in again.stderr


@needs_tools
@pytest.mark.parametrize(
    ("version", "conclusion", "reason"),
    [
        ("1.0.0", "failure", "no green nightly"),
        ("1.0.1", "success", "don't carry 1.0.1"),
        ("v1.0.0", "success", "without the v"),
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
def test_release_tag_wants_origin_main_without_changes(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    (repo.work / "scripts" / "changelog-section.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    assert "local changes" in repo.tag().stderr
    repo.git("checkout", "-q", "--", ".")
    repo.git("commit", "-qm", "not pushed", "--allow-empty")
    assert "HEAD is not origin/main" in repo.tag().stderr
    assert repo.tags() == ("", "")


@needs_tools
def test_a_tag_whose_signature_fails_is_removed_and_not_pushed(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    out = repo.tag(FAKE_BAD_SIGNATURE="1")
    assert out.returncode != 0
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
    assert 'check_nightly.py "$GITHUB_SHA" --tag "$GITHUB_REF_NAME"' in step
    # Only this job reads the Actions API for it, and everything builds on it.
    assert RELEASE_YML.count("actions: read") == 1
    assert "actions: read" in version
    assert "contents: read" in version
    assert "needs: version" in _job("build")
    assert "needs: version" in _job("image")


def test_the_justfile_tags_through_the_script() -> None:
    assert "release-tag version:\n    scripts/release-tag.sh {{ version }}\n" in JUSTFILE
