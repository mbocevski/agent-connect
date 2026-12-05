"""A release tag goes on the version's release commit, and needs a green nightly
of its tree or its base's: scripts/check_nightly.py,
scripts/check_release_commit.py, `just release-tag` (scripts/release-tag.sh)
and the steps in release.yml. `gh` is a fake on PATH,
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
RELEASE = REPO / "scripts" / "check_release_commit.py"
SECTION = REPO / "scripts" / "changelog-section.sh"
#: Stands for check_version.py: whether the files it sits in carry the version.
VERSION_STUB = """import pathlib, sys, tomllib
project = pathlib.Path(__file__).parents[1] / "daemon" / "pyproject.toml"
found = tomllib.loads(project.read_text())["project"]["version"]
sys.exit(0 if found == sys.argv[-1] else "carries " + found)
"""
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
        "created_at": f"2026-01-{started}Z",
        "html_url": f"https://example.test/runs/{number}",
    }


LISTING = "actions/workflows/nightly.yml/runs?status=completed&per_page=100"


def commit(sha: str, *parents: str) -> dict[str, Any]:
    return {
        "sha": sha,
        "commit": {"tree": {"sha": tree_of(sha)}},
        "parents": [{"sha": p} for p in parents],
    }


def replies(
    *runs: dict[str, Any], head: str = HEAD, base: str = BASE, tagged: str | None = None
) -> dict[str, Any]:
    out: dict[str, Any] = {
        f"commits/{head}": commit(head, base, OLDER),
        f"commits/{base}": commit(base),
        LISTING: {"workflow_runs": list(runs)},
    }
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


@pytest.mark.parametrize("sha", [HEAD, BASE])
def test_a_green_nightly_of_the_same_tree_counts_whatever_the_commit(
    tmp_path: Path, sha: str
) -> None:
    """The release branch's commit, or a rebased or re-signed copy: the same
    files under another name."""
    elsewhere = run_of(1, "e" * 40, "success", "02T03:00:00", tree=tree_of(sha))
    out = check(tmp_path, replies(elsewhere))
    assert out.returncode == 0, out.stderr
    assert "eeeeeeee" in out.stdout


@pytest.mark.parametrize(
    "other",
    [
        # Another tree: a commit further back, the second parent, any branch.
        run_of(1, OLDER, "success", "02T03:00:00"),
        run_of(1, "e" * 40, "success", "02T03:00:00"),
        # The right commit id means nothing over another tree.
        run_of(1, HEAD, "success", "02T03:00:00", tree=tree_of("e" * 40)),
        # The same tree, run in another repository.
        run_of(1, HEAD, "success", "02T03:00:00", source=2),
    ],
)
def test_a_green_nightly_of_anything_else_is_refused(tmp_path: Path, other: dict[str, Any]) -> None:
    out = check(tmp_path, replies(other))
    assert out.returncode == 1
    assert "no completed nightly" in out.stderr


def test_no_nightly_at_all_fails_and_says_how_to_run_one(tmp_path: Path) -> None:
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
    """A repository with a bare origin, the release scripts (the version check
    stood in for) and a signer that signs nothing. Its tip is the release
    commit of 1.0.0, over a base at 1.0.0.dev0."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.work = tmp_path / "work"
        self.origin = tmp_path / "origin.git"
        scripts = self.work / "scripts"
        scripts.mkdir(parents=True)
        for script in (CHECK, TAG, RELEASE, SECTION):
            shutil.copy2(script, scripts / script.name)
        (scripts / "check_version.py").write_text(VERSION_STUB, encoding="utf-8")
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
        self.base = self.commit("feat: before", version="1.0.0.dev0", notes="")
        self.head = self.commit("chore: release 1.0.0 (#7)", version="1.0.0", notes="- notes")
        self.git("remote", "add", "origin", str(self.origin))
        self.git("push", "-q", "origin", "main")

    def commit(self, subject: str, *, version: str | None = None, notes: str | None = None) -> str:
        if version is not None:
            project = self.work / "daemon" / "pyproject.toml"
            project.parent.mkdir(exist_ok=True)
            project.write_text(f'[project]\nversion = "{version}"\n', encoding="utf-8")
        if notes is not None:
            text = f"# Changelog\n\n## [1.0.0] - 2026-01-01\n\n{notes}\n"
            (self.work / "CHANGELOG.md").write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", subject, "--allow-empty")
        return self.git("rev-parse", "HEAD")

    def push(self) -> None:
        self.git("push", "-qf", "origin", "main")
        self.git("fetch", "-q", "origin")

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
        self, version: str = "1.0.0", conclusion: str = "success", *, ref: str = "", **env: str
    ) -> subprocess.CompletedProcess[str]:
        run = run_of(1, self.base, conclusion, "02T03:00:00")
        target = ref or self.git("rev-parse", "HEAD")
        found = replies(run, head=self.head, base=self.base)
        if target != self.head:
            found[f"commits/{target}"] = commit(target, self.head)
        full = fake_gh(self.tmp, found)
        full |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", **env}
        return subprocess.run(
            ["bash", "scripts/release-tag.sh", version, *([ref] if ref else [])],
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
        ("1.0.1", "success", "is not `chore: release 1.0.1`"),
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
    (repo.work / "CHANGELOG.md").write_text("changed\n", encoding="utf-8")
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


# -- which commit may be tagged -----------------------------------------------


@needs_tools
def test_a_named_release_commit_is_tagged_after_main_moved_on(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    repo.commit("feat: merged after the release", version="1.0.1.dev0")
    repo.push()
    out = repo.tag(ref=repo.head)
    assert out.returncode == 0, out.stderr
    assert f"object {repo.head}" in repo.git("cat-file", "tag", "v1.0.0")


@needs_tools
@pytest.mark.parametrize("which", ["base", "later"])
def test_no_other_commit_of_main_can_be_tagged(tmp_path: Path, which: str) -> None:
    repo = Checkout(tmp_path)
    later = repo.commit("fix: still at the release's version")
    repo.push()
    for named in ({"base": repo.base, "later": later}[which], ""):
        # Named, or the tip by default.
        if named or which == "later":
            out = repo.tag(ref=named)
            assert out.returncode == 1
            assert "is not `chore: release 1.0.0`" in out.stderr
    assert repo.tags() == ("", "")


@needs_tools
def test_a_release_subject_alone_doesnt_make_a_release_commit(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    again = repo.commit("chore: release 1.0.0 (#9)")
    repo.push()
    out = repo.release_check(again)
    assert out.returncode == 1
    assert "didn't set the version" in out.stderr
    other = repo.commit("chore: release 1.0.0 (#10)", version="1.0.2")
    repo.push()
    assert "don't all carry 1.0.0" in repo.release_check(other).stderr
    repo.commit("chore: back", version="1.0.0.dev0")
    empty = repo.commit("chore: release 1.0.0 (#11)", version="1.0.0", notes="")
    repo.push()
    assert "no [1.0.0] section" in repo.release_check(empty).stderr
    # The real one is still accepted, behind all of these.
    assert repo.release_check(repo.head).returncode == 0


@needs_tools
def test_a_release_commit_off_mains_first_parents_is_refused(tmp_path: Path) -> None:
    repo = Checkout(tmp_path)
    repo.git("switch", "-qc", "side", repo.base)
    side = repo.commit("chore: release 1.0.0 (#8)", version="1.0.0", notes="- side")
    out = repo.release_check(side)
    assert out.returncode == 1
    assert "not on the first-parent history" in out.stderr
    # Not even once a merge commit brings it into main.
    repo.git("switch", "-q", "main")
    repo.git("merge", "-q", "--no-ff", "-X", "ours", "-m", "merge side", "side")
    repo.push()
    assert "not on the first-parent history" in repo.release_check(side).stderr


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


def test_the_justfile_tags_through_the_script() -> None:
    recipe = (
        'release-tag version commit="":\n    scripts/release-tag.sh {{ version }} {{ commit }}\n'
    )
    assert recipe in JUSTFILE
