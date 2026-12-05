#!/usr/bin/env python3
"""Check that a commit is the release commit of a version, so that a release tag
can't land on any other (CONTRIBUTING.md, Releases).

usage: check_release_commit.py <commit> <version>

The commit must:

* be on the first-parent history of `origin/main`;
* be the release PR's squash commit: its subject is `chore: release <version>`,
  with the PR number GitHub appends;
* carry <version> in every place that names it (`check_version.py --release`,
  run on the commit's own files) and have its CHANGELOG.md section;
* be the commit that set the version: its parent carries another.

The checks are the scripts beside this one, run on the commit's files. Reads
the repository the current directory is in; exits 1 with the reason.
"""

from __future__ import annotations

import io
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAIN = "refs/remotes/origin/main"
ARGV = 3  # the script, the commit and the version
#: Run on the commit's files, from this checkout, not the commit's copies.
CHECKS = ("check_version.py", "changelog-section.sh")


class RefusedError(Exception):
    """Why the commit isn't the version's release commit."""


def git(*args: str) -> bytes:
    out = subprocess.run(["git", *args], capture_output=True, check=False)  # noqa: S603, S607
    if out.returncode:
        raise RefusedError(f"git {args[0]} failed: {out.stderr.decode(errors='replace').strip()}")
    return out.stdout


def version_at(commit: str) -> str:
    project = tomllib.loads(git("show", f"{commit}:daemon/pyproject.toml").decode("utf-8"))
    return str(project["project"]["version"])


def check_files(sha: str, version: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(fileobj=io.BytesIO(git("archive", "--format=tar", sha))) as files:
            files.extractall(tmp, filter="data")
        scripts = Path(tmp) / "scripts"
        scripts.mkdir(exist_ok=True)
        for name in CHECKS:
            shutil.copy2(HERE / name, scripts / name)
        found = subprocess.run(  # noqa: S603
            [sys.executable, str(scripts / "check_version.py"), "--release", version],
            cwd=tmp,
            capture_output=True,
            text=True,
            check=False,
        )
        if found.returncode:
            raise RefusedError(f"its files don't all carry {version}: {found.stderr.strip()}")
        section = subprocess.run(  # noqa: S603
            ["bash", str(scripts / "changelog-section.sh"), version],  # noqa: S607
            cwd=tmp,
            capture_output=True,
            text=True,
            check=False,
        )
        if section.returncode or not section.stdout.strip():
            raise RefusedError(f"its CHANGELOG.md has no [{version}] section")


def check(commit: str, version: str) -> str:
    """The commit's sha, when it is the release commit; raises :class:`RefusedError`."""
    sha = git("rev-parse", "--verify", f"{commit}^{{commit}}").decode().strip()
    if sha not in git("rev-list", "--first-parent", MAIN).decode().split():
        raise RefusedError(f"{sha[:8]} is not on the first-parent history of origin/main")
    subject = git("log", "-1", "--format=%s", sha).decode().strip()
    if not re.fullmatch(rf"chore: release {re.escape(version)}( \(#[0-9]+\))?", subject):
        raise RefusedError(f"{sha[:8]} is not `chore: release {version}` but `{subject}`")
    check_files(sha, version)
    if version_at(f"{sha}^") == version:
        raise RefusedError(
            f"{sha[:8]} didn't set the version: its parent carries {version} already"
        )
    return sha


def main(argv: list[str]) -> int:
    if len(argv) != ARGV or argv[1].startswith("-") or argv[2].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        sha = check(argv[1], argv[2])
    except RefusedError as e:
        print(f"::error::{e}", file=sys.stderr)
        return 1
    print(f"{sha} is the release commit of {argv[2]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
