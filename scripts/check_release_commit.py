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

import importlib.util
import io
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path
from types import ModuleType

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


def script(name: str) -> ModuleType:
    """A script beside this one, as a module."""
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    if spec is None or spec.loader is None:
        raise RefusedError(f"scripts/{name}.py cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(name, module)
    spec.loader.exec_module(module)
    return module


def bumped_lock(text: str, old: str, new: str) -> str:
    """The lock file with the version of the repository's own packages (those
    from a path, not from a registry or git) moved from ``old`` to ``new``."""
    blocks = text.split("\n[[package]]\n")
    for i, block in enumerate(blocks[1:], 1):
        own = re.search(r'^name = "agentconnect[a-z-]*"$', block, re.M) and (
            not re.search(r"^source = ", block, re.M)
            or re.search(r"^source = \{ (editable|virtual) = ", block, re.M)
        )
        if own:
            blocks[i] = re.sub(
                rf'^version = "{re.escape(old)}"$', f'version = "{new}"', block, count=1, flags=re.M
            )
    return "\n[[package]]\n".join(blocks)


def _expected_versions(parent: str, version: str, into: Path) -> list[str]:
    """Make ``into`` the parent's files with ``version`` set as `just
    set-version` sets it; the files that changes."""
    with tarfile.open(fileobj=io.BytesIO(git("archive", "--format=tar", parent))) as files:
        files.extractall(into, filter="data")
    setter = script("set_version")
    try:
        return list(setter.set_version(into, version))
    except (setter.VersionError, OSError) as e:
        raise RefusedError(f"the version can't be set on its parent: {e}") from None


def beyond_release_set(sha: str) -> list[str]:
    """What the commit changes against its first parent beyond a release's own
    changes. Empty when a nightly of the parent says all there is to say about
    the commit's code. A release's own changes are:

    * the version, exactly as `set_version.py` writes it on the parent, in the
      files it edits (the README's install command and sentence, and the
      links of the PyPI pages, among them);
    * the lock files' versions of the repository's own packages, and nothing
      else in them;
    * CHANGELOG.md, the deleted changelog.d fragments, and
      docs/releases/<version>.md.
    """
    version = version_at(sha)
    parent = f"{sha}^"
    raw = git("diff", "--raw", "--no-renames", "--no-abbrev", "-z", parent, sha).decode()
    fields = raw.split("\0")[:-1]
    changes = [
        (meta.lstrip(":").split(), path)
        for meta, path in zip(fields[::2], fields[1::2], strict=True)
    ]
    old = version_at(parent)
    semver = script("check_version").semver
    beyond: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        versioned = set(_expected_versions(parent, version, Path(tmp)))
        for (old_mode, new_mode, _, _, status), path in changes:
            plain = new_mode == "100644" and old_mode in ("100644", "000000")
            if path in {"CHANGELOG.md", f"docs/releases/{version}.md"}:
                fine = plain and status in ("A", "M")
            elif re.fullmatch(r"changelog\.d/[^/]+\.md", path):
                fine = status == "D" and path != "changelog.d/README.md"
            elif status != "M" or old_mode != new_mode:
                fine = False
            elif path in versioned:
                fine = git("show", f"{sha}:{path}") == (Path(tmp) / path).read_bytes()
            elif re.fullmatch(r"(Cargo|uv)\.lock|[a-z-]+/fuzz/Cargo\.lock", path):
                cargo = path.endswith("Cargo.lock")
                moved = (semver(old), semver(version)) if cargo else (old, version)
                before = git("show", f"{parent}:{path}").decode()
                fine = git("show", f"{sha}:{path}").decode() == bumped_lock(before, *moved)
            else:
                fine = False
            if not fine:
                beyond.append(path)
    return beyond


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
