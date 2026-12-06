#!/usr/bin/env python3
"""Find the commit of `main` to cut a release from (CONTRIBUTING.md, Releases).

usage: release_base.py [<commit>]

A release ships the code of a commit of `main` that passed a full nightly, and
`main` goes on taking merges meanwhile. This prints that commit: the newest one
on the first-parent history of `origin/main` whose files (its tree) have a
completed nightly, the latest of which succeeded and started in the last seven
days (`check_nightly.py` refuses an older one at the tag). With <commit>, it
checks that one instead and prints it.

It doesn't look past the last release: a commit whose version is not later
than the newest release tag is from before that release was brought to `main`
(`just release-forward`), and can't be the base of another.

The commit goes to standard output, alone; what was found goes to standard
error. Reads the nightly runs through `gh`, in the repository `gh` resolves (or
`GH_REPO`), and the repository the current directory is in. Exits 1 with the
reason when there is no such commit.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tomllib
from datetime import datetime
from pathlib import Path
from types import ModuleType
from typing import Any

HERE = Path(__file__).resolve().parent
MAIN = "refs/remotes/origin/main"
LISTING = "actions/workflows/nightly.yml/runs?status=completed&per_page=100"
DISPATCH = "gh workflow run nightly.yml --ref main"
#: How far back on main to look: a release is cut from a recent commit.
DEPTH = 300
ARGV = 2  # the script and, at most, a commit


class NoBaseError(Exception):
    """Why no commit can be the release's base."""


def script(name: str) -> ModuleType:
    """A script beside this one, as a module."""
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    if spec is None or spec.loader is None:
        raise NoBaseError(f"scripts/{name}.py cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(name, module)
    spec.loader.exec_module(module)
    return module


def git(*args: str) -> str:
    out = subprocess.run(["git", *args], capture_output=True, text=True, check=False)  # noqa: S603, S607
    if out.returncode:
        raise NoBaseError(f"git {args[0]} failed: {out.stderr.strip()}")
    return out.stdout.strip()


def version_at(commit: str) -> str:
    project = tomllib.loads(git("show", f"{commit}:daemon/pyproject.toml"))
    return str(project["project"]["version"])


def latest_by_tree(runs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The latest completed nightly run of this repository on each tree."""
    latest: dict[str, dict[str, Any]] = {}
    for run in runs:
        if (run.get("head_repository") or {}).get("id") != run["repository"]["id"]:
            continue
        tree = (run.get("head_commit") or {}).get("tree_id")
        if not isinstance(tree, str):
            continue
        key = (datetime.fromisoformat(run["created_at"]), int(run["id"]))
        held = latest.get(tree)
        if held is None or key > (datetime.fromisoformat(held["created_at"]), int(held["id"])):
            latest[tree] = run
    return latest


def find(commit: str | None) -> tuple[str, str]:
    """The base and what to say of it; raises :class:`NoBaseError`."""
    versions = script("check_version")
    nightly = script("check_nightly")
    try:
        runs = nightly.gh(LISTING)["workflow_runs"]
        at = nightly.now()
    except nightly.GateError as e:
        raise NoBaseError(str(e)) from None
    latest = latest_by_tree(list(runs))
    history = git("rev-list", "--first-parent", "-n", str(DEPTH), MAIN).split()
    released = versions.release_tags()
    newest = max(released, key=versions.order) if released else None

    def after_the_last_release(sha: str) -> bool:
        return newest is None or bool(versions.order(version_at(sha)) > versions.order(newest))

    def green(sha: str) -> dict[str, Any] | None:
        run = latest.get(git("rev-parse", f"{sha}^{{tree}}"))
        if run is None or run.get("conclusion") != "success" or nightly.too_old(run, at):
            return None
        return run

    if commit is not None:
        sha = git("rev-parse", "--verify", f"{commit}^{{commit}}")
        if sha not in history:
            raise NoBaseError(
                f"{sha[:8]} is not among the last {DEPTH} commits of origin/main's first-parent "
                "history"
            )
        if not after_the_last_release(sha):
            raise NoBaseError(
                f"{sha[:8]} carries {version_at(sha)}, which is not later than the last release "
                f"({newest}): it is from before that release was brought to main"
            )
        run = green(sha)
        if run is None:
            raise NoBaseError(
                f"the latest completed nightly of {sha[:8]}'s files did not succeed, "
                "or there is none"
            )
        return sha, f"{sha[:8]}: green nightly {run['html_url']}"
    for behind, sha in enumerate(history):
        if not after_the_last_release(sha):
            raise NoBaseError(
                f"no commit of main since the last release ({newest}) has a green nightly"
                if behind
                else f"main still carries {version_at(sha)}, which is not later than the last "
                f"release ({newest}): bring that release to main first (just release-forward "
                f"{newest})"
            )
        run = green(sha)
        if run is not None:
            return sha, (
                f"{sha[:8]}: green nightly {run['html_url']}; "
                f"{behind} commit(s) of main are after it and are not in this release"
            )
    raise NoBaseError(f"none of the last {len(history)} commits of main has a green nightly")


def main(argv: list[str]) -> int:
    if len(argv) > ARGV or any(arg.startswith("-") for arg in argv[1:]):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        sha, said = find(argv[1] if len(argv) == ARGV else None)
    except NoBaseError as e:
        print(
            f"error: {e}. Run `{DISPATCH}` and cut the release when it has passed.",
            file=sys.stderr,
        )
        return 1
    print(said, file=sys.stderr)
    print(sha)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
