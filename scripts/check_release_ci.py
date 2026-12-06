#!/usr/bin/env python3
"""Check that CI passed on a release commit, macOS included (CONTRIBUTING.md,
Releases).

usage: check_release_ci.py <commit> <version>

A release PR merges into its release branch, `release/<version>`, and that
merge is a push the `ci` workflow runs on with every job. A pull request's own
run leaves the macOS job out, so this run is where the release commit was
tested there. The check passes when:

* the newest `ci` run of a push to `release/<version>` on <commit>, in this
  repository, has completed and succeeded;
* that run has a macOS job (`platforms / test (macos-arm64)`), and every job of
  that name in its latest attempt succeeded.

Reads GitHub through `gh`, in the repository `gh` resolves (or `GH_REPO`).
Exits 1 with the reason when the check fails, or can't be made.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from typing import Any

REPO = "repos/{owner}/{repo}"  # gh fills these in
MACOS = "platforms / test (macos-arm64)"
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+((a|b|rc)[0-9]+)?")
SHA = re.compile(r"[0-9a-f]{40}")
ARGV = 3  # the script, the commit and the version
PAGE = 100


class GateError(Exception):
    """Why the release may not be tagged or published."""


def gh(path: str) -> Any:
    out = subprocess.run(  # noqa: S603
        ["gh", "api", f"{REPO}/{path}"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    if out.returncode:
        raise GateError(f"gh api {path} failed: {out.stderr.strip()}")
    return json.loads(out.stdout)


def newest_run(sha: str, branch: str) -> dict[str, Any]:
    """The newest `ci` run of this repository for a push of ``sha`` to ``branch``."""
    path = f"actions/workflows/ci.yml/runs?head_sha={sha}&event=push&per_page={PAGE}"
    runs = [
        run
        for run in gh(path)["workflow_runs"]
        if run.get("head_sha") == sha
        and run.get("event") == "push"
        and run.get("head_branch") == branch
        and (run.get("head_repository") or {}).get("id") == run["repository"]["id"]
    ]
    if not runs:
        raise GateError(f"no ci run of a push to {branch} on {sha[:8]}")
    return dict(max(runs, key=lambda run: int(run["id"])))


def check(sha: str, version: str) -> str:
    """The line to print when the check passes; raises :class:`GateError`."""
    if not SHA.fullmatch(sha):
        raise GateError(f"`{sha}` is not a full commit id")
    if not VERSION.fullmatch(version):
        raise GateError(f"`{version}` is not a release's version")
    branch = f"release/{version}"
    run = newest_run(sha, branch)
    named = f"{run['html_url']} on {sha[:8]}"
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        state = run.get("conclusion") or run.get("status")
        raise GateError(
            f"the newest ci run of the push to {branch} has not succeeded ({state}): {named}"
        )
    found = gh(f"actions/runs/{run['id']}/jobs?filter=latest&per_page={PAGE}")
    jobs = list(found["jobs"])
    if int(found.get("total_count", len(jobs))) != len(jobs):
        raise GateError(f"the jobs of that run can't all be read ({len(jobs)} listed): {named}")
    macos = [job for job in jobs if job.get("name") == MACOS]
    if not macos:
        raise GateError(f"that run has no macOS job (`{MACOS}`): {named}")
    for job in macos:
        if job.get("status") != "completed" or job.get("conclusion") != "success":
            state = job.get("conclusion") or job.get("status")
            raise GateError(f"the macOS job of that run has not succeeded ({state}): {named}")
    return f"green ci, macOS included: {named}"


def main(argv: list[str]) -> int:
    if len(argv) != ARGV or argv[1].startswith("-") or argv[2].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        print(check(argv[1], argv[2]))
    except GateError as e:
        print(
            f"::error::{e}. The release PR's merge starts that run; wait for it to pass "
            "(a job that failed for no fault of the code can be re-run), then tag.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
