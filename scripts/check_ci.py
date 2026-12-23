#!/usr/bin/env python3
"""Check that `ci` passed on a release commit, macOS included (CONTRIBUTING.md,
Releases).

usage: check_ci.py <commit> <version>

A release PR merges into its release branch, `release/<version>`, and that
merge is a push the `ci` workflow runs on with every job. A pull request's own
run is of another commit and leaves the macOS job out, so this run is where the
release commit was tested, there too.

Looks at this repository's `ci` runs of <commit> itself on `release/<version>`
that a push or a manual dispatch started. The latest, by when its newest attempt
started, must have completed successfully, and in it:

* the required job `ci-ok` succeeded;
* both macOS jobs (`platforms / test (macos-arm64-rust)` and
  `platforms / test (macos-arm64-python)`) are there, and every job of those
  names succeeded.

A re-run's result counts: what is judged is the attempt made last, of whichever
run, so a job that failed on its own can be run again, and an older run that is
run again and fails is not hidden by a newer green one. No run, a run still
going, a failed or cancelled one, and a list of jobs that can't all be read
fail: a release ships only what CI passed on.

A nightly on the release's tree says nothing here: `ci` runs on the push to the
release branch, so the release commit has a run of its own.

Reads GitHub through `gh`, in the repository `gh` resolves (or `GH_REPO`).
Exits 1 with the reason when the check fails, or can't be made.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from datetime import datetime
from typing import Any

REPO = "repos/{owner}/{repo}"  # gh fills these in
EVENTS = ("push", "workflow_dispatch")
REQUIRED_JOB = "ci-ok"
# The macOS tests run as two jobs.
MACOS = (
    "platforms / test (macos-arm64-rust)",
    "platforms / test (macos-arm64-python)",
)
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


def started(run: dict[str, Any]) -> datetime:
    """When the run's newest attempt started. A re-run keeps the run's
    `created_at` and gets a new `run_started_at`; a run without one is placed
    by when it was made."""
    return datetime.fromisoformat(run.get("run_started_at") or run["created_at"])


def latest_run(sha: str, branch: str) -> dict[str, Any]:
    """The latest `ci` run of this repository on ``sha``, on ``branch``, that a
    push or a manual dispatch started."""
    runs = [
        run
        for run in gh(f"actions/workflows/ci.yml/runs?head_sha={sha}&per_page={PAGE}")[
            "workflow_runs"
        ]
        if run.get("head_sha") == sha
        and run.get("event") in EVENTS
        and run.get("head_branch") == branch
        and (run.get("head_repository") or {}).get("id") == run["repository"]["id"]
    ]
    if not runs:
        raise GateError(f"no ci run on {sha[:8]} on {branch}")
    return dict(max(runs, key=lambda run: (started(run), int(run["id"]))))


def check(sha: str, version: str) -> str:
    """The line to print when `ci` passed; raises :class:`GateError`."""
    if not SHA.fullmatch(sha):
        raise GateError(f"`{sha}` is not a full commit id")
    if not VERSION.fullmatch(version):
        raise GateError(f"`{version}` is not a release's version")
    branch = f"release/{version}"
    latest = latest_run(sha, branch)
    named = str(latest["html_url"])
    if latest.get("status") != "completed":
        raise GateError(f"the latest ci run on {sha[:8]} has not finished: {named}")
    if latest.get("conclusion") != "success":
        raise GateError(
            f"the latest ci run on {sha[:8]} did not succeed ({latest.get('conclusion')}): {named}"
        )
    found = gh(f"actions/runs/{latest['id']}/jobs?filter=latest&per_page={PAGE}")
    jobs = list(found["jobs"])
    if int(found.get("total_count", len(jobs))) != len(jobs):
        raise GateError(f"the jobs of that run can't all be read ({len(jobs)} listed): {named}")
    required = [job.get("conclusion") for job in jobs if job.get("name") == REQUIRED_JOB]
    if required != ["success"]:
        raise GateError(f"the latest ci run on {sha[:8]} has no successful {REQUIRED_JOB}: {named}")
    for name in MACOS:
        macos = [job for job in jobs if job.get("name") == name]
        if not macos:
            raise GateError(f"the latest ci run on {sha[:8]} has no macOS job (`{name}`): {named}")
        for job in macos:
            if job.get("status") != "completed" or job.get("conclusion") != "success":
                state = job.get("conclusion") or job.get("status")
                raise GateError(
                    f"the macOS job of the latest ci run on {sha[:8]} has not succeeded "
                    f"(`{name}`: {state}): {named}"
                )
    return f"ci passed, macOS included: {named} on {sha[:8]}"


def main(argv: list[str]) -> int:
    if len(argv) != ARGV or argv[1].startswith("-") or argv[2].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        print(check(argv[1], argv[2]))
    except GateError as e:
        print(
            f"::error::{e}. Wait for ci on the release commit to pass, re-running it "
            "if it failed on its own, and try again.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
