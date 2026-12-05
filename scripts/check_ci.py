#!/usr/bin/env python3
"""Check that `ci` passed on a release commit (CONTRIBUTING.md, Releases).

usage: check_ci.py <commit>

Looks at this repository's `ci` runs of <commit> itself that a push or a manual
dispatch started (a pull request's run is of another commit). The latest, by
when it was started, must have completed successfully, its required job
`ci-ok` included. A re-run's result counts: what is judged is the newest
attempt of the newest run, so a job that failed on its own can be run again.
No run, a run still going, and a failed or cancelled one all
fail: a release ships only what CI passed on.

A nightly on the release's tree says nothing here: `ci` runs on every push to
`main`, so the release commit has a run of its own.

Reads GitHub through `gh`, in the repository `gh` resolves (or `GH_REPO`).
Exits 1 with the reason when the check fails, or can't be made.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime
from typing import Any

REPO = "repos/{owner}/{repo}"  # gh fills these in
EVENTS = ("push", "workflow_dispatch")
REQUIRED_JOB = "ci-ok"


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


def check(commit: str) -> str:
    """The line to print when `ci` passed; raises :class:`GateError`."""
    sha = str(gh(f"commits/{commit}")["sha"])
    runs = [
        run
        for run in gh(f"actions/workflows/ci.yml/runs?head_sha={sha}&per_page=100")["workflow_runs"]
        if run["head_sha"] == sha
        and run["event"] in EVENTS
        and (run.get("head_repository") or {}).get("id") == run["repository"]["id"]
    ]
    if not runs:
        raise GateError(f"no ci run on {sha[:8]}")
    latest = max(runs, key=lambda run: (datetime.fromisoformat(run["created_at"]), run["id"]))
    named = str(latest["html_url"])
    if latest["status"] != "completed":
        raise GateError(f"the latest ci run on {sha[:8]} has not finished: {named}")
    if latest["conclusion"] != "success":
        raise GateError(
            f"the latest ci run on {sha[:8]} did not succeed ({latest['conclusion']}): {named}"
        )
    jobs = gh(f"actions/runs/{latest['id']}/jobs?filter=latest&per_page=100")["jobs"]
    required = [job["conclusion"] for job in jobs if job["name"] == REQUIRED_JOB]
    if required != ["success"]:
        raise GateError(f"the latest ci run on {sha[:8]} has no successful {REQUIRED_JOB}: {named}")
    return f"ci passed: {named} on {sha[:8]}"


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1].startswith("-"):  # noqa: PLR2004 - the script and the commit
        print(__doc__, file=sys.stderr)
        return 2
    try:
        print(check(argv[1]))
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
