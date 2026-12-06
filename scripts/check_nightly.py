#!/usr/bin/env python3
"""Check that a release commit has a green nightly (CONTRIBUTING.md, Releases).

usage: check_nightly.py <commit> [--tag <tag> --run <run-id>]

A nightly counts for seven days: it has to have started no more than that
before now or, for a tag, before the release run that checks it started.

Looks at the completed `nightly` runs whose commit has the same tree as
<commit> or as its first parent, the release base. The parent counts only when
<commit> changes nothing beyond a release's own changes
(`check_release_commit.beyond_release_set`, read from the repository the
current directory is in). The same tree is the same files, the nightly
workflow among them, whatever the commit is called: a run on the release
branch counts for its squash commit, a run on a rebased or re-signed commit for
its copy. The latest of those runs, by when it was started, must have
succeeded; no such run fails too. Only this repository's runs count, and only
the 100 latest completed ones are looked at.

--tag, --run  the commit is already tagged and the `release` workflow's run
       <run-id> is checking it (release.yml gives its own): count only nightly
       runs started before that run was created, and count their age to then.
       After a tag, a nightly on the tagged commit fails by design
       (`check_version.py --post-release`), so it says nothing about the
       release. The time is GitHub's, of the run's first attempt, so a re-run
       is judged as the first was. The date written in the tag is not used: who
       makes the tag chooses it, and a tag dated back would pass an old green
       nightly and hide the red ones after it.

Reads GitHub through `gh`, in the repository `gh` resolves (or `GH_REPO`).
Exits 1 with the reason when the check fails, or can't be made.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

REPO = "repos/{owner}/{repo}"  # gh fills these in
DISPATCH = "gh workflow run nightly.yml --ref main"
#: How long before the tag (or now) a release's nightly may have started.
MAX_AGE = timedelta(days=7)
#: The workflow whose run checks a tag, as GitHub names it in a run.
RELEASE_WORKFLOW = ".github/workflows/release.yml"
#: Replaces the clock in the tests; see :func:`now`.
NOW_ENV = "AC_NOW"
NAMED = 5  # how many of a commit's other changes a message names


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


def _release_commit() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_release_commit", Path(__file__).with_name("check_release_commit.py")
    )
    if spec is None or spec.loader is None:
        raise GateError("scripts/check_release_commit.py cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def why_not_the_base(sha: str) -> str | None:
    """Why a nightly of the commit's parent says nothing about the commit, or
    None when it does."""
    release = _release_commit()
    try:
        beyond = release.beyond_release_set(sha)
    except release.RefusedError as e:
        return f"what {sha[:8]} changes can't be established ({e})"
    if not beyond:
        return None
    named = ", ".join(beyond[:NAMED]) + (", ..." if len(beyond) > NAMED else "")
    return (
        f"{sha[:8]} changes more than a release does ({named}), so its base's nightly doesn't count"
    )


def when(stamp: str) -> datetime:
    return datetime.fromisoformat(stamp)


def now() -> datetime:
    """The time a nightly's age is counted to when there is no tag: the clock.

    AC_NOW replaces the clock, for this script's tests, which use fixed
    timestamps. It is never taken quietly: a run with it set says so on standard
    error, and a value that is no timestamp with an offset is refused. Nothing
    in the repository sets it, and the release workflow, which checks a tag
    again before it publishes, counts to when its own run started and never
    reads it."""
    given = os.environ.get(NOW_ENV, "")
    if not given:
        return datetime.now(UTC)
    try:
        at = datetime.fromisoformat(given)
    except ValueError:
        at = None
    if at is None or at.tzinfo is None:
        raise GateError(
            f"{NOW_ENV} is set to `{given}`, which is not a timestamp with an offset; unset it "
            "(it replaces the clock, for tests)"
        )
    print(
        f"WARNING: {NOW_ENV} is set: a nightly's age is counted to {given}, not to the clock. "
        "Unset it unless you are testing this script.",
        file=sys.stderr,
    )
    return at


def too_old(run: dict[str, Any], at: datetime) -> bool:
    """Whether the run started more than MAX_AGE before ``at``.

    The nightly is what audits every dependency against the advisory databases
    (cargo-deny and pip-audit); the release branch's ci run checks the Rust
    ones again and not the Python ones. So a nightly stands for a release only
    for so long, however little the code has changed since."""
    return at - when(run["created_at"]) > MAX_AGE


def annotated(tag: str) -> None:
    """Refuse a tag that is not an annotated one."""
    obj = gh(f"git/ref/tags/{tag}")["object"]
    if obj["type"] != "tag":
        raise GateError(
            f"{tag} is not an annotated tag; release tags are signed (just release-tag)"
        )


def run_started(run: str, sha: str) -> datetime:
    """When GitHub created the `release` workflow's run that is checking
    ``sha``: its first attempt, so that a re-run is judged as the first was."""
    if not run.isascii() or not run.isdigit():
        raise GateError(f"`{run}` is not a workflow run's id")
    found = gh(f"actions/runs/{run}/attempts/1")
    if found.get("path") != RELEASE_WORKFLOW:
        raise GateError(f"the workflow run {run} is not a run of {RELEASE_WORKFLOW}")
    if found.get("head_sha") != sha:
        raise GateError(f"the workflow run {run} is not a run on {sha[:8]}")
    return when(found["created_at"])


def commit_of(ref: str) -> tuple[str, str, list[str]]:
    """The commit's sha, its tree's and its parents'."""
    found = gh(f"commits/{ref}")
    return (
        str(found["sha"]),
        str(found["commit"]["tree"]["sha"]),
        [str(p["sha"]) for p in found["parents"]],
    )


def runs_of(trees: set[str]) -> list[dict[str, Any]]:
    """The latest completed nightly runs of this repository on one of ``trees``."""
    path = "actions/workflows/nightly.yml/runs?status=completed&per_page=100"
    return [
        run
        for run in gh(path)["workflow_runs"]
        if (run.get("head_commit") or {}).get("tree_id") in trees
        and (run.get("head_repository") or {}).get("id") == run["repository"]["id"]
    ]


def check(commit: str, tag: str | None = None, run: str | None = None) -> str:
    """The line to print when the gate passes; raises :class:`GateError`."""
    sha, tree, parents = commit_of(commit)
    commits, trees, note = [sha], {tree}, ""
    for parent in parents[:1]:
        why = why_not_the_base(sha)
        if why is None:
            commits.append(parent)
            trees.add(commit_of(parent)[1])
        else:
            note = f" ({why})"
    runs = runs_of(trees)
    before = None
    if tag is not None and run is not None:
        annotated(tag)
        before = run_started(run, sha)
    if before is not None:
        runs = [run for run in runs if when(run["created_at"]) < before]
    on = "the tree of " + " or its parent ".join(c[:8] for c in commits)
    if not runs:
        raise GateError(
            f"no completed nightly on {on}"
            + ("" if tag is None else f" from before the release run for {tag} started")
            + note
        )
    latest = max(runs, key=lambda run: (when(run["created_at"]), run["id"]))
    named = f"{latest['html_url']} on {latest['head_sha'][:8]}"
    if latest["conclusion"] != "success":
        raise GateError(
            f"the latest nightly on {on} did not succeed ({latest['conclusion']}): {named}{note}"
        )
    if too_old(latest, now() if before is None else before):
        raise GateError(
            f"the latest nightly on {on} started more than {MAX_AGE.days} days before "
            + ("now" if tag is None else f"the release run for {tag} started")
            + f", and the dependencies have not been audited since: {named}{note}"
        )
    return f"green nightly: {named}"


def advice(tag: str | None) -> str:
    if tag is None:
        return f"Run `{DISPATCH}`, wait for it to pass, then tag."
    return (
        "Nothing was built or published by this run. A nightly on the tagged commit can't pass "
        f"while {tag} exists: delete the tag (`git push origin :refs/tags/{tag}`), run "
        f"`{DISPATCH}`, and once it passes tag again with `just release-tag`."
    )


def main(argv: list[str]) -> int:
    args = argv[1:]

    def taken(option: str) -> str | None:
        """The option's value, removed from args: None when it isn't given, and
        an empty string when it is given without one."""
        if option not in args:
            return None
        at = args.index(option)
        value = args[at + 1] if at + 1 < len(args) else ""
        del args[at : at + 2]
        return value

    tag = taken("--tag")
    run = taken("--run")
    # Together or not at all: a tag is judged by the run that checks it.
    together = (tag is None) == (run is None)
    if len(args) != 1 or args[0].startswith("-") or tag == "" or run == "" or not together:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        print(check(args[0], tag, run))
    except GateError as e:
        print(f"::error::{e}. {advice(tag)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
