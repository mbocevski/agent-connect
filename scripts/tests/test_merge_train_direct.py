"""Tests for scripts/merge-train.sh in a repository without a merge queue, against
a local git repo: it rebases what is behind, waits for the checks and merges
directly, one PR at a time.

A fake `gh`, `just` and `sleep` on PATH stand in for GitHub, the gated recipes
and the wait. They share a JSON state file and log every call, so a test can
say what the train did to each PR, and that it did nothing to the later ones.
(`test_merge_train.py` covers a repository that has a queue.)
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "merge-train.sh"
CHANGES = Path(__file__).resolve().parents[1] / "changes.py"
JUSTFILE = Path(__file__).resolve().parents[2] / "justfile"
CONTRIBUTING = Path(__file__).resolve().parents[2] / "CONTRIBUTING.md"
# Skipped on macOS: these tests start hundreds of processes each, which took a
# third of the macOS job's Python time. What macOS adds for the train's scripts
# is its bash, 3.2, and the `train-tests` job runs these files under that bash on
# Linux (scripts/train-tests-bash32.sh), which fails if anything here is
# skipped.
# A guard against a hang, not a budget: each test starts hundreds of processes,
# and on a loaded machine one that takes a second idle takes many times that.
# The script's own deadline is far past it, so no test that isn't about a
# timeout depends on how long a poll takes.
HANG_LIMIT = 120
pytestmark = [
    pytest.mark.timeout(HANG_LIMIT),
    pytest.mark.skipif(
        not all(shutil.which(t) for t in ("git", "jq", "bash", "python3")),
        reason="needs git, jq, bash and python3",
    ),
    pytest.mark.skipif(
        sys.platform == "darwin",
        reason="run under bash 3.2 on Linux instead (the train-tests job)",
    ),
]

FAKE = """#!/usr/bin/env python3
import json, os, subprocess, sys

tool = os.path.basename(sys.argv[0])
args = sys.argv[1:]
state_path = os.environ["FAKE_STATE"]
with open(state_path, encoding="utf-8") as f:
    state = json.load(f)


def log(line):
    with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as f:
        f.write(line + "\\n")


def save():
    with open(state_path, "w", encoding="utf-8") as f:
        json.dump(state, f)


def git(*a):
    return subprocess.run(["git", *a], check=True, capture_output=True, text=True).stdout.strip()


def take(pr, key):
    seq = pr[key]
    value = seq.pop(0) if len(seq) > 1 else seq[0]
    save()
    return value


if tool == "sleep":
    log("sleep")
elif tool == "cargo":
    cwd = os.path.realpath(os.getcwd())
    if args[:1] == ["metadata"]:
        print(json.dumps({"packages": [{"name": "alpha"}, {"name": "beta"}]}))
    elif args[:1] == ["clean"]:
        target = os.environ.get("CARGO_TARGET_DIR", "")
        log(f"cargo clean {' '.join(args[1:])} {cwd} target={target}")
        if os.environ.get("FAKE_CARGO_FAIL"):
            sys.exit(1)
    else:
        sys.exit(99)
elif tool == "just":
    # The train names its own justfile for a recipe it runs in a PR's checkout.
    own = None
    if args[:1] == ["--justfile"] and args[2:3] == ["--working-directory"]:
        own, where, args = args[1], args[3], args[4:]
        log(f"justfile {own} in {where}")
    recipe, n = args
    pr = state[n]
    log(f"just {recipe} {n} {os.path.realpath(os.getcwd())}")
    cleaned = f"{os.path.realpath(os.getcwd())}:{os.environ.get('CARGO_TARGET_DIR')}"
    if recipe == "update-branch" and os.environ.get("AC_TARGET_CLEANED") != cleaned:
        # The hook would build in a directory of this worktree's own, and the
        # train would compile the workspace from nothing for every PR.
        sys.exit("update-branch: the hook wasn't told the directory is cleaned")
    if recipe == "update-branch":
        if own is None or os.path.realpath(where) != os.path.realpath(os.getcwd()):
            # Plain `just update-branch` here is the branch's own copy of the
            # recipe and its script: stale, for all the train knows.
            print("update-branch: the branch's own copy ran")
            open(os.path.join(os.path.dirname(state_path), "stale-copy-ran"), "w").close()
            sys.exit(1)
        mode = pr.get("update", "ok")
        if mode == "conflict":
            print("update-branch: rebase stopped")
            subprocess.run(["git", "rebase", "main"], check=False, capture_output=True)
            sys.exit(1)
        if mode == "refuse":
            print("update-branch: working tree is not clean")
            sys.exit(1)
        git("commit", "-q", "--allow-empty", "-m", "rebased")
        pr["previous_head"] = pr["head"]
        pr["head"] = git("rev-parse", "HEAD")
        pr["behind"] = [0]
        save()
    elif recipe == "merge":
        if pr.get("merge") == "refuse":
            print(f"merge refused: PR #{n} has the do-not-merge label")
            sys.exit(1)
        pr["state"] = "MERGED"
        # As on GitHub: every other open PR is now behind main.
        for other_n, other in state.items():
            if other_n != n and other["state"] == "OPEN":
                other["behind"] = [1]
        save()
    else:
        sys.exit(99)
elif args[:2] == ["repo", "view"]:
    print("octo/repo")
elif args[:2] == ["api", "graphql"] and "reviewThreads(" in " ".join(args):
    n = [a.split("=", 1)[1] for a in args if a.startswith("pr=")][0]
    nodes = state[n].get("threads", [])
    threads = {"nodes": nodes}
    print(json.dumps({"data": {"repository": {"pullRequest": {"reviewThreads": threads}}}}))
elif args[:2] == ["api", "graphql"] and "mergeQueue(branch" in " ".join(args):
    log("gh api graphql mergeQueue")
    mode = os.environ.get("FAKE_QUEUE", "none")
    if mode == "unreadable":
        print("HTTP 502", file=sys.stderr)
        sys.exit(1)
    queue = None if mode == "none" else {"id": "MQ_1"}
    print(json.dumps({"data": {"repository": {"mergeQueue": queue}}}))
elif args[:2] == ["pr", "view"]:
    n = args[2]
    pr = state[n]
    log(f"gh pr view {n}")
    head = pr["head"]
    if pr.get("lag", 0) > 0 and "previous_head" in pr:
        pr["lag"] -= 1
        save()
        head = pr["previous_head"]
    elif pr.get("pushed_during_wait") is not None:
        pr["pushed_views"] = pr.get("pushed_views", 0) + 1
        save()
        if pr["pushed_views"] > pr["pushed_during_wait"]:
            head = "f" * 40
    print(json.dumps({
        "state": pr["state"], "isDraft": pr.get("draft", False), "baseRefName": "main",
        "headRefName": pr["branch"], "headRefOid": head,
        "mergeStateStatus": pr.get("merge_state", "CLEAN"),
    }))
elif args[:2] == ["pr", "checks"]:
    n = args[2]
    log(f"gh pr checks {n}")
    print(json.dumps(take(state[n], "checks")))
elif args[:2] == ["run", "rerun"]:
    run = args[2]
    log("gh " + " ".join(args))
    for pr in state.values():
        found = pr.get("actions", {}).get(run)
        if found:
            if found.get("rerun_fails"):
                print("run cannot be rerun", file=sys.stderr)
                sys.exit(1)
            if found.get("registers", True) and found["attempt"] < len(found["attempts"]):
                found["attempt"] += 1
            save()
            sys.exit(0)
    sys.exit(1)
elif args[0] == "api" and "/actions/runs/" in args[1]:
    run = args[1].split("/actions/runs/", 1)[1].split("/")[0]
    log(f"gh api run {run}")
    for pr in state.values():
        found = pr.get("actions", {}).get(run)
        if found:
            if found.get("unreadable"):
                print("HTTP 502", file=sys.stderr)
                sys.exit(1)
            if args[1].endswith("/jobs?per_page=100"):
                print(json.dumps({"jobs": found["attempts"][found["attempt"] - 1]}))
            else:
                status = take(found, "status")
                print(json.dumps({"status": status, "run_attempt": found["attempt"]}))
            sys.exit(0)
    sys.exit(1)
elif args[:2] == ["run", "list"]:
    sha = args[args.index("--commit") + 1]
    log(f"gh run list {sha[:7]}")
    for pr in state.values():
        if sha == pr["head"]:
            if pr.get("runs_fail"):
                if pr["runs_fail"] is not True:
                    # A number: fail that many times, then answer.
                    pr["runs_fail"] -= 1
                    save()
                print("HTTP 502", file=sys.stderr)
                sys.exit(1)
            print(json.dumps(take(pr, "runs") if "runs" in pr else []))
            sys.exit(0)
    print("[]")
elif args[0] == "api" and "/compare/main..." in args[1]:
    sha = args[1].rsplit("...", 1)[1]
    for pr in state.values():
        if sha in (pr["head"], pr.get("previous_head")):
            print(take(pr, "behind"))
            sys.exit(0)
    print("no such commit", file=sys.stderr)
    sys.exit(1)
else:
    print(f"unexpected call: {tool} {args}", file=sys.stderr)
    sys.exit(99)
"""

SCANNED = {"name": "CodeQL", "bucket": "pass"}
MAC_RUST = "platforms / test (macos-arm64-rust)"
MAC = "platforms / test (macos-arm64-python)"
LINUX_ARM = "platforms / test (linux-arm64)"
ON_MACOS = [{"name": name, "bucket": "pass"} for name in (MAC_RUST, MAC)]
NO_PLATFORMS = {"name": "platforms", "bucket": "skipping"}
GATES = [{"name": "ci-ok", "bucket": "pass"}, {"name": "lint", "bucket": "pass"}, SCANNED]
GREEN = [*GATES, *ON_MACOS]
PENDING = [{"name": "ci-ok", "bucket": "pending"}, {"name": "lint", "bucket": "pass"}]
FAILED = [{"name": "ci-ok", "bucket": "pending"}, {"name": "lint", "bucket": "fail"}]


@dataclass
class Train:
    repo: Path
    env: dict[str, str]
    state_path: Path
    log_path: Path

    def git(self, *args: str, cwd: Path | None = None, check: bool = True) -> str:
        result = subprocess.run(
            ["git", *args],
            cwd=cwd or self.repo,
            env=self.env,
            check=check,
            capture_output=True,
            text=True,
        )
        return result.stdout.strip()

    def branch(self, name: str, file: str | None = None, text: str = "x\n") -> str:
        """A pushed branch with one commit, not checked out anywhere."""
        self.git("switch", "-q", "-c", name, "main")
        path = self.repo / (file or f"{name}.txt")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        self.git("add", str(path.relative_to(self.repo)))
        self.git("commit", "-q", "-m", f"add {path.name}")
        self.git("push", "-q", "origin", name)
        head = self.git("rev-parse", "HEAD")
        self.git("switch", "-q", "main")
        return head

    def prs(self, **prs: dict[str, Any]) -> None:
        """Set the state of PRs named p<number>; each gets its own branch."""
        state: dict[str, dict[str, Any]] = {}
        for key, overrides in prs.items():
            n = key.removeprefix("p")
            branch = overrides.pop("branch", f"feat-{n}")
            head = overrides.pop("head", None) or self.branch(branch)
            state[n] = {
                "branch": branch,
                "head": head,
                "state": "OPEN",
                "behind": [0],
                "checks": [GREEN],
                **overrides,
            }
        self.state_path.write_text(json.dumps(state), encoding="utf-8")

    def state(self) -> dict[str, dict[str, Any]]:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def calls(self) -> list[str]:
        if not self.log_path.exists():
            return []
        return self.log_path.read_text(encoding="utf-8").splitlines()

    def recipes(self) -> list[str]:
        """The gated recipes called, in order, without their directory."""
        return [" ".join(c.split()[1:3]) for c in self.calls() if c.startswith("just ")]

    def run(self, *prs: str, timeout: int = 10 * HANG_LIMIT) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(SCRIPT), *prs],
            cwd=self.repo,
            env={**self.env, "AC_TRAIN_TIMEOUT_SECS": str(timeout), "AC_TRAIN_POLL_SECS": "1"},
            capture_output=True,
            text=True,
            check=False,
        )


@pytest.fixture
def train(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Train:
    # As inside a git hook: a stray GIT_* must not point at the wrong repo.
    monkeypatch.setenv("GIT_DIR", "/nonexistent/.git")
    monkeypatch.setenv("GIT_WORK_TREE", "/nonexistent")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("gh", "just", "sleep", "cargo"):
        path = bin_dir / tool
        path.write_text(FAKE, encoding="utf-8")
        path.chmod(0o755)
    gitconfig = tmp_path / "gitconfig"
    gitconfig.write_text(
        "[user]\n\tname = T\n\temail = t@example.com\n"
        "[commit]\n\tgpgSign = false\n[init]\n\tdefaultBranch = main\n"
        # No background maintenance in a test's repositories: it comes and goes
        # with lock files of its own, under a test that reads or copies them.
        "[gc]\n\tauto = 0\n\tautoDetach = false\n"
        "[maintenance]\n\tauto = false\n[receive]\n\tautoGc = false\n",
        encoding="utf-8",
    )
    env = {
        **{
            k: v
            for k, v in os.environ.items()
            if not k.startswith("GIT_") and k != "CARGO_TARGET_DIR"
        },
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "GIT_CONFIG_GLOBAL": str(gitconfig),
        "GIT_CONFIG_NOSYSTEM": "1",
        "FAKE_STATE": str(tmp_path / "state.json"),
        "FAKE_LOG": str(tmp_path / "calls.log"),
        # Where the shared target's root is made, in place of /tmp.
        "AC_TARGET_PARENT": str(tmp_path / "tmp"),
    }
    (tmp_path / "tmp").mkdir()
    origin = tmp_path / "origin.git"
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], env=env, check=True)
    subprocess.run(["git", "init", "-q", str(repo)], env=env, check=True)
    t = Train(repo, env, tmp_path / "state.json", tmp_path / "calls.log")
    (repo / ".github").mkdir()
    (repo / ".github" / "required-checks.txt").write_text("# comment\nci-ok\n", encoding="utf-8")
    (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
    (repo / "f.txt").write_text("base\n", encoding="utf-8")
    t.git("add", ".")
    t.git("commit", "-q", "-m", "base")
    t.git("remote", "add", "origin", str(origin))
    t.git("push", "-q", "origin", "main")
    return t


def test_a_green_run_merges_in_order_and_rebases_what_each_merge_left_behind(train: Train) -> None:
    train.prs(p1={}, p2={}, p3={})
    result = train.run("1", "2", "3")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == [
        "merge 1",
        "update-branch 2",
        "merge 2",
        "update-branch 3",
        "merge 3",
    ]
    assert {pr["state"] for pr in train.state().values()} == {"MERGED"}


def test_each_step_prints_the_pr_the_head_and_the_result(train: Train) -> None:
    train.prs(p1={})
    head = train.state()["1"]["head"][:12]
    result = train.run("1")
    assert f"#1 {head} update-branch: not behind" in result.stdout
    assert f"#1 {head} checks: green" in result.stdout
    assert f"#1 {head} merge: merged" in result.stdout


def test_a_rebase_conflict_stops_the_train_and_leaves_the_pr_as_it_was(train: Train) -> None:
    conflicting = train.branch("feat-2", "f.txt", "conflict\n")
    (train.repo / "f.txt").write_text("main moved\n", encoding="utf-8")
    train.git("add", "f.txt")
    train.git("commit", "-q", "-m", "main moved")
    train.prs(
        p1={},
        p2={"branch": "feat-2", "head": conflicting, "update": "conflict"},
        p3={},
    )
    result = train.run("1", "2", "3")
    assert result.returncode == 1
    assert "stopped at #2" in result.stderr
    assert "conflict" in result.stderr
    assert "not started: #3" in result.stderr
    assert train.recipes() == ["merge 1", "update-branch 2"]
    assert train.state()["3"]["state"] == "OPEN"
    # Nothing is left of the attempt: no rebase, no checkout, no branch of the
    # train's, no note of where the rebase started, and the PR's branch as it was.
    assert train.git("rev-parse", "feat-2") == conflicting
    assert str(train.repo / "target" / "merge-train") not in train.git("worktree", "list")
    assert train.git("branch", "--list", "merge-train/*") == ""
    assert "updateBranchRemoteTip" not in train.git("config", "--list")


def test_a_conflict_github_already_reports_stops_before_any_local_rebase(train: Train) -> None:
    train.prs(p1={"merge_state": "DIRTY", "behind": [1]}, p2={})
    result = train.run("1", "2")
    assert result.returncode == 1
    assert "stopped at #1" in result.stderr
    assert "conflict" in result.stderr
    assert train.recipes() == []


def test_a_failed_check_stops_the_train_and_names_it(train: Train) -> None:
    train.prs(p1={"checks": [PENDING, FAILED]}, p2={})
    result = train.run("1", "2")
    assert result.returncode == 1
    assert "stopped at #1" in result.stderr
    assert "lint" in result.stderr
    assert "not started: #2" in result.stderr
    assert train.recipes() == []
    assert train.state()["1"]["state"] == "OPEN"


def test_a_cancelled_check_counts_as_failed(train: Train) -> None:
    train.prs(p1={"checks": [[{"name": "ci-ok", "bucket": "cancel"}]]})
    result = train.run("1")
    assert result.returncode == 1
    assert "ci-ok" in result.stderr
    assert train.recipes() == []


WORKFLOW_IDS = {"ci": 11, "codeql": 22}


def run_of(
    run: int,
    workflow: str = "ci",
    started: str | None = None,
    workflow_id: int | None = -1,
) -> dict[str, Any]:
    """A run as `gh run list` gives it. Its workflow's id is the one of the name,
    unless given; `None` leaves the field out, as an old `gh` would."""
    out: dict[str, Any] = {"databaseId": run, "workflowName": workflow}
    if started is not None:
        out["startedAt"] = started
    if workflow_id is None:
        pass
    elif workflow_id == -1:
        out["workflowDatabaseId"] = WORKFLOW_IDS.get(workflow, 99)
    else:
        out["workflowDatabaseId"] = workflow_id
    return out


def check_of(name: str, bucket: str, run: int) -> dict[str, str]:
    link = f"https://github.com/octo/repo/actions/runs/{run}/job/{run}0"
    return {"name": name, "bucket": bucket, "link": link}


def test_a_cancelled_superseded_run_doesnt_stop_the_train(train: Train) -> None:
    """A newer run replaced it: the train waits for that one and judges it."""
    superseded = [check_of("ci-ok", "cancel", 1), check_of("lint", "cancel", 1)]
    train.prs(
        p1={
            "runs": [[run_of(2), run_of(1)]],
            "checks": [superseded, superseded, [check_of("ci-ok", "pass", 2), SCANNED, *ON_MACOS]],
        }
    )
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.calls().count("sleep") == 2
    assert train.recipes() == ["merge 1"]


def test_a_failure_in_a_superseded_run_doesnt_stop_the_train(train: Train) -> None:
    train.prs(
        p1={
            "runs": [[run_of(1), run_of(2)]],
            "checks": [
                [check_of("lint", "fail", 1), check_of("ci-ok", "pass", 2), SCANNED, *ON_MACOS]
            ],
        }
    )
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["merge 1"]


def test_a_pass_in_a_superseded_run_doesnt_count(train: Train) -> None:
    train.prs(p1={"runs": [[run_of(2), run_of(1)]], "checks": [[check_of("ci-ok", "pass", 1)]]})
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert train.recipes() == []


def test_a_cancel_in_the_newest_run_stops_the_train(train: Train) -> None:
    cancelled = {
        "name": "ci-ok",
        "conclusion": "cancelled",
        "runner_name": "GitHub 1",
        "steps": [{"name": "step"}],
    }
    train.prs(
        p1={
            "runs": [[run_of(2), run_of(1)]],
            "checks": [[check_of("ci-ok", "cancel", 2)]],
            "actions": {"2": {"attempt": 1, "attempts": [[cancelled]], "status": ["completed"]}},
        }
    )
    result = train.run("1")
    assert result.returncode == 1
    assert "failed checks: ci-ok" in result.stderr
    assert train.recipes() == []


def test_each_workflow_has_its_own_newest_run(train: Train) -> None:
    """Another workflow's run being newer says nothing about this one's."""
    train.prs(
        p1={
            "runs": [[run_of(1, "ci"), run_of(2, "repro")]],
            "checks": [[check_of("ci-ok", "pass", 1), check_of("build", "fail", 2)]],
        }
    )
    result = train.run("1")
    assert result.returncode == 1
    assert "failed checks: build" in result.stderr


def test_a_check_from_outside_the_known_runs_still_counts(train: Train) -> None:
    train.prs(
        p1={
            "runs": [[run_of(2)]],
            "checks": [
                [
                    check_of("ci-ok", "pass", 2),
                    {
                        "name": "scan",
                        "bucket": "fail",
                        "link": "https://github.com/octo/repo/runs/1",
                    },
                ]
            ],
        }
    )
    result = train.run("1")
    assert result.returncode == 1
    assert "failed checks: scan" in result.stderr


def job(
    name: str, conclusion: str | None, runner: str = "GitHub 1", steps: int = 3
) -> dict[str, Any]:
    return {
        "name": name,
        "conclusion": conclusion,
        "runner_name": runner,
        "steps": [{"name": "step"}] * steps,
    }


def unstarted(name: str) -> dict[str, Any]:
    return job(name, "cancelled", runner="", steps=0)


def actions(*attempts: list[dict[str, Any]], **overrides: Any) -> dict[str, Any]:
    """Run 7: the jobs of each of its attempts."""
    run = {"attempt": 1, "attempts": list(attempts), "status": ["completed"], **overrides}
    return {"7": run}


LOST = [
    check_of("ci-ok", "pass", 7),
    check_of(MAC_RUST, "pass", 7),
    check_of(MAC, "cancel", 7),
    SCANNED,
]
FOUND = [
    check_of("ci-ok", "pass", 7),
    check_of(MAC_RUST, "pass", 7),
    check_of(MAC, "pass", 7),
    SCANNED,
]
PASSED = [job("ci-ok", "success"), job(MAC_RUST, "success"), job(MAC, "success")]
NEVER = [job("ci-ok", "success"), unstarted(MAC)]


def reruns(train: Train) -> list[str]:
    return [c for c in train.calls() if c.startswith("gh run rerun")]


def test_a_job_that_never_got_a_runner_is_run_again_and_has_to_pass(train: Train) -> None:
    train.prs(p1={"checks": [LOST, FOUND], "actions": actions(NEVER, PASSED)})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert reruns(train) == ["gh run rerun 7 --failed"]
    assert "never got a runner; re-ran run 7 (1 of 3)" in result.stdout
    assert train.recipes() == ["merge 1"]


def test_the_job_run_again_can_still_stop_the_train(train: Train) -> None:
    failed = [check_of("ci-ok", "pass", 7), check_of(MAC, "fail", 7)]
    ran = [job("ci-ok", "success"), job(MAC, "failure")]
    train.prs(p1={"checks": [LOST, failed], "actions": actions(NEVER, ran)})
    result = train.run("1")
    assert result.returncode == 1
    assert f"failed checks: {MAC}" in result.stderr
    assert len(reruns(train)) == 1
    assert train.recipes() == []


@pytest.mark.parametrize(
    "cancelled",
    [
        job(MAC, "cancelled"),
        job(MAC, "cancelled", runner="", steps=1),
        job(MAC, "cancelled", runner="GitHub 1", steps=0),
        job(MAC, "timed_out", runner="", steps=0),
    ],
    ids=["ran", "steps-without-a-runner-name", "runner-without-steps", "timed-out"],
)
def test_a_real_cancellation_stops_the_train(train: Train, cancelled: dict[str, Any]) -> None:
    jobs = [job("ci-ok", "success"), cancelled]
    train.prs(p1={"checks": [LOST], "actions": actions(jobs, PASSED)})
    result = train.run("1")
    assert result.returncode == 1
    assert f"failed checks: {MAC}" in result.stderr
    assert reruns(train) == []
    assert train.recipes() == []


def test_a_required_job_that_never_started_takes_the_gates_failure_with_it(train: Train) -> None:
    lost = [check_of("ci-ok", "fail", 7), check_of("python (3.14)", "cancel", 7)]
    first = [job("ci-ok", "failure"), unstarted("python (3.14)")]
    second = [job("ci-ok", "success"), job("python (3.14)", "success")]
    train.prs(
        p1={
            "checks": [lost, [check_of("ci-ok", "pass", 7), SCANNED, *ON_MACOS]],
            "actions": actions(first, second),
        }
    )
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert reruns(train) == ["gh run rerun 7 --failed"]


@pytest.mark.parametrize(
    ("checks", "jobs"),
    [
        (
            [check_of("lint", "fail", 7), check_of(MAC, "cancel", 7)],
            [job("lint", "failure"), unstarted(MAC)],
        ),
        # The check list can be behind the run: a failed job in it still counts.
        (LOST, [job("lint", "failure"), unstarted(MAC)]),
        ([check_of("ci-ok", "fail", 7)], [job("ci-ok", "failure")]),
    ],
    ids=["another-failed-check", "another-failed-job", "the-gate-alone"],
)
def test_a_failure_of_something_that_ran_stops_the_train_without_a_rerun(
    train: Train, checks: list[dict[str, str]], jobs: list[dict[str, Any]]
) -> None:
    train.prs(p1={"checks": [checks], "actions": actions(jobs, PASSED)})
    result = train.run("1")
    assert result.returncode == 1
    assert "failed checks:" in result.stderr
    assert reruns(train) == []


def test_it_stops_after_three_reruns(train: Train) -> None:
    train.prs(p1={"checks": [LOST], "actions": actions(NEVER, NEVER, NEVER, NEVER)}, p2={})
    result = train.run("1", "2")
    assert result.returncode == 1
    assert "stopped at #1" in result.stderr
    assert "got no runner after 3 re-runs" in result.stderr
    assert len(reruns(train)) == 3
    assert train.recipes() == []


def test_it_reruns_only_once_the_run_has_ended(train: Train) -> None:
    running = actions(NEVER, PASSED, status=["in_progress", "in_progress", "completed"])
    train.prs(p1={"checks": [LOST, LOST, LOST, FOUND], "actions": running})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert len(reruns(train)) == 1
    calls = train.calls()
    assert calls[: calls.index("gh run rerun 7 --failed")].count("sleep") == 2


def test_one_rerun_is_asked_for_while_the_new_attempt_isnt_showing(train: Train) -> None:
    slow = actions(NEVER, PASSED, registers=False)
    train.prs(p1={"checks": [LOST, LOST, LOST, FOUND], "actions": slow})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert len(reruns(train)) == 1


def test_a_check_left_over_from_before_the_rerun_is_waited_out(train: Train) -> None:
    again = actions(NEVER, PASSED)
    train.prs(p1={"checks": [LOST, LOST, FOUND], "actions": again})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert len(reruns(train)) == 1


def test_a_refused_rerun_stops_the_train(train: Train) -> None:
    train.prs(p1={"checks": [LOST], "actions": actions(NEVER, rerun_fails=True)})
    result = train.run("1")
    assert result.returncode == 1
    assert "couldn't re-run run 7" in result.stderr
    assert "run cannot be rerun" in result.stderr
    assert train.recipes() == []


def test_a_run_that_cant_be_read_is_waited_for_and_never_merged(train: Train) -> None:
    train.prs(p1={"checks": [LOST], "actions": actions(NEVER, unreadable=True)})
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert reruns(train) == []
    assert train.recipes() == []


def test_if_the_runs_cant_be_listed_it_waits_and_doesnt_merge(train: Train) -> None:
    train.prs(p1={"runs_fail": True})
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert train.recipes() == []


def test_a_timeout_stops_the_train(train: Train) -> None:
    train.prs(p1={"checks": [PENDING]}, p2={})
    result = train.run("1", "2", timeout=0)
    assert result.returncode == 1
    assert "stopped at #1" in result.stderr
    assert "timed out" in result.stderr
    assert "not started: #2" in result.stderr
    assert train.recipes() == []


def test_a_refused_merge_stops_the_train_with_the_reason(train: Train) -> None:
    train.prs(p1={"merge": "refuse"}, p2={})
    result = train.run("1", "2")
    assert result.returncode == 1
    assert "stopped at #1" in result.stderr
    assert "do-not-merge" in result.stderr
    assert train.recipes() == ["merge 1"]
    assert train.state()["1"]["state"] == "OPEN"


def test_a_refused_update_stops_the_train_with_the_reason(train: Train) -> None:
    train.prs(p1={"behind": [1], "update": "refuse"}, p2={})
    result = train.run("1", "2")
    assert result.returncode == 1
    assert "stopped at #1" in result.stderr
    assert "not clean" in result.stderr
    assert train.recipes() == ["update-branch 1"]


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [({"state": "MERGED"}, "MERGED"), ({"draft": True}, "draft")],
)
def test_a_pr_that_cant_merge_stops_the_train_at_once(
    train: Train, overrides: dict[str, Any], reason: str
) -> None:
    train.prs(p1=overrides, p2={})
    result = train.run("1", "2")
    assert result.returncode == 1
    assert reason in result.stderr
    assert train.recipes() == []
    assert not [c for c in train.calls() if c.startswith("gh pr checks")]


def test_it_waits_for_checks_that_are_still_pending(train: Train) -> None:
    train.prs(p1={"checks": [PENDING, PENDING, GREEN]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.calls().count("sleep") == 2
    assert train.recipes() == ["merge 1"]


CODEQL_PENDING = [
    *GREEN,
    {"name": "Analyze (rust)", "bucket": "pending"},
    {"name": "Analyze (actions)", "bucket": "pending"},
    {"name": "CodeQL", "bucket": "pending"},
]


def with_classifier(train: Train, script: str | None = None) -> None:
    """Put scripts/changes.py on the base branch."""
    path = train.repo / "scripts" / "changes.py"
    path.parent.mkdir(exist_ok=True)
    path.write_text(script or CHANGES.read_text(encoding="utf-8"), encoding="utf-8")
    train.git("add", "scripts/changes.py")
    train.git("commit", "-q", "-m", "add the classifier")
    train.git("push", "-q", "origin", "main")


def docs_pr(train: Train, file: str = "docs/notes.md", **overrides: Any) -> None:
    head = train.branch("feat-1", file)
    train.prs(p1={"branch": "feat-1", "head": head, **overrides})


def test_a_documents_only_pr_doesnt_wait_for_pending_codeql(train: Train) -> None:
    with_classifier(train)
    docs_pr(train, checks=[CODEQL_PENDING])
    result = train.run("1", timeout=0)
    assert result.returncode == 0, result.stderr
    assert "documents only: not waiting for pending CodeQL" in result.stdout
    assert train.recipes() == ["merge 1"]


@pytest.mark.parametrize("name", ["Analyze (rust)", "CodeQL"])
def test_a_failed_codeql_check_still_stops_a_documents_only_pr(train: Train, name: str) -> None:
    with_classifier(train)
    docs_pr(train, checks=[[*GREEN, {"name": name, "bucket": "fail"}]])
    result = train.run("1")
    assert result.returncode == 1
    assert f"failed checks: {name}" in result.stderr
    assert train.recipes() == []


@pytest.mark.parametrize("name", ["lint", "build (x86_64-a)", "Analyze everything"])
def test_a_documents_only_pr_is_stopped_by_any_other_failed_check(train: Train, name: str) -> None:
    with_classifier(train)
    docs_pr(train, checks=[[GREEN[0], {"name": name, "bucket": "fail"}]])
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert f"failed checks: {name}" in result.stderr
    assert train.recipes() == []


def test_a_documents_only_pr_still_needs_the_required_check(train: Train) -> None:
    with_classifier(train)
    docs_pr(train, checks=[[{"name": "CodeQL", "bucket": "pending"}]])
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert train.recipes() == []


NO_RUST = ["README.md", "docs/cli.md", "daemon/README.md", "daemon/x.py", "demo/x.yaml"]
RUST_OR_UNKNOWN = [
    "core/src/lib.rs",
    "relay/README.md",
    "Cargo.lock",
    "testdata/x.json",
    ".github/x.yml",
    "scripts/x.py",
    "feat.txt",
    "runtime/src/lib.rs",
]


@pytest.mark.parametrize("file", NO_RUST)
def test_a_pr_without_rust_doesnt_wait_for_the_rust_analysis(train: Train, file: str) -> None:
    with_classifier(train)
    pending = [*GREEN, {"name": "Analyze (rust)", "bucket": "pending"}]
    docs_pr(train, file, checks=[pending])
    result = train.run("1", timeout=0)
    assert result.returncode == 0, result.stderr
    assert "no Rust change: not waiting for pending Analyze (rust)" in result.stdout
    assert train.recipes() == ["merge 1"]


@pytest.mark.parametrize("name", ["Analyze (python)", "Analyze (actions)", "CodeQL"])
def test_a_pr_without_rust_still_waits_for_every_other_scan(train: Train, name: str) -> None:
    with_classifier(train)
    waiting = [c for c in GREEN if c["name"] != name] + [{"name": name, "bucket": "pending"}]
    docs_pr(train, "daemon/x.py", checks=[waiting])
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert train.recipes() == []


def test_a_failed_rust_analysis_still_stops_a_pr_without_rust(train: Train) -> None:
    with_classifier(train)
    failed = [*GREEN, {"name": "Analyze (rust)", "bucket": "fail"}]
    docs_pr(train, "daemon/x.py", checks=[failed])
    result = train.run("1")
    assert result.returncode == 1
    assert "failed checks: Analyze (rust)" in result.stderr
    assert train.recipes() == []


@pytest.mark.parametrize("file", RUST_OR_UNKNOWN)
def test_a_pr_that_may_change_rust_waits_for_the_rust_analysis(train: Train, file: str) -> None:
    with_classifier(train)
    docs_pr(train, file, checks=[[*GREEN, {"name": "Analyze (rust)", "bucket": "pending"}]])
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert train.recipes() == []


def test_without_a_classifier_on_the_base_it_waits_for_codeql(train: Train) -> None:
    docs_pr(train, checks=[CODEQL_PENDING])
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert train.recipes() == []


def test_every_tracked_rust_file_counts_as_a_rust_change() -> None:
    """The analysis skipped for `rust=false` must never be one with something to scan."""
    repo = SCRIPT.parents[1]
    listed = subprocess.run(
        ["git", "ls-files", "*.rs", "*Cargo.toml", "*Cargo.lock"],
        cwd=repo,
        env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    assert listed
    # In this process, once per file: a process for each took over ten seconds on macOS.
    spec = importlib.util.spec_from_file_location("changes_of_the_train", CHANGES)
    assert spec is not None
    assert spec.loader is not None
    classifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(classifier)
    for path in listed:
        assert classifier.classify([path])["rust"] == "true", path


def test_a_failing_classifier_means_it_waits_for_codeql(train: Train) -> None:
    with_classifier(train, "raise SystemExit(1)\n")
    docs_pr(train, checks=[CODEQL_PENDING])
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert train.recipes() == []


def test_the_prs_own_classifier_is_not_the_one_that_decides(train: Train) -> None:
    """A PR that says everything is a document still waits."""
    with_classifier(train)
    forged = "print('run_rust=false')\n"
    head = train.branch("feat-1", "scripts/changes.py", forged)
    train.git("switch", "-q", "feat-1")
    train.prs(p1={"branch": "feat-1", "head": head, "checks": [CODEQL_PENDING]})
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert train.recipes() == []


ARM_PENDING = {"name": LINUX_ARM, "bucket": "pending"}


def test_a_running_check_that_is_no_gate_doesnt_hold_the_merge(train: Train) -> None:
    """The required check, code scanning, the integration jobs and macOS are the
    gates; the push to main runs the Linux arm64 and image jobs again."""
    running = [
        *GREEN,
        ARM_PENDING,
        {"name": "image (relay, amd64)", "bucket": "pending"},
        {"name": "integration (demos)", "bucket": "pass"},
    ]
    train.prs(p1={"checks": [running]})
    result = train.run("1", timeout=0)
    assert result.returncode == 0, result.stderr
    assert (
        "checks: not waiting for what the gates don't need: "
        "platforms / test (linux-arm64), image (relay, amd64)"
    ) in result.stdout
    assert train.recipes() == ["merge 1"]


@pytest.mark.parametrize("half", ["demos", "stores"])
def test_a_running_integration_job_holds_the_merge(train: Train, half: str) -> None:
    """It tests security behaviour end to end, the malicious relay among it."""
    name = f"integration ({half})"
    running = [*GREEN, ARM_PENDING, {"name": name, "bucket": "pending"}]
    train.prs(p1={"checks": [running]})
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert train.recipes() == []


def test_it_merges_once_the_integration_jobs_have_passed(train: Train) -> None:
    waiting = [*GREEN, ARM_PENDING, {"name": "integration (demos)", "bucket": "pending"}]
    done = [*GREEN, ARM_PENDING, {"name": "integration (demos)", "bucket": "pass"}]
    train.prs(p1={"checks": [waiting, waiting, done]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.calls().count("sleep") == 2
    assert "not waiting for what the gates don't need: platforms / test (linux-arm64)" in (
        result.stdout
    )
    assert train.recipes() == ["merge 1"]


def test_integration_jobs_the_change_doesnt_need_dont_hold_the_merge(train: Train) -> None:
    skipped = [*GREEN, {"name": "integration (demos)", "bucket": "skipping"}]
    train.prs(p1={"checks": [skipped]})
    result = train.run("1", timeout=0)
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["merge 1"]


def test_a_check_that_is_no_gate_and_has_failed_still_stops_the_train(train: Train) -> None:
    failed = [*GREEN, ARM_PENDING, {"name": "integration (demos)", "bucket": "fail"}]
    train.prs(p1={"checks": [failed]}, p2={})
    result = train.run("1", "2")
    assert result.returncode == 1
    assert "failed checks: integration (demos)" in result.stderr
    assert train.recipes() == []


@pytest.mark.parametrize("name", ["CodeQL", "Analyze (rust)", "Analyze (python)"])
def test_pending_code_scanning_holds_the_merge(train: Train, name: str) -> None:
    waiting = [c for c in GREEN if c["name"] != name] + [{"name": name, "bucket": "pending"}]
    train.prs(p1={"checks": [waiting]})
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert train.recipes() == []


@pytest.mark.parametrize("bucket", ["missing", "skipping"])
def test_code_scanning_has_to_have_reported(train: Train, bucket: str) -> None:
    """The required check can pass before code scanning shows up at all."""
    unscanned = [c for c in GREEN if c != SCANNED]
    if bucket != "missing":
        unscanned.append({"name": "CodeQL", "bucket": bucket})
    train.prs(p1={"checks": [unscanned]})
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert train.recipes() == []


def test_it_merges_once_code_scanning_reports(train: Train) -> None:
    unscanned = [c for c in GREEN if c != SCANNED]
    train.prs(p1={"checks": [unscanned, [*unscanned, ARM_PENDING], [*GREEN, ARM_PENDING]]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.calls().count("sleep") == 2
    assert train.recipes() == ["merge 1"]


def test_a_documents_only_pr_merges_before_code_scanning_reports(train: Train) -> None:
    with_classifier(train)
    docs_pr(train, checks=[[c for c in GREEN if c != SCANNED]])
    result = train.run("1", timeout=0)
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["merge 1"]


def test_a_pr_without_rust_still_needs_code_scanning_to_report(train: Train) -> None:
    with_classifier(train)
    docs_pr(train, "daemon/x.py", checks=[[c for c in GREEN if c != SCANNED]])
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert train.recipes() == []


def test_green_checks_without_the_required_one_arent_enough(train: Train) -> None:
    """Just after a push only some checks exist, and those may all be green."""
    train.prs(p1={"checks": [[], [{"name": "lint", "bucket": "pass"}], GREEN]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.calls().count("sleep") == 2


def test_jobs_that_were_skipped_dont_hold_the_merge(train: Train) -> None:
    """The heavy jobs wait for lint, so a pull request that failed it shows them
    skipped: that is not a failure, and the required check decides."""
    skipped = [
        *GREEN,
        {"name": LINUX_ARM, "bucket": "skipping"},
        {"name": "image (relay, amd64)", "bucket": "skipping"},
        {"name": "integration (demos)", "bucket": "skipping"},
        {"name": "quick-checks", "bucket": "pass"},
    ]
    train.prs(p1={"checks": [skipped]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["merge 1"]


def test_a_required_check_that_was_skipped_doesnt_pass(train: Train) -> None:
    train.prs(p1={"checks": [[{"name": "ci-ok", "bucket": "skipping"}]]})
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert train.recipes() == []


def test_after_a_rebase_it_waits_for_github_to_see_the_new_head(train: Train) -> None:
    """The old head's green checks say nothing about the rebased commits."""
    train.prs(p1={"behind": [1], "lag": 2, "checks": [GREEN]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.calls().count("sleep") == 2
    assert train.recipes() == ["update-branch 1", "merge 1"]


def test_if_main_moves_during_the_wait_it_rebases_again(train: Train) -> None:
    # Not behind at the start, behind after the wait and at the next round.
    train.prs(p1={"behind": [0, 1, 1]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["update-branch 1", "merge 1"]


def test_if_main_keeps_moving_it_stops(train: Train) -> None:
    train.prs(p1={"behind": [1]})
    fake = Path(train.env["PATH"].split(os.pathsep)[0]) / "just"
    fake.write_text(
        fake.read_text(encoding="utf-8").replace('pr["behind"] = [0]', 'pr["behind"] = [1]'),
        encoding="utf-8",
    )
    result = train.run("1")
    assert result.returncode == 1
    assert "main kept moving" in result.stderr
    assert not [r for r in train.recipes() if r.startswith("merge")]


def test_a_push_by_someone_else_during_the_wait_stops_the_train(train: Train) -> None:
    train.prs(p1={"pushed_during_wait": 1, "checks": [PENDING, GREEN]}, p2={})
    result = train.run("1", "2")
    assert result.returncode == 1
    assert "stopped at #1" in result.stderr
    assert "head moved" in result.stderr
    assert train.recipes() == []


def _remote_moves_past_the_local_branch(train: Train, name: str) -> tuple[str, str]:
    """The PR's branch gets a commit on the remote that the local branch of the
    same name hasn't got. Returns the local head and the remote one."""
    local = train.git("rev-parse", name)
    tree = train.git("rev-parse", f"{name}^{{tree}}")
    newer = train.git("commit-tree", tree, "-p", local, "-m", "pushed from elsewhere")
    train.git("push", "-q", "origin", f"{newer}:refs/heads/{name}")
    return local, newer


@pytest.mark.parametrize("checked_out", [False, True], ids=["a-branch", "a-worktree"])
def test_a_stale_local_branch_of_the_prs_name_is_neither_used_nor_changed(
    train: Train, tmp_path: Path, checked_out: bool
) -> None:
    """Whoever works on the PR has a local branch of its name, perhaps checked out
    in a worktree, and it may be behind the remote. The train rebases what the
    remote has, on a branch of its own."""
    train.branch("feat-1")
    worktree = tmp_path / "wt"
    if checked_out:
        train.git("worktree", "add", "-q", str(worktree), "feat-1")
    local, newer = _remote_moves_past_the_local_branch(train, "feat-1")
    train.prs(p1={"branch": "feat-1", "head": newer, "behind": [1]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    (call,) = [c for c in train.calls() if c.startswith("just update-branch")]
    assert call.split()[-1] == str((train.repo / "target" / "merge-train" / "pr-1").resolve())
    # The rebase started from the remote's head, not from the local branch.
    rebased = train.state()["1"]["head"]
    assert train.git("rev-parse", f"{rebased}~1") == newer
    assert train.recipes() == ["update-branch 1", "merge 1"]
    # The person's branch and worktree are as they were, and the train says so.
    assert train.git("rev-parse", "feat-1") == local
    assert "the local branch feat-1 was left as it is, and is now behind origin/feat-1" in (
        result.stdout
    )
    if checked_out:
        assert train.git("rev-parse", "--abbrev-ref", "HEAD", cwd=worktree) == "feat-1"
        assert train.git("status", "--porcelain", cwd=worktree) == ""
    assert train.git("branch", "--list", "merge-train/*") == ""


def test_what_a_killed_train_left_behind_doesnt_stop_the_next(train: Train) -> None:
    """Its worktree and its branch carry the train's mark, and are cleared."""
    train.prs(p1={"behind": [1]})
    left = train.repo / "target" / "merge-train" / "pr-1"
    left.parent.mkdir(parents=True)
    train.git("worktree", "add", "-q", "-b", "merge-train/pr-1", str(left), "main")
    train.git("config", "branch.merge-train/pr-1.mergeTrain", "true")
    Path(train.git("rev-parse", "--absolute-git-dir", cwd=left), "merge-train").touch()
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["update-branch 1", "merge 1"]
    assert train.git("branch", "--list", "merge-train/*") == ""
    assert "merge-train" not in train.git("worktree", "list")


def test_with_a_target_directory_named_the_trains_worktrees_are_under_it(
    train: Train, tmp_path: Path
) -> None:
    """The worktrees the train makes are under the cargo target directory, which
    CARGO_TARGET_DIR moves out of the checkout, as everything else it builds: a
    killed train's worktree there is found and cleared, and the checkout has no
    `target/` made."""
    shared = tmp_path / "shared-target"
    train.env["CARGO_TARGET_DIR"] = str(shared)
    train.prs(p1={"behind": [1]})
    left = shared / "merge-train" / "pr-1"
    left.parent.mkdir(parents=True)
    train.git("worktree", "add", "-q", "-b", "merge-train/pr-1", str(left), "main")
    train.git("config", "branch.merge-train/pr-1.mergeTrain", "true")
    Path(train.git("rev-parse", "--absolute-git-dir", cwd=left), "merge-train").touch()
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["update-branch 1", "merge 1"]
    assert train.git("branch", "--list", "merge-train/*") == ""
    assert not (train.repo / "target" / "merge-train").exists()


def test_the_train_marks_the_branch_and_the_worktree_it_makes(train: Train) -> None:
    """Seen while `just update-branch` runs there: the mark is what lets a later
    train clear them, and the checkout itself stays clean."""
    train.prs(p1={"behind": [1], "update": "refuse"})
    seen = train.repo.parent / "seen.txt"
    hook = train.repo.parent / "bin" / "cargo"
    hook.write_text(
        "#!/bin/sh\n"
        'case "$1" in metadata) echo \'{"packages": [{"name": "alpha"}]}\' ;; esac\n'
        "{ git config --get branch.merge-train/pr-1.mergeTrain;"
        ' ls "$(git rev-parse --absolute-git-dir)"/merge-train; git status --porcelain; }'
        f' >>"{seen}" 2>&1\n',
        encoding="utf-8",
    )
    hook.chmod(0o755)
    result = train.run("1")
    assert result.returncode == 1
    lines = seen.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "true"
    assert lines[1].endswith("/merge-train")
    assert len(lines) % 2 == 0  # nothing from `git status`: the checkout is clean
    assert train.git("branch", "--list", "merge-train/*") == ""


def test_a_branch_of_that_name_that_isnt_the_trains_survives_and_stops_it(train: Train) -> None:
    """Someone has a branch called merge-train/pr-1, with a commit that is nowhere
    else. The train deletes only what it made."""
    train.prs(p1={"behind": [1]}, p2={})
    train.git("switch", "-q", "-c", "merge-train/pr-1", "main")
    (train.repo / "mine.txt").write_text("unpushed\n", encoding="utf-8")
    train.git("add", "mine.txt")
    train.git("commit", "-q", "-m", "mine")
    mine = train.git("rev-parse", "HEAD")
    train.git("switch", "-q", "main")
    result = train.run("1", "2")
    assert result.returncode == 1
    assert "stopped at #1: a branch merge-train/pr-1 exists and isn't the train's" in result.stderr
    assert "not started: #2" in result.stderr
    assert train.recipes() == []
    assert train.git("rev-parse", "merge-train/pr-1") == mine


def test_a_worktree_at_that_path_that_isnt_the_trains_survives_and_stops_it(train: Train) -> None:
    train.prs(p1={"behind": [1]})
    theirs = train.repo / "target" / "merge-train" / "pr-1"
    theirs.parent.mkdir(parents=True)
    train.git("worktree", "add", "-q", "-b", "their-work", str(theirs), "main")
    (theirs / "wip.txt").write_text("not committed\n", encoding="utf-8")
    result = train.run("1")
    assert result.returncode == 1
    assert "pr-1 exists and isn't the train's" in result.stderr
    assert train.recipes() == []
    assert (theirs / "wip.txt").read_text(encoding="utf-8") == "not committed\n"
    assert train.git("rev-parse", "--abbrev-ref", "HEAD", cwd=theirs) == "their-work"


def test_a_plain_directory_at_that_path_survives_and_stops_it(train: Train) -> None:
    train.prs(p1={"behind": [1]})
    theirs = train.repo / "target" / "merge-train" / "pr-1"
    theirs.mkdir(parents=True)
    (theirs / "notes.txt").write_text("keep\n", encoding="utf-8")
    result = train.run("1")
    assert result.returncode == 1
    assert "pr-1 exists and isn't the train's" in result.stderr
    assert train.recipes() == []
    assert (theirs / "notes.txt").read_text(encoding="utf-8") == "keep\n"


def test_a_pr_whose_branch_is_under_the_trains_own_prefix_is_refused(train: Train) -> None:
    head = train.branch("merge-train/pr-9")
    train.prs(p1={"branch": "merge-train/pr-9", "head": head, "behind": [1]})
    result = train.run("1")
    assert result.returncode == 1
    assert "stopped at #1: its branch is merge-train/pr-9" in result.stderr
    assert "rename the PR's branch" in result.stderr
    assert train.recipes() == []
    assert train.git("rev-parse", "merge-train/pr-9") == head


def test_without_a_worktree_it_uses_a_temporary_one_on_disk_and_removes_it(train: Train) -> None:
    train.prs(p1={"behind": [1]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    (call,) = [c for c in train.calls() if c.startswith("just update-branch")]
    assert call.split()[-1] == str((train.repo / "target" / "merge-train" / "pr-1").resolve())
    assert "merge-train" not in train.git("worktree", "list")


def _cleans(train: Train) -> list[str]:
    return [c for c in train.calls() if c.startswith("cargo clean")]


def test_the_workspace_is_cleaned_in_a_shared_target_before_each_rebase_and_only_then(
    train: Train, tmp_path: Path
) -> None:
    """A shared target keeps what removed (or other) checkouts built there, and
    the push's tests would run it: before every `just update-branch`, the
    workspace's own artifacts are forgotten. A PR that isn't behind gets none."""
    shared = tmp_path / "shared-target"
    train.env["CARGO_TARGET_DIR"] = str(shared)
    train.prs(p1={}, p2={}, p3={})
    result = train.run("1", "2", "3")
    assert result.returncode == 0, result.stderr
    calls = train.calls()
    kinds = [
        "clean" if c.startswith("cargo clean") else c.split()[1]
        for c in calls
        if c.startswith(("cargo clean", "just "))
    ]
    # #1 isn't behind (merged as it is); #2 and #3 are, once what merged before them has.
    assert kinds == ["merge", "clean", "update-branch", "merge", "clean", "update-branch", "merge"]
    for call in _cleans(train):
        assert call.startswith("cargo clean -p alpha -p beta ")
        assert re.search(rf"target={re.escape(str(shared))}/train-\d+$", call), call


def test_in_a_temporary_worktree_the_default_shared_target_is_cleaned(train: Train) -> None:
    """The temporary worktree is removed after the rebase, so what it built in
    the shared target has to go before the next one builds there. With none
    named, that is a directory of the train's own under /tmp, never the
    checkout's `target/` under the home directory."""
    train.env.pop("CARGO_TARGET_DIR", None)
    train.prs(p1={"behind": [1]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    (clean,) = _cleans(train)
    want = subprocess.run(
        [str(SCRIPT.parent / "target-dir.sh"), str(train.repo), "train"],
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "AC_TARGET_PARENT": train.env["AC_TARGET_PARENT"]},
    ).stdout.strip()
    assert re.fullmatch(
        rf"{re.escape(train.env['AC_TARGET_PARENT'])}/ac-target-\d+/train-\d+", want
    )
    assert clean.endswith(f"target={want}"), clean


def test_a_clean_that_fails_stops_the_train_before_any_rebase(train: Train, tmp_path: Path) -> None:
    train.env["CARGO_TARGET_DIR"] = str(tmp_path / "shared-target")
    train.env["FAKE_CARGO_FAIL"] = "1"
    train.prs(p1={"behind": [1]}, p2={})
    result = train.run("1", "2")
    assert result.returncode == 1
    assert "just update-branch refused" in result.stderr
    assert train.recipes() == []
    assert train.state()["2"]["state"] == "OPEN"


def test_a_branch_with_no_local_copy_is_fetched_and_the_copy_removed(train: Train) -> None:
    train.prs(p1={"behind": [1]})
    train.git("branch", "-q", "-D", "feat-1")
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["update-branch 1", "merge 1"]
    assert train.git("branch", "--list", "feat-1") == ""
    assert train.git("branch", "--list", "merge-train/*") == ""


def test_a_rebase_someone_has_under_way_in_their_worktree_is_left_alone(
    train: Train, tmp_path: Path
) -> None:
    """Their worktree has the PR's branch mid-rebase. The train doesn't need that
    branch: it rebases what the remote has, and leaves their rebase where it is."""
    head = train.branch("feat-1", "f.txt", "theirs\n")
    (train.repo / "f.txt").write_text("main moved\n", encoding="utf-8")
    train.git("add", "f.txt")
    train.git("commit", "-q", "-m", "main moved")
    worktree = tmp_path / "wt"
    train.git("worktree", "add", "-q", str(worktree), "feat-1")
    train.git("rebase", "main", cwd=worktree, check=False)
    train.prs(p1={"branch": "feat-1", "head": head, "behind": [1]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["update-branch 1", "merge 1"]
    assert "rebase in progress" in train.git("status", cwd=worktree)


@pytest.mark.parametrize("args", [(), ("1", "x"), ("1", "--admin"), ("1", "-2")])
def test_bad_arguments_are_refused_before_anything_runs(
    train: Train, args: tuple[str, ...]
) -> None:
    train.prs(p1={})
    result = train.run(*args)
    assert result.returncode == 2
    assert train.calls() == []


def test_a_queue_that_cant_be_read_about_stops_the_train_before_any_pr(train: Train) -> None:
    """Neither the queue's flow nor the direct one is guessed."""
    train.prs(p1={})
    train.env["FAKE_QUEUE"] = "unreadable"
    result = train.run("1")
    assert result.returncode == 1
    assert "couldn't find out whether main has a merge queue" in result.stderr
    assert train.recipes() == []
    assert not any(call.startswith("gh pr ") for call in train.calls())


def test_a_pr_named_twice_is_refused(train: Train) -> None:
    train.prs(p1={})
    result = train.run("1", "1")
    assert result.returncode == 2
    assert train.calls() == []


def test_the_script_never_calls_a_merge_or_a_bypass_itself() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "just merge" in code
    assert "just update-branch" in code
    for banned in ("gh pr merge", "--admin", "--no-verify", "update-branch --rebase"):
        assert banned not in code


def test_the_recipe_and_its_docs_exist() -> None:
    justfile = JUSTFILE.read_text(encoding="utf-8")
    assert "merge-train +prs:" in justfile
    assert "scripts/merge-train.sh {{ prs }}" in justfile
    assert "just merge-train" in CONTRIBUTING.read_text(encoding="utf-8")


# -- whose update-branch runs in a PR's checkout --------------------------------------
#
# A PR's branch has the repository's scripts as they were when it left main. The
# train rebases it in its own checkout, and must not run that checkout's copy:
# a fault fixed on main since would run again, on exactly the old branches.


def test_the_rebase_is_run_by_the_trains_own_recipe_in_the_prs_checkout(train: Train) -> None:
    train.prs(p1={"behind": [1, 0], "checks": [PENDING, GREEN]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert not (train.state_path.parent / "stale-copy-ran").exists()
    (named,) = [c for c in train.calls() if c.startswith("justfile ")]
    justfile, _, where = named.removeprefix("justfile ").partition(" in ")
    assert Path(justfile) == SCRIPT.parent.parent / "justfile"
    (ran,) = [c for c in train.calls() if c.startswith("just update-branch 1 ")]
    assert Path(where).resolve() == Path(ran.removeprefix("just update-branch 1 ")).resolve()
    # And the merge, which is not run in the PR's checkout, is the plain recipe.
    assert train.recipes() == ["update-branch 1", "merge 1"]


def test_the_trains_justfile_is_the_one_beside_its_scripts() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert 'own_justfile="$(cd "$here/.." && pwd)/justfile"' in text
    assert (
        'just --justfile "$own_justfile" --working-directory "$PWD" update-branch "$pr"'
    ) in text
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    # Nowhere is the plain recipe run: only named in messages to the reader.
    assert not re.search(r"(^|&&|;)\s*just update-branch\b", code, flags=re.M)


def test_the_recipe_runs_the_script_beside_its_justfile() -> None:
    justfile = (SCRIPT.parent.parent / "justfile").read_text(encoding="utf-8")
    assert (
        'update-branch pr:\n    "{{ justfile_directory() }}/scripts/update-branch.sh" {{ pr }}\n'
    ) in justfile


# -- a re-run of the older run is the current one --------------------------------------
#
# `startedAt` of a run is the start of its latest attempt: a re-run starts it again.
# The run whose latest attempt started last is the current one, whatever its id.

EARLIER = "2026-12-13T10:00:00Z"
LATER = "2026-12-13T11:00:00Z"


def test_a_green_rerun_of_the_lower_numbered_run_counts(train: Train) -> None:
    """Two runs of ci on the head; the older was cancelled, then re-run and passed.
    gh reports the required checks from the re-run, which has the lower id."""
    train.prs(
        p1={
            "runs": [[run_of(2, started=EARLIER), run_of(1, started=LATER)]],
            "checks": [
                [check_of("ci-ok", "pass", 1), check_of("lint", "pass", 1), SCANNED, *ON_MACOS]
            ],
        }
    )
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["merge 1"]
    assert "waiting for" not in result.stdout


def test_the_cancelled_run_of_the_higher_id_says_nothing_beside_a_green_rerun(
    train: Train,
) -> None:
    train.prs(
        p1={
            "runs": [[run_of(2, started=EARLIER), run_of(1, started=LATER)]],
            "checks": [
                [
                    check_of("ci-ok", "cancel", 2),
                    check_of("ci-ok", "pass", 1),
                    check_of("lint", "pass", 1),
                    SCANNED,
                    *ON_MACOS,
                ]
            ],
        }
    )
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["merge 1"]


def test_a_failure_in_the_rerun_that_started_last_stops_the_train(train: Train) -> None:
    train.prs(
        p1={
            "runs": [[run_of(2, started=EARLIER), run_of(1, started=LATER)]],
            "checks": [
                [check_of("ci-ok", "pass", 2), check_of("lint", "fail", 1), SCANNED, *ON_MACOS],
            ],
        }
    )
    result = train.run("1")
    assert result.returncode == 1
    assert "lint" in result.stderr
    assert train.recipes() == []


def test_a_pass_in_the_run_a_rerun_replaced_doesnt_count(train: Train) -> None:
    """The higher id passed, but the lower one was re-run since and is pending."""
    train.prs(
        p1={
            "runs": [[run_of(2, started=EARLIER), run_of(1, started=LATER)]],
            "checks": [[check_of("ci-ok", "pass", 2), SCANNED, *ON_MACOS]],
        }
    )
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert train.recipes() == []


def test_runs_that_started_together_are_told_apart_by_id(train: Train) -> None:
    train.prs(
        p1={
            "runs": [[run_of(1, started=LATER), run_of(2, started=LATER)]],
            "checks": [
                [check_of("ci-ok", "cancel", 1), check_of("ci-ok", "pass", 2), SCANNED, *ON_MACOS]
            ],
        }
    )
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["merge 1"]


def test_another_workflows_runs_are_judged_on_their_own_start(train: Train) -> None:
    train.prs(
        p1={
            "runs": [
                [
                    run_of(5, "ci", started=EARLIER),
                    run_of(4, "ci", started=LATER),
                    run_of(9, "codeql", started=EARLIER),
                ]
            ],
            "checks": [
                [
                    check_of("ci-ok", "pass", 4),
                    check_of("lint", "pass", 4),
                    check_of("CodeQL", "pass", 9),
                    check_of(MAC_RUST, "pass", 4),
                    check_of(MAC, "pass", 4),
                ]
            ],
        }
    )
    result = train.run("1")
    assert result.returncode == 0, result.stderr


# -- a wait that makes no progress says what it waits for ------------------------------


def test_a_wait_names_the_required_check_that_is_missing(train: Train) -> None:
    without = [check_of("lint", "pass", 1), SCANNED, *ON_MACOS]
    train.prs(
        p1={
            "runs": [[run_of(1)]],
            "checks": [without, without, [check_of("ci-ok", "pass", 1), *without]],
        }
    )
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert result.stdout.count("waiting for ci-ok (missing)") == 1


def test_a_long_wait_says_so_again_every_fourth_poll(train: Train) -> None:
    without = [check_of("lint", "pass", 1), SCANNED, *ON_MACOS]
    stuck = [without] * 9
    train.prs(
        p1={"runs": [[run_of(1)]], "checks": [*stuck, [check_of("ci-ok", "pass", 1), *without]]}
    )
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    # Polls 1 (the list is new), 4 and 8 of the nine that lack it.
    assert result.stdout.count("waiting for ci-ok (missing)") == 3


def test_a_wait_names_a_pending_required_check_and_the_scan(train: Train) -> None:
    pending = [{"name": "ci-ok", "bucket": "pending"}, {"name": "lint", "bucket": "pass"}]
    train.prs(p1={"checks": [pending, GREEN]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert "waiting for ci-ok (pending), CodeQL (missing)" in result.stdout


def test_a_timeout_names_what_it_was_waiting_for(train: Train) -> None:
    train.prs(p1={"runs": [[run_of(1)]], "checks": [[check_of("lint", "pass", 1)]]})
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert "still waiting for ci-ok (missing), CodeQL (missing)" in result.stderr


def test_checks_that_cant_be_read_are_said_to_be_unreadable_after_a_few_polls(
    train: Train,
) -> None:
    """The listing of runs fails for five polls, then answers."""
    train.prs(p1={"runs_fail": 5, "runs": [[run_of(1)]], "checks": [GREEN]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    # Said once, at the fourth poll; the fifth is silent and the sixth reads.
    assert result.stdout.count("the checks can't be read; still waiting") == 1
    assert train.recipes() == ["merge 1"]


def test_two_workflows_with_one_name_dont_drop_each_others_failing_check(train: Train) -> None:
    """Workflows are told apart by id, not by name: the failing check of one isn't
    superseded by a later run of the other."""
    train.prs(
        p1={
            "runs": [
                [
                    run_of(2, "ci", started=LATER, workflow_id=12),
                    run_of(1, "ci", started=EARLIER, workflow_id=11),
                ]
            ],
            "checks": [
                [check_of("ci-ok", "pass", 2), check_of("lint", "fail", 1), SCANNED, *ON_MACOS],
            ],
        }
    )
    result = train.run("1")
    assert result.returncode == 1
    assert "lint" in result.stderr
    assert train.recipes() == []


def test_runs_of_one_workflow_id_are_still_judged_together(train: Train) -> None:
    train.prs(
        p1={
            "runs": [
                [
                    run_of(2, "ci", started=EARLIER, workflow_id=12),
                    run_of(1, "ci", started=LATER, workflow_id=12),
                ]
            ],
            "checks": [
                [check_of("ci-ok", "pass", 1), check_of("lint", "pass", 1), SCANNED, *ON_MACOS]
            ],
        }
    )
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["merge 1"]


def test_a_run_without_a_workflow_id_is_never_superseded(train: Train) -> None:
    """Not told apart by name, so not judged with another: both runs are kept, and
    the failing check of the older one stops the train."""
    train.prs(
        p1={
            "runs": [
                [
                    run_of(2, "ci", started=LATER, workflow_id=None),
                    run_of(1, "ci", started=EARLIER, workflow_id=None),
                ]
            ],
            "checks": [
                [check_of("ci-ok", "pass", 2), check_of("lint", "fail", 1), SCANNED, *ON_MACOS]
            ],
        }
    )
    result = train.run("1")
    assert result.returncode == 1
    assert "lint" in result.stderr
    assert train.recipes() == []


# -- macOS: a PR merged by itself has passed there ------------------------------------
#
# CI leaves the macOS job out of a pull request's run when a batch can test it.
# The train without --batch merges on the pull request's own run, so that run has
# to include macOS, or to have needed no platform job.

LEFT_OUT = [*GATES, {"name": LINUX_ARM, "bucket": "pass"}]
BATCH_IT = "'just merge-train --batch 1'"


def test_a_pr_whose_run_left_macos_out_stops_the_train_before_anything_is_done(
    train: Train,
) -> None:
    train.prs(p1={"checks": [LEFT_OUT]}, p2={})
    result = train.run("1", "2")
    assert result.returncode == 1
    assert "stopped at #1: its run has no macOS job" in result.stderr
    assert BATCH_IT in result.stderr
    assert "the 'macos' label" in result.stderr
    assert train.recipes() == []
    assert "not started: #2" in result.stderr


def test_a_pr_that_is_behind_is_rebased_and_judged_on_its_new_run(train: Train) -> None:
    """Nothing is read of the run it had before: the label may have been added
    since, and the rebase starts a run that says."""
    train.prs(p1={"behind": [1, 0], "checks": [PENDING, GREEN]})
    result = train.run("1")
    calls = train.calls()
    rebase = next(i for i, call in enumerate(calls) if call.startswith("just update-branch 1"))
    assert rebase < calls.index("gh pr checks 1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["update-branch 1", "merge 1"]


def test_a_new_run_that_leaves_macos_out_stops_the_train_once_it_shows(train: Train) -> None:
    starting = [{"name": "ci-ok", "bucket": "pending"}, {"name": LINUX_ARM, "bucket": "pending"}]
    train.prs(p1={"behind": [1, 0], "checks": [PENDING, starting]})
    result = train.run("1")
    assert result.returncode == 1
    assert "stopped at #1: its run has no macOS job" in result.stderr
    assert BATCH_IT in result.stderr
    assert train.recipes() == ["update-branch 1"]


def test_one_reading_without_the_macos_job_is_not_taken_for_its_absence(train: Train) -> None:
    """Right after a push GitHub may list only some of a run's jobs."""
    partial = [{"name": "ci-ok", "bucket": "pending"}, {"name": LINUX_ARM, "bucket": "pending"}]
    train.prs(p1={"behind": [1, 0], "checks": [PENDING, partial, GREEN]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["update-branch 1", "merge 1"]


def test_a_pending_macos_job_is_waited_for(train: Train) -> None:
    running = [*GATES, ON_MACOS[0], {"name": MAC, "bucket": "pending"}]
    train.prs(p1={"checks": [running, running, GREEN]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["merge 1"]
    waiting = train.state()
    assert waiting["1"]["state"] == "MERGED"


def test_a_macos_job_that_stays_pending_times_the_train_out(train: Train) -> None:
    train.prs(p1={"checks": [[*GATES, ON_MACOS[0], {"name": MAC, "bucket": "pending"}]]})
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert train.recipes() == []


def test_a_failed_macos_job_stops_the_train(train: Train) -> None:
    train.prs(p1={"checks": [[*GATES, ON_MACOS[0], {"name": MAC, "bucket": "fail"}]]})
    result = train.run("1")
    assert result.returncode == 1
    assert f"failed checks: {MAC}" in result.stderr
    assert train.recipes() == []


def test_a_pr_that_needed_no_platform_job_merges(train: Train) -> None:
    train.prs(p1={"checks": [[*GATES, NO_PLATFORMS]]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert "macOS: not needed, the platform jobs were skipped" in result.stdout
    assert train.recipes() == ["merge 1"]


@pytest.mark.parametrize(
    "extra",
    [
        [],
        [{"name": "platforms", "bucket": "pass"}],
        [{"name": "platforms", "bucket": "pending"}],
        [{"name": MAC + " ", "bucket": "pass"}],
        [{"name": "test (macos-arm64-python)", "bucket": "pass"}],
        # One of the two macOS jobs is not enough.
        [{"name": "platforms / test (macos-arm64)", "bucket": "pass"}],
        ON_MACOS[:1],
        ON_MACOS[1:],
    ],
)
def test_green_gates_without_a_macos_result_dont_merge(
    train: Train, extra: list[dict[str, str]]
) -> None:
    train.prs(p1={"checks": [[*GATES, *extra]]})
    result = train.run("1")
    assert result.returncode == 1
    assert "stopped at #1: its run has no macOS job" in result.stderr
    assert BATCH_IT in result.stderr
    assert train.recipes() == []


def test_linux_arm64_is_still_not_waited_for(train: Train) -> None:
    train.prs(p1={"checks": [[*GREEN, {"name": LINUX_ARM, "bucket": "pending"}]]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert f"not waiting for what the gates don't need: {LINUX_ARM}" in result.stdout


# -- two checks of one name -------------------------------------------------------------
#
# Every check of a name has to say the same: the first one listed is not the answer.


def _two(name: str, first: str, second: str) -> list[dict[str, str]]:
    return [{"name": name, "bucket": first}, {"name": name, "bucket": second}]


def _without(name: str) -> list[dict[str, str]]:
    return [check for check in GREEN if check["name"] != name]


@pytest.mark.parametrize("name", ["ci-ok", "CodeQL"])
@pytest.mark.parametrize(("first", "second"), [("pass", "skipping"), ("skipping", "pass")])
def test_a_gate_listed_twice_has_to_have_passed_both_times(
    train: Train, name: str, first: str, second: str
) -> None:
    train.prs(p1={"checks": [[*_without(name), *_two(name, first, second)]]})
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert train.recipes() == []


@pytest.mark.parametrize(("first", "second"), [("pass", "skipping"), ("skipping", "pass")])
def test_a_macos_job_listed_twice_has_to_have_passed_both_times(
    train: Train, first: str, second: str
) -> None:
    train.prs(p1={"checks": [[*GATES, ON_MACOS[0], *_two(MAC, first, second)]]})
    result = train.run("1")
    assert result.returncode == 1
    assert "stopped at #1: its run has no macOS job" in result.stderr
    assert train.recipes() == []


@pytest.mark.parametrize("other", ["pass", "pending", ""])
@pytest.mark.parametrize("order", [0, 1])
def test_the_platform_jobs_count_as_skipped_only_when_every_such_check_is(
    train: Train, other: str, order: int
) -> None:
    twice = _two("platforms", "skipping", other)
    train.prs(p1={"checks": [[*GATES, *(twice if order == 0 else reversed(twice))]]})
    result = train.run("1")
    assert result.returncode == 1
    assert "stopped at #1: its run has no macOS job" in result.stderr
    assert train.recipes() == []


def test_checks_listed_twice_that_agree_are_taken(train: Train) -> None:
    train.prs(
        p1={"checks": [[*GREEN, *GREEN]]},
        p2={"checks": [[*GATES, *GATES, NO_PLATFORMS, NO_PLATFORMS]]},
    )
    result = train.run("1", "2")
    assert result.returncode == 0, result.stderr
    assert [recipe for recipe in train.recipes() if recipe.startswith("merge")] == [
        "merge 1",
        "merge 2",
    ]


# -- the answer of all_passed ---------------------------------------------------------------


def _all_passed(name: str, checks: str) -> str:
    """The function of the script, run on its own: what it says of `name` among `checks`."""
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index("all_passed() {")
    function = text[start : text.index("\n}\n", start) + 3]
    done = subprocess.run(
        ["bash", "-c", f'{function}\nall_passed "$1" "$2"', "bash", name, checks],
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


@pytest.mark.parametrize(
    ("checks", "answer"),
    [
        ('[{"name":"a","bucket":"pass"}]', "pass"),
        ('[{"name":"a","bucket":"pass"},{"name":"a","bucket":"pass"}]', "pass"),
        ('[{"name":"a","bucket":"fail"}]', "fail"),
        ('[{"name":"a","bucket":"pass"},{"name":"a","bucket":"fail"}]', "fail"),
        ('[{"name":"a","bucket":"fail"},{"name":"a","bucket":"pass"}]', "fail"),
        ('[{"name":"a","bucket":"skipping"}]', "skipping"),
        ('[{"name":"a","bucket":"cancel"},{"name":"a","bucket":"pass"}]', "cancel"),
        ('[{"name":"a","bucket":""}]', ""),
        ('[{"name":"b","bucket":"pass"}]', "missing"),
        ("[]", "missing"),
        ("not json", "missing"),
        # A bucket gh never gives is not a pass, and doesn't hide the failure behind it.
        ('[{"name":"a","bucket":null}]', "null"),
        ('[{"name":"a"}]', "null"),
        ('[{"name":"a","bucket":false}]', "false"),
        ('[{"name":"a","bucket":"pass"},{"name":"a","bucket":null}]', "null"),
        ('[{"name":"a","bucket":null},{"name":"a","bucket":"fail"}]', "null"),
    ],
)
def test_a_name_counts_as_passed_only_when_every_check_of_it_passed(
    checks: str, answer: str
) -> None:
    assert _all_passed("a", checks) == answer


def test_an_unresolved_review_thread_stops_the_train_before_any_rebase(train: Train) -> None:
    train.prs(p1={}, p2={"behind": [3]})
    state = train.state()
    thread = {"isResolved": False, "path": "a.py", "line": None, "originalLine": 4}
    state["2"]["threads"] = [thread]
    train.state_path.write_text(json.dumps(state), encoding="utf-8")
    result = train.run("1", "2")
    assert result.returncode == 1
    assert "  a.py:4" in result.stderr
    assert "stopped: #2 is refused; nothing was done" in result.stderr
    assert train.recipes() == []
