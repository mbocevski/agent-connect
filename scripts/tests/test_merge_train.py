"""Tests for scripts/merge-train.sh, against a local git repo.

A fake `gh`, `just` and `sleep` on PATH stand in for GitHub, the gated recipes
and the wait. They share a JSON state file and log every call, so a test can
say what the train did to each PR, and that it did nothing to the later ones.
"""

from __future__ import annotations

import importlib.util
import json
import os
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
import json, os, re, subprocess, sys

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
elif tool == "just":
    recipe, n = args
    pr = state[n]
    log(f"just {recipe} {n} {os.path.realpath(os.getcwd())}")
    if recipe == "merge":
        if pr.get("merge") == "refuse":
            print(f"merge refused: PR #{n} has the do-not-merge label")
            sys.exit(1)
        pr["enqueued"] = True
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
    mode = os.environ.get("FAKE_QUEUE", "queue")
    if mode == "unreadable":
        print("HTTP 502", file=sys.stderr)
        sys.exit(1)
    queue = None if mode == "none" else {"id": "MQ_1"}
    print(json.dumps({"data": {"repository": {"mergeQueue": queue}}}))
elif args[:2] == ["api", "graphql"]:
    n = [a.split("=", 1)[1] for a in args if a.startswith("pr=")][0]
    pr = state[n]
    log(f"gh api graphql {n}")
    if pr.get("queue_unreadable"):
        print("HTTP 502", file=sys.stderr)
        sys.exit(1)
    answer = take(pr, "queue") if pr.get("enqueued") else ["OPEN", False]
    if answer[0] == "MERGED":
        pr["state"] = "MERGED"
        save()
    print(f"{answer[0]}\t{str(answer[1]).lower()}")
elif args[:2] == ["run", "list"] and "--event" in args:
    log("gh run list merge_group")
    n = re.search(r"/pr-([0-9]+)-", " ".join(args)).group(1)
    print(state[n].get("queue_run", ""))
elif args[:2] == ["pr", "view"]:
    n = args[2]
    pr = state[n]
    log(f"gh pr view {n}")
    head = pr["head"]
    if pr.get("pushed_during_wait") is not None:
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
else:
    print(f"unexpected call: {tool} {args}", file=sys.stderr)
    sys.exit(99)
"""

SCANNED = {"name": "CodeQL", "bucket": "pass"}
GREEN = [{"name": "ci-ok", "bucket": "pass"}, {"name": "lint", "bucket": "pass"}, SCANNED]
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

    def branch(
        self, name: str, file: str | None = None, text: str = "x\n", *, push: bool = True
    ) -> str:
        """A branch with one commit, pushed unless the caller pushes it, and not
        checked out anywhere."""
        self.git("switch", "-q", "-c", name, "main")
        path = self.repo / (file or f"{name}.txt")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        self.git("add", str(path.relative_to(self.repo)))
        self.git("commit", "-q", "-m", f"add {path.name}")
        if push:
            self.git("push", "-q", "origin", name)
        head = self.git("rev-parse", "HEAD")
        self.git("switch", "-q", "main")
        return head

    def prs(self, **prs: dict[str, Any]) -> None:
        """Set the state of PRs named p<number>; each gets its own branch."""
        state: dict[str, dict[str, Any]] = {}
        unpushed: list[str] = []
        for key, overrides in prs.items():
            n = key.removeprefix("p")
            branch = overrides.pop("branch", f"feat-{n}")
            head = overrides.pop("head", None)
            if head is None:
                head = self.branch(branch, push=False)
                unpushed.append(branch)
            state[n] = {
                "branch": branch,
                "head": head,
                "state": "OPEN",
                "checks": [GREEN],
                "queue": [["MERGED", False]],
                **overrides,
            }
        if unpushed:  # one push for them all: a push is several processes
            self.git("push", "-q", "origin", *unpushed)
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


def _git_env(gitconfig: Path) -> dict[str, str]:
    return {
        **{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        "GIT_CONFIG_GLOBAL": str(gitconfig),
        "GIT_CONFIG_NOSYSTEM": "1",
    }


def _copy_repository(source: Path, target: Path) -> None:
    """A copy of a git repository without its lock files. A lock is some git
    process's claim on the source for a moment: it means nothing in a copy, and
    one that is gone again by the time it is copied fails the whole copy."""
    shutil.copytree(source, target, symlinks=True, ignore=shutil.ignore_patterns("*.lock"))


@pytest.fixture(scope="module")
def template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The base repository and its origin, made once and copied by each test:
    the module's tests are mostly process starts, which cost several times more
    on a macOS runner than on Linux."""
    root = tmp_path_factory.mktemp("train-template")
    gitconfig = root / "gitconfig"
    gitconfig.write_text(
        "[user]\n\tname = T\n\temail = t@example.com\n"
        "[commit]\n\tgpgSign = false\n[init]\n\tdefaultBranch = main\n"
        # No background maintenance in a test's repositories: it comes and goes
        # with lock files of its own, under a test that reads or copies them.
        "[gc]\n\tauto = 0\n\tautoDetach = false\n"
        "[maintenance]\n\tauto = false\n[receive]\n\tautoGc = false\n",
        encoding="utf-8",
    )
    env = _git_env(gitconfig)
    origin = root / "origin.git"
    repo = root / "repo"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], env=env, check=True)
    subprocess.run(["git", "init", "-q", str(repo)], env=env, check=True)
    (repo / ".github").mkdir()
    (repo / ".github" / "required-checks.txt").write_text("# comment\nci-ok\n", encoding="utf-8")
    (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
    (repo / "f.txt").write_text("base\n", encoding="utf-8")
    for args in (
        ["add", "."],
        ["commit", "-q", "-m", "base"],
        ["remote", "add", "origin", str(origin)],
        ["push", "-q", "origin", "main"],
    ):
        subprocess.run(["git", *args], cwd=repo, env=env, check=True)
    return root


@pytest.fixture
def train(tmp_path: Path, template: Path, monkeypatch: pytest.MonkeyPatch) -> Train:
    # As inside a git hook: a stray GIT_* must not point at the wrong repo.
    monkeypatch.setenv("GIT_DIR", "/nonexistent/.git")
    monkeypatch.setenv("GIT_WORK_TREE", "/nonexistent")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    # This interpreter directly, without `env` and the site packages: the train
    # calls the fakes dozens of times, and they need the standard library only.
    fake = f"#!{sys.executable} -IS\n" + FAKE.split("\n", 1)[1]
    for tool in ("gh", "just", "sleep"):
        path = bin_dir / tool
        path.write_text(fake, encoding="utf-8")
        path.chmod(0o755)
    gitconfig = template / "gitconfig"
    env = {
        **_git_env(gitconfig),
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "FAKE_STATE": str(tmp_path / "state.json"),
        "FAKE_LOG": str(tmp_path / "calls.log"),
    }
    for name in ("origin.git", "repo"):
        _copy_repository(template / name, tmp_path / name)
    repo = tmp_path / "repo"
    t = Train(repo, env, tmp_path / "state.json", tmp_path / "calls.log")
    t.git("remote", "set-url", "origin", str(tmp_path / "origin.git"))
    return t


def _vanishing_locks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every `*.lock` file is gone by the time it is to be copied, as a lock of
    git's background maintenance was: listed in its directory, then removed."""
    copytree = shutil.copytree

    def copy_unless_gone(source: str, target: str) -> Any:
        if str(source).endswith(".lock"):
            Path(source).unlink()
            raise FileNotFoundError(2, "No such file or directory", str(source))
        return shutil.copy2(source, target)

    def copytree_with_vanishing_locks(*args: Any, **kwargs: Any) -> Any:
        # copytree calls itself for each directory, with everything by position.
        if len(args) > 2:
            return copytree(*args, **kwargs)
        return copytree(*args, copy_function=copy_unless_gone, **kwargs)

    monkeypatch.setattr(shutil, "copytree", copytree_with_vanishing_locks)


def _repository_with_a_lock(root: Path) -> Path:
    source = root / "origin.git"
    (source / "objects").mkdir(parents=True)
    (source / "objects" / "maintenance.lock").write_text("", encoding="utf-8")
    (source / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (source / "objects" / "pack").mkdir()
    return source


def test_a_lock_file_that_vanishes_during_the_copy_doesnt_fail_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`objects/maintenance.lock` was listed and then gone, and the copy of the
    template failed a test at set-up. Lock files are not copied at all."""
    source = _repository_with_a_lock(tmp_path / "template")
    _vanishing_locks(monkeypatch)
    _copy_repository(source, tmp_path / "copy")
    assert (tmp_path / "copy" / "HEAD").read_text(encoding="utf-8") == "ref: refs/heads/main\n"
    assert (tmp_path / "copy" / "objects" / "pack").is_dir()
    assert not list((tmp_path / "copy").rglob("*.lock"))


def test_a_plain_copy_of_the_same_repository_does_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What the fixture did before, to show the test above tests something."""
    source = _repository_with_a_lock(tmp_path / "template")
    _vanishing_locks(monkeypatch)
    with pytest.raises(shutil.Error, match=r"maintenance\.lock"):
        shutil.copytree(source, tmp_path / "copy", symlinks=True)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("gc.auto", "0"),
        ("gc.autoDetach", "false"),
        ("maintenance.auto", "false"),
        ("receive.autoGc", "false"),
    ],
)
def test_no_repository_of_a_test_runs_gits_background_maintenance(
    train: Train, key: str, value: str
) -> None:
    for repository in (train.repo, train.repo.parent / "origin.git"):
        assert train.git("config", "--get", key, cwd=repository) == value


def test_the_template_and_its_copies_hold_no_lock_file(train: Train, template: Path) -> None:
    assert not list(template.rglob("*.lock"))
    assert not list(train.repo.parent.rglob("*.lock"))


def test_a_green_run_enqueues_each_pr_in_order_and_waits_for_it_to_land(train: Train) -> None:
    train.prs(p1={}, p2={}, p3={})
    result = train.run("1", "2", "3")
    assert result.returncode == 0, result.stderr
    assert train.recipes() == ["merge 1", "merge 2", "merge 3"]
    assert {pr["state"] for pr in train.state().values()} == {"MERGED"}


def test_the_next_pr_waits_for_the_one_before_to_land(train: Train) -> None:
    train.prs(p1={"queue": [["OPEN", True], ["OPEN", True], ["MERGED", False]]}, p2={})
    result = train.run("1", "2")
    assert result.returncode == 0, result.stderr
    calls = train.calls()
    merge_2 = next(i for i, c in enumerate(calls) if c.startswith("just merge 2"))
    assert calls[:merge_2].count("gh api graphql 1") == 3
    assert train.calls().count("sleep") >= 2


def test_a_pr_that_leaves_the_queue_without_merging_stops_the_train(train: Train) -> None:
    run = "failure https://github.com/octo/repo/actions/runs/9"
    train.prs(
        p1={
            "queue": [["OPEN", True], ["OPEN", False], ["OPEN", False], ["OPEN", False]],
            "queue_run": run,
        },
        p2={},
    )
    result = train.run("1", "2")
    assert result.returncode == 1
    assert "stopped at #1" in result.stderr
    assert "left the merge queue without merging" in result.stderr
    assert run in result.stderr
    assert "not started: #2" in result.stderr
    assert train.recipes() == ["merge 1"]
    assert train.state()["1"]["state"] == "OPEN"


def test_a_short_lag_in_the_queue_state_is_waited_out(train: Train) -> None:
    train.prs(p1={"queue": [["OPEN", False], ["OPEN", False], ["OPEN", True], ["MERGED", False]]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr


def test_a_pr_closed_in_the_queue_stops_the_train(train: Train) -> None:
    train.prs(p1={"queue": [["OPEN", True], ["CLOSED", False]]})
    result = train.run("1")
    assert result.returncode == 1
    assert "closed without merging" in result.stderr


def test_a_pr_stuck_in_the_queue_times_out(train: Train) -> None:
    train.prs(p1={"queue": [["OPEN", True]]})
    env = {
        **train.env,
        "AC_TRAIN_QUEUE_TIMEOUT_SECS": "0",
        "AC_TRAIN_TIMEOUT_SECS": str(10 * HANG_LIMIT),
        "AC_TRAIN_POLL_SECS": "1",
    }
    result = subprocess.run(
        ["bash", str(SCRIPT), "1"],
        cwd=train.repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert "in the merge queue" in result.stderr
    assert "timed out" in result.stderr


def test_a_queue_that_cant_be_read_is_waited_for_not_taken_as_landed(train: Train) -> None:
    train.prs(p1={"queue_unreadable": True})
    env = {
        **train.env,
        "AC_TRAIN_QUEUE_TIMEOUT_SECS": "0",
        "AC_TRAIN_TIMEOUT_SECS": str(10 * HANG_LIMIT),
        "AC_TRAIN_POLL_SECS": "1",
    }
    result = subprocess.run(
        ["bash", str(SCRIPT), "1"],
        cwd=train.repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert train.state()["1"]["state"] == "OPEN"


def test_each_step_prints_the_pr_the_head_and_the_result(train: Train) -> None:
    train.prs(p1={})
    head = train.state()["1"]["head"][:12]
    result = train.run("1")
    assert f"#1 {head} checks: green" in result.stdout
    assert f"#1 {head} merge: in the merge queue" in result.stdout
    assert f"#1 {head} merge: merged" in result.stdout


def test_a_merge_conflict_stops_the_train_before_anything_is_enqueued(train: Train) -> None:
    train.prs(p1={"merge_state": "DIRTY"}, p2={})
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
            "checks": [superseded, superseded, [check_of("ci-ok", "pass", 2), SCANNED]],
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
            "checks": [[check_of("lint", "fail", 1), check_of("ci-ok", "pass", 2), SCANNED]],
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


MAC_RUST = "platforms / test (macos-arm64-rust)"
MAC = "platforms / test (macos-arm64-python)"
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
PASSED = [job("ci-ok", "success"), job(MAC, "success")]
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
            "checks": [lost, [check_of("ci-ok", "pass", 7), SCANNED]],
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


MAC_PENDING = [
    {"name": name, "bucket": "pending"}
    for name in (
        "platforms / test (macos-arm64-rust)",
        "platforms / test (macos-arm64-python)",
    )
]


def test_a_running_check_that_is_no_gate_doesnt_hold_the_merge(train: Train) -> None:
    """The required check, code scanning and the integration jobs are the gates;
    the push to main runs the platform and image jobs again."""
    running = [
        *GREEN,
        *MAC_PENDING,
        {"name": "image (relay, amd64)", "bucket": "pending"},
        {"name": "integration (demos)", "bucket": "pass"},
    ]
    train.prs(p1={"checks": [running]})
    result = train.run("1", timeout=0)
    assert result.returncode == 0, result.stderr
    assert (
        "checks: not waiting for what the gates don't need: "
        "platforms / test (macos-arm64-rust), "
        "platforms / test (macos-arm64-python), image (relay, amd64)"
    ) in result.stdout
    assert train.recipes() == ["merge 1"]


@pytest.mark.parametrize("half", ["demos", "stores"])
def test_a_running_integration_job_holds_the_merge(train: Train, half: str) -> None:
    """It tests security behaviour end to end, the malicious relay among it."""
    name = f"integration ({half})"
    running = [*GREEN, *MAC_PENDING, {"name": name, "bucket": "pending"}]
    train.prs(p1={"checks": [running]})
    result = train.run("1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert train.recipes() == []


def test_it_merges_once_the_integration_jobs_have_passed(train: Train) -> None:
    waiting = [*GREEN, *MAC_PENDING, {"name": "integration (demos)", "bucket": "pending"}]
    done = [*GREEN, *MAC_PENDING, {"name": "integration (demos)", "bucket": "pass"}]
    train.prs(p1={"checks": [waiting, waiting, done]})
    result = train.run("1")
    assert result.returncode == 0, result.stderr
    assert train.calls().count("sleep") == 2
    assert "not waiting for what the gates don't need: platforms / test (macos-arm64-rust)" in (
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
    failed = [*GREEN, *MAC_PENDING, {"name": "integration (demos)", "bucket": "fail"}]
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
    train.prs(p1={"checks": [unscanned, [*unscanned, *MAC_PENDING], [*GREEN, *MAC_PENDING]]})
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
        {"name": "platforms / test (macos-arm64-rust)", "bucket": "skipping"},
        {"name": MAC, "bucket": "skipping"},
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


def test_a_push_by_someone_else_during_the_wait_stops_the_train(train: Train) -> None:
    train.prs(p1={"pushed_during_wait": 1, "checks": [PENDING, GREEN]}, p2={})
    result = train.run("1", "2")
    assert result.returncode == 1
    assert "stopped at #1" in result.stderr
    assert "head moved" in result.stderr
    assert train.recipes() == []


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
    # Only `just merge` puts a PR in the queue or merges it; the rebase of a PR
    # in a repository without a queue goes through `just update-branch`, never
    # GitHub's.
    for banned in (
        "gh pr merge",
        "enqueuePullRequest",
        "--admin",
        "--no-verify",
        "update-branch --rebase",
    ):
        assert banned not in code
    # The one push is a batch's train branch, never a PR's branch or main.
    pushes = [line.strip() for line in code.splitlines() if "git push" in line]
    assert pushes == ['git push "$remote" "HEAD:refs/heads/$name"']
    assert 'name="train/$(date' in code


def test_the_recipe_and_its_docs_exist() -> None:
    justfile = JUSTFILE.read_text(encoding="utf-8")
    assert "merge-train +prs:" in justfile
    assert "scripts/merge-train.sh {{ prs }}" in justfile
    assert "just merge-train" in CONTRIBUTING.read_text(encoding="utf-8")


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
            "checks": [[check_of("ci-ok", "pass", 1), check_of("lint", "pass", 1), SCANNED]],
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
                [check_of("ci-ok", "pass", 2), check_of("lint", "fail", 1), SCANNED],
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
            "checks": [[check_of("ci-ok", "pass", 2), SCANNED]],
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
            "checks": [[check_of("ci-ok", "cancel", 1), check_of("ci-ok", "pass", 2), SCANNED]],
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
                ]
            ],
        }
    )
    result = train.run("1")
    assert result.returncode == 0, result.stderr


# -- a wait that makes no progress says what it waits for ------------------------------


def test_a_wait_names_the_required_check_that_is_missing(train: Train) -> None:
    without = [check_of("lint", "pass", 1), SCANNED]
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
    without = [check_of("lint", "pass", 1), SCANNED]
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
                [check_of("ci-ok", "pass", 2), check_of("lint", "fail", 1), SCANNED],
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
            "checks": [[check_of("ci-ok", "pass", 1), check_of("lint", "pass", 1), SCANNED]],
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
            "checks": [[check_of("ci-ok", "pass", 2), check_of("lint", "fail", 1), SCANNED]],
        }
    )
    result = train.run("1")
    assert result.returncode == 1
    assert "lint" in result.stderr
    assert train.recipes() == []
