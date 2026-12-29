"""Tests for batches: `scripts/merge-train.sh --batch` and the train-branch mode of
`scripts/merge.sh`, together, against a local git repo.

The train script and the merge script are the real ones: the fake `just` runs
`scripts/merge.sh` for `just merge`. A fake `gh` stands in for GitHub and does
what GitHub does to the bare `origin` repository: it keeps `refs/pull/<n>/head`
and builds `refs/pull/<n>/merge` (its own merge of a PR's head into main) when
the PR is pushed and, as on GitHub, not again when main moves; it squash-merges
onto main, runs "CI" on
a train branch (red when the branch carries a PR the test marked as breaking) and
deletes branches. So a test can say what landed on main, and that its tree is
the one the train branch had.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
TRAIN = SCRIPTS / "merge-train.sh"
MERGE = SCRIPTS / "merge.sh"
ROOT = SCRIPTS.parent
# A test here drives both scripts end to end, which is several hundred processes
# (some thirty to fifty of them this file's fake `gh`, a Python start each). The
# macOS runners start a process three to five times slower than Linux: keep each
# test to the fewest PRs and rounds that show the behaviour (two PRs is about
# 1.2 s on Linux).
#
# The time limit. The suite allows a test 10 s, which is sized for tests that
# run in one process. The largest test here starts some 500 processes, and how
# long a process takes to start has no bound on a machine that is busy with
# other work: at 10 s these tests failed pushes whenever it was. Nothing in a
# test waits on a clock (the train's `sleep` is a fake that returns at once, and
# its own deadline is set far beyond this one), so the limit is here only to
# stop a test that hangs, and is set well clear of the work: HANG_LIMIT.
HANG_LIMIT = 120
# Skipped on macOS: these tests start hundreds of processes each, which took a
# third of the macOS job's Python time. What macOS adds for the train's scripts
# is its bash, 3.2, and the `train-tests` job runs these files under that bash on
# Linux (scripts/train-tests-bash32.sh), which fails if anything here is
# skipped.
pytestmark = [
    pytest.mark.skipif(
        not all(shutil.which(t) for t in ("git", "jq", "bash", "python3", "uv")),
        reason="needs git, jq, bash, python3 and uv",
    ),
    pytest.mark.skipif(
        sys.platform == "darwin",
        reason="run under bash 3.2 on Linux instead (the train-tests job)",
    ),
    pytest.mark.timeout(HANG_LIMIT),
]

# Signs like gpg as far as git can tell, so `git commit -S` works without a key.
FAKE_GPG = """#!/bin/sh
cat >/dev/null
echo "[GNUPG:] SIG_CREATED D 22 8 00 0 4 0000000000000000000000000000000000000000" >&2
printf -- '-----BEGIN PGP SIGNATURE-----\\n\\nnot a signature\\n-----END PGP SIGNATURE-----\\n'
"""

# `subprocess` is imported only by the calls that run git: the import is a
# quarter of the start-up time of a tool that starts some fifty times a test.
FAKE = """#!/usr/bin/env python3
import json, os, sys

tool = os.path.basename(sys.argv[0])
args = sys.argv[1:]
state_path = os.environ["FAKE_STATE"]
origin = os.environ["FAKE_ORIGIN"]
with open(state_path, encoding="utf-8") as f:
    state = json.load(f)
prs = state["prs"]


def log(line):
    with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as f:
        f.write(line + "\\n")


def save():
    with open(state_path, "w", encoding="utf-8") as f:
        json.dump(state, f)


def og(*a, stdin=None, check=True):
    import subprocess
    env = {**os.environ, "GIT_AUTHOR_NAME": "GitHub", "GIT_AUTHOR_EMAIL": "g@example.com",
           "GIT_COMMITTER_NAME": "GitHub", "GIT_COMMITTER_EMAIL": "g@example.com"}
    done = subprocess.run(["git", "--git-dir", origin, *a], input=stdin, capture_output=True,
                          text=True, env=env)
    if check and done.returncode != 0:
        raise SystemExit(f"fake gh: git {a} failed: {done.stderr}")
    return done


def commit_tree(tree, message, *parents):
    flags = [x for parent in parents for x in ("-p", parent)]
    return og("commit-tree", tree, *flags, "-m", message).stdout.strip()


def rev(name):
    return og("rev-parse", name).stdout.strip()


def merged_tree(pr):
    done = og("merge-tree", "--write-tree", "refs/heads/main", pr["head"], check=False)
    return done.stdout.splitlines()[0] if done.returncode == 0 else None


def someone_else_merges():
    # A commit on main that is not the train's: one more file.
    blob = og("hash-object", "-w", "--stdin", stdin="other\\n").stdout.strip()
    listing = og("ls-tree", "refs/heads/main").stdout
    count = int(og("rev-list", "--count", "refs/heads/main").stdout)
    listing += f"100644 blob {blob}\\tother-{count}.txt\\n"
    tree = og("mktree", stdin=listing).stdout.strip()
    commit = commit_tree(tree, "someone else", rev("refs/heads/main"))
    og("update-ref", "refs/heads/main", commit)


def train_of(tip):
    refs = og("for-each-ref", "--format=%(objectname) %(refname:short)", "refs/heads/train").stdout
    for line in refs.splitlines():
        sha, name = line.split()
        if sha == tip:
            return name
    return None


def flag(name):
    return args[args.index(name) + 1]


if tool == "sleep":
    log("sleep")
elif tool == "cargo":
    if args[:1] == ["metadata"]:
        print(json.dumps({"packages": [{"name": "alpha"}]}))
    elif args[:1] != ["clean"]:
        sys.exit(99)
elif tool == "just":
    log("just " + " ".join(args))
    if args[0] != "merge":
        sys.exit(99)
    import subprocess
    code = subprocess.run(["bash", os.environ["FAKE_MERGE_SCRIPT"], *args[1:]]).returncode
    if state.get("race_after_just") == args[1]:
        someone_else_merges()
    sys.exit(code)
elif args[:2] == ["repo", "view"]:
    print("octo/repo")
elif args[:2] == ["api", "graphql"] and "reviewThreads(" in " ".join(args):
    n = [a.split("=", 1)[1] for a in args if a.startswith("pr=")][0]
    nodes = state.get("threads", {}).get(n, [])
    # A thread that opens once the PR has been asked about.
    if n in state.get("late_threads", {}):
        state.setdefault("threads", {})[n] = state["late_threads"].pop(n)
        save()
    threads = {"nodes": nodes}
    print(json.dumps({"data": {"repository": {"pullRequest": {"reviewThreads": threads}}}}))
elif args[:2] == ["api", "graphql"]:
    text = " ".join(args)
    if "mergeQueue(branch" in text:
        queue = {"id": "MQ_1"} if state.get("queue") else None
        print(json.dumps({"data": {"repository": {"mergeQueue": queue}}}))
    else:
        valid = {"isValid": True, "state": "VALID"}
        good = {"commit": {"abbreviatedOid": "aaa", "signature": valid}}
        print(json.dumps({"data": {"repository": {"pullRequest": {
            "commits": {"totalCount": 1, "nodes": [good]}}}}}))
elif args[:3] == ["api", "-X", "DELETE"]:
    ref = args[3].split("/git/refs/", 1)[1]
    log(f"delete {ref}")
    og("update-ref", "-d", f"refs/{ref}")
elif args[0] == "api" and "/actions/runs/77/jobs" in args[1]:
    mode = state.get("browser", "green")
    if mode == "unstarted" and state.get("browser_attempt", 1) > 1:
        mode = "green"
    if mode == "green":
        passed = [[e, "success"] for e in ("chromium", "firefox", "webkit")]
        engines = state.get("engine_jobs", passed)
        if engines == "unreadable":
            print("HTTP 502", file=sys.stderr)
            sys.exit(1)
        print(json.dumps({"jobs": [
            {"name": f"browsers ({e})", "conclusion": c,
             "runner_name": "r", "steps": [{"name": "s"}]}
            for e, c in engines]}))
        sys.exit(0)
    lost = mode == "unstarted"
    ends = {"unstarted": "cancelled", "timeout": "cancelled"}
    jobs = [{
        "name": "browsers (firefox)", "conclusion": ends.get(mode, "failure"),
        "runner_name": "" if lost else "r1", "steps": [] if lost else [{"name": "test"}]}]
    jobs.append({"name": "browsers (webkit)", "conclusion": "success",
                 "runner_name": "r2", "steps": [{"name": "test"}]})
    if mode == "red-and-timeout":
        jobs.append({**jobs[0], "name": "browsers (chromium)", "conclusion": "cancelled"})
    print(json.dumps({"jobs": jobs}))
elif args[0] == "api" and "/actions/runs/" in args[1] and args[1].endswith("/jobs?per_page=100"):
    if args[1].split("/actions/runs/", 1)[1].split("/")[0] != str(state.get("run_id", 1)):
        # Not the run GitHub has: as for any run id that doesn't exist.
        print("HTTP 404: Not Found", file=sys.stderr)
        sys.exit(1)
    if state.get("jobs") == "unreadable":
        print("HTTP 502", file=sys.stderr)
        sys.exit(1)
    def job(name, conclusion, started=True):
        return {"name": name, "conclusion": conclusion, "runner_name": "r" if started else "",
                "steps": [{"name": "s"}] if started else []}
    if state.get("jobs_now") is not None:
        # A run in progress: each job as [name, status, minutes since it was queued].
        import datetime
        now = datetime.datetime.now(datetime.timezone.utc)
        def at(minutes):
            return (now - datetime.timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
        print(json.dumps({"jobs": [
            {"name": name, "status": status, "created_at": at(minutes),
             "conclusion": "success" if status == "completed" else None,
             "started_at": None if status == "queued" else at(0),
             "runner_name": "" if status == "queued" else "r"}
            for name, status, minutes in state["jobs_now"]]}))
        sys.exit(0)
    rust, mac = (f"platforms / test (macos-arm64-{half})" for half in ("rust", "python"))
    print(json.dumps({"jobs": {
        "lost": [
            job("ci-ok", "success"),
            job(rust, "success"),
            job(mac, "cancelled", started=False),
        ],
        "red": [job("ci-ok", "failure"), job("rust", "failure")],
        "green": [job("ci-ok", "success"), job(rust, "success"), job(mac, "success")],
    }[state["verdict"]]}))
elif args[:2] == ["run", "rerun"] and args[2] != "77":
    log("rerun " + " ".join(args[2:]))
    if state.get("rerun") == "refused":
        print("run cannot be rerun", file=sys.stderr)
        sys.exit(1)
    (name,) = og("for-each-ref", "--format=%(refname:short)", "refs/heads/train").stdout.split()
    state.setdefault("attempts", {})[name] = state.get("attempts", {}).get(name, 1) + 1
    save()
elif args[0] == "api" and args[1].endswith("/rules/branches/main"):
    if state.get("rules") == "unreadable":
        print("HTTP 502", file=sys.stderr)
        sys.exit(1)
    print("true" if state.get("rules") == "strict" else "false")
elif args[0] == "api" and "/compare/main..." in args[1]:
    sha = args[1].rsplit("...", 1)[1]
    print(og("rev-list", "--count", f"{sha}..refs/heads/main").stdout.strip())
elif args[:2] == ["pr", "list"]:
    print("[]")
elif args[:2] == ["pr", "checks"]:
    log(f"checks {args[2]}")
    print(json.dumps(prs[args[2]].get("checks", [
        {"name": "ci-ok", "bucket": "pass"}, {"name": "CodeQL", "bucket": "pass"}])))
elif args[:2] == ["workflow", "run"]:
    log("dispatch " + args[2] + " " + flag("--ref"))
    if state.get("dispatch") == "refused":
        print("HTTP 422", file=sys.stderr)
        sys.exit(1)
    state.setdefault("dispatched", []).append(flag("--ref"))
    save()
elif args[:2] == ["run", "list"] and "browser-tests.yml" in args:
    name = flag("--branch")
    if name not in state.get("dispatched", []):
        print("[]")
        sys.exit(0)
    mode = state.get("browser", "green")
    attempt = state.get("browser_attempt", 1)
    if mode == "unstarted" and attempt > 1:
        mode = "green"
    conclusion = {
        "green": "success", "red": "failure", "red-and-timeout": "failure",
        "unstarted": "cancelled", "timeout": "cancelled",
    }.get(mode, "")
    log("browser-tests " + (conclusion or "running"))
    print(json.dumps([{
        "databaseId": 77, "attempt": attempt, "event": "workflow_dispatch",
        "status": "completed" if conclusion else "in_progress", "conclusion": conclusion,
        "headSha": rev("refs/heads/" + name), "url": "https://example.com/runs/browser"}]))
elif args[:2] == ["run", "rerun"] and args[2] == "77":
    log("rerun " + " ".join(args[2:]))
    state["browser_attempt"] = 2
    save()
elif args[:2] == ["run", "cancel"]:
    log("cancel " + args[2])
    if state.get("cancel") == "refused":
        print("cannot cancel a completed run", file=sys.stderr)
        sys.exit(1)
elif args[:2] == ["run", "list"] and "--branch" in args:
    # The runs on main of one commit, each named for its workflow and PR.
    sha = flag("--commit")
    n = next((n for n, pr in prs.items() if pr.get("merge_commit") == sha), "?")
    print(json.dumps([
        {"databaseId": f"{name}-{n}", "workflowName": name, "status": status}
        for name, status in (("ci", "queued"), ("CodeQL", "in_progress"), ("repro", "in_progress"))
    ] + [{"databaseId": f"done-{n}", "workflowName": "ci", "status": "completed"}]))
elif args[:2] == ["run", "list"]:
    sha = flag("--commit")
    if "--workflow" not in args:
        print("[]")
        sys.exit(0)
    turned = state.pop("checks_after_ci", None)
    if turned:
        # A re-run of a PR's checks ends differently while the batch is tested.
        for n, checks in turned.items():
            prs[n]["checks"] = checks
        save()
    pushed = state.pop("push_during_ci", None)
    if pushed:
        # Someone pushes to a PR of the batch while its train branch is tested.
        pr = prs[pushed]
        commit = commit_tree(rev(pr["head"] + "^{tree}"), "more", pr["head"])
        og("update-ref", f"refs/heads/{pr['branch']}", commit)
        og("update-ref", f"refs/pull/{pushed}/head", commit)
        pr["head"] = commit
        save()
    name = train_of(sha)
    if name is None or state.get("ci") == "none":
        print("[]")
        sys.exit(0)
    log(f"ci {name}")
    trailers = "--format=%(trailers:key=Train-PR,valueonly)"
    carried = og("log", trailers, f"refs/heads/main..{sha}").stdout.split()
    red = any(int(n) in state.get("red", []) for n in carried)
    attempt = state.get("attempts", {}).get(name, 1)
    lost = attempt <= state.get("lost", 0)
    conclusion = "cancelled" if lost else "failure" if red else "success"
    state["verdict"] = "lost" if lost else "red" if red else "green"
    save()
    run = {"databaseId": state.get("run_id", 1), "attempt": attempt, "status": "completed",
           "conclusion": conclusion,
           "event": "push", "headBranch": name, "url": f"https://example.com/runs/{name}"}
    if state.get("ci") == "pending":
        run.update(status="in_progress", conclusion="")
    if state.get("progress"):
        # The run is still going: its jobs as of this poll, or no run yet.
        now = state["progress"].pop(0)
        state["jobs_now"] = now
        save()
        if now == "no run":
            state["jobs_now"] = None
            save()
            print("[]")
            sys.exit(0)
        # As GitHub answers for a run that hasn't ended: an empty conclusion, not
        # null, and "queued" for the whole run while one of its jobs still is.
        run.update(status=state.get("run_status", "in_progress"), conclusion="")
    elif state.get("jobs_now") is not None:
        state["jobs_now"] = None
        save()
    if state.get("ci") == "pull_request":
        run.update(event="pull_request")
    # An earlier run of the same push, which a newer one has replaced.
    older = [{**run, "databaseId": number, "status": "completed", "conclusion": conclusion,
              "url": f"https://example.com/runs/older-{number}"}
             for number, conclusion in state.get("older_runs", [])]
    listed = [run, *older] if state.get("newest_first", True) else [*older, run]
    print(json.dumps(listed))
elif args[:2] == ["pr", "view"]:
    pr = prs[args[2]]
    fields = flag("--json")
    if fields == "title":
        print(pr["title"])
    elif fields == "isCrossRepository,author,title":
        if pr.get("origin") == "unreadable":
            print("HTTP 502", file=sys.stderr)
            sys.exit(1)
        log(f"asked {args[2]}")
        login = pr.get("author", "octocat")
        bot = "true" if pr.get("bot") else "false"
        print("\t".join(["true" if pr.get("fork") else "false", bot, login]))
        print(pr["title"])
    elif fields == "mergeCommit":
        print(pr.get("merge_commit", ""))
    elif fields == "mergeable":
        # Nothing asks any more: GitHub says MERGEABLE of a merge ref it has not
        # rebuilt, so the answer says nothing about the main of the moment.
        print("unexpected: mergeable was asked for", file=sys.stderr)
        sys.exit(99)
    else:
        print(json.dumps({
            "id": "PR_" + args[2], "state": pr["state"], "isDraft": pr.get("draft", False),
            "baseRefName": "main", "headRefName": pr["branch"], "headRefOid": pr["head"],
            "isCrossRepository": bool(pr.get("fork")),
            "mergeStateStatus": pr.get("merge_state", "CLEAN"), "labels": [],
            "title": pr["title"], "body": "", "author": {"login": "octocat"},
        }))
elif args[:2] == ["pr", "merge"]:
    n = args[2]
    pr = prs[n]
    if flag("--match-head-commit") != pr["head"]:
        print("Head branch was modified", file=sys.stderr)
        sys.exit(1)
    if state.get("race_in_merge") == n:
        someone_else_merges()
    tree = merged_tree(pr)
    if tree is None:
        print("merge conflict", file=sys.stderr)
        sys.exit(1)
    if state.get("squash_differs") == n:
        # GitHub's squash is not the merge git computes locally.
        blob = og("hash-object", "-w", "--stdin", stdin="github\\n").stdout.strip()
        listing = og("ls-tree", tree).stdout + f"100644 blob {blob}\\tgithub-only.txt\\n"
        tree = og("mktree", stdin=listing).stdout.strip()
    commit = commit_tree(tree, flag("--subject"), rev("refs/heads/main"))
    og("update-ref", "refs/heads/main", commit)
    pr["state"] = "MERGED"
    pr["merge_commit"] = commit
    save()
    log(f"merged {n}")
    if state.get("race_after_merge") == n:
        someone_else_merges()
else:
    print(f"unexpected call: {tool} {args}", file=sys.stderr)
    sys.exit(99)
"""


@dataclass
class World:
    repo: Path
    origin: Path
    env: dict[str, str]
    state_path: Path
    log_path: Path

    def git(self, *args: str, cwd: Path | None = None) -> str:
        done = subprocess.run(
            ["git", *args],
            cwd=cwd or self.repo,
            env=self.env,
            check=True,
            capture_output=True,
            text=True,
        )
        return done.stdout.strip()

    def og(self, *args: str) -> str:
        return self.git("--git-dir", str(self.origin), *args)

    def branch(self, name: str, file: str, text: str = "x\n") -> str:
        self.git("switch", "-q", "-c", name, "main")
        (self.repo / file).parent.mkdir(parents=True, exist_ok=True)
        (self.repo / file).write_text(text, encoding="utf-8")
        self.git("add", file)
        self.git("commit", "-q", "-m", f"add {file}")
        self.git("push", "-q", "origin", name)
        head = self.git("rev-parse", "HEAD")
        self.git("switch", "-q", "main")
        return head

    def prs(
        self, *numbers: int, files: dict[int, tuple[str, str]] | None = None, **top: Any
    ) -> None:
        """PRs with one commit each: by default each adds a file of its own."""
        prs: dict[str, Any] = {}
        for n in numbers:
            file, text = (files or {}).get(n, (f"file-{n}.txt", f"{n}\n"))
            head = self.branch(f"feat-{n}", file, text)
            prs[str(n)] = {
                "branch": f"feat-{n}",
                "head": head,
                "state": "OPEN",
                "title": f"feat(core): change {n}",
            }
            # As GitHub does when a PR is pushed, and not again when main moves.
            self.og("update-ref", f"refs/pull/{n}/head", head)
            self.github_merge_ref(n, head)
        self.write({"prs": prs, **top})

    def github_merge_ref(self, n: int, head: str, tree: str | None = None) -> str:
        """Build `refs/pull/<n>/merge` on main as it is now: GitHub's own merge of
        the head into it, or a merge commit with the tree given."""
        main = self.og("rev-parse", "refs/heads/main")
        tree = tree or self.og("merge-tree", "--write-tree", main, head).splitlines()[0]
        commit = self.og("commit-tree", tree, "-p", main, "-p", head, "-m", "merge")
        self.og("update-ref", f"refs/pull/{n}/merge", commit)
        return commit

    def state(self) -> dict[str, Any]:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def write(self, state: dict[str, Any]) -> None:
        self.state_path.write_text(json.dumps(state), encoding="utf-8")

    def update(self, **top: Any) -> None:
        self.write({**self.state(), **top})

    def calls(self, prefix: str = "") -> list[str]:
        if not self.log_path.exists():
            return []
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        return [line for line in lines if line.startswith(prefix)]

    def merged(self) -> list[str]:
        return [c.split()[1] for c in self.calls("merged ")]

    def train_branches(self) -> list[str]:
        return self.og("for-each-ref", "--format=%(refname:short)", "refs/heads/train").split()

    def main_files(self) -> set[str]:
        return set(self.og("ls-tree", "--name-only", "refs/heads/main").split())

    def train(
        self, *args: str, timeout: int = 10 * HANG_LIMIT, **env: str
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(TRAIN), *args],
            cwd=self.repo,
            env={
                **self.env,
                "AC_TRAIN_TIMEOUT_SECS": str(timeout),
                "AC_TRAIN_POLL_SECS": "1",
                **env,
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def merge(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(MERGE), *args],
            cwd=self.repo,
            env={**self.env, **env},
            capture_output=True,
            text=True,
            check=False,
        )

    def build_train(
        self,
        name: str,
        *numbers: int,
        tamper: int | None = None,
        resolved: dict[int, tuple[str, str]] | None = None,
    ) -> str:
        """A train branch as the train script builds it, pushed to origin. A PR in
        `resolved` conflicts with what is before it: its commit takes the file and
        text given, as someone resolving the conflict by hand would."""
        self.git("fetch", "-q", "origin")
        self.git("switch", "-q", "--detach", "origin/main")
        for n in numbers:
            head = self.state()["prs"][str(n)]["head"]
            if resolved is not None and n in resolved:
                file, text = resolved[n]
                subprocess.run(
                    ["git", "merge", "-q", "--squash", "--no-commit", head],
                    cwd=self.repo,
                    env=self.env,
                    check=False,
                    capture_output=True,
                )
                (self.repo / file).write_text(text, encoding="utf-8")
                self.git("add", file)
            else:
                self.git("merge", "-q", "--squash", "--no-commit", head)
            if tamper == n:
                (self.repo / "untested.txt").write_text("x\n", encoding="utf-8")
                self.git("add", "untested.txt")
            self.git(
                "commit",
                "-q",
                "-m",
                f"change {n} (#{n})",
                "-m",
                f"Train-PR: {n}\nTrain-Head: {head}",
            )
        self.git("push", "-q", "origin", f"HEAD:refs/heads/{name}")
        tip = self.git("rev-parse", "HEAD")
        self.git("switch", "-q", "main")
        return tip


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    monkeypatch.setenv("GIT_DIR", "/nonexistent/.git")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("gh", "just", "sleep", "cargo"):
        path = bin_dir / tool
        path.write_text(FAKE, encoding="utf-8")
        path.chmod(0o755)
    gpg = bin_dir / "fake-gpg"
    gpg.write_text(FAKE_GPG, encoding="utf-8")
    gpg.chmod(0o755)
    gitconfig = tmp_path / "gitconfig"
    gitconfig.write_text(
        "[user]\n\tname = T\n\temail = t@example.com\n\tsigningkey = T\n"
        f"[gpg]\n\tprogram = {gpg}\n"
        "[commit]\n\tgpgSign = false\n[init]\n\tdefaultBranch = main\n"
        # No background maintenance in a test's repositories: it comes and goes
        # with lock files of its own, under a test that reads or copies them.
        "[gc]\n\tauto = 0\n\tautoDetach = false\n"
        "[maintenance]\n\tauto = false\n[receive]\n\tautoGc = false\n",
        encoding="utf-8",
    )
    origin = tmp_path / "origin.git"
    repo = tmp_path / "repo"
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
        "FAKE_ORIGIN": str(origin),
        "FAKE_MERGE_SCRIPT": str(MERGE),
    }
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], env=env, check=True)
    subprocess.run(["git", "init", "-q", str(repo)], env=env, check=True)
    w = World(repo, origin, env, tmp_path / "state.json", tmp_path / "calls.log")
    (repo / ".github").mkdir()
    (repo / ".github" / "required-checks.txt").write_text("ci-ok\n", encoding="utf-8")
    (repo / "scripts").mkdir()
    shutil.copy(SCRIPTS / "hygiene.py", repo / "scripts" / "hygiene.py")
    # The fast tier, which the train runs before it pushes (scripts/test-before-push.sh runs
    # the checkout's own hook): it says it ran, and fails when the test asks it to.
    (repo / "scripts" / "hooks").mkdir()
    fast = repo / "scripts" / "hooks" / "fast-tests.sh"
    fast.write_text(
        "#!/bin/sh\n"
        # The train's directory is cleaned, so the hook builds in it as it is.
        '[ "${AC_TARGET_CLEANED:-}" = "$(pwd -P):$CARGO_TARGET_DIR" ] || exit 1\n'
        'echo "fast-tier $(git rev-parse HEAD)" >>"$FAKE_LOG"\n'
        f'if [ -e "{tmp_path / "fast-tier-fails"}" ]; then\n'
        f'  cat "{tmp_path / "fast-tier-fails"}"\n'
        '  echo "fast-tests: failed (exit 1)"; exit 1\n'
        "fi\n"
        'echo "fast-tests: passed in 0 s"\n',
        encoding="utf-8",
    )
    fast.chmod(0o755)
    (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
    (repo / "f.txt").write_text("base\n", encoding="utf-8")
    w.git("add", ".")
    w.git("commit", "-q", "-m", "base")
    w.git("remote", "add", "origin", str(origin))
    w.git("push", "-q", "origin", "main")
    return w


# -- the train ---------------------------------------------------------------------


def test_a_batch_is_tested_once_and_merged_in_order(world: World) -> None:
    world.prs(2, 1)
    result = world.train("--batch", "2", "1")
    assert result.returncode == 0, result.stderr + result.stdout
    assert world.merged() == ["2", "1"]
    assert len({c for c in world.calls("ci ")}) == 1
    assert world.main_files() >= {"file-1.txt", "file-2.txt"}
    assert "merge-train: merged: #2 #1" in result.stdout


def test_the_runs_of_commits_main_has_moved_past_are_cancelled(world: World) -> None:
    world.prs(1, 2, 3)
    result = world.train("--batch", "1", "2", "3")
    assert result.returncode == 0, result.stderr
    # ci and CodeQL of all but the last merged, nothing that has ended.
    assert world.calls("cancel ") == [
        "cancel ci-1",
        "cancel CodeQL-1",
        "cancel ci-2",
        "cancel CodeQL-2",
    ]


def test_the_last_commit_of_a_batch_is_superseded_by_the_next(world: World) -> None:
    world.prs(1, 2)
    result = world.train("--batch", "1", "2", AC_TRAIN_BATCH_SIZE="1")
    assert result.returncode == 0, result.stderr
    assert world.calls("cancel ") == ["cancel ci-1", "cancel CodeQL-1"]


def test_a_cancel_that_fails_doesnt_stop_the_train(world: World) -> None:
    world.prs(1, 2, cancel="refused")
    result = world.train("--batch", "1", "2", AC_TRAIN_BATCH_SIZE="1")
    assert result.returncode == 0, result.stderr
    assert world.merged() == ["1", "2"]
    assert "couldn't cancel run ci-1" in result.stderr


def test_what_lands_is_the_tree_the_train_branch_had(world: World) -> None:
    world.prs(1, 2)
    world.update(keep_trains=True)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 0, result.stderr
    built = next(line for line in result.stdout.splitlines() if line.startswith("batch train/"))
    tip = built.split()[2]
    world.git("fetch", "-q", "origin", "main")
    assert world.git("rev-parse", "origin/main^{tree}") == world.git("rev-parse", f"{tip}^{{tree}}")


def test_each_train_commit_is_signed_and_records_the_pr_and_its_head(world: World) -> None:
    world.prs(1, 2)
    heads = {n: pr["head"] for n, pr in world.state()["prs"].items()}
    result = world.train("--batch", "1", "2")
    assert result.returncode == 0, result.stderr
    tip = next(
        line for line in result.stdout.splitlines() if line.startswith("batch train/")
    ).split()[2]
    for commit, n in ((f"{tip}~1", "1"), (tip, "2")):
        raw = world.git("cat-file", "commit", commit)
        assert "gpgsig " in raw
        assert f"Train-PR: {n}\nTrain-Head: {heads[n]}" in raw
        assert f"feat(core): change {n} (#{n})" in raw


def test_the_train_branch_is_deleted_after_a_green_batch(world: World) -> None:
    world.prs(1, 2)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 0, result.stderr
    assert world.train_branches() == []
    assert len(world.calls("delete heads/train/")) == 1
    assert not list((world.repo / "target" / "merge-train").glob("*"))


def test_the_push_runs_the_hooks_without_the_checks_made_on_each_pr(world: World) -> None:
    """The pre-push hooks run on the train branch. The changelog, docs and README
    checks are per pull request, labels and all, and each PR's own run made them."""
    world.prs(1)
    hook = world.repo / ".git" / "hooks" / "pre-push"
    seen = world.repo.parent / "hook.txt"
    hook.write_text(
        "#!/bin/sh\n"
        f'echo "$1 changelog=$SKIP_CHANGELOG docs=$SKIP_DOCS readme=$SKIP_README" >>"{seen}"\n',
        encoding="utf-8",
    )
    hook.chmod(0o755)
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    assert seen.read_text(encoding="utf-8") == "origin changelog=true docs=true readme=true\n"


def test_the_fast_tier_runs_on_the_train_branch_before_the_push_and_the_hook_skips_it(
    world: World,
) -> None:
    """The push waits for the suite lock inside the hook, with GitHub's connection open, and
    a push that waited long was lost after its tests passed. The tier runs first, here, and
    the hook finds the commit it passed."""
    world.prs(1)
    seen = world.repo.parent / "hook.txt"
    hook = world.repo / ".git" / "hooks" / "pre-push"
    hook.write_text(
        "#!/bin/sh\n"
        'marker="$(git rev-parse --absolute-git-dir)/ac-tested-push"\n'
        f'echo "hook $(git rev-parse HEAD) $(cat "$marker")" >>"{seen}"\n'
        f'echo "hook" >>"{world.log_path}"\n',
        encoding="utf-8",
    )
    hook.chmod(0o755)
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    # The tier ran once, and before the hook.
    order = [c.split()[0] for c in world.calls() if c.startswith(("fast-tier", "hook"))]
    assert order == ["fast-tier", "hook"]
    # The hook saw the commit it was to push as the one that passed.
    hook_head, tested = seen.read_text(encoding="utf-8").split()[1:]
    assert hook_head == tested


def test_a_train_whose_fast_tier_fails_pushes_nothing(world: World) -> None:
    world.prs(1)
    (world.repo.parent / "fast-tier-fails").write_text("", encoding="utf-8")
    result = world.train("--batch", "1")
    assert result.returncode == 1
    assert "the fast tier failed on train/" in result.stderr
    assert "nothing was pushed" in result.stderr
    assert world.train_branches() == []
    assert world.merged() == []


def test_a_failed_tier_shows_what_the_failing_tests_said(world: World) -> None:
    """A run's summary only names them, and it is all the end of its log holds."""
    world.prs(1)
    names = "".join(f"FAILED tests/test_x.py::test_{n}\n" for n in range(30))
    said = (
        "=================================== FAILURES ===================================\n"
        "E       AssertionError: assert 2 == 3\n"
        "thread 'a_test' panicked at runtime/src/x.rs:1:1:\n"
        "  left: 1\n"
        "=========================== short test summary info ============================\n" + names
    )
    (world.repo.parent / "fast-tier-fails").write_text(said, encoding="utf-8")
    result = world.train("--batch", "1", TMPDIR=str(world.repo.parent))
    assert result.returncode == 1
    for line in ("assert 2 == 3", "panicked at runtime/src/x.rs", "left: 1", "test_29"):
        assert line in result.stderr
    (kept,) = world.repo.parent.glob("ac-train-failed.*")
    assert f"the whole output: {kept}" in result.stderr
    assert said in kept.read_text(encoding="utf-8")


def test_a_push_the_hooks_refuse_stops_the_train(world: World) -> None:
    world.prs(1, 2)
    hook = world.repo / ".git" / "hooks" / "pre-push"
    hook.write_text("#!/bin/sh\necho 'just test failed' >&2\nexit 1\n", encoding="utf-8")
    hook.chmod(0o755)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert "just test failed" in result.stderr
    assert "stopped: couldn't push train/" in result.stderr
    assert world.merged() == []
    assert world.train_branches() == []


def test_a_long_list_goes_in_batches_of_the_size_set(world: World) -> None:
    world.prs(1, 2)
    result = world.train("--batch", "1", "2", AC_TRAIN_BATCH_SIZE="1")
    assert result.returncode == 0, result.stderr
    assert world.merged() == ["1", "2"]
    assert len(world.calls("delete heads/train/")) == 2


def test_a_pr_is_merged_through_just_merge_with_its_train_branch(world: World) -> None:
    world.prs(1)
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    (call,) = world.calls("just ")
    assert call.startswith("just merge 1 train/")


def test_a_pr_whose_gates_are_not_green_keeps_the_batch_from_being_built(world: World) -> None:
    world.prs(1, 2)
    state = world.state()
    state["prs"]["2"]["checks"] = [{"name": "ci-ok", "bucket": "fail"}]
    world.write(state)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert "stopped at #2: failed checks: ci-ok" in result.stderr
    assert world.merged() == []
    assert world.calls("ci ") == []


def _with(world: World, n: int, **fields: Any) -> None:
    state = world.state()
    state["prs"][str(n)].update(fields)
    world.write(state)


def _nothing_happened(world: World) -> None:
    assert world.merged() == []
    assert world.calls("ci ") == []
    assert world.calls("just ") == []
    assert world.train_branches() == []


def test_a_pr_from_a_fork_cant_be_part_of_a_batch(world: World) -> None:
    world.prs(1, 2)
    _with(world, 2, fork=True)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert "stopped: #2 comes from a fork and can't be part of a batch" in result.stderr
    assert "without --batch" in result.stderr
    assert "not merged: #1 #2" in result.stderr
    _nothing_happened(world)


@pytest.mark.parametrize(
    "fields",
    [
        {"bot": True, "author": "app/dependabot"},
        {"author": "dependabot[bot]"},
        {"author": "app/some-app"},
        {"bot": True, "author": "helper"},
        {"author": ""},
    ],
    ids=["dependabot", "bot-login", "app-login", "flagged-bot", "no-author"],
)
def test_a_bots_pr_cant_be_part_of_a_batch(world: World, fields: dict[str, Any]) -> None:
    world.prs(1, 2)
    _with(world, 2, **fields)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert "stopped: #2 is by a bot" in result.stderr
    assert "can't be part of a batch" in result.stderr
    _nothing_happened(world)


@pytest.mark.parametrize(
    "file",
    [
        ".github/workflows/ci.yml",
        ".github/actions/x/action.yml",
        ".github/required-checks.txt",
        # git puts these in quotes when it lists them one per line.
        ".github/workflows/r\u00e9.yml",
        '.github/workflows/a"b.yml',
        ".github/workflows/tab\tx.yml",
        ".github/workflows/back\\slash.yml",
        ".github/workflows/line\nbreak.yml",
    ],
    ids=["workflow", "action", "file", "non-ascii", "quote", "tab", "backslash", "newline"],
)
def test_a_pr_that_changes_github_files_cant_be_part_of_a_batch(world: World, file: str) -> None:
    world.prs(1, 2, files={2: (file, "x\n")})
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert "stopped: #2 changes files under .github/ and can't be part of a batch" in result.stderr
    _nothing_happened(world)


@pytest.mark.parametrize(
    "file",
    ["docs/.github-notes.md", "docs/.github/notes.md", ".githubx/r\u00e9.md", "x\n.github/y.md"],
    ids=["name", "nested", "other-directory", "after-a-newline"],
)
def test_a_file_that_only_looks_like_one_under_github_is_no_reason(world: World, file: str) -> None:
    world.prs(1, files={1: (file, "x\n")})
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    assert world.merged() == ["1"]


# -- what no batch takes, its own run tests on macOS -----------------------------------
#
# The rule is written twice: here in the train, which keeps such a pull request
# out of a batch, and in ci.yml, which then runs the macOS job on the pull
# request itself. These run both over the same pull requests.

REPOSITORY = Path(__file__).resolve().parents[2]


def _macos_expression() -> str:
    ci = (REPOSITORY / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    found = re.search(r"^      macos: \$\{\{ (.*) \}\}$", ci, flags=re.M)
    assert found is not None
    assert ci.count("      macos: ${{") == 1
    return str(found.group(1))


def _evaluate(expression: str, context: dict[str, str]) -> bool:
    """A chain of `a == b` and `a != b` joined by `||`, which is all it is."""

    def value(term: str) -> str:
        if term.startswith("'") and term.endswith("'"):
            return term[1:-1]
        return context[term]

    result = False
    for clause in expression.split(" || "):
        left, operator, right = clause.split(" ")
        assert operator in ("==", "!="), clause
        equal = value(left) == value(right)
        result = result or (equal if operator == "==" else not equal)
    return result


def _classifier_says(paths: list[str]) -> str:
    script = (REPOSITORY / "scripts" / "changes.py").read_text(encoding="utf-8")
    out = subprocess.run(
        [sys.executable, "-c", script, "classify"],
        input="".join(f"{path}\n" for path in paths),
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    (line,) = [line for line in out.splitlines() if line.startswith("platform_macos=")]
    return line.split("=", 1)[1]


def _ci_runs_macos(
    *, file: str, bot: bool = False, fork: bool = False, label: bool = False, event: str = ""
) -> bool:
    return _evaluate(
        _macos_expression(),
        {
            "github.event_name": event or "pull_request",
            "github.event.pull_request.user.type": "Bot" if bot else "User",
            "github.event.pull_request.head.repo.full_name": "fork/repo" if fork else "octo/repo",
            "github.repository": "octo/repo",
            "needs.changes.outputs.platform_macos": _classifier_says([file]),
            "needs.changes.outputs.macos_label": "true" if label else "false",
        },
    )


CASES: dict[str, dict[str, Any]] = {
    "ordinary": {},
    "workflow": {"file": ".github/workflows/ci.yml"},
    "action": {"file": ".github/actions/x/action.yml"},
    "required-checks": {"file": ".github/required-checks.txt"},
    "bot": {"bot": True},
    "fork": {"fork": True},
    "bot-fork-workflow": {"bot": True, "fork": True, "file": ".github/workflows/ci.yml"},
    "looks-like-github": {"file": "docs/.github/notes.md"},
    "scripts": {"file": "scripts/merge.sh"},
}


@pytest.mark.parametrize("case", list(CASES))
def test_the_batch_and_ci_agree_on_which_pull_request_runs_macos_itself(
    world: World, case: str
) -> None:
    fields = dict(CASES[case])
    file = fields.pop("file", "core/src/lib.rs")
    world.prs(1, files={1: (file, "x\n")})
    if fields.get("bot"):
        fields["author"] = "app/dependabot"
    _with(world, 1, **fields)
    result = world.train("--batch", "1")
    refused = "can't be part of a batch" in result.stderr
    assert refused == (result.returncode != 0), result.stderr
    assert refused == (case not in ("ordinary", "looks-like-github", "scripts")), result.stderr
    runs = _ci_runs_macos(file=file, bot=bool(fields.get("bot")), fork=bool(fields.get("fork")))
    assert runs == refused, f"{case}: the batch {'refuses' if refused else 'takes'} it"


def test_the_label_adds_macos_to_a_pull_request_a_batch_would_take() -> None:
    assert not _ci_runs_macos(file="core/src/lib.rs")
    assert _ci_runs_macos(file="core/src/lib.rs", label=True)


@pytest.mark.parametrize("event", ["push", "workflow_dispatch", "merge_group"])
def test_any_run_that_isnt_a_pull_requests_includes_macos(event: str) -> None:
    """A push is main or a train branch: the batch's own run."""
    assert _ci_runs_macos(file="docs/api.md", event=event)


def test_a_missing_answer_runs_macos() -> None:
    context = {
        "github.event_name": "pull_request",
        "github.event.pull_request.user.type": "User",
        "github.event.pull_request.head.repo.full_name": "octo/repo",
        "github.repository": "octo/repo",
        "needs.changes.outputs.platform_macos": "false",
        "needs.changes.outputs.macos_label": "false",
    }
    assert not _evaluate(_macos_expression(), context)
    for name in ("platform_macos", "macos_label"):
        missing = {**context, f"needs.changes.outputs.{name}": ""}
        assert _evaluate(_macos_expression(), missing), name


def test_a_pr_whose_origin_cant_be_read_is_kept_out(world: World) -> None:
    world.prs(1)
    _with(world, 1, origin="unreadable")
    result = world.train("--batch", "1")
    assert result.returncode == 1
    assert "couldn't read where #1 comes from" in result.stderr
    _nothing_happened(world)


def test_the_whole_list_is_checked_before_the_first_batch(world: World) -> None:
    """The PR that can't enter is in the second batch: nothing of the first merges."""
    world.prs(1, 2, 3)
    _with(world, 3, fork=True)
    result = world.train("--batch", "1", "2", "3", AC_TRAIN_BATCH_SIZE="2")
    assert result.returncode == 1
    assert "#3 comes from a fork" in result.stderr
    _nothing_happened(world)


def test_the_train_shows_every_check_just_merge_made(world: World) -> None:
    world.prs(1, 2)
    heads = {n: pr["head"][:12] for n, pr in world.state()["prs"].items()}
    result = world.train("--batch", "1", "2")
    assert result.returncode == 0, result.stderr
    out = result.stdout
    name, tip = next(line for line in out.splitlines() if line.startswith("batch train/")).split()[
        1:3
    ]
    assert f"batch {name} checks: green (https://example.com/runs/{name})" in out
    assert f"{name}: tip {tip}, started from main at " in out
    assert "its newest ci run (1, attempt 1) is a push run that succeeded" in out
    assert f"{name}: #2 is commit 2 of 2 ({tip}), built from head {heads['2']}" in out
    assert ", 1 commits after the start, with the train's tree before #2 (" in out
    assert f"{name}: merging head {heads['2']} into main " in out
    assert " gives the tree " in out
    assert ", the train's tree for #2" in out
    assert f"{name}: GitHub's own merge of #2 (" in out
    assert "not on this main and this head: not used" in out
    world.git("fetch", "-q", "origin", "main")
    main = world.git("rev-parse", "--short=12", "origin/main")
    tree = world.git("rev-parse", "--short=12", "origin/main^{tree}")
    assert f"{name}: main is now {main}, one commit after " in out
    assert f"with the tested tree ({tree})" in out


def test_a_red_batch_is_split_until_the_pr_that_breaks_it_is_alone(world: World) -> None:
    """Three runs: both (red), the first alone (green, merged), then the second
    alone, which is the one that breaks."""
    world.prs(1, 2, red=[2])
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert world.merged() == ["1"]
    assert "batch split: #1 | #2" in result.stdout
    assert len(set(world.calls("ci "))) == 3
    assert "stopped: #2 fails CI on top of main: https://example.com/runs/train/" in result.stderr
    assert "It goes back to its owner" in result.stderr
    assert "merged: #1" in result.stderr
    assert "not merged: #2" in result.stderr
    assert world.train_branches() == []
    # 2 comes round twice and never reaches `just merge`: where it comes from was
    # established for the first batch, and its checks are read once more, not
    # waited for again.
    assert "checks: green, as recorded for an earlier batch and read again" in result.stdout
    assert world.calls("asked 2") == ["asked 2"]
    assert world.calls("checks 2") == ["checks 2"] * 2
    assert world.calls("sleep") == []


GREEN_CHECKS = [{"name": "ci-ok", "bucket": "pass"}, {"name": "CodeQL", "bucket": "pass"}]


@pytest.mark.parametrize(
    ("after", "said"),
    [
        (
            [*GREEN_CHECKS, {"name": "integration (demos)", "bucket": "fail"}],
            "stopped at #1: failed checks: integration (demos)",
        ),
        (
            [*GREEN_CHECKS, {"name": "platforms / test (macos-arm64)", "bucket": "cancel"}],
            "stopped at #1: failed checks: platforms / test (macos-arm64)",
        ),
        ([{"name": "ci-ok", "bucket": "fail"}, GREEN_CHECKS[1]], "failed checks: ci-ok"),
        ([{"name": "ci-ok", "bucket": "pending"}, GREEN_CHECKS[1]], "timed out"),
        ([*GREEN_CHECKS, {"name": "Analyze (rust)", "bucket": "pending"}], "timed out"),
        ([*GREEN_CHECKS, {"name": "integration (stores)", "bucket": "pending"}], "timed out"),
        # The required check is no longer there, or no longer counts as passed.
        ([GREEN_CHECKS[1]], "timed out"),
        ([{"name": "ci-ok", "bucket": "skipping"}, GREEN_CHECKS[1]], "timed out"),
    ],
    ids=[
        "integration-red",
        "cancelled",
        "required-red",
        "required-rerun",
        "scan-rerun",
        "wait",
        "required-gone",
        "required-skipped",
    ],
)
def test_a_rerun_that_turned_red_between_batches_keeps_the_pr_out(
    world: World, after: list[dict[str, str]], said: str
) -> None:
    """The first batch is red and is split; by then a re-run of the first PR's
    checks has failed, or is still running. Its gates were green for the first
    batch, and that is no longer what GitHub shows."""
    world.prs(1, 2, red=[2], checks_after_ci={"1": after})
    result = world.train("--batch", "1", "2", timeout=0)
    assert result.returncode == 1
    assert said in result.stderr
    assert "as recorded for an earlier batch" not in result.stdout
    assert world.merged() == []
    assert world.train_branches() == []


def test_a_split_goes_on_into_a_half_that_is_still_red(world: World) -> None:
    world.prs(1, 2, 3, red=[1])
    result = world.train("--batch", "1", "2", "3")
    assert result.returncode == 1
    assert "batch split: #1 #2 | #3" in result.stdout
    assert "batch split: #1 | #2" in result.stdout
    assert "stopped: #1 fails CI on top of main" in result.stderr
    assert world.merged() == []
    assert "not merged: #1 #2 #3" in result.stderr


def test_it_stops_splitting_after_the_number_of_failed_runs_allowed(world: World) -> None:
    world.prs(1, 2, red=[2])
    result = world.train("--batch", "1", "2", AC_TRAIN_MAX_RED="1")
    assert result.returncode == 1
    assert "1 train runs failed; not splitting further. The last batch: #1 #2" in result.stderr
    assert "batch split" not in result.stdout
    assert world.merged() == []
    assert world.train_branches() == []


def test_a_recorded_head_that_isnt_here_stops_the_train_and_is_no_conflict(world: World) -> None:
    """The head was fetched when the PR was let in. If git can't find it when the
    train branch is built, that is said, and the PR is not called conflicting."""
    world.prs(1, 2)
    real = shutil.which("git")
    assert real is not None
    wrapper = world.repo.parent / "bin" / "git"
    wrapper.write_text(
        f'#!/bin/sh\n[ "$1" = cat-file ] && [ "$2" = -e ] && exit 1\nexec "{real}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    head = world.state()["prs"]["1"]["head"][:12]
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert f"stopped: the recorded head of #1 ({head}) is not here" in result.stderr
    assert "conflict" not in result.stderr
    assert "not merged: #1 #2" in result.stderr
    assert world.merged() == []
    assert world.calls("ci ") == []
    assert world.train_branches() == []
    assert not list((world.repo / "target" / "merge-train").glob("*"))


def _main_moves(world: World, text: str = "theirs\n") -> None:
    (world.repo / "f.txt").write_text(text, encoding="utf-8")
    world.git("commit", "-q", "-am", "main moves")
    world.git("push", "-q", "origin", "main")


LEFT_OUT = "conflicts with main or with the PRs before it in its batch"


def test_a_pr_that_conflicts_with_one_before_it_is_left_out_and_the_rest_go_on(
    world: World,
) -> None:
    """One conflict doesn't cost the batch: the PRs after it are built, tested and
    merged with the ones before it, in one run."""
    world.prs(1, 2, 3, files={1: ("same.txt", "one\n"), 2: ("same.txt", "two\n")})
    result = world.train("--batch", "1", "2", "3")
    assert world.merged() == ["1", "3"]
    assert len(set(world.calls("ci "))) == 1
    built = next(line for line in result.stdout.splitlines() if line.startswith("batch train/"))
    assert built.endswith(": #1 #3")
    assert f"#2 left out: it {LEFT_OUT}" in result.stdout
    # Not a clean run: the PR goes back to its owner, and the status says so.
    assert result.returncode == 1
    assert "merge-train: merged: #1 #3" in result.stderr
    assert f"merge-train: left out: #2 ({LEFT_OUT}" in result.stderr
    assert "run 'just update-branch 2' from its checkout" in result.stdout
    assert world.state()["prs"]["2"]["state"] == "OPEN"
    assert world.train_branches() == []


def test_the_order_decides_which_of_two_conflicting_prs_is_left_out(world: World) -> None:
    """The second conflicts only because the first went in: it is the one left out,
    whichever of the two that is."""
    world.prs(1, 2, files={1: ("same.txt", "one\n"), 2: ("same.txt", "two\n")})
    result = world.train("--batch", "2", "1")
    assert result.returncode == 1
    assert world.merged() == ["2"]
    assert f"merge-train: left out: #1 ({LEFT_OUT}" in result.stderr


def test_a_first_pr_that_conflicts_with_main_is_left_out_and_the_rest_go_on(world: World) -> None:
    world.prs(1, 2, files={1: ("f.txt", "mine\n")})
    _main_moves(world)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert world.merged() == ["2"]
    assert f"merge-train: left out: #1 ({LEFT_OUT}" in result.stderr
    assert world.train_branches() == []


@pytest.mark.parametrize("status", [2, 128])
def test_a_merge_that_fails_without_being_a_conflict_stops_the_train(
    world: World, status: int
) -> None:
    """git ends a merge with status 1 for a conflict. Anything else is git not
    having been able to merge at all, which says nothing about the PR: the train
    stops and says so, and doesn't hand the PR back as conflicting."""
    world.prs(1, 2)
    real = shutil.which("git")
    assert real is not None
    wrapper = world.repo.parent / "bin" / "git"
    wrapper.write_text(
        "#!/bin/sh\n"
        'case " $* " in *" merge --squash "*)\n'
        f'    echo "fatal: something else went wrong" >&2; exit {status} ;;\n'
        "esac\n"
        f'exec "{real}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert "fatal: something else went wrong" in result.stderr
    assert "stopped: couldn't merge #1 into train/" in result.stderr
    assert f"(git merge, status {status})" in result.stderr
    assert "left out" not in result.stdout + result.stderr
    assert "not merged: #1 #2" in result.stderr
    assert world.merged() == []
    assert world.calls("ci ") == []
    assert world.train_branches() == []
    assert not list((world.repo / "target" / "merge-train").glob("*"))


def test_a_pr_github_already_reports_as_conflicting_is_left_out_too(world: World) -> None:
    world.prs(1, 2)
    state = world.state()
    state["prs"]["1"]["merge_state"] = "DIRTY"
    world.write(state)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert world.merged() == ["2"]
    assert f"merge-train: left out: #1 ({LEFT_OUT}" in result.stderr
    assert world.calls("checks 1") == []


def test_a_batch_whose_every_pr_conflicts_pushes_nothing(world: World) -> None:
    world.prs(1, 2, files={1: ("f.txt", "mine\n"), 2: ("f.txt", "also mine\n")})
    _main_moves(world)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert world.merged() == []
    assert world.calls("ci ") == []
    assert world.calls("just ") == []
    assert f"merge-train: left out: #1 #2 ({LEFT_OUT}" in result.stderr
    assert "merged:" not in result.stderr
    assert world.train_branches() == []
    assert not list((world.repo / "target" / "merge-train").glob("*"))


def test_a_pr_left_out_of_one_batch_doesnt_stop_the_next(world: World) -> None:
    world.prs(1, 2, 3, files={1: ("f.txt", "mine\n")})
    _main_moves(world)
    result = world.train("--batch", "1", "2", "3", AC_TRAIN_BATCH_SIZE="2")
    assert result.returncode == 1
    assert world.merged() == ["2", "3"]
    assert len(world.calls("delete heads/train/")) == 2
    assert f"merge-train: left out: #1 ({LEFT_OUT}" in result.stderr


def test_a_red_batch_is_split_without_the_pr_that_was_left_out(world: World) -> None:
    """The split is of what the train branch carried: the PR that conflicted is in
    neither half, and is not blamed for the failed run."""
    world.prs(1, 2, 3, files={1: ("f.txt", "mine\n")}, red=[3])
    _main_moves(world)
    result = world.train("--batch", "1", "2", "3")
    assert result.returncode == 1
    assert "batch split: #2 | #3" in result.stdout
    assert world.merged() == ["2"]
    assert "stopped: #3 fails CI on top of main" in result.stderr
    assert f"left out: #1 ({LEFT_OUT}" in result.stderr
    assert "not merged: #1 #3" in result.stderr


def test_what_lands_without_the_pr_left_out_is_still_the_tested_tree(world: World) -> None:
    world.prs(1, 2, 3, files={1: ("same.txt", "one\n"), 2: ("same.txt", "two\n")})
    result = world.train("--batch", "1", "2", "3")
    tip = next(line for line in result.stdout.splitlines() if line.startswith("batch train/"))
    tip = tip.split()[2]
    world.git("fetch", "-q", "origin", "main")
    assert world.git("rev-parse", "origin/main^{tree}") == world.git("rev-parse", f"{tip}^{{tree}}")
    assert world.main_files() >= {"file-3.txt", "same.txt"}


def test_if_main_moves_during_the_batch_nothing_more_is_merged(world: World) -> None:
    """Someone else's merge lands after the first PR of the batch: the tree the
    second would leave on main is one CI never saw."""
    world.prs(1, 2, 3, race_after_just="1")
    result = world.train("--batch", "1", "2", "3")
    assert result.returncode == 1
    assert world.merged() == ["1"]
    assert "main is not where the batch expects it" in result.stderr
    assert "stopped: just merge refused #2" in result.stderr
    assert "merged: #1" in result.stderr
    assert "not merged: #2 #3" in result.stderr
    assert world.train_branches() == []


def test_a_pr_that_merged_while_main_moved_is_counted_as_merged(world: World) -> None:
    """`just merge` fails after the merge when main is not what it expected: the
    PR has landed all the same, and the train says so."""
    world.prs(1, 2, race_after_merge="1")
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert world.merged() == ["1"]
    assert "main moved during the merge" in result.stderr
    incident = "INCIDENT: an untested tree may have landed on main; stop all merges. #1 merged"
    assert f"merge-train: stopped: {incident}" in result.stderr
    assert "merged: #1" in result.stderr
    assert "not merged: #2" in result.stderr
    assert world.train_branches() == []


def test_if_main_moves_before_the_first_merge_nothing_is_merged(world: World) -> None:
    world.prs(1, 2)
    world.update(push_during_ci=None)
    # Main moves while the train branch is being tested.
    (world.repo / "late.txt").write_text("x\n", encoding="utf-8")
    world.git("add", "late.txt")
    world.git("commit", "-q", "-m", "late")
    late = world.git("rev-parse", "HEAD")
    world.git("reset", "-q", "--hard", "HEAD~1")
    world.update(ci="pending")
    pending = world.train("--batch", "1", "2", timeout=0)
    assert "timed out" in pending.stderr
    # The same, by hand: a tested train branch, then main moves, then the merge.
    world.update(ci="ok")
    world.build_train("train/t", 1, 2)
    world.git("push", "-q", "origin", f"{late}:refs/heads/main")
    result = world.merge("1", "train/t")
    assert result.returncode == 1
    assert "main is not where the batch expects it" in result.stderr
    assert world.merged() == []


def test_a_push_to_a_pr_while_the_batch_is_tested_keeps_it_out(world: World) -> None:
    world.prs(1, 2, push_during_ci="2")
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert world.merged() == ["1"]
    assert "#2 was pushed to since the batch was built" in result.stderr
    assert "not merged: #2" in result.stderr


def test_a_job_that_never_got_a_runner_is_run_again_and_the_batch_is_not_split(
    world: World,
) -> None:
    world.prs(1, 2, lost=2)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 0, result.stderr
    assert world.calls("rerun ") == ["rerun 1 --failed"] * 2
    assert "a job never got a runner; re-ran run 1 (2 of 3)" in result.stdout
    assert "batch split" not in result.stdout
    assert world.merged() == ["1", "2"]


def test_after_three_reruns_without_a_runner_the_train_stops_and_blames_no_pr(
    world: World,
) -> None:
    world.prs(1, 2, lost=9)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert len(world.calls("rerun ")) == 3
    assert "still got no runner after 3 re-runs" in result.stderr
    assert "the batch was not judged" in result.stderr
    assert "batch split" not in result.stdout
    assert "fails CI" not in result.stderr
    assert world.merged() == []
    assert world.train_branches() == []


def test_a_job_that_ran_and_failed_is_not_run_again(world: World) -> None:
    world.prs(1, red=[1])
    result = world.train("--batch", "1")
    assert result.returncode == 1
    assert world.calls("rerun ") == []
    assert "#1 fails CI on top of main" in result.stderr


def test_a_failed_run_whose_jobs_cant_be_read_is_neither_red_nor_run_again(world: World) -> None:
    world.prs(1, 2, red=[1], jobs="unreadable")
    result = world.train("--batch", "1", "2", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert world.calls("rerun ") == []
    assert "batch split" not in result.stdout
    assert world.merged() == []


def test_a_rerun_github_refuses_stops_the_train(world: World) -> None:
    world.prs(1, lost=1, rerun="refused")
    result = world.train("--batch", "1")
    assert result.returncode == 1
    assert "couldn't re-run run 1 of train/" in result.stderr
    assert world.merged() == []
    assert world.train_branches() == []


MAC_JOB = "platforms / test (macos-arm64)"
# Each job of a run in progress: its name, its status, and for how many minutes
# it has been queued.
EARLY: list[tuple[str, str, int]] = [
    ("lint", "completed", 0),
    ("ci-ok", "queued", 2),
    ("rust", "in_progress", 0),
    (MAC_JOB, "queued", 11),
]
LATE: list[tuple[str, str, int]] = [
    ("lint", "completed", 0),
    ("ci-ok", "completed", 0),
    ("rust", "completed", 0),
    (MAC_JOB, "in_progress", 0),
]


def _progress(result: subprocess.CompletedProcess[str]) -> list[str]:
    return [
        line.split(" checks: ", 1)[1]
        for line in result.stdout.splitlines()
        if "waiting for" in line
    ]


def test_while_the_train_run_goes_on_the_train_says_what_it_waits_for(world: World) -> None:
    """A run can take half an hour when its macOS job waits for a runner. The train
    says which run it waits for, how many jobs are left, and which job has been
    queued longest and for how long, so a wait doesn't look like a hang."""
    world.prs(1, progress=[EARLY])
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    assert _progress(result) == [
        f"waiting for run 1: 3 of 4 jobs left; queued longest: {MAC_JOB}, 11 min"
    ]
    assert world.merged() == ["1"]


@pytest.mark.parametrize("status", ["queued", "in_progress", "waiting", "pending", "requested"])
def test_the_run_named_is_the_run_whatever_github_says_of_one_that_hasnt_ended(
    world: World, status: str
) -> None:
    """GitHub gives a run that hasn't ended an empty conclusion, and calls the
    whole run queued while one job of it still is. The empty field once shifted
    the ones after it: the train took the attempt, 1, for the run, asked for the
    jobs of run 1 and said it couldn't read them."""
    world.prs(1, progress=[EARLY, EARLY], run_status=status)
    world.update(run_id=47615393854)
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    assert _progress(result) == [
        f"waiting for run 47615393854: 3 of 4 jobs left; queued longest: {MAC_JOB}, 11 min"
    ]
    assert "can't be read" not in result.stdout
    assert "checks: green (https://example.com/runs/train/" in result.stdout
    assert world.merged() == ["1"]


@pytest.mark.parametrize("newest_first", [True, False], ids=["newest-first", "oldest-first"])
def test_of_two_runs_on_the_train_branch_the_newer_one_decides_when_it_passed(
    world: World, newest_first: bool
) -> None:
    """An earlier run of the same push failed, and a newer one passed: the batch
    is green, in whichever order GitHub lists them."""
    world.prs(1, 2, run_id=900, older_runs=[[500, "failure"], [100, "cancelled"]])
    world.update(newest_first=newest_first)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 0, result.stderr
    assert "checks: green (https://example.com/runs/train/" in result.stdout
    assert "older-" not in result.stdout + result.stderr
    assert "its newest ci run (900, attempt 1) is a push run that succeeded" in result.stdout
    assert world.merged() == ["1", "2"]


@pytest.mark.parametrize("newest_first", [True, False], ids=["newest-first", "oldest-first"])
def test_of_two_runs_on_the_train_branch_the_newer_one_decides_when_it_failed(
    world: World, newest_first: bool
) -> None:
    """The earlier run passed and the newer one failed: nothing merges on the
    strength of the old one."""
    world.prs(1, red=[1], run_id=900, older_runs=[[500, "success"]])
    world.update(newest_first=newest_first)
    result = world.train("--batch", "1")
    assert result.returncode == 1
    assert "#1 fails CI on top of main: https://example.com/runs/train/" in result.stderr
    assert "older-" not in result.stdout + result.stderr
    assert world.merged() == []


def test_just_merge_goes_by_the_newest_run_too(world: World) -> None:
    """Asked directly, with an older run that passed and the newest one red."""
    world.prs(1, red=[1], run_id=900, older_runs=[[500, "success"]])
    world.build_train("train/t", 1)
    result = world.merge("1", "train/t")
    assert result.returncode == 1
    assert "CI hasn't passed on train/t" in result.stderr
    assert world.merged() == []


def test_a_second_attempt_of_the_run_is_still_named_by_the_runs_id(world: World) -> None:
    world.prs(1, lost=1, progress=[EARLY])
    world.update(run_id=47615393854)
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    assert all("waiting for run 47615393854:" in line for line in _progress(result))
    assert world.calls("rerun ") == ["rerun 47615393854 --failed"]


def test_the_progress_line_comes_again_only_when_something_changed(world: World) -> None:
    world.prs(1, progress=[EARLY, EARLY, EARLY, LATE, LATE])
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    assert _progress(result) == [
        f"waiting for run 1: 3 of 4 jobs left; queued longest: {MAC_JOB}, 11 min",
        f"waiting for run 1: 1 of 4 jobs left, none queued; running: {MAC_JOB}",
    ]
    assert world.calls("sleep") == ["sleep"] * 5


def test_the_progress_line_comes_again_when_enough_time_has_passed(world: World) -> None:
    """Every five minutes even if nothing changed; here, at once."""
    world.prs(1, progress=[EARLY, EARLY, EARLY])
    result = world.train("--batch", "1", AC_TRAIN_PROGRESS_SECS="0")
    assert result.returncode == 0, result.stderr
    assert len(_progress(result)) == 3


def test_a_longer_wait_of_the_same_job_is_not_a_change(world: World) -> None:
    longer = [(n, st, m + 1 if st == "queued" else m) for n, st, m in EARLY]
    world.prs(1, progress=[EARLY, longer])
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    assert len(_progress(result)) == 1


def test_before_the_run_exists_the_train_says_it_waits_for_one(world: World) -> None:
    world.prs(1, progress=["no run", "no run", EARLY])
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    tip = next(line for line in result.stdout.splitlines() if line.startswith("batch train/"))
    tip = tip.split()[2]
    assert _progress(result) == [
        f"waiting for a ci run on {tip} to start",
        f"waiting for run 1: 3 of 4 jobs left; queued longest: {MAC_JOB}, 11 min",
    ]


def test_a_run_whose_jobs_cant_be_read_is_still_waited_for_and_said_so(world: World) -> None:
    world.prs(1, progress=[EARLY, EARLY], jobs="unreadable")
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    assert _progress(result) == ["waiting for run 1 (its jobs can't be read just now)"]
    assert world.merged() == ["1"]


@pytest.mark.parametrize("status", ["queued", "in_progress"])
def test_a_job_name_is_printed_without_its_control_characters(world: World, status: str) -> None:
    """A job's name comes from a workflow file, and the line goes to a terminal."""
    name = "evil \x1b[2J\x1b[31mred\x07\r\nnext line\x7f\tend\x00."
    world.prs(1, progress=[[(name, status, 3)]])
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    (line,) = _progress(result)
    assert "evil ?[2J?[31mred???next line??end?." in line
    assert not [c for c in result.stdout if (ord(c) < 32 and c != "\n") or ord(c) == 127]


@pytest.mark.parametrize("value", ["08", "007", "-1", "5m", "", " 5"])
def test_a_progress_interval_that_isnt_a_plain_number_is_refused(world: World, value: str) -> None:
    """`08` among them: bash would take it for an octal number on every poll."""
    world.prs(1, progress=[EARLY])
    result = world.train("--batch", "1", AC_TRAIN_PROGRESS_SECS=value)
    if value == "":
        # Unset or empty: the default.
        assert result.returncode == 0, result.stderr
        return
    assert result.returncode == 2
    assert "usage: just merge-train" in result.stderr
    assert "value too great for base" not in result.stderr
    assert world.calls("just ") == []
    assert world.merged() == []


@pytest.mark.parametrize("value", ["0", "8", "300"])
def test_a_plain_number_is_taken_as_the_progress_interval(world: World, value: str) -> None:
    world.prs(1, progress=[EARLY])
    result = world.train("--batch", "1", AC_TRAIN_PROGRESS_SECS=value)
    assert result.returncode == 0, result.stderr
    assert "value too great for base" not in result.stderr


def test_a_run_that_is_already_done_prints_no_progress_line(world: World) -> None:
    world.prs(1)
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    assert _progress(result) == []


def test_a_train_run_that_never_ends_times_out_and_the_branch_is_deleted(world: World) -> None:
    world.prs(1, ci="pending")
    result = world.train("--batch", "1", timeout=0)
    assert result.returncode == 1
    assert "timed out after 0s waiting for CI on train/" in result.stderr
    assert world.merged() == []
    assert world.train_branches() == []


def test_a_run_that_is_not_the_push_of_the_train_branch_doesnt_count(world: World) -> None:
    world.prs(1, ci="pull_request")
    result = world.train("--batch", "1", timeout=0)
    assert result.returncode == 1
    assert "timed out" in result.stderr
    assert world.merged() == []


@pytest.mark.parametrize(
    ("rules", "said"),
    [
        ("strict", "the ruleset of main requires an up-to-date branch"),
        ("unreadable", "couldn't read the rules of main"),
    ],
)
def test_no_batch_starts_while_the_ruleset_would_refuse_its_second_pr(
    world: World, rules: str, said: str
) -> None:
    world.prs(1, 2, rules=rules)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert said in result.stderr
    assert "not merged: #1 #2" in result.stderr
    assert world.calls("just ") == []
    assert world.calls("ci ") == []


# On Linux, bash sometimes fails to parse a trap string when the signal arrives while
# it forks a command substitution: the train then exits 2 with this message instead of
# 143. It is bash's own parse state going wrong (the signal's trap, `exit 143`, is read
# while the shell is part-way through a `$(...)`), not a quoting fault of the trap: the
# same string is read right every other time. Seen on aarch64 about once in 650
# interrupted trains, and on x86_64 (a CI run on Python 3.13) once in some 3000. Its EXIT
# trap still ran: nothing was left behind in any such run. Only that exit and that
# message are tolerated, and only on Linux (macOS has another bash); the checks after
# the exit code still apply.
BASH_SIGNAL_RACE = f"{TRAIN}: trap: line 2: unexpected EOF while looking for matching `)'\n"


def is_the_known_bash_signal_race(code: int, stderr: str, system: str) -> bool:
    return code == 2 and stderr == BASH_SIGNAL_RACE and system == "Linux"


@pytest.mark.parametrize(
    ("code", "stderr", "system", "known"),
    [
        (2, BASH_SIGNAL_RACE, "Linux", True),
        (2, BASH_SIGNAL_RACE, "Darwin", False),
        (1, BASH_SIGNAL_RACE, "Linux", False),
        (143, BASH_SIGNAL_RACE, "Linux", False),
        (2, "", "Linux", False),
        (2, BASH_SIGNAL_RACE + "more\n", "Linux", False),
        (2, BASH_SIGNAL_RACE.replace("line 2", "line 3"), "Linux", False),
    ],
)
def test_only_the_known_bash_race_is_tolerated(
    code: int, stderr: str, system: str, known: bool
) -> None:
    assert is_the_known_bash_signal_race(code, stderr, system) is known


def test_an_interrupted_train_deletes_its_train_branch(world: World) -> None:
    world.prs(1, ci="pending")
    proc = subprocess.Popen(
        ["bash", str(TRAIN), "--batch", "1"],
        cwd=world.repo,
        env={**world.env, "AC_TRAIN_TIMEOUT_SECS": "600", "AC_TRAIN_POLL_SECS": "1"},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        # The line that says the train branch was pushed; its run never ends.
        assert proc.stdout.readline().startswith("#1 ")
        assert proc.stdout.readline().startswith("batch train/")
        assert len(world.train_branches()) == 1
        proc.send_signal(signal.SIGTERM)
        # However long the machine takes to end it: the test's own limit bounds this.
        # A code that isn't 143 comes with what the train printed, so that a run
        # that fails somewhere else than here says what happened.
        code = proc.wait()
        assert proc.stderr is not None
        stdout, stderr = proc.stdout.read(), proc.stderr.read()
        if is_the_known_bash_signal_race(code, stderr, platform.system()):
            warnings.warn(
                "the interrupted train exited 2 on bash's trap parse error, the known race",
                stacklevel=1,
            )
        else:
            assert code == 143, (code, stdout, stderr)
    finally:
        proc.kill()
        proc.communicate()
    assert world.train_branches() == []
    assert world.merged() == []
    assert not list((world.repo / "target" / "merge-train").glob("*"))


def test_with_a_merge_queue_batches_are_refused(world: World) -> None:
    world.prs(1, queue=True)
    result = world.train("--batch", "1")
    assert result.returncode == 2
    assert "merge queue" in result.stderr
    assert world.calls("just ") == []


def test_the_batch_code_never_merges_or_bypasses_anything_itself() -> None:
    text = TRAIN.read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    for banned in ("gh pr merge", "--admin", "--no-verify", "commit-tree", "--no-gpg-sign"):
        assert banned not in code
    assert 'just merge "$pr" "$name"' in code
    assert "commit -q -S" in code


# -- just merge with a train branch --------------------------------------------------


def test_a_tested_pr_merges_bound_to_the_recorded_head(world: World) -> None:
    world.prs(1, 2)
    world.build_train("train/t", 1, 2)
    result = world.merge("1", "train/t")
    assert result.returncode == 0, result.stderr
    assert "squash-merging #1 as tested on train/t" in result.stdout
    assert world.merged() == ["1"]
    result = world.merge("2", "train/t")
    assert result.returncode == 0, result.stderr
    assert world.merged() == ["1", "2"]


def test_the_second_pr_cant_merge_before_the_first(world: World) -> None:
    world.prs(1, 2)
    world.build_train("train/t", 1, 2)
    result = world.merge("2", "train/t")
    assert result.returncode == 1
    assert "main is not where the batch expects it" in result.stderr
    assert world.merged() == []


@pytest.mark.parametrize(
    ("ci", "said"),
    [
        ("none", "its newest ci run: none"),
        ("pending", "in_progress"),
        ("pull_request", "pull_request"),
    ],
)
def test_without_a_green_push_run_on_the_train_tip_it_is_refused(
    world: World, ci: str, said: str
) -> None:
    world.prs(1, ci=ci)
    world.build_train("train/t", 1)
    result = world.merge("1", "train/t")
    assert result.returncode == 1
    assert "CI hasn't passed on train/t" in result.stderr
    assert said in result.stderr
    assert world.merged() == []


def test_a_red_train_branch_is_refused(world: World) -> None:
    world.prs(1, red=[1])
    world.build_train("train/t", 1)
    result = world.merge("1", "train/t")
    assert result.returncode == 1
    assert "CI hasn't passed on train/t" in result.stderr
    assert world.merged() == []


def test_a_pr_that_is_not_in_the_train_branch_is_refused(world: World) -> None:
    world.prs(1, 2)
    world.build_train("train/t", 1)
    result = world.merge("2", "train/t")
    assert result.returncode == 1
    assert "#2 is not in train/t" in result.stderr
    assert world.merged() == []


def test_a_head_pushed_since_the_batch_was_built_is_refused(world: World) -> None:
    """Even when the new commit changes no file, so every tree would still match."""
    world.prs(1)
    world.build_train("train/t", 1)
    state = world.state()
    old = state["prs"]["1"]["head"]
    new = world.og("commit-tree", f"{old}^{{tree}}", "-p", old, "-m", "more")
    world.og("update-ref", "refs/heads/feat-1", new)
    state["prs"]["1"]["head"] = new
    world.write(state)
    result = world.merge("1", "train/t")
    assert result.returncode == 1
    assert "#1 was pushed to since the batch was built" in result.stderr
    assert world.merged() == []


def test_a_train_branch_whose_tree_is_not_what_the_merge_gives_is_refused(world: World) -> None:
    world.prs(1)
    world.build_train("train/t", 1, tamper=1)
    result = world.merge("1", "train/t")
    assert result.returncode == 1
    assert "merging #1 into main at " in result.stderr
    assert "not the tree CI tested on train/t" in result.stderr
    assert "nothing was merged" in result.stderr
    assert world.merged() == []


def test_a_pr_that_conflicts_with_the_main_of_the_moment_is_refused_and_said_so(
    world: World,
) -> None:
    """The second PR changes the file the first does, and the train branch carries
    a resolution made by hand. Once the first has merged, the head of the second
    doesn't merge into main: there is no tree to compare, and that is what is said."""
    world.prs(1, 2, files={1: ("same.txt", "one\n"), 2: ("same.txt", "two\n")})
    world.build_train("train/t", 1, 2, resolved={2: ("same.txt", "one and two\n")})
    assert world.merge("1", "train/t").returncode == 0
    result = world.merge("2", "train/t")
    assert result.returncode == 1
    assert "merge refused: #2 doesn't merge into main at " in result.stderr
    assert "without conflicts; nothing was merged" in result.stderr
    assert "couldn't compute" not in result.stderr
    assert world.merged() == ["1"]


def test_a_train_commit_that_records_no_pr_is_refused(world: World) -> None:
    world.prs(1)
    world.git("switch", "-q", "--detach", "main")
    world.git("commit", "-q", "--allow-empty", "-m", "stray")
    world.git("push", "-q", "origin", "HEAD:refs/heads/train/t")
    world.git("switch", "-q", "main")
    result = world.merge("1", "train/t")
    assert result.returncode == 1
    assert "records no PR" in result.stderr


def test_githubs_merge_ref_on_an_older_main_is_neither_needed_nor_used(world: World) -> None:
    """GitHub builds `refs/pull/<n>/merge` when a PR is pushed and doesn't rebuild
    it when main moves, whatever it says about the PR being mergeable. After the
    first merge the second PR's is a merge into the old main: the merge is
    computed here instead, without waiting and without asking GitHub."""
    world.prs(1, 2)
    world.build_train("train/t", 1, 2)
    assert world.merge("1", "train/t").returncode == 0
    result = world.merge("2", "train/t")
    assert result.returncode == 0, result.stderr
    assert "train/t: merging head " in result.stdout
    assert "the train's tree for #2" in result.stdout
    assert "GitHub's own merge of #2 (" in result.stdout
    assert "not on this main and this head: not used" in result.stdout
    assert world.calls("sleep") == []
    assert world.merged() == ["1", "2"]


def test_a_stale_merge_ref_is_never_a_reason_to_merge(world: World) -> None:
    """The train branch's tree for the PR is not what the merge gives, and
    GitHub's stale merge ref happens to have that very tree: still refused."""
    world.prs(1, 2)
    tip = world.build_train("train/t", 1, 2, tamper=2)
    assert world.merge("1", "train/t").returncode == 0
    head = world.state()["prs"]["2"]["head"]
    # On the main of before the first merge, with the train branch's tree for #2.
    old_main = world.og("rev-parse", "refs/heads/main~1")
    tree = world.og("rev-parse", f"{tip}^{{tree}}")
    stale = world.og("commit-tree", tree, "-p", old_main, "-p", head, "-m", "merge")
    world.og("update-ref", "refs/pull/2/merge", stale)
    result = world.merge("2", "train/t")
    assert result.returncode == 1
    assert "merging #2 into main at " in result.stderr
    assert "not the tree CI tested on train/t" in result.stderr
    assert world.merged() == ["1"]


def test_githubs_merge_ref_on_this_main_and_head_has_to_agree(world: World) -> None:
    world.prs(1)
    world.build_train("train/t", 1)
    head = world.state()["prs"]["1"]["head"]
    # The same parents as the merge computed here, and another tree: main's own.
    world.github_merge_ref(1, head, tree=world.og("rev-parse", "refs/heads/main^{tree}"))
    result = world.merge("1", "train/t")
    assert result.returncode == 1
    assert "GitHub's own merge of #1 (" in result.stderr
    assert "is built on this main and this head, and is not the tree CI tested" in result.stderr
    assert world.merged() == []


def test_githubs_merge_ref_that_is_current_and_agrees_is_said_so(world: World) -> None:
    world.prs(1)
    world.build_train("train/t", 1)
    result = world.merge("1", "train/t")
    assert result.returncode == 0, result.stderr
    assert "is built on this main and this head, and has that tree too" in result.stdout
    assert world.merged() == ["1"]


def test_without_a_merge_ref_of_githubs_the_local_merge_decides(world: World) -> None:
    world.prs(1)
    world.build_train("train/t", 1)
    world.og("update-ref", "-d", "refs/pull/1/merge")
    result = world.merge("1", "train/t")
    assert result.returncode == 0, result.stderr
    assert "GitHub has no merge of #1 to compare: not used" in result.stdout
    assert world.merged() == ["1"]


def test_the_head_github_has_for_the_pr_must_be_the_one_it_reports(world: World) -> None:
    world.prs(1)
    world.build_train("train/t", 1)
    world.og("update-ref", "refs/pull/1/head", world.og("rev-parse", "refs/heads/main"))
    result = world.merge("1", "train/t")
    assert result.returncode == 1
    assert "the head of #1 on GitHub (" in result.stderr
    assert "is not the one the PR reports" in result.stderr
    assert world.merged() == []


def test_a_head_that_cant_be_fetched_is_refused(world: World) -> None:
    world.prs(1)
    world.build_train("train/t", 1)
    world.og("update-ref", "-d", "refs/pull/1/head")
    result = world.merge("1", "train/t")
    assert result.returncode == 1
    assert "couldn't fetch the head of #1" in result.stderr
    assert world.merged() == []


def test_a_squash_by_github_that_differs_from_the_merge_here_is_an_incident(
    world: World,
) -> None:
    """The merge is computed here, and GitHub does the squash. If the two ever
    differ, an untested tree is on main: the check after the merge says so."""
    world.prs(1, 2, squash_differs="1")
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert "INCIDENT: an untested tree may have landed on main; stop all merges." in result.stderr
    assert world.merged() == ["1"]
    assert "not merged: #2" in result.stderr


def test_the_merge_script_doesnt_ask_github_whether_a_pr_is_mergeable() -> None:
    text = MERGE.read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "mergeable" not in code
    assert "AC_MERGE_REF_TIMEOUT_SECS" not in text
    assert 'git merge-tree --write-tree --no-messages "$main_before" "$head"' in code


def test_a_merge_by_someone_else_during_the_merge_is_reported_loudly(world: World) -> None:
    world.prs(1, race_in_merge="1")
    world.build_train("train/t", 1)
    result = world.merge("1", "train/t")
    assert result.returncode == 3
    assert result.stderr.startswith(
        "INCIDENT: an untested tree may have landed on main; stop all merges. #1 merged"
    )
    assert "is not the tree CI tested on train/t" in result.stderr
    assert "main moved during the merge" in result.stderr


def _fetching_main_fails_after_the_merge(world: World, times: int) -> Path:
    """The first `times` fetches of main once the merge has moved it fail, as when
    another worktree is updating the same ref. Returns the file that counts them."""
    real = shutil.which("git")
    assert real is not None
    before = world.git("rev-parse", "origin/main")
    count = world.repo.parent / "failed-fetches"
    count.write_text("", encoding="utf-8")
    wrapper = world.repo.parent / "bin" / "git"
    wrapper.write_text(
        "#!/bin/sh\n"
        'case "$1 $*" in fetch*+refs/heads/main:*)\n'
        f'    now=$("{real}" --git-dir="$FAKE_ORIGIN" rev-parse refs/heads/main)\n'
        f'    if [ "$now" != {before} ] && [ "$(wc -l <"{count}")" -lt {times} ]; then\n'
        f'        echo . >>"{count}"; echo "error: cannot lock ref" >&2; exit 1\n'
        "    fi ;;\n"
        "esac\n"
        f'exec "{real}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return count


def test_a_fetch_of_main_that_fails_once_after_a_merge_is_tried_again(world: World) -> None:
    world.prs(1)
    world.build_train("train/t", 1)
    failed = _fetching_main_fails_after_the_merge(world, 1)
    result = world.merge("1", "train/t")
    assert result.returncode == 0, result.stderr
    assert len(failed.read_text(encoding="utf-8").splitlines()) == 1
    assert "with the tested tree" in result.stdout
    assert "INCIDENT" not in result.stderr
    assert "couldn't confirm" not in result.stderr


def test_a_main_that_cant_be_fetched_after_a_merge_stops_without_an_incident(
    world: World,
) -> None:
    """What landed is unknown: everything stops, and git says why. It is no
    finding that main is wrong."""
    world.prs(1, 2)
    failed = _fetching_main_fails_after_the_merge(world, 100)
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert world.merged() == ["1"]
    assert len(failed.read_text(encoding="utf-8").splitlines()) == 4
    said = "couldn't confirm what landed on main; stop all merges. #1 merged"
    assert f"merge-train: stopped: {said}" in result.stderr
    assert "error: cannot lock ref" in result.stdout + result.stderr
    assert "INCIDENT" not in result.stdout + result.stderr
    assert "is not the tree" not in result.stdout + result.stderr
    assert "not merged: #2" in result.stderr


@pytest.mark.parametrize("name", ["main", "feat-1", "train/", "train/a b", "train/../main", "-x"])
def test_only_a_train_branch_can_be_named(world: World, name: str) -> None:
    world.prs(1)
    result = world.merge("1", name)
    assert result.returncode == 2
    assert "is not a train branch" in result.stderr
    assert world.merged() == []


def test_with_a_merge_queue_a_train_branch_is_refused(world: World) -> None:
    world.prs(1, queue=True)
    world.build_train("train/t", 1)
    result = world.merge("1", "train/t")
    assert result.returncode == 1
    assert "merge queue" in result.stderr
    assert world.merged() == []


def test_without_a_train_branch_a_pr_behind_main_is_refused_whatever_github_says(
    world: World,
) -> None:
    """Without the up-to-date rule GitHub calls a stale branch CLEAN."""
    world.prs(1, 2)
    world.build_train("train/t", 1, 2)
    assert world.merge("1", "train/t").returncode == 0
    result = world.merge("2")
    assert result.returncode == 1
    assert "branch is behind main" in result.stderr
    assert world.merged() == ["1"]


def test_a_merge_leaves_a_local_branch_and_its_worktree_alone(world: World) -> None:
    """Whoever works on the PR has its branch checked out in a worktree, perhaps
    with a shell in it. The merge removes the branch on GitHub and nothing else."""
    world.prs(1)
    theirs = world.repo.parent / "their-worktree"
    world.git("worktree", "add", "-q", str(theirs), "feat-1")
    (theirs / "notes.txt").write_text("not committed\n", encoding="utf-8")
    world.build_train("train/t", 1)
    result = world.merge("1", "train/t")
    assert result.returncode == 0, result.stderr
    assert world.merged() == ["1"]
    assert world.git("rev-parse", "--abbrev-ref", "HEAD", cwd=theirs) == "feat-1"
    assert (theirs / "notes.txt").read_text(encoding="utf-8") == "not committed\n"
    assert world.git("rev-parse", "feat-1") == world.state()["prs"]["1"]["head"]
    # On GitHub the branch is gone.
    assert world.og("for-each-ref", "refs/heads/feat-1") == ""
    assert "delete heads/feat-1" in world.calls("delete ")


MACOS = tuple(f"platforms / test (macos-arm64-{half})" for half in ("rust", "python"))
PASSED_ALONE = [*({"name": n, "bucket": "pass"} for n in ("ci-ok", "CodeQL", *MACOS))]


def test_an_up_to_date_pr_still_merges_without_a_train_branch(world: World) -> None:
    world.prs(1)
    _with(world, 1, checks=PASSED_ALONE)
    result = world.merge("1")
    assert result.returncode == 0, result.stderr
    assert world.merged() == ["1"]


def test_a_pr_with_no_macos_run_merges_in_a_batch_and_not_by_itself(world: World) -> None:
    """Its own run left macOS out, as CI does for a pull request a batch can
    test: the batch's run is where it was tested there."""
    world.prs(1, 2)
    alone = world.merge("1")
    assert alone.returncode == 1
    assert "#1 has no macOS result" in alone.stderr
    assert "'just merge-train --batch 1'" in alone.stderr
    assert world.merged() == []
    result = world.train("--batch", "1", "2")
    assert result.returncode == 0, result.stderr
    assert world.merged() == ["1", "2"]


THREAD = {"isResolved": False, "path": "core/src/x.rs", "line": 12, "originalLine": 9}


def test_an_unresolved_review_thread_stops_a_batch_before_anything_is_built(world: World) -> None:
    world.prs(1, 2)
    world.update(threads={"2": [THREAD]})
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert "  core/src/x.rs:12" in result.stderr
    assert "#2 has unresolved review threads" in result.stderr
    _nothing_happened(world)


def test_a_thread_that_opens_during_the_wait_stops_the_batch_before_the_train(
    world: World,
) -> None:
    """Code scanning comments only once its check has run."""
    world.prs(1)
    world.update(late_threads={"1": [THREAD]})
    result = world.train("--batch", "1")
    assert result.returncode == 1
    assert "stopped: #1 is refused" in result.stderr
    _nothing_happened(world)


# -- the browser tests of a train --------------------------------------------------


def _browser_prs(world: World, *numbers: int) -> None:
    world.prs(*numbers, files={n: (f"core/src/x{n}.rs", "x\n") for n in numbers})


@pytest.mark.parametrize(
    "file",
    [
        "runtime-wasm/src/x.rs",
        "runtime/src/x.rs",
        "core/src/x.rs",
        "harness/browser/tests/x.py",
        "scripts/browser-tests.sh",
        "scripts/web.sh",
        "scripts/packaged-page.sh",
        "sdk/web/src/x.ts",
        "relay/src/x.rs",
        "harness/src/x.py",
        "Cargo.lock",
        "rust-toolchain.toml",
    ],
)
def test_a_batch_that_changes_the_browser_member_waits_for_its_browser_tests(
    world: World, file: str
) -> None:
    world.prs(1, files={1: (file, "x\n")})
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    (name,) = [c.split()[2] for c in world.calls("dispatch browser-tests.yml ")]
    assert name.startswith("train/")
    assert "browser-tests: green" in result.stdout
    assert world.calls().index("browser-tests success") < world.calls().index(
        f"just merge 1 {name}"
    )


@pytest.mark.parametrize(
    "file", ["docs/core/x.md", "directory/src/x.rs", "harness/tests/x.py", "runtime-wasm.md"]
)
def test_any_other_batch_starts_no_browser_tests(world: World, file: str) -> None:
    world.prs(1, files={1: (file, "x\n")})
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    assert world.calls("dispatch ") == []
    assert world.calls("browser-tests ") == []


def test_red_browser_tests_keep_the_pr_from_merging(world: World) -> None:
    _browser_prs(world, 1)
    world.update(browser="red")
    result = world.train("--batch", "1")
    assert result.returncode == 1
    assert "#1 fails CI on top of main: https://example.com/runs/browser" in result.stderr
    assert world.merged() == []
    assert world.train_branches() == []
    assert world.calls("cancel ") == []


def test_red_browser_tests_split_the_batch(world: World) -> None:
    world.prs(1, 2, files={2: ("core/src/x.rs", "x\n")})
    world.update(browser="red")
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert "batch split: #1 | #2" in result.stdout
    assert world.merged() == ["1"]


_PASSED = [["chromium", "success"], ["firefox", "success"]]


@pytest.mark.parametrize(
    "jobs",
    [
        [],
        _PASSED,
        [*_PASSED, ["webkit", "skipped"]],
        [*_PASSED, ["webkit", "cancelled"]],
        [*_PASSED, ["webkit", None]],
        "unreadable",
    ],
    ids=["none", "missing", "skipped", "cancelled", "unfinished", "unreadable"],
)
def test_a_successful_run_without_each_engine_passed_is_not_green(
    world: World, jobs: object
) -> None:
    _browser_prs(world, 1)
    world.update(engine_jobs=jobs)
    result = world.train("--batch", "1")
    assert result.returncode == 1
    assert "the batch was not judged" in result.stderr
    assert "browser-tests: green" not in result.stdout
    assert "batch split" not in result.stdout
    assert world.merged() == []
    assert world.train_branches() == []


def test_browser_tests_cut_off_at_their_limit_stop_the_batch_unsplit(world: World) -> None:
    world.prs(1, 2, files={2: ("core/src/x.rs", "x\n")})
    world.update(browser="timeout")
    result = world.train("--batch", "1", "2")
    assert result.returncode == 1
    assert "didn't finish" in result.stderr
    assert "browsers (firefox). No job failed" in result.stderr
    assert "batch split" not in result.stdout
    assert world.merged() == []
    assert world.train_branches() == []
    assert world.calls("rerun ") == []
    assert world.calls("cancel ") == []


def test_a_failed_browser_job_beside_a_cut_off_one_is_red(world: World) -> None:
    _browser_prs(world, 1)
    world.update(browser="red-and-timeout")
    result = world.train("--batch", "1")
    assert result.returncode == 1
    assert "#1 fails CI on top of main" in result.stderr
    assert world.merged() == []


def test_browser_tests_that_cant_be_started_stop_the_batch(world: World) -> None:
    _browser_prs(world, 1)
    world.update(dispatch="refused")
    result = world.train("--batch", "1")
    assert result.returncode == 1
    assert "couldn't start browser-tests" in result.stderr
    assert world.merged() == []
    assert world.train_branches() == []


def test_a_red_ci_run_cancels_the_browser_tests_still_running(world: World) -> None:
    _browser_prs(world, 1)
    world.update(red=[1], browser="pending")
    result = world.train("--batch", "1")
    assert result.returncode == 1
    assert world.calls("cancel ") == ["cancel 77"]
    assert world.merged() == []


def test_browser_tests_that_never_end_time_out_and_are_cancelled(world: World) -> None:
    _browser_prs(world, 1)
    world.update(browser="pending")
    result = world.train("--batch", "1", timeout=3)
    assert result.returncode == 1
    assert "waiting for browser-tests on train/" in result.stderr
    assert world.calls("cancel ") == ["cancel 77"]
    assert world.merged() == []


def test_browser_tests_that_got_no_runner_are_run_again(world: World) -> None:
    _browser_prs(world, 1)
    world.update(browser="unstarted")
    result = world.train("--batch", "1")
    assert result.returncode == 0, result.stderr
    assert world.calls("rerun ") == ["rerun 77 --failed"]
    assert world.merged() == ["1"]
