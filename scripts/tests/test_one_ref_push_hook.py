"""Tests for scripts/hooks/one-ref-push.sh: a push carries one ref, because
the hook runner shows each pre-push hook only the first.

The push's arguments come from AC_PUSH_ARGS in most cases; one test runs the
hook under a real `git push` (through a git hook that does what prek does:
runs ours once, with the first pushed ref and nothing on stdin), and one runs
it with no `git push` above it.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
HOOK = REPO / "scripts" / "hooks" / "one-ref-push.sh"
CONFIG = (REPO / ".pre-commit-config.yaml").read_text(encoding="utf-8")

pytestmark = [
    pytest.mark.skipif(
        not all(shutil.which(tool) for tool in ("bash", "git")), reason="needs bash and git"
    ),
    pytest.mark.timeout(30),
]


def run_hook(
    args: str | None, *, to_ref: str | None = "a" * 40, cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    env = {
        k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "AC_PUSH", "PRE_COMMIT"))
    }
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    if args is not None:
        env["AC_PUSH_ARGS"] = args
    if to_ref is not None:
        env["PRE_COMMIT_TO_REF"] = to_ref
    return subprocess.run(
        ["bash", str(HOOK)], env=env, cwd=cwd, capture_output=True, text=True, check=False
    )


@pytest.mark.parametrize(
    "args",
    [
        "origin",
        "origin\nfeat",
        # The forms this repository's scripts and docs use:
        "-u\norigin\nfeat",  # just pr (scripts/pr.sh)
        "--force-with-lease=refs/heads/feat:0123abc\norigin\nHEAD:refs/heads/feat",  # update-branch
        "--force-with-lease=feat:0123abc\norigin\nfeat",  # the restack in AGENTS.md
        "origin\nHEAD:refs/heads/train/20261213-152809-1-620",  # the merge train
        "origin\nrefs/tags/v0.1.0a8",  # scripts/release-tag.sh
        "--delete\norigin\nold",
        "origin\n:old",
        "--no-verify\n--force\n--atomic\n--set-upstream\norigin\nfeat",
        "-f\n-q\norigin\nfeat",
    ],
)
def test_a_push_of_one_ref_passes(args: str) -> None:
    done = run_hook(args)
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize(
    "args",
    [
        "origin\na\nb",
        "origin\na:x\nb:y",
        "--all\norigin",
        "origin\n--mirror",
        "--tags\norigin",
        "origin\nrefs/heads/*:refs/heads/*",
        "-o\nci.skip\norigin\na",
        "--branches\norigin",
    ],
)
def test_a_push_the_hook_cannot_see_all_of_is_refused(args: str) -> None:
    done = run_hook(args)
    assert done.returncode == 1
    assert "push one branch at a time" in done.stderr


def _configured(tmp_path: Path, *config: tuple[str, str]) -> Path:
    repo = tmp_path / "cfg"
    repo.mkdir()
    env = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "PATH": os.environ["PATH"]}
    subprocess.run(["git", "init", "-q", str(repo)], env=env, check=True)
    for key, value in config:
        subprocess.run(["git", "config", key, value], cwd=repo, env=env, check=True)
    return repo


@pytest.mark.parametrize(
    "config",
    [
        (("push.default", "matching"),),
        (("push.default", "nothing"),),
        (("push.default", "something-new"),),
        (("remote.origin.push", "refs/heads/a"),),
        (("remote.origin.push", "refs/heads/*"),),
        (("remote.origin.mirror", "true"),),
    ],
)
def test_a_configuration_that_pushes_several_refs_is_refused(
    tmp_path: Path, config: tuple[tuple[str, str], ...]
) -> None:
    """With no refspec on the command line git pushes what the configuration
    says, which can be many refs."""
    done = run_hook("origin", cwd=_configured(tmp_path, *config))
    assert done.returncode == 1
    assert "push one branch at a time" in done.stderr


@pytest.mark.parametrize("default", [None, "simple", "current", "upstream", "tracking"])
def test_a_configuration_that_pushes_the_current_branch_passes(
    tmp_path: Path, default: str | None
) -> None:
    config = (("push.default", default),) if default is not None else ()
    done = run_hook("origin", cwd=_configured(tmp_path, *config))
    assert done.returncode == 0, done.stderr


def test_a_refspec_on_the_command_line_overrides_the_configuration(tmp_path: Path) -> None:
    repo = _configured(
        tmp_path, ("push.default", "matching"), ("remote.origin.push", "refs/heads/*")
    )
    assert run_hook("origin\nfeat", cwd=repo).returncode == 0


def test_a_hook_run_by_hand_pushes_nothing_and_passes() -> None:
    assert run_hook(None, to_ref=None).returncode == 0


def test_a_push_whose_git_push_cannot_be_found_is_refused(tmp_path: Path) -> None:
    """Run with no `git push` above it: it can't tell, so it stops. The hook
    is started by a shell that exits, so the push this suite may run under
    (the pre-push fast tier) isn't one of its ancestors."""
    # The grandchild's parent is init (or a subreaper), not this process.
    script = (
        f'( env -u AC_PUSH_ARGS PRE_COMMIT_TO_REF={"a" * 40} bash "{HOOK}" '
        '>"$OUT" 2>&1; echo $? >>"$OUT" ) &'
    )
    out = tmp_path / "hook.out"
    subprocess.run(
        ["setsid", "bash", "-c", script]
        if shutil.which("setsid") is not None
        else ["bash", "-c", script],
        env={**os.environ, "OUT": str(out)},
        check=True,
    )
    for _ in range(100):
        if out.exists() and out.read_text(encoding="utf-8").strip().splitlines()[-1:] == ["1"]:
            break
        time.sleep(0.1)
    text = out.read_text(encoding="utf-8")
    assert text.strip().splitlines()[-1] == "1", text
    assert "no git push found" in text


def _repo(tmp: Path) -> tuple[Path, dict[str, str]]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    work = tmp / "work"
    work.mkdir()

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=work, env=env, capture_output=True, check=True)

    git("init", "-q", "-b", "main")
    for k, v in [("user.name", "T"), ("user.email", "t@example.com"), ("commit.gpgsign", "false")]:
        git("config", k, v)
    subprocess.run(["git", "init", "-q", "--bare", str(tmp / "remote.git")], check=True)
    git("remote", "add", "origin", str(tmp / "remote.git"))
    (work / "f").write_text("base", encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "base")
    git("push", "-q", "origin", "main")
    for branch in ("a", "b"):
        git("checkout", "-q", "-b", branch, "main")
        (work / f"{branch}.txt").write_text(branch, encoding="utf-8")
        git("add", "-A")
        git("commit", "-qm", branch)
    hook = work / ".git" / "hooks" / "pre-push"
    hook.write_text(
        f'#!/bin/sh\nread -r _ sha _ _\nPRE_COMMIT_TO_REF="$sha" bash "{HOOK}" </dev/null\n',
        encoding="utf-8",
    )
    hook.chmod(0o755)
    return work, env


def test_a_real_git_push_of_two_branches_is_refused_and_of_one_is_not(tmp_path: Path) -> None:
    work, env = _repo(tmp_path)

    def push(*refs: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "push", *refs],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    both = push("origin", "a", "b")
    assert both.returncode != 0
    assert "push one branch at a time" in both.stderr
    assert push("origin", "--all").returncode != 0
    assert push("origin", "a").returncode == 0
    assert push("origin", "b").returncode == 0
    # The forms the scripts use, through the same hook.
    head = subprocess.run(
        ["git", "rev-parse", "b"], cwd=work, env=env, capture_output=True, text=True, check=True
    ).stdout.strip()
    for argv in (
        ["-u", "origin", "b"],
        [f"--force-with-lease=refs/heads/b:{head}", "origin", "HEAD:refs/heads/b"],
        ["origin", "HEAD:refs/heads/train/20261213-152809-1-620"],
        ["origin", "--delete", "a"],
        ["origin", ":b"],
    ):
        done = push(*argv)
        assert done.returncode == 0, (argv, done.stderr)


def test_a_real_git_push_with_no_refspec_is_refused_when_the_config_pushes_many(
    tmp_path: Path,
) -> None:
    work, env = _repo(tmp_path)

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args], cwd=work, env=env, capture_output=True, text=True, check=False
        )

    assert git("push", "origin", "a").returncode == 0
    assert git("push", "origin", "b").returncode == 0
    for branch in ("b", "a"):  # new commits on both, so each has something to push
        git("checkout", "-q", branch)
        (work / f"{branch}2.txt").write_text(branch, encoding="utf-8")
        git("add", "-A")
        git("commit", "-qm", f"{branch} again")
    # push.default=matching pushes a and b together.
    matching = git("-c", "push.default=matching", "push", "origin")
    assert matching.returncode != 0
    assert "push one branch at a time" in matching.stderr
    # So does a remote that names several refs, and a mirror.
    git("config", "remote.origin.push", "refs/heads/*")
    assert git("push", "origin").returncode != 0
    git("config", "--unset-all", "remote.origin.push")
    git("config", "remote.origin.mirror", "true")
    assert git("push", "origin").returncode != 0
    git("config", "--unset-all", "remote.origin.mirror")
    # The current branch alone is fine.
    git("config", "push.default", "current")
    assert git("push", "origin").returncode == 0


def test_the_hook_runs_first_among_the_pre_push_hooks() -> None:
    entry = CONFIG.split("id: one-ref-push")[1].split("- id:")[0]
    assert "scripts/hooks/one-ref-push.sh" in entry
    assert "stages: [pre-push]" in entry
    assert CONFIG.index("id: one-ref-push") < CONFIG.index("id: signed-commits")
    assert CONFIG.index("id: one-ref-push") < CONFIG.index("id: fast-tests")
