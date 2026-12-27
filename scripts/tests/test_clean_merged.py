"""Tests for scripts/clean-merged.sh against a local git repository.

A fake `gh` answers `gh pr list --head <branch>` from a JSON file, so a test
says which pull requests GitHub has for each branch. The repositories, branches
and worktrees are real: a test says what is left on disk afterwards.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "clean-merged.sh"
ROOT = SCRIPT.parents[1]
pytestmark = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("git", "jq", "bash")), reason="needs git, jq and bash"
)

FAKE_GH = """#!/usr/bin/env python3
import json, os, sys

args = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as log:
    log.write(" ".join(args) + "\\n")
if os.environ.get("FAKE_GH_FAILS"):
    print("HTTP 502", file=sys.stderr)
    sys.exit(1)
if args[:2] != ["pr", "list"] or "--head" not in args or args[args.index("--state") + 1] != "all":
    print(f"unexpected call: {args}", file=sys.stderr)
    sys.exit(99)
with open(os.environ["FAKE_STATE"], encoding="utf-8") as f:
    state = json.load(f)
answer = state.get(args[args.index("--head") + 1], [])
print(answer if isinstance(answer, str) else json.dumps(answer))
"""


@dataclass
class Repo:
    main: Path
    origin: Path
    env: dict[str, str]
    state_path: Path
    log_path: Path
    prs: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    number: int = 0

    def git(self, *args: str, cwd: Path | None = None) -> str:
        done = subprocess.run(
            ["git", *args],
            cwd=cwd or self.main,
            env=self.env,
            check=True,
            capture_output=True,
            text=True,
        )
        return done.stdout.strip()

    def commit(self, file: str, text: str = "x\n", cwd: Path | None = None) -> str:
        where = cwd or self.main
        (where / file).write_text(text, encoding="utf-8")
        self.git("add", file, cwd=where)
        self.git("commit", "-q", "-m", f"change {file}", cwd=where)
        return self.git("rev-parse", "HEAD", cwd=where)

    def branch(self, name: str, *, worktree: bool = True) -> Path:
        """A branch with one commit of its own, in a worktree beside the main
        checkout unless told otherwise. Returns where it is checked out."""
        where = self.main.parent / "wt" / name.replace("/", "-")
        if worktree:
            where.parent.mkdir(exist_ok=True)
            self.git("worktree", "add", "-q", "-b", name, str(where), "main")
            self.commit(f"{where.name}.txt", cwd=where)
        else:
            self.git("switch", "-q", "-c", name, "main")
            self.commit(f"{name.replace('/', '-')}.txt")
            self.git("switch", "-q", "main")
        return where

    def tip(self, name: str) -> str:
        return self.git("rev-parse", f"refs/heads/{name}")

    def pr(self, name: str, state: str = "MERGED", *, head: str | None = None, **more: Any) -> int:
        """GitHub has a pull request for the branch. A merged one has landed on
        the remote's main as a squash commit of the head's change."""
        self.number += 1
        head = head or self.tip(name)
        merge = None
        if state == "MERGED":
            self.git("fetch", "-q", "origin", "main")
            base = self.git("merge-base", head, "origin/main")
            tree = self.git("merge-tree", "--write-tree", "origin/main", head).splitlines()[0]
            assert base
            squash = self.git(
                "commit-tree", tree, "-p", "origin/main", "-m", f"squash #{self.number}"
            )
            self.git("push", "-q", "origin", f"{squash}:refs/heads/main")
            merge = {"oid": squash}
        entry = {
            "number": self.number,
            "state": state,
            "headRefOid": head,
            "mergeCommit": merge,
            "isCrossRepository": False,
            **more,
        }
        self.prs.setdefault(name, []).append(entry)
        self.state_path.write_text(json.dumps(self.prs), encoding="utf-8")
        return self.number

    def run(
        self, *args: str, cwd: Path | None = None, **env: str
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            cwd=cwd or self.main,
            env={**self.env, **env},
            capture_output=True,
            text=True,
            check=False,
        )

    def branches(self) -> set[str]:
        return set(self.git("for-each-ref", "--format=%(refname:short)", "refs/heads").split())

    def asked(self) -> list[str]:
        if not self.log_path.exists():
            return []
        return self.log_path.read_text(encoding="utf-8").splitlines()


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Repo:
    monkeypatch.setenv("GIT_DIR", "/nonexistent/.git")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text(FAKE_GH, encoding="utf-8")
    gh.chmod(0o755)
    gitconfig = tmp_path / "gitconfig"
    gitconfig.write_text(
        "[user]\n\tname = T\n\temail = t@example.com\n"
        "[commit]\n\tgpgSign = false\n[init]\n\tdefaultBranch = main\n"
        "[gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n",
        encoding="utf-8",
    )
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "GIT_CONFIG_GLOBAL": str(gitconfig),
        "GIT_CONFIG_NOSYSTEM": "1",
        "FAKE_STATE": str(tmp_path / "state.json"),
        "FAKE_LOG": str(tmp_path / "gh.log"),
        # A list of processes with nobody in it, so that what the script does
        # with a worktree nobody is using can be tested on a machine without
        # /proc (macOS), where it removes no worktree at all. The tests about a
        # process in a worktree point it at the real /proc.
        "AC_CLEAN_PROC": str(tmp_path / "no-processes"),
        # Where the build directories' root is made, in place of /tmp.
        "AC_TARGET_PARENT": str(tmp_path / "tmp"),
    }
    (tmp_path / "no-processes").mkdir()
    (tmp_path / "tmp").mkdir()
    origin = tmp_path / "origin.git"
    main = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], env=env, check=True)
    subprocess.run(["git", "init", "-q", str(main)], env=env, check=True)
    (tmp_path / "state.json").write_text("{}", encoding="utf-8")
    r = Repo(main, origin, env, tmp_path / "state.json", tmp_path / "gh.log")
    r.commit("base.txt")
    r.git("remote", "add", "origin", str(origin))
    r.git("push", "-q", "origin", "main")
    return r


def merged(repo: Repo, name: str, *, worktree: bool = True) -> Path:
    """A branch whose pull request merged as it is."""
    where = repo.branch(name, worktree=worktree)
    repo.pr(name)
    return where


# -- what it lists, and that it needs to be asked ------------------------------------


def test_without_yes_it_lists_what_it_would_remove_and_removes_nothing(repo: Repo) -> None:
    where = merged(repo, "feat-1")
    result = repo.run()
    assert result.returncode == 0, result.stderr
    assert "would   remove feat-1 (" in result.stdout
    assert "#1 merged at this commit" in result.stdout
    assert "nothing was removed" in result.stdout
    assert where.is_dir()
    assert "feat-1" in repo.branches()


def test_mine_without_yes_is_still_a_dry_run(repo: Repo) -> None:
    where = merged(repo, "feat-1")
    result = repo.run("--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "would remove 1" in result.stdout
    assert "add --yes" in result.stdout
    assert where.is_dir()
    assert "feat-1" in repo.branches()


def test_yes_without_mine_is_refused(repo: Repo) -> None:
    """Nobody removes everyone's worktrees by leaving the filter out."""
    where = merged(repo, "feat-1")
    result = repo.run("--yes")
    assert result.returncode == 2
    assert "--yes needs --mine PATTERN" in result.stderr
    assert where.is_dir()
    assert "feat-1" in repo.branches()
    assert repo.asked() == []


@pytest.mark.parametrize("args", [("--force",), ("--mine",), ("--mine", ""), ("feat-1",), ("-y",)])
def test_anything_else_on_the_command_line_is_refused(repo: Repo, args: tuple[str, ...]) -> None:
    merged(repo, "feat-1")
    result = repo.run(*args)
    assert result.returncode == 2
    assert "usage: just clean-merged" in result.stderr
    assert "feat-1" in repo.branches()


def test_yes_and_mine_remove_the_branch_and_its_worktree(repo: Repo) -> None:
    where = merged(repo, "feat-1")
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "removed feat-1 (" in result.stdout
    assert "clean-merged: removed 1, kept 0" in result.stdout
    assert not where.exists()
    assert repo.branches() == {"main"}
    assert str(where) not in repo.git("worktree", "list")


def _build_dir_of(repo: Repo, worktree: Path) -> Path:
    """The hook's build directory for the worktree; its root is made, private."""
    out = subprocess.run(
        [str(SCRIPT.parent / "target-dir.sh"), str(worktree)],
        capture_output=True,
        text=True,
        check=True,
        env=repo.env,
    ).stdout.strip()
    return Path(out)


def test_removing_a_worktree_removes_the_build_directory_the_hook_gave_it(repo: Repo) -> None:
    """The pre-push hook builds in a directory derived from the worktree's path,
    tens of gigabytes; it goes with the worktree, and no other does."""
    where = merged(repo, "feat-1")
    cache = _build_dir_of(repo, where)
    other = cache.parent / f"{cache.name}0-not-derived"
    (cache / "debug").mkdir(parents=True)
    (cache / "debug" / "big").write_text("x", encoding="utf-8")
    other.mkdir()
    repo.run("--mine", "feat-*")
    assert cache.is_dir(), "a dry run removes nothing"
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert f"removed its build directory {cache}" in result.stdout
    assert not cache.exists()
    assert other.is_dir(), "only the derived directory goes"
    assert cache.parent.is_dir(), "the root stays"


def _list_of(repo: Repo, where: Path) -> Path:
    return Path(repo.git("rev-parse", "--absolute-git-dir", cwd=where)) / "ac-target-dirs"


def _name_of(worktree: Path) -> str:
    return subprocess.run(
        [str(SCRIPT.parent / "target-dir.sh"), "--name", str(worktree)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _built(directory: Path) -> Path:
    directory.mkdir(parents=True)
    (directory / "artifact").write_text("x", encoding="utf-8")
    return directory


def test_removing_a_worktree_removes_what_the_hook_built_in_a_named_directory(
    repo: Repo, tmp_path: Path
) -> None:
    where = merged(repo, "feat-1")
    shared = (tmp_path / "named").resolve()
    built = _built(shared / _name_of(where))
    beside = _built(shared / "debug")
    _list_of(repo, where).write_text(f"{built}\n{shared / 'gone'}\n", encoding="utf-8")
    result = repo.run("--mine", "feat-1", "--yes")
    assert result.returncode == 0, result.stderr
    assert not built.exists()
    assert beside.exists()
    assert f"removed its build directory {built}" in result.stdout


def test_only_a_directory_with_the_worktrees_own_name_and_checksum_is_removed(
    repo: Repo, tmp_path: Path
) -> None:
    """The list is only a list: whatever else it names stays."""
    where = merged(repo, "feat-1")
    other = repo.branch("feat-2")
    shared = (tmp_path / "named").resolve()
    name = _name_of(where)
    kept = [
        _built(shared / _name_of(other)),
        _built(shared / f"{name.rsplit('-', 1)[0]}-1"),
        _built(shared / "debug"),
        shared,
    ]
    _list_of(repo, where).write_text("".join(f"{d}\n" for d in kept), encoding="utf-8")
    result = repo.run("--mine", "feat-1", "--yes")
    assert result.returncode == 0, result.stderr
    assert not where.exists()
    assert all(d.is_dir() for d in kept)


@pytest.mark.parametrize("link_at", ["the directory", "its parent"])
def test_a_listed_directory_reached_through_a_link_is_not_followed(
    repo: Repo, tmp_path: Path, link_at: str
) -> None:
    where = merged(repo, "feat-1")
    root = tmp_path.resolve()
    name = _name_of(where)
    victim = _built(root / "elsewhere" / name)
    named = root / "named"
    if link_at == "the directory":
        named.mkdir()
        (named / name).symlink_to(victim)
    else:
        named.symlink_to(victim.parent)
    _list_of(repo, where).write_text(f"{named / name}\n", encoding="utf-8")
    result = repo.run("--mine", "feat-1", "--yes")
    assert result.returncode == 0, result.stderr
    assert (victim / "artifact").exists()


def test_a_worktree_that_is_kept_keeps_its_build_directory(repo: Repo) -> None:
    where = merged(repo, "feat-1")
    (where / "scratch.txt").write_text("not committed", encoding="utf-8")
    cache = _build_dir_of(repo, where)
    cache.mkdir()
    repo.run("--yes", "--mine", "feat-*")
    assert where.is_dir()
    assert cache.is_dir()


def test_a_root_that_is_a_symbolic_link_deletes_nothing_through_it(
    repo: Repo, tmp_path: Path
) -> None:
    """Anyone may make a name in /tmp: a link in place of the root must not
    send the deletion somewhere else."""
    where = merged(repo, "feat-1")
    cache = _build_dir_of(repo, where)
    root = cache.parent
    root.rmdir()
    outside = tmp_path / "outside"
    precious = outside / cache.name / "precious.txt"
    precious.parent.mkdir(parents=True)
    precious.write_text("keep", encoding="utf-8")
    root.symlink_to(outside)
    result = repo.run("--yes", "--mine", "feat-*")
    assert precious.read_text(encoding="utf-8") == "keep"
    assert "target-dir: refusing" in result.stderr
    assert "symbolic link" in result.stderr


def test_a_root_others_can_write_deletes_nothing_under_it(repo: Repo) -> None:
    where = merged(repo, "feat-1")
    cache = _build_dir_of(repo, where)
    cache.mkdir()
    cache.parent.chmod(0o777)
    result = repo.run("--yes", "--mine", "feat-*")
    assert cache.is_dir()
    assert "mode is 777" in result.stderr


def test_a_build_directory_that_is_a_link_is_not_followed(repo: Repo, tmp_path: Path) -> None:
    where = merged(repo, "feat-1")
    cache = _build_dir_of(repo, where)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "precious.txt").write_text("keep", encoding="utf-8")
    cache.symlink_to(outside)
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert (outside / "precious.txt").read_text(encoding="utf-8") == "keep"
    assert cache.is_symlink(), "left as it was"


def test_a_merged_branch_without_a_worktree_is_removed_too(repo: Repo) -> None:
    merged(repo, "feat-1", worktree=False)
    result = repo.run("--yes", "--mine", "feat-1")
    assert result.returncode == 0, result.stderr
    assert "removed feat-1:" in result.stdout
    assert repo.branches() == {"main"}


def test_only_what_mine_selects_is_touched_or_even_asked_about(repo: Repo) -> None:
    mine = merged(repo, "ci/mine")
    theirs = merged(repo, "feat/theirs")
    result = repo.run("--yes", "--mine", "ci/*")
    assert result.returncode == 0, result.stderr
    assert not mine.exists()
    assert theirs.is_dir()
    assert repo.branches() == {"main", "feat/theirs"}
    assert "theirs" not in result.stdout
    assert all("--head ci/mine" in call for call in repo.asked())


@pytest.mark.parametrize("pattern", ["{path}", "*/wt/feat-1", "*/feat-?"])
def test_mine_can_name_the_worktrees_path(repo: Repo, pattern: str) -> None:
    where = merged(repo, "feat-1")
    other = merged(repo, "other-2")
    result = repo.run("--yes", "--mine", pattern.format(path=where))
    assert result.returncode == 0, result.stderr
    assert not where.exists()
    assert other.is_dir()
    assert repo.branches() == {"main", "other-2"}


def test_a_worktree_inside_the_main_checkout_is_named_from_there(repo: Repo) -> None:
    inside = repo.main / ".worktrees" / "feat-1"
    inside.parent.mkdir()
    repo.git("worktree", "add", "-q", "-b", "feat-1", str(inside), "main")
    repo.commit("f1.txt", cwd=inside)
    repo.pr("feat-1")
    listed = repo.run("--mine", ".worktrees/*")
    assert "would   remove feat-1 (.worktrees/feat-1)" in listed.stdout
    result = repo.run("--yes", "--mine", ".worktrees/*")
    assert result.returncode == 0, result.stderr
    assert not inside.exists()


def test_several_patterns_add_up(repo: Repo) -> None:
    merged(repo, "a-1")
    merged(repo, "b-1")
    merged(repo, "c-1")
    result = repo.run("--yes", "--mine", "a-*", "--mine", "b-*")
    assert result.returncode == 0, result.stderr
    assert repo.branches() == {"main", "c-1"}


# -- which branches count as merged -------------------------------------------------


def test_a_branch_with_no_pull_request_is_kept(repo: Repo) -> None:
    where = repo.branch("feat-1")
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "keep    feat-1 (" in result.stdout
    assert "no merged pull request" in result.stdout
    assert where.is_dir()


def test_in_a_plain_listing_unmerged_branches_are_not_mentioned(repo: Repo) -> None:
    repo.branch("wip-1")
    merged(repo, "feat-1")
    result = repo.run()
    assert "wip-1" not in result.stdout
    assert "feat-1" in result.stdout


@pytest.mark.parametrize("state", ["OPEN", "CLOSED"])
def test_a_pull_request_that_didnt_merge_keeps_the_branch(repo: Repo, state: str) -> None:
    where = repo.branch("feat-1")
    repo.pr("feat-1", state)
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert where.is_dir()
    assert "feat-1" in repo.branches()


def test_a_branch_merged_once_and_open_again_is_kept(repo: Repo) -> None:
    """The name was used for a PR that merged, and the branch has a new one open."""
    where = merged(repo, "feat-1")
    repo.pr("feat-1", "OPEN")
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "it has an open pull request (#2)" in result.stdout
    assert where.is_dir()
    assert "feat-1" in repo.branches()


def test_a_forks_merged_pull_request_of_the_same_branch_name_doesnt_count(repo: Repo) -> None:
    where = repo.branch("feat-1")
    repo.pr("feat-1", "MERGED", isCrossRepository=True)
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "no merged pull request" in result.stdout
    assert where.is_dir()


def test_when_github_cant_be_asked_everything_is_kept(repo: Repo) -> None:
    where = merged(repo, "feat-1")
    result = repo.run("--yes", "--mine", "feat-*", FAKE_GH_FAILS="1")
    assert result.returncode == 0, result.stderr
    assert "couldn't ask GitHub about its pull requests" in result.stdout
    assert where.is_dir()
    assert "feat-1" in repo.branches()


def test_an_answer_that_cant_be_read_keeps_the_branch(repo: Repo) -> None:
    where = merged(repo, "feat-1")
    repo.state_path.write_text(json.dumps({"feat-1": "not json at all"}), encoding="utf-8")
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "couldn't read GitHub's answer" in result.stdout
    assert where.is_dir()


def test_a_list_that_may_be_cut_off_keeps_the_branch(repo: Repo) -> None:
    where = merged(repo, "feat-1")
    one = repo.prs["feat-1"][0]
    repo.state_path.write_text(json.dumps({"feat-1": [one] * 50}), encoding="utf-8")
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "the list may be cut off" in result.stdout
    assert where.is_dir()


# -- nothing unpushed is lost ---------------------------------------------------------


def test_a_commit_made_after_the_merge_keeps_the_branch(repo: Repo) -> None:
    where = merged(repo, "feat-1")
    later = repo.commit("more.txt", cwd=where)
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "it has commits that are not in its merged pull request" in result.stdout
    assert where.is_dir()
    assert repo.tip("feat-1") == later


def test_a_branch_behind_the_merged_head_is_removed(repo: Repo) -> None:
    """Someone else pushed more to the PR: everything here is in what merged."""
    where = repo.branch("feat-1")
    local = repo.tip("feat-1")
    tree = repo.git("rev-parse", f"{local}^{{tree}}")
    newer = repo.git("commit-tree", tree, "-p", local, "-m", "pushed from elsewhere")
    repo.pr("feat-1", head=newer)
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "#1 merged with this commit in it" in result.stdout
    assert not where.exists()


def test_a_branch_the_train_rebased_before_merging_is_removed(repo: Repo) -> None:
    """The merge train rebases what the remote has, on a branch of its own: the
    local branch keeps the commits of before, with the same change in them."""
    where = repo.branch("feat-1")
    repo.commit("main-moved.txt")
    repo.git("push", "-q", "origin", "main")
    # The same change on the new main, as the train pushed and merged it.
    repo.git("switch", "-q", "--detach", "main")
    repo.git("cherry-pick", repo.tip("feat-1"))
    rebased = repo.git("rev-parse", "HEAD")
    repo.git("switch", "-q", "main")
    assert rebased != repo.tip("feat-1")
    repo.pr("feat-1", head=rebased)
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "#1 merged the same change" in result.stdout
    assert not where.exists()


def test_a_commit_that_only_changes_whitespace_is_still_a_commit_to_keep(repo: Repo) -> None:
    """After the merge someone re-indents a line of Python on the branch, which
    changes what the code does. A comparison that passes over whitespace would
    call the branch merged and delete the commit with it."""
    where = repo.branch("feat-1")
    (where / "code.py").write_text("if ready:\n    start()\nreport()\n", encoding="utf-8")
    repo.git("add", "code.py", cwd=where)
    repo.git("commit", "-q", "-m", "add code", cwd=where)
    repo.pr("feat-1")
    (where / "code.py").write_text("if ready:\n    start()\n    report()\n", encoding="utf-8")
    repo.git("commit", "-q", "-am", "report only when ready", cwd=where)
    unpushed = repo.tip("feat-1")
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "it has commits that are not in its merged pull request" in result.stdout
    assert where.is_dir()
    assert repo.tip("feat-1") == unpushed


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("a = 1\n", "a = 1 \n"),
        ("a = 1\n", "a  =  1\n"),
        ("a = 1\n", "a = 1\n\n"),
        ("\ta = 1\n", "    a = 1\n"),
        ("a = 1\n", "a = 1\r\n"),
    ],
    ids=["trailing-space", "inner-spaces", "blank-line", "tab-to-spaces", "line-ending"],
)
def test_no_difference_in_whitespace_is_passed_over(repo: Repo, before: str, after: str) -> None:
    where = repo.branch("feat-1")
    (where / "data.txt").write_bytes(before.encode())
    repo.git("add", "data.txt", cwd=where)
    repo.git("commit", "-q", "-m", "add data", cwd=where)
    repo.pr("feat-1")
    (where / "data.txt").write_bytes(after.encode())
    repo.git("commit", "-q", "-am", "whitespace", cwd=where)
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "it has commits that are not in its merged pull request" in result.stdout
    assert where.is_dir()
    assert "feat-1" in repo.branches()


def test_a_git_that_cant_compare_changes_exactly_keeps_the_branch(repo: Repo) -> None:
    """`git patch-id --verbatim` is what compares without passing over whitespace.
    Where git hasn't got it, a rebased branch is kept, not compared loosely."""
    where = repo.branch("feat-1")
    repo.commit("main-moved.txt")
    repo.git("push", "-q", "origin", "main")
    repo.git("switch", "-q", "--detach", "main")
    repo.git("cherry-pick", repo.tip("feat-1"))
    rebased = repo.git("rev-parse", "HEAD")
    repo.git("switch", "-q", "main")
    repo.pr("feat-1", head=rebased)
    real = shutil.which("git")
    assert real is not None
    wrapper = repo.main.parent / "bin" / "git"
    wrapper.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = patch-id ]; then echo "error: unknown option verbatim" >&2; exit 129; fi\n'
        f'exec "{real}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "it has commits that are not in its merged pull request" in result.stdout
    assert where.is_dir()
    assert "feat-1" in repo.branches()


def test_a_branch_with_another_change_than_the_one_that_merged_is_kept(repo: Repo) -> None:
    where = repo.branch("feat-1")
    repo.git("switch", "-q", "--detach", "main")
    other = repo.commit("something-else.txt")
    repo.git("switch", "-q", "main")
    repo.pr("feat-1", head=other)
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "it has commits that are not in its merged pull request" in result.stdout
    assert where.is_dir()
    assert "feat-1" in repo.branches()


# -- a worktree that is in use ---------------------------------------------------------


@pytest.mark.parametrize("kind", ["modified", "staged", "untracked"])
def test_a_worktree_with_work_in_it_is_kept(repo: Repo, kind: str) -> None:
    where = merged(repo, "feat-1")
    if kind == "untracked":
        (where / "notes.txt").write_text("mine\n", encoding="utf-8")
    else:
        (where / "feat-1.txt").write_text("edited\n", encoding="utf-8")
        if kind == "staged":
            repo.git("add", "feat-1.txt", cwd=where)
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "it has uncommitted changes or untracked files" in result.stdout
    assert where.is_dir()
    assert "feat-1" in repo.branches()
    assert "clean-merged: removed 0, kept 1" in result.stdout


@pytest.mark.parametrize("marker", ["MERGE_HEAD", "rebase-merge", "CHERRY_PICK_HEAD"])
def test_a_worktree_with_an_operation_under_way_is_kept(repo: Repo, marker: str) -> None:
    where = merged(repo, "feat-1")
    git_dir = Path(repo.git("rev-parse", "--absolute-git-dir", cwd=where))
    if marker == "rebase-merge":
        (git_dir / marker).mkdir()
    else:
        (git_dir / marker).write_text(repo.tip("feat-1") + "\n", encoding="utf-8")
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert where.is_dir()
    assert "feat-1" in repo.branches()


needs_proc = pytest.mark.skipif(not Path("/proc/self/cwd").exists(), reason="needs /proc")


def table_of(repo: Repo, *pids: int) -> str:
    """A list of processes with these in it and no other. Each entry is the
    machine's own, so the script reads a real working directory, in a time that
    doesn't grow with what else the machine runs."""
    table = repo.main.parent / "processes"
    table.mkdir()
    for pid in pids:
        (table / str(pid)).symlink_to(f"/proc/{pid}")
    return str(table)


#: For the tests whose subject is the machine's own /proc: the script reads every
#: process there, 9 s of it for 900 processes at a load of 90.
reads_the_machines_proc = pytest.mark.timeout(60)


@needs_proc
@pytest.mark.parametrize("below", [False, True], ids=["in-it", "in-a-directory-of-it"])
def test_a_worktree_some_process_is_working_in_is_kept(repo: Repo, below: bool) -> None:
    """A shell sitting in it, or a build running there."""
    where = merged(repo, "feat-1")
    cwd = where
    if below:
        cwd = where / "target"
        (where / ".gitignore").write_text("/target/\n", encoding="utf-8")
        repo.git("add", ".gitignore", cwd=where)
        repo.git("commit", "-q", "-m", "ignore", cwd=where)
        repo.prs.clear()
        repo.pr("feat-1")
        cwd.mkdir()
    sitting = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], cwd=cwd)
    try:
        table = table_of(repo, os.getpid(), sitting.pid)
        result = repo.run("--yes", "--mine", "feat-*", AC_CLEAN_PROC=table)
    finally:
        sitting.kill()
        sitting.wait()
    assert result.returncode == 0, result.stderr
    assert f"process {sitting.pid} has it as its working directory" in result.stdout
    assert where.is_dir()
    assert "feat-1" in repo.branches()


@needs_proc
def test_once_the_process_has_gone_the_worktree_goes(repo: Repo) -> None:
    where = merged(repo, "feat-1")
    sitting = subprocess.Popen([sys.executable, "-c", "pass"], cwd=where)
    sitting.wait()
    table = table_of(repo, os.getpid(), sitting.pid)
    result = repo.run("--yes", "--mine", "feat-*", AC_CLEAN_PROC=table)
    assert result.returncode == 0, result.stderr
    assert not where.exists()


WARNING = "clean-merged: WARNING: AC_CLEAN_PROC is set: looking for processes in"


def _run_with(repo: Repo, override: str | None, *args: str) -> subprocess.CompletedProcess[str]:
    """The script with AC_CLEAN_PROC as given, or without it."""
    env = {k: v for k, v in repo.env.items() if k != "AC_CLEAN_PROC"}
    if override is not None:
        env["AC_CLEAN_PROC"] = override
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        cwd=repo.main,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("args", [(), ("--mine", "feat-*"), ("--yes", "--mine", "feat-*")])
def test_reading_processes_from_somewhere_else_is_said_on_every_run(
    repo: Repo, args: tuple[str, ...]
) -> None:
    """AC_CLEAN_PROC replaces /proc, which is where the check for a process in a
    worktree looks: left in someone's environment it would turn that check off."""
    merged(repo, "feat-1")
    result = repo.run(*args)
    assert result.returncode == 0, result.stderr
    assert WARNING in result.stderr
    assert repo.env["AC_CLEAN_PROC"] in result.stderr
    assert "not in /proc" in result.stderr
    assert "A worktree a process is working in may be removed" in result.stderr


@needs_proc
@reads_the_machines_proc
@pytest.mark.parametrize("override", [None, ""], ids=["unset", "set-to-nothing"])
def test_without_the_override_there_is_no_warning_and_proc_is_read(
    repo: Repo, override: str | None
) -> None:
    where = merged(repo, "feat-1")
    sitting = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], cwd=where)
    try:
        result = _run_with(repo, override, "--yes", "--mine", "feat-*")
    finally:
        sitting.kill()
        sitting.wait()
    assert result.returncode == 0, result.stderr
    assert "AC_CLEAN_PROC" not in result.stderr
    assert f"process {sitting.pid} has it as its working directory" in result.stdout
    assert where.is_dir()


@pytest.mark.parametrize("kind", ["missing", "a-file"])
@pytest.mark.parametrize("args", [(), ("--yes", "--mine", "feat-*")], ids=["listing", "removing"])
def test_an_override_that_names_no_directory_is_refused(
    repo: Repo, kind: str, args: tuple[str, ...]
) -> None:
    """Nothing is listed and nothing is removed: a typo there must not read as
    "no process anywhere"."""
    where = merged(repo, "feat-1")
    target = repo.main.parent / "not-a-proc"
    if kind == "a-file":
        target.write_text("", encoding="utf-8")
    result = _run_with(repo, str(target), *args)
    assert result.returncode == 2
    assert f"AC_CLEAN_PROC is set to '{target}', which is not a directory" in result.stderr
    assert result.stdout == ""
    assert where.is_dir()
    assert "feat-1" in repo.branches()
    assert repo.asked() == []


@needs_proc
@reads_the_machines_proc
def test_on_this_machines_own_proc_a_worktree_nobody_is_in_goes(repo: Repo) -> None:
    """With the real list of processes, none of which is in the worktree."""
    where = merged(repo, "feat-1")
    result = repo.run("--yes", "--mine", "feat-*", AC_CLEAN_PROC="/proc")
    assert result.returncode == 0, result.stderr
    assert not where.exists()


@pytest.mark.skipif(Path("/proc").is_dir(), reason="this machine has /proc")
def test_where_processes_cant_be_looked_at_no_worktree_is_removed(repo: Repo) -> None:
    """On a machine without /proc (macOS): nothing says who is in a worktree."""
    where = merged(repo, "feat-1")
    merged(repo, "feat-2", worktree=False)
    result = _run_with(repo, None, "--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "can't tell whether a process is in it (no /proc)" in result.stdout
    assert where.is_dir()
    # A branch nobody has checked out has no working directory to be in.
    assert repo.branches() == {"main", "feat-1"}


# -- what is never removed -------------------------------------------------------------


def test_main_and_the_main_checkout_are_never_removed(repo: Repo) -> None:
    repo.pr("main")
    result = repo.run("--yes", "--mine", "*")
    assert result.returncode == 0, result.stderr
    assert repo.main.is_dir()
    assert "main" in repo.branches()
    assert "main" not in result.stdout.replace("clean-merged", "")


def test_a_merged_branch_checked_out_in_the_main_checkout_is_kept(repo: Repo) -> None:
    merged(repo, "feat-1", worktree=False)
    repo.git("switch", "-q", "feat-1")
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert "it is the main checkout" in result.stdout
    assert "feat-1" in repo.branches()
    assert repo.main.is_dir()


def test_the_checkout_it_runs_in_is_kept(repo: Repo) -> None:
    where = merged(repo, "feat-1")
    result = repo.run("--yes", "--mine", "feat-*", cwd=where)
    assert result.returncode == 0, result.stderr
    assert "it is the checkout this runs in" in result.stdout
    assert where.is_dir()
    assert "feat-1" in repo.branches()


def test_the_remote_is_never_touched(repo: Repo) -> None:
    where = merged(repo, "feat-1")
    repo.git("push", "-q", "origin", "feat-1", cwd=where)
    before = repo.git("ls-remote", "origin")
    result = repo.run("--yes", "--mine", "feat-*")
    assert result.returncode == 0, result.stderr
    assert not where.exists()
    assert repo.git("ls-remote", "origin") == before


def test_the_script_forces_nothing_and_merges_nothing() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    for banned in (
        "--force",
        "git push",
        "gh pr merge",
        "gh api",
        "reset --hard",
    ):
        assert banned not in code
    assert 'git worktree remove "$path"' in code
    # The one deletion beyond git's own: a worktree's build directory, at idle
    # priority, and only one that is a name and a checksum directly under the
    # per-user root target-dir.sh finds safe (the test that guards it).
    removals = [line.strip() for line in code.splitlines() if re.search(r"\brm\b", line)]
    assert removals == [
        'nice -n 19 ionice -c3 rm -rf -- "$dir"',
        'nice -n 19 rm -rf -- "$dir"',
    ]
    assert (
        r'[[ "$dir" == "$root"/* && "${dir#"$root"/}" =~ ^[^/]+-[0-9]+$ && -d "$dir" '
        r'&& ! -L "$dir" && -O "$dir" ]]'
    ) in code


def test_the_recipe_and_its_docs_exist() -> None:
    justfile = (ROOT / "justfile").read_text(encoding="utf-8")
    assert "clean-merged *args:" in justfile
    assert "scripts/clean-merged.sh {{ args }}" in justfile
    assert "just clean-merged" in (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
