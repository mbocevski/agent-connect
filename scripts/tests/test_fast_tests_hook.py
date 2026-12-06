"""Tests for scripts/hooks/fast-tests.sh: the pre-push fast tier, and the one
push that doesn't run it, a branch only rebased onto main.

A real repository with a bare remote; a fake `just` on PATH says whether the
tests were run. Whatever isn't established runs them.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
HOOK = REPO / "scripts" / "hooks" / "fast-tests.sh"
CONFIG = (REPO / ".pre-commit-config.yaml").read_text(encoding="utf-8")

pytestmark = [
    pytest.mark.skipif(
        not all(shutil.which(tool) for tool in ("bash", "git")), reason="needs bash and git"
    ),
    pytest.mark.timeout(20),
]

FAKE_JUST = """#!/bin/sh
echo "just $*" >>"$JUST_LOG"
echo "the tests' own output"
exit "${JUST_STATUS:-0}"
"""


@dataclass
class Pushed:
    """A branch, `feat`, with two commits of its own, as the remote has it, and
    main moved on since by one commit that touches another file."""

    tmp: Path
    work: Path
    old: str

    def git(self, *args: str, check: bool = True) -> str:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        return subprocess.run(
            ["git", *args], cwd=self.work, env=env, capture_output=True, text=True, check=check
        ).stdout.strip()

    def write(self, rel: str, text: str) -> None:
        path = self.work / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def commit(self, rel: str, text: str, subject: str) -> str:
        self.write(rel, text)
        self.git("add", "-A")
        self.git("commit", "-qm", subject)
        return self.git("rev-parse", "HEAD")

    def head(self) -> str:
        return self.git("rev-parse", "HEAD")

    def rebase(self) -> str:
        """`feat` rebased onto the remote's main: the commits are made again."""
        self.git("rebase", "-q", "--force-rebase", "origin/main")
        return self.head()

    def hook(
        self, *, old: str | None = None, new: str | None = None, **env: str
    ) -> subprocess.CompletedProcess[str]:
        """The hook, as the runner starts it for a push of HEAD to `feat`."""
        full = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "PRE_COMMIT_"))}
        full |= {
            "PATH": f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "JUST_LOG": str(self.tmp / "just.log"),
            "AC_SUITE_LOCK": str(self.tmp / "suite.lock"),
            "PRE_COMMIT_FROM_REF": self.old if old is None else old,
            "PRE_COMMIT_TO_REF": self.head() if new is None else new,
            "PRE_COMMIT_REMOTE_BRANCH": "refs/heads/feat",
            "PRE_COMMIT_REMOTE_NAME": "origin",
        }
        full |= env
        full = {k: v for k, v in full.items() if v != "<unset>"}
        return subprocess.run(
            ["bash", str(HOOK)],
            cwd=self.work,
            env=full,
            capture_output=True,
            text=True,
            check=False,
        )

    def tested(self) -> bool:
        log = self.tmp / "just.log"
        ran = log.exists() and log.read_text(encoding="utf-8") == "just test\n"
        assert ran or not log.exists()
        return ran


@pytest.fixture
def pushed(tmp_path: Path) -> Pushed:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    just = bin_dir / "just"
    just.write_text(FAKE_JUST, encoding="utf-8")
    just.chmod(0o755)
    work = tmp_path / "work"
    repo = Pushed(tmp_path, work, "")
    work.mkdir()
    subprocess.run(
        ["git", "init", "-q", "--bare", "--initial-branch=main", str(tmp_path / "origin.git")],
        check=True,
    )
    repo.git("init", "-q", "--initial-branch=main")
    for key, value in {
        "user.name": "Test",
        "user.email": "test@example.test",
        "commit.gpgsign": "false",
        "core.hooksPath": os.devnull,
    }.items():
        repo.git("config", key, value)
    repo.commit("base.txt", "base\n", "chore: base")
    repo.git("remote", "add", "origin", str(tmp_path / "origin.git"))
    repo.git("push", "-q", "origin", "main")
    repo.git("switch", "-qc", "feat")
    repo.commit("a.txt", "one\ntwo\nthree\n", "feat: a")
    repo.commit("b.txt", "b\n", "feat: b")
    repo.git("push", "-q", "origin", "feat")
    repo.old = repo.head()
    repo.git("switch", "-q", "main")
    repo.commit("other.txt", "other\n", "feat: something else on main")
    repo.git("push", "-q", "origin", "main")
    repo.git("switch", "-q", "feat")
    repo.git("fetch", "-q", "origin")
    return repo


# -- the push that skips ---------------------------------------------------------------


def test_a_branch_only_rebased_onto_main_skips_the_fast_tier_and_says_so(pushed: Pushed) -> None:
    new = pushed.rebase()
    assert new != pushed.old
    result = pushed.hook()
    assert result.returncode == 0, result.stderr
    assert not pushed.tested()
    assert (
        f"fast-tests: skipped the fast tier: {new[:12]} is {pushed.old[:12]} rebased onto "
        "origin/main, 2 commit(s), each the same change to the byte."
    ) in result.stdout
    assert f"CI runs it on {new[:12]}" in result.stdout


def test_commits_made_again_with_other_messages_and_dates_are_the_same_change(
    pushed: Pushed,
) -> None:
    """Re-signed, reworded: what the tests see is the same."""
    pushed.rebase()
    pushed.git(
        "commit", "-q", "--amend", "-m", "feat: b, reworded", "--date", "2020-01-01T00:00:00"
    )
    result = pushed.hook()
    assert result.returncode == 0, result.stderr
    assert not pushed.tested()


# -- every other push runs it ----------------------------------------------------------


def _ran(pushed: Pushed, result: subprocess.CompletedProcess[str], why: str) -> None:
    assert result.returncode == 0, result.stdout + result.stderr
    assert pushed.tested(), result.stdout
    assert f"fast-tests: running the fast tier: {why}" in result.stdout
    assert "skipped" not in result.stdout


def test_an_ordinary_push_of_new_work_runs_it(pushed: Pushed) -> None:
    new = pushed.commit("c.txt", "c\n", "feat: c")
    _ran(pushed, pushed.hook(), "the push adds commits to what the remote has")
    assert new == pushed.head()


def test_new_work_on_a_branch_that_is_on_main_already_runs_it(pushed: Pushed) -> None:
    """On top of main, with every earlier commit as it was: all that is new is
    the commit on top, and that is what has never been tested."""
    pushed.rebase()
    pushed.git("push", "-qf", "origin", "feat")
    pushed.old = pushed.head()
    pushed.commit("c.txt", "c\n", "feat: c")
    _ran(pushed, pushed.hook(), "the push adds commits to what the remote has")


def test_a_rebase_with_one_more_commit_runs_it(pushed: Pushed) -> None:
    pushed.rebase()
    pushed.commit("c.txt", "c\n", "feat: c")
    _ran(pushed, pushed.hook(), "the branch has other commits than it had")


def test_a_rebase_that_dropped_a_commit_runs_it(pushed: Pushed) -> None:
    pushed.git("reset", "-q", "--hard", "HEAD~1")
    pushed.rebase()
    _ran(pushed, pushed.hook(), "the branch has other commits than it had")


def test_a_rebase_that_squashed_the_commits_runs_it(pushed: Pushed) -> None:
    pushed.rebase()
    pushed.git("reset", "-q", "--soft", "origin/main")
    pushed.git("commit", "-qm", "feat: a and b")
    _ran(pushed, pushed.hook(), "the branch has other commits than it had")


@pytest.mark.parametrize(
    ("text", "what"),
    [
        ("one\ntwo\nthree\nfour\n", "a line more"),
        ("one\ntwo \nthree\n", "a space at the end of a line"),
        ("one\n\ttwo\nthree\n", "a tab for nothing"),
        ("one\r\ntwo\nthree\n", "a line ending"),
        ("one\ntwo\nthree", "no newline at the end"),
    ],
)
def test_a_rebase_with_any_edit_however_small_runs_it(pushed: Pushed, text: str, what: str) -> None:
    pushed.rebase()
    pushed.git("reset", "-q", "--hard", "HEAD~1")
    pushed.write("a.txt", text)
    pushed.git("add", "-A")
    pushed.git("commit", "-q", "--amend", "--no-edit")
    pushed.commit("b.txt", "b\n", "feat: b")
    result = pushed.hook()
    assert pushed.tested(), what
    assert "is not the change" in result.stdout


def test_a_rebase_that_needed_a_conflict_resolved_runs_it(pushed: Pushed) -> None:
    pushed.git("switch", "-q", "main")
    pushed.commit("a.txt", "one\nTWO\nthree\n", "feat: main changes a line of a.txt too")
    pushed.git("push", "-q", "origin", "main")
    pushed.git("switch", "-q", "feat")
    pushed.git("fetch", "-q", "origin")
    pushed.git("rebase", "-q", "origin/main", check=False)
    pushed.write("a.txt", "one\nTWO and two\nthree\n")
    pushed.git("add", "-A")
    pushed.git("-c", "core.editor=true", "rebase", "--continue")
    result = pushed.hook()
    assert pushed.tested()
    assert "is not the change" in result.stdout


def test_commits_in_another_order_run_it(pushed: Pushed) -> None:
    a, b = pushed.git("rev-list", "--reverse", "main~1..feat").split()[-2:]
    pushed.git("reset", "-q", "--hard", "origin/main")
    pushed.git("cherry-pick", b)
    pushed.git("cherry-pick", a)
    result = pushed.hook()
    assert pushed.tested()
    assert "is not the change" in result.stdout


def test_a_branch_with_a_merge_commit_runs_it(pushed: Pushed) -> None:
    pushed.rebase()
    pushed.git("switch", "-qc", "side", "HEAD~1")
    pushed.commit("side.txt", "side\n", "feat: on a side branch")
    pushed.git("switch", "-q", "feat")
    pushed.git("merge", "-q", "--no-ff", "-m", "merge side", "side")
    _ran(pushed, pushed.hook(), "the branch has a merge commit")


def test_main_merged_into_the_branch_is_not_a_rebase(pushed: Pushed) -> None:
    pushed.git("merge", "-q", "--no-ff", "-m", "merge main", "origin/main")
    _ran(pushed, pushed.hook(), "the push adds commits to what the remote has")


def test_a_commit_whose_change_cant_be_identified_runs_it(pushed: Pushed) -> None:
    """A commit that changes nothing has no patch to compare: two of them are
    not "the same change", they are no evidence at all."""
    pushed.git("commit", "-qm", "chore: nothing", "--allow-empty")
    pushed.git("push", "-q", "origin", "feat")
    pushed.old = pushed.head()
    pushed.rebase()
    result = pushed.hook()
    assert pushed.tested(), result.stdout
    assert "can't be compared" in result.stdout
    assert "skipped" not in result.stdout


def test_a_rebase_onto_something_other_than_the_remotes_main_runs_it(pushed: Pushed) -> None:
    pushed.git("switch", "-qc", "elsewhere", "main~1")
    pushed.commit("else.txt", "else\n", "feat: not on main")
    pushed.git("switch", "-q", "feat")
    pushed.git("rebase", "-q", "--force-rebase", "elsewhere")
    _ran(pushed, pushed.hook(), "the branch is not on top of origin/main")


def test_a_new_branch_runs_it(pushed: Pushed) -> None:
    pushed.rebase()
    _ran(pushed, pushed.hook(old="<unset>"), "the branch is new on the remote")
    (pushed.tmp / "just.log").unlink()
    _ran(pushed, pushed.hook(old="0" * 40), "the branch is new on the remote")


def test_a_new_branch_is_new_whatever_commit_the_runner_names_for_it(pushed: Pushed) -> None:
    """For a branch the remote doesn't have, the hook runner gives the nearest
    ancestor some other branch there has. Here that is the tip of `feat` as the
    remote has it, and the new branch is `feat` rebased: the very commits a
    rebase of `feat` would push, under another name."""
    pushed.rebase()
    pushed.git("switch", "-qc", "feat-again")
    for named in (pushed.old, pushed.git("rev-parse", "origin/main")):
        result = pushed.hook(old=named, PRE_COMMIT_REMOTE_BRANCH="refs/heads/feat-again")
        _ran(pushed, result, "the branch is new on the remote")
        (pushed.tmp / "just.log").unlink()


def test_a_branch_someone_else_pushed_to_since_runs_it(pushed: Pushed) -> None:
    """The commit the push replaces is not the one this repository last saw on
    the remote's branch: what was tested there is not known."""
    stale = pushed.old
    pushed.commit("d.txt", "d\n", "feat: pushed from elsewhere")
    pushed.git("push", "-q", "origin", "feat")
    pushed.git("reset", "-q", "--hard", stale)
    pushed.rebase()
    result = pushed.hook(old=stale)
    assert pushed.tested(), result.stdout
    assert "is not the commit this repository last saw there" in result.stdout
    assert "skipped" not in result.stdout


def test_the_commit_of_another_branch_named_as_the_remotes_runs_it(pushed: Pushed) -> None:
    """Two branches with the same two changes: the push to one is judged against
    that one, not against the other."""
    pushed.git("push", "-q", "origin", f"{pushed.old}:refs/heads/twin")
    pushed.git("fetch", "-q", "origin")
    pushed.commit("e.txt", "e\n", "feat: only on feat")
    pushed.git("push", "-q", "origin", "feat")
    moved = pushed.head()
    pushed.git("reset", "-q", "--hard", pushed.old)
    pushed.rebase()
    twin = pushed.git("rev-parse", "origin/twin")
    assert twin == pushed.old != moved
    result = pushed.hook(old=twin)
    assert pushed.tested(), result.stdout
    assert "skipped" not in result.stdout


@pytest.mark.parametrize(
    ("env", "why"),
    [
        ({"PRE_COMMIT_TO_REF": "<unset>"}, "what is pushed isn't known"),
        ({"PRE_COMMIT_TO_REF": "HEAD"}, "what is pushed isn't known"),
        ({"PRE_COMMIT_FROM_REF": "origin/feat"}, "the branch is new on the remote"),
        ({"PRE_COMMIT_FROM_REF": "f" * 40}, "is not in this repository"),
        ({"PRE_COMMIT_REMOTE_BRANCH": "refs/heads/main"}, "not a push to a branch"),
        ({"PRE_COMMIT_REMOTE_BRANCH": "refs/tags/v1"}, "not a push to a branch"),
        ({"PRE_COMMIT_REMOTE_BRANCH": "<unset>"}, "not a push to a branch"),
        ({"PRE_COMMIT_REMOTE_NAME": "<unset>"}, "the remote isn't known"),
        ({"PRE_COMMIT_REMOTE_NAME": "../x"}, "the remote isn't known"),
        ({"PRE_COMMIT_REMOTE_NAME": "elsewhere"}, "there is no elsewhere/main here"),
    ],
)
def test_anything_that_cant_be_established_runs_it(
    pushed: Pushed, env: dict[str, str], why: str
) -> None:
    pushed.rebase()
    result = pushed.hook(**env)
    assert pushed.tested(), result.stdout
    assert why in result.stdout
    assert "skipped" not in result.stdout


def test_a_push_of_something_other_than_what_is_checked_out_runs_it(pushed: Pushed) -> None:
    new = pushed.rebase()
    pushed.git("switch", "-q", "main")
    _ran(pushed, pushed.hook(new=new), "what is pushed is not what is checked out")


def test_the_same_changes_on_a_branch_that_was_never_that_one_run_it(pushed: Pushed) -> None:
    """The remote's commit has to be an ancestor story of its own: a commit with
    no history in common with main can't be compared."""
    pushed.rebase()
    pushed.git("checkout", "-q", "--orphan", "lonely")
    pushed.git("commit", "-qm", "chore: alone")
    lonely = pushed.head()
    pushed.git("switch", "-q", "feat")
    result = pushed.hook(old=lonely)
    assert pushed.tested()
    assert "skipped" not in result.stdout


# -- running it -----------------------------------------------------------------------


def test_a_passing_run_says_so_in_a_line_and_keeps_the_tests_output_to_itself(
    pushed: Pushed,
) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    result = pushed.hook()
    assert result.returncode == 0
    assert "fast-tests: passed in " in result.stdout
    assert "the tests' own output" not in result.stdout


@pytest.mark.parametrize("status", ["1", "2", "101"])
def test_a_failing_run_fails_the_push_and_shows_the_tests_output(
    pushed: Pushed, status: str
) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    result = pushed.hook(JUST_STATUS=status)
    assert result.returncode == int(status)
    assert "the tests' own output" in result.stdout
    assert f"fast-tests: failed (exit {status})" in result.stdout


def test_the_tests_run_under_the_suite_lock(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    assert pushed.hook().returncode == 0
    noted = (pushed.tmp / "suite.lock.log").read_text(encoding="utf-8")
    assert "command=just test" in noted
    text = HOOK.read_text(encoding="utf-8")
    assert '"$root/scripts/suite-lock.sh" just test' in text
    assert text.count("just test") == 2  # once in the header, once run


def test_nothing_in_the_environment_can_ask_for_the_skip() -> None:
    """Only the push itself decides: there is no switch."""
    code = "\n".join(
        line
        for line in HOOK.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    )
    read = sorted(set(re.findall(r"\$\{([A-Z][A-Z0-9_]*)[:}]", code)))
    assert read == [
        "PRE_COMMIT_FROM_REF",
        "PRE_COMMIT_REMOTE_BRANCH",
        "PRE_COMMIT_REMOTE_NAME",
        "PRE_COMMIT_TO_REF",
    ]
    assert code.count("exit 0") == 1


def test_the_patches_are_compared_to_the_byte() -> None:
    text = HOOK.read_text(encoding="utf-8")
    assert "git patch-id --verbatim" in text
    assert "--stable" not in text
    assert "--no-ext-diff --no-textconv" in text


def test_the_pre_push_hook_is_this_script_and_its_line_is_shown() -> None:
    hook = CONFIG.split("      - id: fast-tests\n", 1)[1].split("      - id: ", 1)[0]
    assert "        language: script\n" in hook
    assert "        entry: scripts/hooks/fast-tests.sh\n" in hook
    assert "        stages: [pre-push]\n" in hook
    # A passing hook's output is hidden unless it asks: the line that says
    # whether the tests ran or were skipped is the point.
    assert "        verbose: true\n" in hook
