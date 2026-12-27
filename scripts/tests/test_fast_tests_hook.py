"""Tests for scripts/hooks/fast-tests.sh: the pre-push fast tier, and the one
push that doesn't run it, a branch only rebased onto main.

A real repository with a bare remote; a fake `just` on PATH says whether the
tests were run. Whatever isn't established runs them.
"""

from __future__ import annotations

import atexit
import fcntl
import os
import re
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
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
if [ "$1" = test-build ]; then
    echo "the build's own output"
    echo "just $*" >>"$JUST_LOG.build"
    exit "${BUILD_STATUS:-0}"
fi
echo "just $*" >>"$JUST_LOG"
echo "${CARGO_TARGET_DIR-<unset>}" >"$JUST_LOG.target"
echo "${GIT_DIR-<unset>} ${GIT_WORK_TREE-<unset>} ${GIT_INDEX_FILE-<unset>}" >"$JUST_LOG.git"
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

    def hook(self, *, new: str | None = None, **env: str) -> subprocess.CompletedProcess[str]:
        """The hook, as the runner starts it for a push of HEAD to `feat`. As the
        remote's commit the runner names an ancestor the two sides share, which
        for a rebase is somewhere on main, never the branch's head on the remote."""
        shared = self.git("merge-base", "origin/feat", "HEAD", check=False)
        full = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("GIT_", "PRE_COMMIT_"))
            # The outer run's own, when these tests run inside the hook.
            and k not in ("CARGO_TARGET_DIR", "AC_BUILD_LOCK", "AC_TARGET_CLEANED")
        }
        full |= {
            "PATH": f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "JUST_LOG": str(self.tmp / "just.log"),
            "AC_SUITE_LOCK": str(self.tmp / "suite.lock"),
            "AC_TARGET_PARENT": str(self.tmp),
            "PRE_COMMIT_FROM_REF": shared or "<unset>",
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

    def built(self) -> bool:
        return (self.tmp / "just.log.build").exists()

    def tested(self) -> bool:
        log = self.tmp / "just.log"
        ran = log.exists() and log.read_text(encoding="utf-8") == "just test\n"
        assert ran or not log.exists()
        return ran


# A repository that is copied while its tests run must have nothing that works in
# the background: a git command ends by starting an automatic gc or maintenance,
# which makes and removes files (`maintenance.lock`) under the copy's source.
QUIET_GIT = {
    "gc.auto": "0",
    "maintenance.auto": "false",
    "receive.autogc": "false",
}


def build_pushed(tmp_path: Path) -> Pushed:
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
        **QUIET_GIT,
    }.items():
        repo.git("config", key, value)
    # The bare origin receives pushes: it must not collect garbage either.
    for key, value in QUIET_GIT.items():
        subprocess.run(
            ["git", "-C", str(tmp_path / "origin.git"), "config", key, value], check=True
        )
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


_PUSHED_TEMPLATE: list[Pushed] = []


@pytest.fixture
def pushed(tmp_path: Path) -> Pushed:
    """A copy of one repository, built the first time a test asks for it in this
    process (each xdist worker builds its own): building it takes about fifteen
    git commands, which on macOS was most of these tests' time. Each test works
    on a copy of its own, so nothing one does reaches another."""
    if not _PUSHED_TEMPLATE:
        root = Path(tempfile.mkdtemp(prefix="ac-hook-template-"))
        atexit.register(shutil.rmtree, root, ignore_errors=True)
        _PUSHED_TEMPLATE.append(build_pushed(root))
    made = _PUSHED_TEMPLATE[0]
    shutil.copytree(made.tmp, tmp_path, symlinks=True, dirs_exist_ok=True)
    repo = Pushed(tmp_path, tmp_path / "work", made.old)
    # The one absolute path the copy still names is its own now.
    repo.git("remote", "set-url", "origin", str(tmp_path / "origin.git"))
    return repo


def test_the_template_repository_and_its_origin_run_no_background_maintenance(
    pushed: Pushed,
) -> None:
    for key, value in QUIET_GIT.items():
        assert pushed.git("config", "--get", key).strip() == value
        got = subprocess.run(
            ["git", "-C", str(pushed.tmp / "origin.git"), "config", "--get", key],
            capture_output=True,
            text=True,
            check=True,
        )
        assert got.stdout.strip() == value


# -- where the tests build ---------------------------------------------------------------


def target_dir(parent: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(REPO / "scripts" / "target-dir.sh"), *args],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "AC_TARGET_PARENT": str(parent)},
    )


def test_the_tests_build_in_a_directory_of_their_own_when_none_is_named(pushed: Pushed) -> None:
    result = pushed.hook(CARGO_TARGET_DIR="<unset>", AC_TARGET_PARENT=str(pushed.tmp))
    assert pushed.tested(), result.stdout
    want = target_dir(pushed.tmp, str(REPO)).stdout.strip()
    assert want.startswith(f"{pushed.tmp}/ac-target-{os.getuid()}/{REPO.name}-"), want
    assert (pushed.tmp / "just.log.target").read_text(encoding="utf-8").strip() == want
    assert f"building in {want}" in result.stdout


def test_a_build_root_that_is_not_safe_stops_the_push_before_any_build(pushed: Pushed) -> None:
    (pushed.tmp / f"ac-target-{os.getuid()}").symlink_to(pushed.tmp)
    result = pushed.hook(CARGO_TARGET_DIR="<unset>", AC_TARGET_PARENT=str(pushed.tmp))
    assert result.returncode == 1
    assert "target-dir: refusing" in result.stderr + result.stdout
    assert "no safe build directory" in result.stdout
    assert not pushed.tested()
    assert not (pushed.tmp / "just.log").exists(), "the tests did not start"


# -- one checkout per target directory --------------------------------------------------


def _built_in(pushed: Pushed) -> str:
    return (pushed.tmp / "just.log.target").read_text(encoding="utf-8").strip()


def _own_name() -> str:
    return subprocess.run(
        ["bash", str(REPO / "scripts" / "target-dir.sh"), "--name", str(REPO)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def test_a_named_target_directory_gets_one_for_this_checkout_inside(pushed: Pushed) -> None:
    named = pushed.tmp / "shared-target"
    result = pushed.hook(CARGO_TARGET_DIR=f"{named}/")
    assert pushed.tested(), result.stdout
    assert _built_in(pushed) == f"{named}/{_own_name()}"
    assert "CARGO_TARGET_DIR is not set" not in result.stdout


def test_each_directory_built_in_is_listed_once_in_the_worktrees_git_directory(
    pushed: Pushed,
) -> None:
    """`just clean-merged` reads the list before it removes the worktree."""
    for named in ("one", "one", "two"):
        assert pushed.hook(CARGO_TARGET_DIR=str(pushed.tmp / named)).returncode == 0
    listed = Path(pushed.git("rev-parse", "--absolute-git-dir")) / "ac-target-dirs"
    want = [f"{(pushed.tmp / n).resolve()}/{_own_name()}" for n in ("one", "two")]
    assert listed.read_text(encoding="utf-8").splitlines() == want


def test_a_directory_that_is_this_checkouts_own_already_is_built_in_as_it_is(
    pushed: Pushed,
) -> None:
    named = str(pushed.tmp / _own_name())
    assert pushed.hook(CARGO_TARGET_DIR=named).returncode == 0
    assert _built_in(pushed) == named


def _hook_in(checkout: Path, **env: str) -> tuple[subprocess.CompletedProcess[str], str]:
    """The hook of a checkout of its own, so that a directory named inside or beside
    it is made there and not in this one. Returns the run and where the tests built."""
    tools = checkout.parent / "tools"
    tools.mkdir(exist_ok=True)
    built = tools / "built-in"
    built.unlink(missing_ok=True)
    just = tools / "just"
    just.write_text(f'#!/bin/sh\nprintf %s "$CARGO_TARGET_DIR" >"{built}"\n', encoding="utf-8")
    just.chmod(0o755)
    base = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("GIT_", "PRE_COMMIT_")) and k != "AC_TARGET_CLEANED"
    }
    base |= {
        "PATH": f"{tools}{os.pathsep}{base['PATH']}",
        "AC_SUITE_LOCK": str(tools / "suite.lock"),
    }
    done = subprocess.run(
        ["bash", str(checkout / "scripts" / "hooks" / "fast-tests.sh")],
        cwd=checkout,
        env=base | env,
        capture_output=True,
        text=True,
        check=False,
    )
    return done, built.read_text(encoding="utf-8") if built.exists() else ""


def _name_in(checkout: Path) -> str:
    return subprocess.run(
        [str(checkout / "scripts" / "target-dir.sh"), "--name", str(checkout)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


@pytest.mark.parametrize("named", ["target", "../beside"])
def test_a_relative_directory_gets_one_for_this_checkout_inside(tmp_path: Path, named: str) -> None:
    """Also inside the checkout: others may be told to build in its target/."""
    checkout = tmp_path / "co"
    _toy_checkout(checkout, "A")
    result, built = _hook_in(checkout, CARGO_TARGET_DIR=named)
    assert result.returncode == 0, result.stdout
    assert built == f"{checkout}/{named}/{_name_in(checkout)}"


def test_a_link_with_this_checkouts_name_to_a_shared_directory_is_not_built_in_as_it_is(
    tmp_path: Path,
) -> None:
    checkout, shared = tmp_path / "co", tmp_path / "shared"
    _toy_checkout(checkout, "A")
    shared.mkdir()
    link = tmp_path / _name_in(checkout)
    link.symlink_to(shared)
    result, built = _hook_in(checkout, CARGO_TARGET_DIR=str(link))
    assert result.returncode == 0, result.stdout
    assert built == f"{link}/{_name_in(checkout)}"


def test_this_checkouts_directory_inside_the_named_one_may_not_be_a_link_elsewhere(
    tmp_path: Path,
) -> None:
    checkout, shared, named = (tmp_path / n for n in ("co", "shared", "named"))
    _toy_checkout(checkout, "A")
    shared.mkdir()
    named.mkdir()
    (named / _name_in(checkout)).symlink_to(shared)
    result, built = _hook_in(checkout, CARGO_TARGET_DIR=str(named))
    assert result.returncode != 0
    assert "fast-tests: refused:" in result.stdout
    assert built == ""


@pytest.mark.parametrize("cleaned", ["matching", "1", "another checkout"])
def test_only_the_train_naming_this_checkout_and_directory_builds_in_it_as_it_is(
    tmp_path: Path, cleaned: str
) -> None:
    """A value left in someone's environment matches nothing else."""
    checkout, named = tmp_path / "co", tmp_path / "train"
    _toy_checkout(checkout, "A")
    value = {
        "matching": f"{checkout.resolve()}:{named}",
        "1": "1",
        "another checkout": f"{tmp_path / 'other'}:{named}",
    }[cleaned]
    result, built = _hook_in(checkout, CARGO_TARGET_DIR=str(named), AC_TARGET_CLEANED=value)
    assert result.returncode == 0, result.stdout
    assert built == (str(named) if cleaned == "matching" else f"{named}/{_name_in(checkout)}")


def _toy_checkout(at: Path, says: str) -> None:
    """A one-crate workspace with the hook's scripts, whose test passes if it says "A"."""
    (at / "src").mkdir(parents=True)
    (at / "Cargo.toml").write_text(
        '[package]\nname = "toy"\nversion = "0.1.0"\nedition = "2021"\n[workspace]\n',
        encoding="utf-8",
    )
    (at / "src" / "lib.rs").write_text(
        f'#[test]\nfn says_a() {{ assert_eq!("{says}", "A") }}\n', encoding="utf-8"
    )
    (at / "scripts" / "hooks").mkdir(parents=True)
    for name in ("hooks/fast-tests.sh", "suite-lock.sh", "target-dir.sh"):
        shutil.copy2(HOOK.parents[1] / name, at / "scripts" / name)


@pytest.mark.skipif(shutil.which("cargo") is None, reason="needs cargo")
@pytest.mark.timeout(90)
def test_a_checkout_tests_its_own_code_after_another_built_in_the_same_directory(
    tmp_path: Path,
) -> None:
    """Both checkouts are written before either is built, so cargo takes the second for
    built. The first is built by hand in the directory named, as a developer would."""
    a, b, shared, tools = (tmp_path / n for n in ("a", "b", "shared", "bin"))
    _toy_checkout(a, "A")
    _toy_checkout(b, "B")
    tools.mkdir()
    just = tools / "just"
    just.write_text('#!/bin/sh\n[ "$1" = test ] || exit 0\nexec cargo test --offline -q\n')
    just.chmod(0o755)
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("GIT_", "PRE_COMMIT_")) and k != "AC_TARGET_CLEANED"
    }
    env |= {
        "PATH": f"{tools}{os.pathsep}{env['PATH']}",
        "CARGO_TARGET_DIR": str(shared),
        "AC_SUITE_LOCK": str(tmp_path / "suite.lock"),
    }

    def run(checkout: Path, *command: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            command, cwd=checkout, env=env, capture_output=True, text=True, check=False
        )

    by_hand = run(a, "cargo", "test", "--offline", "-q")
    assert by_hand.returncode == 0, by_hand.stdout + by_hand.stderr
    pushed_b = run(b, "bash", str(b / "scripts" / "hooks" / "fast-tests.sh"))
    assert pushed_b.returncode != 0, pushed_b.stdout
    assert "says_a" in pushed_b.stdout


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


def test_a_skip_is_noted_in_the_locks_log_beside_the_runs(pushed: Pushed) -> None:
    """So the log shows how often a push skips, and a skip is not counted as a run."""
    pushed.rebase()
    assert pushed.hook().returncode == 0
    (line,) = (pushed.tmp / "suite.lock.log").read_text(encoding="utf-8").splitlines()
    when, *rest = line.split("\t")
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", when)
    assert rest == ["skipped=only-rebased", f"cwd={pushed.work}", "command=just test"]
    assert "waited=" not in line
    assert "ran=" not in line


def test_a_skip_whose_note_cant_be_written_is_still_a_skip(pushed: Pushed) -> None:
    pushed.rebase()
    (pushed.tmp / "suite.lock.log").mkdir()
    result = pushed.hook()
    assert result.returncode == 0, result.stderr
    assert not pushed.tested()
    assert "fast-tests: skipped the fast tier" in result.stdout
    assert result.stderr == ""


def test_a_push_that_runs_the_tests_notes_no_skip(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    assert pushed.hook().returncode == 0
    assert pushed.tested()
    log = pushed.tmp / "suite.lock.log"
    assert not log.exists() or "skipped=" not in log.read_text(encoding="utf-8")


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


# Two blocks that look alike: a patch says which lines change and what is around
# them, not which of the two blocks they are in.
BLOCK = "def step(self):\n    a = 1\n    b = 2\n    c = 3\n    d = 4\n    e = 5\n    return a\n"
TWINS = f"class First:\n{BLOCK}\n\n# ----\n\n\nclass Second:\n{BLOCK}"


def _changed_in(block: int) -> str:
    """The file with `c = 3` made `c = 30` in the first or the second block."""
    parts = TWINS.split("    c = 3\n")
    assert len(parts) == 3
    marks = ["    c = 3\n", "    c = 3\n"]
    marks[block] = "    c = 30\n"
    return parts[0] + marks[0] + parts[1] + marks[1] + parts[2]


def _with_twins(pushed: Pushed) -> None:
    """main has the file with the two blocks, and `feat`, on top of it and
    pushed, changes a line in the first."""
    pushed.git("switch", "-q", "main")
    pushed.commit("twins.py", TWINS, "feat: two blocks that look alike")
    pushed.git("push", "-q", "origin", "main")
    pushed.git("switch", "-q", "feat")
    pushed.rebase()
    pushed.commit("twins.py", _changed_in(0), "fix: c in the first block")
    pushed.git("push", "-qf", "origin", "feat")
    pushed.old = pushed.head()
    pushed.git("switch", "-q", "main")
    pushed.commit("later.txt", "later\n", "feat: main moves on")
    pushed.git("push", "-q", "origin", "main")
    pushed.git("switch", "-q", "feat")
    pushed.git("fetch", "-q", "origin")


def _patch_id(pushed: Pushed, commit: str) -> str:
    diff = pushed.git("diff-tree", "--patch", "-U3", "--full-index", commit)
    done = subprocess.run(
        ["git", "patch-id", "--verbatim"],
        input=diff + "\n",
        cwd=pushed.work,
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.split()[0]


def test_the_same_lines_landed_in_a_look_alike_block_run_it(pushed: Pushed) -> None:
    """As a conflict resolved into the wrong one of two identical methods leaves
    them. The commit is the same patch as it was, and the code is not the same."""
    _with_twins(pushed)
    was = pushed.old
    a, b = pushed.git("rev-list", "--reverse", f"{was}~3..{was}~1").split()
    pushed.git("reset", "-q", "--hard", "origin/main")
    pushed.git("cherry-pick", a, b)
    pushed.commit("twins.py", _changed_in(1), "fix: c in the first block")
    # The case this is about: nothing tells the two commits apart as patches.
    assert _patch_id(pushed, pushed.head()) == _patch_id(pushed, was)
    result = pushed.hook()
    assert pushed.tested(), result.stdout
    assert "the files pushed are not what the remote's branch gives on origin/main" in result.stdout
    assert "skipped" not in result.stdout


def test_the_same_change_in_the_same_block_is_still_a_rebase(pushed: Pushed) -> None:
    _with_twins(pushed)
    new = pushed.rebase()
    result = pushed.hook()
    assert result.returncode == 0, result.stderr
    assert not pushed.tested(), result.stdout
    assert f"{new[:12]} is {pushed.old[:12]} rebased onto origin/main, 3 commit(s)" in result.stdout


@pytest.mark.parametrize("options", ["-u0", "-U0", "--unified=0", "-u1"])
def test_context_taken_out_of_the_patches_by_the_environment_changes_nothing(
    pushed: Pushed, options: str
) -> None:
    """With no lines around a change, any place it lands in gives the same patch."""
    _with_twins(pushed)
    was = pushed.old
    a, b = pushed.git("rev-list", "--reverse", f"{was}~3..{was}~1").split()
    pushed.git("reset", "-q", "--hard", "origin/main")
    pushed.git("cherry-pick", a, b)
    pushed.commit("twins.py", _changed_in(1), "fix: c in the first block")
    moved = pushed.hook(GIT_DIFF_OPTS=options)
    assert pushed.tested(), moved.stdout
    assert "skipped" not in moved.stdout
    (pushed.tmp / "just.log").unlink()
    # And a true rebase skips with it set, as without.
    pushed.git("reset", "-q", "--hard", was)
    pushed.rebase()
    clean = pushed.hook(GIT_DIFF_OPTS=options)
    assert not pushed.tested(), clean.stdout
    assert "skipped the fast tier" in clean.stdout


def test_a_remote_branch_that_conflicts_with_main_is_never_only_rebased(pushed: Pushed) -> None:
    """Whatever was pushed in its place: a merge with something to resolve has no
    one result to compare with."""
    pushed.git("switch", "-q", "main")
    pushed.commit("a.txt", "main's own a\n", "feat: main writes a.txt too")
    pushed.git("push", "-q", "origin", "main")
    pushed.git("switch", "-q", "feat")
    pushed.git("fetch", "-q", "origin")
    pushed.git("rebase", "-q", "origin/main", check=False)
    pushed.git("checkout", "--theirs", "a.txt")
    pushed.git("add", "-A")
    pushed.git("-c", "core.editor=true", "rebase", "--continue")
    result = pushed.hook()
    assert pushed.tested(), result.stdout
    assert "skipped" not in result.stdout


def test_the_hook_compares_the_merged_tree_and_ignores_diff_settings() -> None:
    text = HOOK.read_text(encoding="utf-8")
    assert 'git merge-tree --write-tree "$main" "$old"' in text
    assert '"$new^{tree}"' in text
    assert "unset GIT_DIFF_OPTS GIT_EXTERNAL_DIFF" in text
    assert "git diff-tree --patch -U3 --no-ext-diff --no-textconv" in text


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
    """The remote has no such branch, and this repository never fetched one: the
    same commits a rebase of `feat` would push, under another name."""
    pushed.rebase()
    pushed.git("switch", "-qc", "feat-again")
    result = pushed.hook(PRE_COMMIT_REMOTE_BRANCH="refs/heads/feat-again")
    _ran(pushed, result, "the branch is new on the remote, or was never fetched from it")


@pytest.mark.parametrize(
    "named",
    ["<unset>", "0" * 40, "f" * 40, "origin/feat", "HEAD", "the-old-head", "the-new-head", "main"],
)
def test_what_the_runner_calls_the_remotes_commit_decides_nothing(
    pushed: Pushed, named: str
) -> None:
    """For a push that is no fast-forward the runner names an ancestor the two
    sides share, so it can't be the branch's head on the remote. The hook reads
    that from the remote-tracking branch, and a rebase skips whatever is named."""
    new = pushed.rebase()
    value = {"the-old-head": pushed.old, "the-new-head": new}.get(named, named)
    if value == "main":
        value = pushed.git("rev-parse", "origin/main")
    result = pushed.hook(PRE_COMMIT_FROM_REF=value)
    assert result.returncode == 0, result.stderr
    assert not pushed.tested(), result.stdout
    assert f"{new[:12]} is {pushed.old[:12]} rebased onto origin/main" in result.stdout


def test_a_branch_someone_else_pushed_to_and_this_repository_fetched_runs_it(
    pushed: Pushed,
) -> None:
    """The remote's branch has a commit more than the rebase that is pushed."""
    stale = pushed.old
    pushed.commit("d.txt", "d\n", "feat: pushed from elsewhere")
    pushed.git("push", "-q", "origin", "feat")
    pushed.git("reset", "-q", "--hard", stale)
    pushed.rebase()
    _ran(pushed, pushed.hook(), "the branch has other commits than it had")


def test_the_push_is_judged_against_its_own_branch_on_the_remote(pushed: Pushed) -> None:
    """Another branch there has the very commits this one had before: no matter."""
    pushed.git("push", "-q", "origin", f"{pushed.old}:refs/heads/twin")
    pushed.commit("e.txt", "e\n", "feat: only on feat")
    pushed.git("push", "-q", "origin", "feat")
    pushed.git("fetch", "-q", "origin")
    pushed.git("reset", "-q", "--hard", pushed.old)
    pushed.rebase()
    assert pushed.git("rev-parse", "origin/twin") == pushed.old
    _ran(pushed, pushed.hook(), "the branch has other commits than it had")


def test_a_branch_whose_remote_copy_shares_nothing_with_main_runs_it(pushed: Pushed) -> None:
    pushed.git("checkout", "-q", "--orphan", "lonely")
    pushed.git("commit", "-qm", "chore: alone")
    pushed.git("push", "-qf", "origin", "lonely:feat")
    pushed.git("switch", "-q", "feat")
    pushed.git("fetch", "-q", "origin")
    pushed.rebase()
    result = pushed.hook()
    assert pushed.tested(), result.stdout
    assert "skipped" not in result.stdout


@pytest.mark.parametrize(
    ("env", "why"),
    [
        ({"PRE_COMMIT_TO_REF": "<unset>"}, "what is pushed isn't known"),
        ({"PRE_COMMIT_TO_REF": "HEAD"}, "what is pushed isn't known"),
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


def _refused(pushed: Pushed, result: subprocess.CompletedProcess[str]) -> None:
    assert result.returncode == 1, result.stdout + result.stderr
    assert "is not what is checked out" in result.stdout
    assert not pushed.tested()


def test_a_push_of_something_other_than_what_is_checked_out_is_refused(pushed: Pushed) -> None:
    """The tests would run on the checked-out tree, not on the commit pushed."""
    new = pushed.rebase()
    pushed.git("switch", "-q", "main")
    _refused(pushed, pushed.hook(new=new))


# -- a release tag --------------------------------------------------------------------


def _tag_hook(pushed: Pushed, commit: str, **env: str) -> subprocess.CompletedProcess[str]:
    """The hook for a push of an annotated tag on `commit` to `refs/tags/v1`."""
    pushed.git("tag", "-a", "-m", "v1", "v1", commit)
    return pushed.hook(
        new=pushed.git("rev-parse", "v1"), PRE_COMMIT_REMOTE_BRANCH="refs/tags/v1", **env
    )


def test_a_tag_on_the_tip_of_the_remotes_main_skips_the_fast_tier_and_says_so(
    pushed: Pushed,
) -> None:
    result = _tag_hook(pushed, pushed.git("rev-parse", "origin/main"))
    assert result.returncode == 0, result.stderr
    assert not pushed.tested()
    assert "skipped the fast tier: refs/tags/v1 is on" in result.stdout
    assert "the tip of origin/main" in result.stdout
    assert "skipped=tag-on-main" in (pushed.tmp / "suite.lock.log").read_text(encoding="utf-8")


def test_a_tag_on_the_checked_out_commit_runs_the_fast_tier(pushed: Pushed) -> None:
    result = _tag_hook(pushed, pushed.git("rev-parse", "HEAD"))
    assert pushed.tested(), result.stdout
    assert "skipped" not in result.stdout


@pytest.mark.parametrize("commit", ["origin/main~1", "old"])
def test_a_tag_on_a_commit_that_is_neither_checked_out_nor_mains_tip_is_refused(
    pushed: Pushed, commit: str
) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    on = pushed.old if commit == "old" else pushed.git("rev-parse", commit)
    _refused(pushed, _tag_hook(pushed, on))


def test_a_tag_on_the_tip_main_had_when_it_was_fetched_but_not_now_runs_the_fast_tier(
    pushed: Pushed,
) -> None:
    fetched = pushed.git("rev-parse", "origin/main")
    other = pushed.tmp / "other"
    pushed.git("clone", "-q", str(pushed.tmp / "origin.git"), str(other))
    for key, value in {
        "user.name": "T",
        "user.email": "t@example.test",
        "commit.gpgsign": "false",
    }.items():
        subprocess.run(["git", "-C", str(other), "config", key, value], check=True)
    (other / "later.txt").write_text("later\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(other), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(other), "commit", "-qm", "feat: later"], check=True)
    subprocess.run(["git", "-C", str(other), "push", "-q", "origin", "main"], check=True)
    assert pushed.git("rev-parse", "origin/main") == fetched  # this checkout hasn't fetched it
    pushed.git("switch", "-q", "--detach", fetched)
    result = _tag_hook(pushed, fetched)
    assert pushed.tested(), result.stdout
    assert "skipped" not in result.stdout


def _release_branch(pushed: Pushed, commit: str) -> None:
    pushed.git("push", "-q", "origin", f"{commit}:refs/heads/release/1")


def test_a_release_tag_on_the_tip_of_its_release_branch_skips_from_a_checkout_of_main(
    pushed: Pushed,
) -> None:
    """As `just release-tag` pushes it: main is checked out, the tag is elsewhere."""
    release = pushed.commit("v.txt", "1\n", "chore: release 1")
    _release_branch(pushed, release)
    pushed.git("switch", "-q", "--detach", "origin/main")
    result = _tag_hook(pushed, release)
    assert result.returncode == 0, result.stdout + result.stderr
    assert not pushed.tested()
    assert "the tip of origin/release/1" in result.stdout
    log = (pushed.tmp / "suite.lock.log").read_text(encoding="utf-8")
    assert "skipped=tag-on-release" in log


def test_a_release_tag_behind_its_release_branch_is_refused(pushed: Pushed) -> None:
    behind = pushed.commit("v.txt", "1\n", "chore: release 1")
    _release_branch(pushed, pushed.commit("w.txt", "w\n", "fix: w"))
    pushed.git("switch", "-q", "--detach", "origin/main")
    _refused(pushed, _tag_hook(pushed, behind))


def test_a_longer_branch_name_is_not_the_release_branch(pushed: Pushed) -> None:
    """`ls-remote` lists `x/refs/heads/release/1` when asked for `refs/heads/release/1`."""
    other = pushed.commit("v.txt", "1\n", "chore: not a release")
    pushed.git("push", "-q", "origin", f"{other}:refs/heads/x/refs/heads/release/1")
    pushed.git("switch", "-q", "--detach", "origin/main")
    _refused(pushed, _tag_hook(pushed, other))


def test_a_trains_push_of_its_head_to_a_branch_of_another_name_runs_the_fast_tier(
    pushed: Pushed,
) -> None:
    """`merge-train.sh` builds in a worktree and pushes `HEAD:refs/heads/train/...`."""
    pushed.git("switch", "-q", "--detach", "origin/main")
    tip = pushed.commit("t.txt", "t\n", "feat: t (#1)")
    result = pushed.hook(new=tip, PRE_COMMIT_REMOTE_BRANCH="refs/heads/train/1")
    assert result.returncode == 0, result.stdout + result.stderr
    assert pushed.tested()


def test_a_deletion_is_not_refused(pushed: Pushed) -> None:
    result = pushed.hook(new="0" * 40)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "fast-tests: refused" not in result.stdout


def test_a_tag_when_the_remote_cannot_be_asked_runs_the_fast_tier(pushed: Pushed) -> None:
    pushed.git("remote", "rename", "origin", "elsewhere")
    pushed.git("remote", "add", "origin", str(pushed.tmp / "nowhere.git"))
    pushed.git("switch", "-q", "--detach", "elsewhere/main")
    result = _tag_hook(pushed, pushed.git("rev-parse", "elsewhere/main"))
    assert pushed.tested(), result.stdout
    assert "skipped" not in result.stdout


def test_the_tests_are_not_told_which_repository_the_hook_runs_in(pushed: Pushed) -> None:
    """Git names it in the environment of a hook in a linked worktree, and a
    test's own `git` calls would then act there, not in its temporary directory."""
    git_dir = pushed.git("rev-parse", "--absolute-git-dir")
    result = pushed.hook(new="0" * 39 + "1", GIT_DIR=git_dir, GIT_INDEX_FILE=f"{git_dir}/index")
    assert result.returncode == 0, result.stdout + result.stderr
    assert (pushed.tmp / "just.log.git").read_text().split() == ["<unset>"] * 3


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


def test_without_flock_the_tests_run_all_the_same_and_the_hook_says_so(pushed: Pushed) -> None:
    """As on macOS, here with a PATH that has everything the hook uses but flock."""
    tools = pushed.tmp / "tools"
    tools.mkdir()
    for tool in (
        "bash",
        "sh",
        "git",
        "mktemp",
        "grep",
        "cat",
        "rm",
        "cut",
        "wc",
        "tr",
        "dirname",
        "basename",
        "id",
        "stat",
        "cksum",
        "mkdir",
        "nice",
        "getconf",
    ):
        found = shutil.which(tool)
        assert found is not None, tool
        (tools / tool).symlink_to(found)
    (tools / "just").symlink_to(pushed.tmp / "bin" / "just")
    assert shutil.which("flock", path=str(tools)) is None
    pushed.commit("c.txt", "c\n", "feat: c")
    result = pushed.hook(PATH=str(tools))
    assert result.returncode == 0, result.stdout + result.stderr
    assert pushed.tested()
    assert "suite-lock: no flock on this machine; running without the lock" in result.stdout
    assert "fast-tests: passed in " in result.stdout
    assert not (pushed.tmp / "suite.lock.log").exists()


def test_the_tests_run_under_the_suite_lock(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    result = pushed.hook()
    assert result.returncode == 0
    if shutil.which("flock") is not None:
        noted = (pushed.tmp / "suite.lock.log").read_text(encoding="utf-8")
        assert "command=just test" in noted
    else:
        # macOS: the wrapper runs the tests without the lock, notes nothing,
        # and its line saying so is one the hook passes on.
        assert "suite-lock: no flock on this machine; running without the lock" in result.stdout
        assert not (pushed.tmp / "suite.lock.log").exists()
    assert pushed.tested()
    text = HOOK.read_text(encoding="utf-8")
    assert '"$root/scripts/suite-lock.sh" just test' in text
    # Once in the header, once run, and once as the name each of the three skips
    # (a branch only rebased, a commit tested before the push, a tag on main's
    # tip) is noted under.
    assert len(re.findall(r"just test(?![-\w])", text)) == 5
    assert len(re.findall(r'suite-lock\.sh" just test(?![-\w])', text)) == 1


def test_nothing_in_the_environment_can_ask_for_the_skip() -> None:
    """Only the push itself decides: there is no switch."""
    code = "\n".join(
        line
        for line in HOOK.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    )
    read = sorted(set(re.findall(r"\$\{([A-Z][A-Z0-9_]*)[:}]", code)))
    # AC_SUITE_LOCK names where a skip is noted, after the decision is made;
    # CARGO_TARGET_DIR is where the tests build, when they run, and AC_TARGET_CLEANED
    # says that directory is built in as it is.
    # AC_BUILD_LOCK names the lock a build takes, and CARGO_BUILD_JOBS how wide it is.
    assert read == [
        "AC_BUILD_LOCK",
        "AC_SUITE_LOCK",
        "AC_TARGET_CLEANED",
        "CARGO_BUILD_JOBS",
        "CARGO_TARGET_DIR",
        "PRE_COMMIT_REMOTE_BRANCH",
        "PRE_COMMIT_REMOTE_NAME",
        "PRE_COMMIT_TO_REF",
    ]
    # Three ways out without the tests, each noted in the lock's log: the
    # rebase-only one, last, after every check that can send the push to the
    # tests, the one for a commit tested before the push (TESTED, below), and
    # the one for a tag on the tip of the remote's main.
    assert code.count("exit 0") == 3
    # The other line that names it derives the build lock's file from it.
    named = [line for line in code.splitlines() if "AC_SUITE_LOCK" in line]
    notings = [line for line in named if ".log" in line]
    assert [line.strip().split("=")[0] for line in named if line not in notings] == [
        "local base",
        "AC_SUITE_LOCK",
    ]
    assert len(notings) == 3
    assert all(n.rstrip().endswith('>>"${AC_SUITE_LOCK:-/tmp/ac-suite.lock}.log"') for n in notings)
    assert code.rindex(notings[-1]) > code.rindex("run_tests ")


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


# -- through the hook runner itself ---------------------------------------------------
#
# What the runner tells a pre-push hook is not what one would guess (above), so
# the skip is shown once on a real push: the real runner, the real hook, and a
# `just` that records whether the tests were asked for.

RUNNER_CONFIG = """repos:
  - repo: local
    hooks:
      - id: fast-tests
        name: just test (fast tier)
        language: script
        entry: scripts/hooks/fast-tests.sh
        stages: [pre-push]
        always_run: true
        pass_filenames: false
        verbose: true
"""


class RealPushes:
    """A repository whose pushes go through the real hook runner to the real
    hook; `just` records whether the tests were asked for."""

    def __init__(self, tmp_path: Path) -> None:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        just = bin_dir / "just"
        just.write_text(FAKE_JUST, encoding="utf-8")
        just.chmod(0o755)
        self.log = tmp_path / "just.log"
        self.work = tmp_path / "work"
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("GIT_", "PRE_COMMIT_", "AC_"))
            # The hook records its checkout there, and this one is temporary.
            and k != "CARGO_TARGET_DIR"
        }
        self.env = env | {
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "JUST_LOG": str(self.log),
            "AC_SUITE_LOCK": str(tmp_path / "suite.lock"),
            "AC_TARGET_PARENT": str(tmp_path),
            "PREK_HOME": str(tmp_path / "prek-home"),
        }
        origin = tmp_path / "origin.git"
        subprocess.run(
            ["git", "init", "-q", "--bare", "--initial-branch=main", str(origin)],
            env=self.env,
            check=True,
        )
        self.work.mkdir()
        self.git("init", "-q", "--initial-branch=main")
        for key, value in (
            ("user.name", "Test"),
            ("user.email", "test@example.test"),
            ("commit.gpgsign", "false"),
        ):
            self.git("config", key, value)
        (self.work / "scripts" / "hooks").mkdir(parents=True)
        for rel in (
            "scripts/hooks/fast-tests.sh",
            "scripts/suite-lock.sh",
            "scripts/target-dir.sh",
        ):
            shutil.copy2(REPO / rel, self.work / rel)
        (self.work / ".pre-commit-config.yaml").write_text(RUNNER_CONFIG, encoding="utf-8")
        self.commit("base.txt", "chore: base")
        self.git("remote", "add", "origin", str(origin))
        subprocess.run(
            ["prek", "install", "--hook-type", "pre-push"],
            cwd=self.work,
            env=self.env,
            check=True,
            capture_output=True,
        )
        self.git("push", "-q", "origin", "main")

    def git(self, *args: str) -> str:
        done = subprocess.run(
            ["git", *args], cwd=self.work, env=self.env, capture_output=True, text=True, check=True
        )
        return done.stdout + done.stderr

    def commit(self, rel: str, subject: str, text: str = "x\n") -> None:
        (self.work / rel).write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", subject)

    def main_moves_on(self, rel: str) -> None:
        self.git("switch", "-q", "main")
        self.commit(rel, f"feat: {rel} on main")
        self.git("push", "-q", "origin", "main")
        self.git("switch", "-q", "feat")
        self.git("fetch", "-q", "origin")

    def push(self, *args: str) -> tuple[str, bool]:
        """What the push said, and whether it asked for the tests."""
        before = self.asked()
        said = self.git("push", *args, "origin", "feat")
        return said, self.asked() == before + 1

    def asked(self) -> int:
        return len(self.log.read_text(encoding="utf-8").splitlines()) if self.log.exists() else 0


@pytest.fixture
def real(tmp_path: Path) -> RealPushes:
    return RealPushes(tmp_path)


needs_the_runner = pytest.mark.skipif(
    shutil.which("prek") is None, reason="needs the hook runner (prek)"
)


@needs_the_runner
@pytest.mark.timeout(60)
def test_a_real_push_leaves_the_callers_target_directory_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    callers = tmp_path / "callers-target"
    monkeypatch.setenv("CARGO_TARGET_DIR", str(callers))
    real = RealPushes(tmp_path)
    real.git("switch", "-qc", "feat")
    real.commit("a.txt", "feat: a")
    _, tested = real.push()
    assert tested
    assert not callers.exists()


@needs_the_runner
def test_on_a_real_push_a_rebase_is_skipped_and_says_so(real: RealPushes) -> None:
    real.git("switch", "-qc", "feat")
    real.commit("a.txt", "feat: a")
    real.commit("b.txt", "feat: b")
    said, tested = real.push()
    assert tested
    assert "fast-tests: running the fast tier:" in said
    real.main_moves_on("other.txt")
    real.git("rebase", "-q", "--force-rebase", "origin/main")
    said, tested = real.push("--force-with-lease")
    assert not tested, said
    assert "fast-tests: skipped the fast tier:" in said
    assert "2 commit(s), each the same change to the byte" in said
    assert real.git("rev-parse", "origin/feat") == real.git("rev-parse", "HEAD")


@needs_the_runner
@pytest.mark.timeout(60)
def test_on_a_real_push_new_work_and_an_edited_rebase_are_tested(real: RealPushes) -> None:
    real.git("switch", "-qc", "feat")
    real.commit("a.txt", "feat: a")
    assert real.push()[1]
    # One more commit on top.
    real.commit("c.txt", "feat: c")
    said, tested = real.push()
    assert tested
    assert "the push adds commits to what the remote has" in said
    # A rebase with an edit in it.
    real.main_moves_on("other.txt")
    real.git("rebase", "-q", "--force-rebase", "origin/main")
    real.commit("c.txt", "feat: c, edited", "edited\n")
    real.git("reset", "-q", "--soft", "HEAD~2")
    real.git("commit", "-qm", "feat: c")
    said, tested = real.push("--force-with-lease")
    assert tested, said
    assert "is not the change" in said


# -- the commit tested before the push -------------------------------------------------
#
# `just pr` and `just update-branch` run the tests before git opens a connection
# (scripts/test-before-push.sh) and write the commit that passed to
# <git dir>/ac-tested-push. The hook skips the tests for exactly that commit with
# a clean tree, and for no other.


def _mark(pushed: Pushed, text: str) -> Path:
    marker = pushed.work / ".git" / "ac-tested-push"
    marker.write_text(text, encoding="utf-8")
    return marker


def test_a_commit_tested_before_the_push_skips_the_tests_and_says_so(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    _mark(pushed, pushed.head() + "\n")
    result = pushed.hook()
    assert result.returncode == 0, result.stderr
    assert not pushed.tested()
    assert (
        f"fast-tests: skipped the fast tier: {pushed.head()[:12]} passed it before the push"
    ) in result.stdout
    (line,) = (pushed.tmp / "suite.lock.log").read_text(encoding="utf-8").splitlines()
    assert line.split("\t")[1] == "skipped=tested-before-push"


def test_a_commit_changed_after_its_test_run_is_tested_again(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    _mark(pushed, pushed.head() + "\n")
    pushed.commit("d.txt", "d\n", "feat: d")  # a new commit
    assert pushed.hook().returncode == 0
    assert pushed.tested()


def test_an_amended_commit_is_tested_again(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    _mark(pushed, pushed.head() + "\n")
    pushed.git("commit", "-q", "--amend", "-m", "feat: c, reworded")
    assert pushed.hook().returncode == 0
    assert pushed.tested()


@pytest.mark.parametrize("change", ["modify", "stage", "untracked"])
def test_a_tree_with_a_change_is_tested_even_for_the_marked_commit(
    pushed: Pushed, change: str
) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    _mark(pushed, pushed.head() + "\n")
    if change == "modify":
        pushed.write("c.txt", "changed\n")
    elif change == "stage":
        pushed.write("c.txt", "changed\n")
        pushed.git("add", "c.txt")
    else:
        pushed.write("new.txt", "not committed\n")
    assert pushed.hook().returncode == 0
    assert pushed.tested()


def test_a_marker_that_is_not_the_commit_pushed_runs_the_tests(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    for text in (
        pushed.old + "\n",  # another commit
        "",
        "not a commit id\n",
        pushed.head()[:12] + "\n",  # a prefix
        pushed.head() + " and more\n",
        pushed.head() + "\n" + pushed.old + "\n",
    ):
        _mark(pushed, text)
        log = pushed.tmp / "just.log"
        log.unlink(missing_ok=True)
        assert pushed.hook().returncode == 0
        assert pushed.tested(), repr(text)


def test_a_marker_that_is_a_link_is_not_followed(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    target = pushed.tmp / "elsewhere"
    target.write_text(pushed.head() + "\n", encoding="utf-8")
    (pushed.work / ".git" / "ac-tested-push").symlink_to(target)
    assert pushed.hook().returncode == 0
    assert pushed.tested()


def test_a_marker_never_skips_what_is_not_checked_out(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    marked = pushed.head()
    _mark(pushed, marked + "\n")
    pushed.git("switch", "-q", "--detach", pushed.old)
    _refused(pushed, pushed.hook(new=marked))


def test_a_push_to_a_branch_that_is_not_one_is_never_skipped_by_a_marker(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    _mark(pushed, pushed.head() + "\n")
    result = pushed.hook(PRE_COMMIT_REMOTE_BRANCH="refs/heads/main")
    assert result.returncode == 0
    assert pushed.tested()
    (pushed.tmp / "just.log").unlink()
    result = pushed.hook(PRE_COMMIT_REMOTE_BRANCH="refs/tags/v1")
    assert result.returncode == 0
    assert pushed.tested()


def test_only_the_script_writes_the_marker() -> None:
    """Nothing but the tests-before-the-push script writes it: the hook reads it
    and the other scripts call that one."""
    writers = [
        path.name
        for path in sorted((REPO / "scripts").rglob("*.sh"))
        if "ac-tested-push" in path.read_text(encoding="utf-8")
    ]
    assert writers == ["fast-tests.sh", "test-before-push.sh"]
    for line in HOOK.read_text(encoding="utf-8").splitlines():
        if "ac-tested-push" in line and not line.lstrip().startswith("#"):
            assert ">" not in line.split("ac-tested-push")[1], line


# -- the build before the suite lock ---------------------------------------------------


@pytest.mark.skipif(shutil.which("flock") is None, reason="needs flock")
def test_the_build_is_done_while_another_run_still_has_the_suite_lock(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    with (pushed.tmp / "suite.lock").open("a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with ThreadPoolExecutor(1) as pool:
            run = pool.submit(pushed.hook)
            try:
                for _ in range(100):
                    if pushed.built():
                        break
                    time.sleep(0.05)
                assert pushed.built()
                assert not pushed.tested()
                assert not run.done()
            finally:
                fcntl.flock(held, fcntl.LOCK_UN)
            assert run.result(timeout=15).returncode == 0
    assert pushed.tested()


def _build_slots(pushed: Pushed) -> list[Path]:
    return [pushed.tmp / f"suite.lock.build-{n}" for n in (1, 2)]


@pytest.mark.skipif(shutil.which("flock") is None, reason="needs flock")
def test_two_pushes_build_at_once_and_a_third_waits(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    first, second = _build_slots(pushed)
    with first.open("a") as one, second.open("a") as two:
        fcntl.flock(one, fcntl.LOCK_EX)  # one other push is building
        assert pushed.hook().returncode == 0
        assert pushed.built()
        (pushed.tmp / "just.log.build").unlink()
        fcntl.flock(two, fcntl.LOCK_EX)  # and now a second
        with ThreadPoolExecutor(1) as pool:
            run = pool.submit(pushed.hook)
            try:
                time.sleep(1)
                assert not pushed.built()
                assert not run.done()
            finally:
                fcntl.flock(one, fcntl.LOCK_UN)
                fcntl.flock(two, fcntl.LOCK_UN)
            assert run.result(timeout=15).returncode == 0
    assert pushed.built()


@pytest.mark.skipif(shutil.which("flock") is None, reason="needs flock")
def test_the_merge_train_builds_while_other_builds_wait(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    train = (REPO / "scripts" / "merge-train.sh").read_text(encoding="utf-8")
    assert 'AC_BUILD_LOCK="${AC_SUITE_LOCK:-/tmp/ac-suite.lock}.build-train"' in train
    first, second = _build_slots(pushed)
    with first.open("a") as one, second.open("a") as two:
        fcntl.flock(one, fcntl.LOCK_EX)
        fcntl.flock(two, fcntl.LOCK_EX)
        result = pushed.hook(AC_BUILD_LOCK=str(pushed.tmp / "suite.lock.build-train"))
    assert result.returncode == 0, result.stdout
    assert pushed.built()
    assert pushed.tested()


def test_a_build_that_fails_stops_the_push_and_runs_no_tests(pushed: Pushed) -> None:
    pushed.commit("c.txt", "c\n", "feat: c")
    result = pushed.hook(BUILD_STATUS="7")
    assert result.returncode == 7
    assert "the build's own output" in result.stdout
    assert "fast-tests: the build failed (exit 7)" in result.stdout
    assert not pushed.tested()


def test_a_push_that_skips_the_fast_tier_builds_nothing(pushed: Pushed) -> None:
    pushed.rebase()
    assert pushed.hook().returncode == 0
    assert not pushed.built()


def test_what_is_built_first_is_what_the_tests_then_run() -> None:
    """A test recipe that builds something else would compile under the lock."""
    recipes: dict[str, list[str]] = {}
    name = ""
    for line in (REPO / "justfile").read_text(encoding="utf-8").splitlines():
        if line.startswith("    ") and name:
            recipes[name].append(line.strip())
        elif ":" in line and line[:1].isalpha():
            name, _, needs = line.partition(":")
            recipes[name] = needs.split()
        else:
            name = ""
    assert recipes["test"] == ["contract", "test-rust", "test-py"]
    run = "scripts/ram-tmp.sh cargo nextest run --workspace --exclude agentconnect-core-py --locked"
    assert recipes["test-rust"] == [run]
    assert recipes["test-py"][0] == "build-relay-dev"
    assert recipes["test-build"] == [
        run.removeprefix("scripts/ram-tmp.sh ") + " --no-run",
        "just build-relay-dev",
    ]
