"""The fast tier before the push (scripts/test-before-push.sh), and `just pr`
waiting for the suite lock with no connection to GitHub open.

Real repositories with a bare remote, the real pre-push hook and suite lock;
a fake `just` says whether the tests ran, a fake `gh` answers `just pr`'s calls,
and a `git` in front of the real one logs the push.
"""

from __future__ import annotations

import fcntl
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"

pytestmark = [
    pytest.mark.skipif(
        not all(shutil.which(tool) for tool in ("bash", "git", "flock")),
        reason="needs bash, git and flock",
    ),
    pytest.mark.timeout(30),
]

FAKE_JUST = """#!/bin/sh
if [ "$1" = test-build ]; then
    exit "${BUILD_STATUS:-0}"
fi
echo "tests" >>"$LOG"
echo "the tests' own output"
exit "${JUST_STATUS:-0}"
"""

FAKE_GH = """#!/bin/sh
case "$1 $2" in
"label list") ;;
"pr list")
    case "$*" in
    *headRefOid*) echo '[]' ;;
    esac ;;
"pr create") echo "https://example.com/pull/9" ;;
esac
"""

# The start of a fake `just` that a test writes: it acts on the test run, not on
# the build before it.
TEST_RUN = """#!/bin/sh
[ "$1" = test ] || exit 0
echo tests >>"$LOG"
"""

REAL_GIT = shutil.which("git") or "git"
FAKE_GIT = f"""#!/bin/sh
case "$1" in
push) echo "push" >>"$LOG" ;;
esac
exec {REAL_GIT} "$@"
"""


class Checkout:
    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.work = tmp / "work"
        self.log = tmp / "log"
        self.lock = tmp / "suite.lock"
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        for name, body in (("just", FAKE_JUST), ("gh", FAKE_GH), ("git", FAKE_GIT)):
            tool = bin_dir / name
            tool.write_text(body, encoding="utf-8")
            tool.chmod(0o755)
        subprocess.run(
            ["git", "init", "-q", "--bare", "--initial-branch=main", str(tmp / "origin.git")],
            check=True,
        )
        self.work.mkdir()
        self.git("init", "-q", "--initial-branch=main")
        for key, value in {
            "user.name": "Test",
            "user.email": "test@example.test",
            "commit.gpgsign": "false",
            "core.hooksPath": os.devnull,
        }.items():
            self.git("config", key, value)
        # The checkout's own hook, lock and the script that names its build
        # directory: the real ones.
        for rel in (
            "scripts/hooks/fast-tests.sh",
            "scripts/suite-lock.sh",
            "scripts/target-dir.sh",
        ):
            (self.work / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(REPO / rel, self.work / rel)
        self.commit("base.txt", "base\n", "chore: base")
        self.git("remote", "add", "origin", str(tmp / "origin.git"))
        self.git("push", "-q", "origin", "main")
        self.git("switch", "-qc", "feat")
        self.commit("a.txt", "a\n", "feat: a")
        self.git("fetch", "-q", "origin")

    def env(self, **extra: str) -> dict[str, str]:
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("GIT_", "PRE_COMMIT_", "SKIP_", "JUST_"))
            # The outer run's own, when these tests run inside the hook: the
            # hook under test would record a temporary checkout in the real
            # build directory.
            and k not in ("CARGO_TARGET_DIR", "AC_BUILD_LOCK", "AC_TARGET_CLEANED")
        }
        env |= {
            "PATH": f"{self.tmp / 'bin'}{os.pathsep}{env['PATH']}",
            "LOG": str(self.log),
            "AC_SUITE_LOCK": str(self.lock),
            # Where the build directories' root is made, in place of /tmp.
            "AC_TARGET_PARENT": str(self.tmp),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        return env | extra

    def git(self, *args: str) -> str:
        return subprocess.run(
            [REAL_GIT, *args],
            cwd=self.work,
            env={k: v for k, v in self.env().items() if k != "LOG"},
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def commit(self, rel: str, text: str, subject: str) -> str:
        (self.work / rel).write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", subject)
        return self.head()

    def head(self) -> str:
        return self.git("rev-parse", "HEAD")

    @property
    def marker(self) -> Path:
        return self.work / ".git" / "ac-tested-push"

    def run(self, *args: str, **extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(SCRIPTS / "test-before-push.sh"), "origin", "feat", *args],
            cwd=self.work,
            env=self.env(**extra),
            capture_output=True,
            text=True,
            check=False,
        )

    def calls(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").split() if self.log.exists() else []

    def hook(self) -> subprocess.CompletedProcess[str]:
        """The pre-push hook, as the runner starts it for a push of HEAD to `feat`."""
        return subprocess.run(
            ["bash", str(self.work / "scripts" / "hooks" / "fast-tests.sh")],
            cwd=self.work,
            env=self.env(
                PRE_COMMIT_TO_REF=self.head(),
                PRE_COMMIT_REMOTE_BRANCH="refs/heads/feat",
                PRE_COMMIT_REMOTE_NAME="origin",
            ),
            capture_output=True,
            text=True,
            check=False,
        )


@pytest.fixture
def checkout(tmp_path: Path) -> Checkout:
    return Checkout(tmp_path)


def test_the_tests_run_and_the_commit_that_passed_is_recorded(checkout: Checkout) -> None:
    result = checkout.run()
    assert result.returncode == 0, result.stderr
    assert checkout.calls() == ["tests"]
    assert checkout.marker.read_text(encoding="utf-8") == checkout.head() + "\n"
    assert "passed its tests; the push needn't run them again" in result.stdout


def test_the_hook_then_skips_the_tests_for_that_commit_and_only_for_it(
    checkout: Checkout,
) -> None:
    assert checkout.run().returncode == 0
    assert checkout.calls() == ["tests"]
    # The push comes: the hook runs, and the tests do not run again.
    skipped = checkout.hook()
    assert skipped.returncode == 0, skipped.stderr
    assert "passed it before the push" in skipped.stdout
    assert checkout.calls() == ["tests"]
    # A commit changed after its test run is tested again by the hook.
    checkout.commit("b.txt", "b\n", "feat: b")
    tested = checkout.hook()
    assert tested.returncode == 0, tested.stderr
    assert checkout.calls() == ["tests", "tests"]
    assert "passed in" in tested.stdout


def test_failing_tests_record_nothing_and_fail_the_script(checkout: Checkout) -> None:
    result = checkout.run(JUST_STATUS="1")
    assert result.returncode == 1
    assert "fast-tests: failed (exit 1)" in result.stdout
    # The run's whole output, a failing test's own error with it.
    assert "the tests' own output" in result.stdout
    assert not checkout.marker.exists()


def test_a_failed_build_records_nothing_and_runs_no_tests(checkout: Checkout) -> None:
    result = checkout.run(BUILD_STATUS="1")
    assert result.returncode == 1
    assert "fast-tests: the build failed (exit 1)" in result.stdout
    assert checkout.calls() == []
    assert not checkout.marker.exists()


def test_a_marker_of_an_earlier_run_does_not_outlive_a_failed_one(checkout: Checkout) -> None:
    assert checkout.run().returncode == 0
    checkout.commit("b.txt", "b\n", "feat: b")
    assert checkout.run(JUST_STATUS="1").returncode == 1
    assert not checkout.marker.exists()
    # So the hook, finding none, runs the tests for the new commit.
    assert checkout.hook().returncode == 0
    assert checkout.calls() == ["tests", "tests", "tests"]


@pytest.mark.parametrize("change", ["modify", "untracked"])
def test_a_tree_with_changes_isnt_tested_and_records_nothing(
    checkout: Checkout, change: str
) -> None:
    if change == "modify":
        (checkout.work / "a.txt").write_text("changed\n", encoding="utf-8")
    else:
        (checkout.work / "new.txt").write_text("new\n", encoding="utf-8")
    result = checkout.run()
    assert result.returncode == 0, result.stderr
    assert "the working tree isn't clean" in result.stderr
    assert checkout.calls() == []
    assert not checkout.marker.exists()


def test_a_tree_that_changes_during_the_tests_records_nothing(checkout: Checkout) -> None:
    changing = checkout.tmp / "bin" / "just"
    changing.write_text(
        TEST_RUN + 'echo "hand-made" >"$PWD/during.txt"\n',
        encoding="utf-8",
    )
    result = checkout.run()
    assert result.returncode == 1
    assert "the working tree changed while the tests ran" in result.stderr
    assert not checkout.marker.exists()


def test_a_branch_only_rebased_is_not_marked_as_tested(checkout: Checkout) -> None:
    """The hook skips it by itself, saying so; nothing ran, so nothing is recorded."""
    checkout.git("push", "-q", "origin", "feat")
    checkout.git("switch", "-q", "main")
    checkout.commit("other.txt", "other\n", "feat: other on main")
    checkout.git("push", "-q", "origin", "main")
    checkout.git("switch", "-q", "feat")
    checkout.git("fetch", "-q", "origin")
    checkout.git("rebase", "-q", "--force-rebase", "origin/main")
    result = checkout.run()
    assert result.returncode == 0, result.stderr
    assert checkout.calls() == []
    assert "fast-tests: skipped the fast tier" in result.stdout
    assert "nothing recorded" in result.stdout
    assert not checkout.marker.exists()


# -- `just pr` and `just update-branch` ------------------------------------------------


def test_pr_waits_for_the_lock_before_it_connects_and_pushes_when_it_frees(
    checkout: Checkout,
) -> None:
    checkout.lock.touch()
    with checkout.lock.open("a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)  # another run holds the suite lock
        pr = subprocess.Popen(
            ["bash", str(SCRIPTS / "pr.sh")],
            cwd=checkout.work,
            env=checkout.env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            time.sleep(2)
            # Waiting for the lock: the tests haven't run and no push was started,
            # so no connection to the remote is open.
            assert pr.poll() is None
            assert checkout.calls() == []
            fcntl.flock(held, fcntl.LOCK_UN)
            out, _ = pr.communicate(timeout=20)
        finally:
            if pr.poll() is None:
                pr.kill()
    assert pr.returncode == 0, out
    assert checkout.calls() == ["tests", "push"]
    assert "https://example.com/pull/9" in out
    assert checkout.git("ls-remote", "origin", "refs/heads/feat").split()[0] == checkout.head()


def test_pr_pushes_nothing_when_the_tests_fail(checkout: Checkout) -> None:
    pr = subprocess.run(
        ["bash", str(SCRIPTS / "pr.sh")],
        cwd=checkout.work,
        env=checkout.env(JUST_STATUS="1"),
        capture_output=True,
        text=True,
        check=False,
    )
    assert pr.returncode != 0
    assert checkout.calls() == ["tests"]
    assert checkout.git("ls-remote", "origin", "refs/heads/feat") == ""


def _just_pr(checkout: Checkout) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPTS / "pr.sh")],
        cwd=checkout.work,
        env=checkout.env(),
        capture_output=True,
        text=True,
        check=False,
    )


def test_pr_stops_on_a_rewritten_branch_before_the_tests(checkout: Checkout) -> None:
    checkout.git("push", "-q", "origin", "feat")
    pushed = checkout.head()
    checkout.git("commit", "-q", "--amend", "-m", "feat: a, reworded")
    result = _just_pr(checkout)
    assert result.returncode == 1
    lease = f"git push --force-with-lease=refs/heads/feat:{pushed} origin HEAD:refs/heads/feat"
    assert lease in result.stderr
    assert checkout.calls() == []
    assert checkout.git("ls-remote", "origin", "refs/heads/feat").split()[0] == pushed


def test_pr_goes_on_when_the_push_only_adds_commits(checkout: Checkout) -> None:
    checkout.git("push", "-q", "origin", "feat")
    checkout.commit("b.txt", "b\n", "feat: b")
    result = _just_pr(checkout)
    assert result.returncode == 0, result.stderr
    assert checkout.calls() == ["tests", "push"]


def test_pr_stops_when_the_remote_cant_be_asked(checkout: Checkout) -> None:
    checkout.git("remote", "set-url", "origin", str(checkout.tmp / "gone.git"))
    result = _just_pr(checkout)
    assert result.returncode == 1
    assert "couldn't ask GitHub where feat is" in result.stderr
    assert checkout.calls() == []


def test_pr_and_update_branch_run_the_tests_before_the_push() -> None:
    for name in ("pr.sh", "update-branch.sh"):
        text = (SCRIPTS / name).read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        # The command, at the start of its line: not one a message prints.
        assert code.index("test-before-push.sh") < code.index("\ngit push "), name
        assert code.index("test-before-push.sh") < code.index("ssh-keepalive.sh"), name


def test_a_tracked_file_changed_and_put_back_during_the_run_records_nothing(
    checkout: Checkout,
) -> None:
    """The status is clean afterwards, and the tests ran on other content."""
    changing = checkout.tmp / "bin" / "just"
    changing.write_text(
        TEST_RUN + 'echo broken >"$PWD/a.txt"\ngit checkout -q -- a.txt\n',
        encoding="utf-8",
    )
    result = checkout.run()
    assert result.returncode == 1
    assert checkout.git("status", "--porcelain") == ""
    assert "a.txt was changed while the tests ran" in result.stderr
    assert not checkout.marker.exists()
    # The hook, finding no marker, runs the tests for the commit when the push comes.
    assert checkout.hook().returncode == 0
    assert checkout.calls() == ["tests", "tests"]


def _find_without_cnewer(checkout: Checkout) -> None:
    """A `find` that refuses `-cnewer`, as busybox's does: the change times then come from stat."""
    real = shutil.which("find")
    fake = checkout.tmp / "bin" / "find"
    fake.write_text(
        f'#!/bin/sh\nfor a in "$@"; do [ "$a" = -cnewer ] && exit 1; done\nexec "{real}" "$@"\n',
        encoding="utf-8",
    )
    fake.chmod(0o755)


def test_without_find_cnewer_a_tracked_file_put_back_still_records_nothing(
    checkout: Checkout,
) -> None:
    _find_without_cnewer(checkout)
    changing = checkout.tmp / "bin" / "just"
    changing.write_text(
        TEST_RUN + 'sleep 1\necho broken >"$PWD/a.txt"\ngit checkout -q -- a.txt\n',
        encoding="utf-8",
    )
    result = checkout.run()
    assert result.returncode == 1
    assert "a.txt was changed while the tests ran" in result.stderr
    assert not checkout.marker.exists()


def test_without_find_cnewer_an_untouched_tree_is_recorded(checkout: Checkout) -> None:
    _find_without_cnewer(checkout)
    result = checkout.run()
    assert result.returncode == 0, result.stderr
    assert checkout.marker.read_text(encoding="utf-8") == checkout.head() + "\n"


def test_a_write_of_the_same_content_during_the_run_records_nothing_either(
    checkout: Checkout,
) -> None:
    changing = checkout.tmp / "bin" / "just"
    changing.write_text(
        TEST_RUN + 'cp "$PWD/a.txt" "$PWD/a.txt.copy" && mv "$PWD/a.txt.copy" "$PWD/a.txt"\n',
        encoding="utf-8",
    )
    result = checkout.run()
    assert result.returncode == 1
    assert not checkout.marker.exists()


def test_files_that_are_not_tracked_may_be_written_during_the_run(checkout: Checkout) -> None:
    """Build output and caches are ignored files; nothing tracked is touched."""
    (checkout.work / ".gitignore").write_text("out/\n", encoding="utf-8")
    checkout.git("add", ".gitignore")
    checkout.git("commit", "-qm", "chore: ignore out")
    (checkout.work / "out").mkdir()  # as a build's output directory is, before a run
    working = checkout.tmp / "bin" / "just"
    working.write_text(
        TEST_RUN + 'mkdir -p "$PWD/out" && echo built >"$PWD/out/x"\n'
        'echo "fast-tests: passed in 0 s"\n',
        encoding="utf-8",
    )
    result = checkout.run()
    assert result.returncode == 0, result.stderr
    assert checkout.marker.read_text(encoding="utf-8") == checkout.head() + "\n"


def test_ignored_entries_made_during_the_run_in_directories_of_tracked_files_still_record(
    checkout: Checkout,
) -> None:
    """The first run in a checkout makes .venv, .pytest_cache and __pycache__:
    git ignores them, nothing tracked is touched, and the directories that hold
    tracked files have their change time moved all the same."""
    (checkout.work / ".gitignore").write_text(
        ".venv/\n.pytest_cache/\n__pycache__/\n", encoding="utf-8"
    )
    (checkout.work / "sub").mkdir()
    checkout.git("add", ".gitignore")
    checkout.commit("sub/m.txt", "m\n", "chore: ignore caches, add sub")
    working = checkout.tmp / "bin" / "just"
    working.write_text(
        TEST_RUN + ""
        'mkdir -p "$PWD/.venv" "$PWD/.pytest_cache" "$PWD/sub/__pycache__"\n'
        'echo x >"$PWD/.venv/x"\necho x >"$PWD/sub/__pycache__/y"\n'
        'echo "fast-tests: passed in 0 s"\n',
        encoding="utf-8",
    )
    result = checkout.run()
    assert result.returncode == 0, result.stderr
    assert checkout.marker.read_text(encoding="utf-8") == checkout.head() + "\n"


def test_an_entry_git_does_not_ignore_added_during_the_run_records_nothing(
    checkout: Checkout,
) -> None:
    """Made beside the ignored ones: untracked and left, so the status says it."""
    (checkout.work / ".gitignore").write_text(".venv/\n", encoding="utf-8")
    checkout.git("add", ".gitignore")
    checkout.git("commit", "-qm", "chore: ignore venv")
    changing = checkout.tmp / "bin" / "just"
    changing.write_text(
        TEST_RUN + 'mkdir -p "$PWD/.venv" && echo x >"$PWD/new_module.py"\n',
        encoding="utf-8",
    )
    result = checkout.run()
    assert result.returncode == 1
    assert not checkout.marker.exists()


def test_an_ignored_entry_removed_or_made_again_during_the_run_still_records(
    checkout: Checkout,
) -> None:
    """What git ignores is not the commit: a build that makes its output again (the binding
    of the core, rebuilt into the source tree) changes no tracked file."""
    (checkout.work / ".gitignore").write_text("scratch/\n*.so\n", encoding="utf-8")
    (checkout.work / "pkg").mkdir()
    checkout.git("add", ".gitignore")
    checkout.commit("pkg/__init__.py", "x = 1\n", "chore: ignore build output")
    (checkout.work / "scratch").mkdir()
    (checkout.work / "pkg" / "_core.so").write_text("old\n", encoding="utf-8")
    changing = checkout.tmp / "bin" / "just"
    changing.write_text(
        TEST_RUN + 'rm -rf "$PWD/scratch" && mkdir "$PWD/scratch"\n'
        'rm "$PWD/pkg/_core.so" && echo new >"$PWD/pkg/_core.so"\n'
        'echo "fast-tests: passed in 0 s"\n',
        encoding="utf-8",
    )
    result = checkout.run()
    assert result.returncode == 0, result.stderr
    assert checkout.marker.read_text(encoding="utf-8") == checkout.head() + "\n"


def test_a_tracked_file_moved_aside_and_back_during_the_run_records_nothing(
    checkout: Checkout,
) -> None:
    """The file that comes back keeps its modification time, not its change time."""
    changing = checkout.tmp / "bin" / "just"
    changing.write_text(
        TEST_RUN + ""
        'mv "$PWD/a.txt" "$PWD/.aside" && echo broken >"$PWD/a.txt"\n'
        'echo tests-ran-on-broken >>"$LOG"\nmv -f "$PWD/.aside" "$PWD/a.txt"\n',
        encoding="utf-8",
    )
    result = checkout.run()
    assert result.returncode == 1
    assert checkout.git("status", "--porcelain") == ""
    assert "was changed while the tests ran" in result.stderr
    assert not checkout.marker.exists()


@pytest.mark.parametrize("where", [".", "sub"])
def test_an_untracked_file_made_and_removed_during_the_run_is_not_seen(
    checkout: Checkout, where: str
) -> None:
    """The one thing not seen (the header says so): a module the tests import, say, made and
    gone again, so the status is clean and no tracked file changed. One that is left shows
    in the status, and the commit is not recorded."""
    (checkout.work / "sub").mkdir()
    checkout.commit("sub/m.txt", "m\n", "feat: m")
    changing = checkout.tmp / "bin" / "just"
    changing.write_text(
        TEST_RUN + f'echo x >"$PWD/{where}/imported.py"\n'
        f'rm "$PWD/{where}/imported.py"\necho "fast-tests: passed in 0 s"\n',
        encoding="utf-8",
    )
    result = checkout.run()
    assert result.returncode == 0, result.stderr
    assert checkout.git("status", "--porcelain") == ""
    assert checkout.marker.read_text(encoding="utf-8") == checkout.head() + "\n"
