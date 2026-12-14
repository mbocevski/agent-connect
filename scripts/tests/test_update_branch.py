"""Tests for scripts/update-branch.sh against local git repos.

A bare "origin", a clone and a fake `gh` on PATH stand in for GitHub. Signing
uses a throwaway ed25519 key in a temporary GNUPGHOME; the signing tests skip
when gpg isn't installed. The checks that don't sign (wrong branch, dirty
tree, closed PR) run everywhere.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "update-branch.sh"
HAVE_TOOLS = all(shutil.which(t) for t in ("git", "jq", "bash"))
pytestmark = [
    pytest.mark.skipif(not HAVE_TOOLS, reason="needs git, jq and bash"),
    # The limit is for what a test does, not for the key it is given (below): a
    # key made while the machine is busy takes seconds, and that was most of the
    # setup errors this file had under load.
    pytest.mark.timeout(10, func_only=True),
]

FAKE_GH = """#!/usr/bin/env bash
# Only `gh pr view <n> --json ...` is needed.
printf '%s\\n' "$FAKE_PR_JSON"
"""


@dataclass
class Env:
    origin: Path
    work: Path
    env: dict[str, str]
    signing: bool

    def git(self, *args: str, cwd: Path | None = None) -> str:
        result = subprocess.run(
            ["git", *args],
            cwd=cwd or self.work,
            env=self.env,
            check=True,
            capture_output=True,
            text=True,
        )
        return result.stdout.strip()

    def commit(self, name: str, text: str = "x\n", cwd: Path | None = None) -> None:
        path = (cwd or self.work) / name
        path.write_text(text, encoding="utf-8")
        self.git("add", name, cwd=cwd)
        self.git("commit", "-q", "-m", f"add {name}", cwd=cwd)

    def run(
        self, pr: str = "7", state: str = "OPEN", head: str = "feat"
    ) -> subprocess.CompletedProcess[str]:
        env = dict(self.env)
        env["FAKE_PR_JSON"] = (
            f'{{"state":"{state}","headRefName":"{head}","baseRefName":"main","isCrossRepository":false}}'
        )
        return subprocess.run(
            ["bash", str(SCRIPT), pr],
            cwd=self.work,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )


def _base_env() -> dict[str, str]:
    """The process environment without GIT_* (git exports GIT_DIR and friends to hooks)."""
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


@pytest.fixture(autouse=True)
def _hook_like_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run every test as if inside a git hook: bogus GIT_* must not leak into the temp repos."""
    monkeypatch.setenv("GIT_DIR", "/nonexistent/.git")
    monkeypatch.setenv("GIT_INDEX_FILE", "/nonexistent/index")
    monkeypatch.setenv("GIT_WORK_TREE", "/nonexistent")


def _gpg_available() -> bool:
    return shutil.which("gpg") is not None


@pytest.fixture(scope="module")
def gnupghome() -> Iterator[Path | None]:
    """One signing key for the module's tests: they only read it. Made once, so
    gpg and its agent start once, not for each of the forty tests."""
    if not _gpg_available():
        yield None
        return
    # Short path: gpg-agent sockets live in GNUPGHOME and have a length limit.
    home = Path(tempfile.mkdtemp(prefix="acgpg"))
    home.chmod(0o700)
    env = {**_base_env(), "GNUPGHOME": str(home)}
    gen = subprocess.run(
        [
            "gpg",
            "--batch",
            "--passphrase",
            "",
            "--quick-generate-key",
            "Test <t@example.com>",
            "ed25519",
            "sign",
            "never",
        ],
        env=env,
        capture_output=True,
        check=False,
        timeout=120,  # a hung gpg is a failure, not a wait for the job's limit
    )
    if gen.returncode != 0:
        shutil.rmtree(home, ignore_errors=True)
        yield None
        return
    yield home
    subprocess.run(["gpgconf", "--kill", "all"], env=env, check=False, capture_output=True)
    shutil.rmtree(home, ignore_errors=True)


@pytest.fixture
def repo(tmp_path: Path, gnupghome: Path | None) -> Env:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text(FAKE_GH, encoding="utf-8")
    gh.chmod(0o755)

    env = {
        **_base_env(),
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "GIT_CONFIG_GLOBAL": str(tmp_path / "gitconfig"),
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }
    if gnupghome is not None:
        env["GNUPGHOME"] = str(gnupghome)
    origin = tmp_path / "origin.git"
    work = tmp_path / "work"
    e = Env(origin, work, env, signing=gnupghome is not None)
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], env=env, check=True)
    subprocess.run(
        ["git", "clone", "-q", str(origin), str(work)], env=env, check=True, capture_output=True
    )
    e.git("switch", "-q", "-c", "main")
    if e.signing:
        e.git("config", "user.signingkey", "Test <t@example.com>")
        e.git("config", "gpg.program", shutil.which("gpg") or "gpg")
    # The checkout's own pre-push fast tier, which the tests before the push run:
    # here it passes, as it does when the suite does.
    hook = work / "scripts" / "hooks" / "fast-tests.sh"
    hook.parent.mkdir(parents=True)
    hook.write_text("#!/bin/sh\necho 'fast-tests: passed in 0 s'\n", encoding="utf-8")
    e.git("add", "scripts/hooks/fast-tests.sh")
    e.commit("base.txt")
    e.git("push", "-q", "origin", "main")
    e.git("switch", "-q", "-c", "feat")
    e.commit("feat1.txt")
    e.commit("feat2.txt")
    e.git("push", "-q", "-u", "origin", "feat")
    return e


def _advance_main(e: Env, name: str, text: str = "m\n") -> None:
    e.git("switch", "-q", "main")
    e.commit(name, text)
    e.git("push", "-q", "origin", "main")
    e.git("switch", "-q", "feat")


def _statuses(e: Env) -> list[str]:
    return e.git("log", "--format=%G?", "origin/main..HEAD").split()


needs_gpg = pytest.mark.skipif(not _gpg_available(), reason="gpg not installed")


def test_refuses_when_on_another_branch(repo: Env) -> None:
    repo.git("switch", "-q", "main")
    result = repo.run()
    assert result.returncode != 0
    assert "git switch feat" in result.stderr


def test_refuses_a_branch_under_another_name_that_tracks_something_else(repo: Env) -> None:
    repo.git("switch", "-q", "-c", "other", "--track", "origin/main")
    result = repo.run()
    assert result.returncode != 0
    assert "doesn't track origin/feat" in result.stderr


def test_refuses_a_detached_checkout_of_the_prs_head(repo: Env) -> None:
    repo.git("switch", "-q", "--detach", "origin/feat")
    result = repo.run()
    assert result.returncode != 0
    assert "doesn't track origin/feat" in result.stderr


def test_a_tracking_branch_that_lacks_remote_commits_is_refused_too(
    repo: Env, tmp_path: Path
) -> None:
    """The guard against overwriting commits the checkout hasn't got holds for a
    branch under another name as for the PR's own."""
    repo.git("switch", "-q", "-c", "mine", "--track", "origin/feat")
    other = tmp_path / "other"
    subprocess.run(
        ["git", "clone", "-q", "-b", "feat", str(repo.origin), str(other)],
        env=repo.env,
        check=True,
        capture_output=True,
    )
    repo.commit("theirs.txt", cwd=other)
    repo.git("push", "-q", "origin", "feat", cwd=other)
    before = repo.git("ls-remote", "origin", "refs/heads/feat")
    result = repo.run()
    assert result.returncode != 0
    assert "pull them first" in result.stderr
    assert repo.git("ls-remote", "origin", "refs/heads/feat") == before


@needs_gpg
def test_a_branch_under_another_name_that_tracks_the_prs_branch_is_rebased_and_pushed(
    repo: Env,
) -> None:
    """The merge train rebases on a branch of its own, so that it never touches
    the branch someone is working on."""
    _advance_main(repo, "main1.txt")
    repo.git("switch", "-q", "-c", "merge-train/pr-7", "--track", "origin/feat")
    local_feat = repo.git("rev-parse", "feat")
    before = repo.git("rev-parse", "origin/feat")
    result = repo.run()
    assert result.returncode == 0, result.stderr
    after = repo.git("ls-remote", "origin", "refs/heads/feat").split()[0]
    assert after != before
    assert after == repo.git("rev-parse", "HEAD")
    assert repo.git("merge-base", "origin/main", "HEAD") == repo.git("rev-parse", "origin/main")
    assert set(_statuses(repo)) <= {"G", "U"}
    # The branch named like the PR's is not touched, and no note is left behind.
    assert repo.git("rev-parse", "feat") == local_feat
    assert "updateBranchRemoteTip" not in repo.git("config", "--list")


@needs_gpg
def test_a_stopped_rebase_is_noted_on_the_branch_in_use_not_on_the_prs_name(repo: Env) -> None:
    repo.git("switch", "-q", "main")
    repo.commit("clash.txt", "main\n")
    repo.git("push", "-q", "origin", "main")
    repo.git("switch", "-q", "feat")
    repo.commit("clash.txt", "feat\n")
    repo.git("push", "-q", "origin", "feat")
    repo.git("switch", "-q", "-c", "merge-train/pr-7", "--track", "origin/feat")
    result = repo.run()
    assert result.returncode != 0
    assert "git rebase --continue" in result.stderr
    config = repo.git("config", "--list")
    assert "branch.merge-train/pr-7.updatebranchremotetip=" in config
    assert "branch.feat.updatebranchremotetip" not in config


def test_refuses_dirty_tree(repo: Env) -> None:
    (repo.work / "feat1.txt").write_text("changed\n", encoding="utf-8")
    result = repo.run()
    assert result.returncode != 0
    assert "not clean" in result.stderr


def test_refuses_closed_pr(repo: Env) -> None:
    result = repo.run(state="MERGED")
    assert result.returncode != 0
    assert "MERGED" in result.stderr


def test_refuses_when_remote_has_commits_we_lack(repo: Env, tmp_path: Path) -> None:
    other = tmp_path / "other"
    subprocess.run(
        ["git", "clone", "-q", "-b", "feat", str(repo.origin), str(other)],
        env=repo.env,
        check=True,
        capture_output=True,
    )
    repo.commit("theirs.txt", cwd=other)
    repo.git("push", "-q", "origin", "feat", cwd=other)
    result = repo.run()
    assert result.returncode != 0
    assert "pull them first" in result.stderr


@needs_gpg
def test_rebases_resigns_and_pushes(repo: Env) -> None:
    _advance_main(repo, "main1.txt")
    before = repo.git("rev-parse", "origin/feat")
    result = repo.run()
    assert result.returncode == 0, result.stderr
    after = repo.git("rev-parse", "origin/feat")
    assert after != before
    assert after == repo.git("rev-parse", "HEAD")
    assert f"new head {after}" in result.stdout
    assert repo.git("merge-base", "origin/main", "HEAD") == repo.git("rev-parse", "origin/main")
    statuses = _statuses(repo)
    assert len(statuses) == 2
    assert set(statuses) <= {"G", "U"}


@needs_gpg
def test_resigns_unsigned_commits_when_main_has_not_moved(repo: Env) -> None:
    # Already based on main but unsigned: the script must not push them as-is.
    assert set(_statuses(repo)) == {"N"}
    result = repo.run()
    assert result.returncode == 0, result.stderr
    assert set(_statuses(repo)) <= {"G", "U"}
    assert repo.git("rev-parse", "origin/feat") == repo.git("rev-parse", "HEAD")


@needs_gpg
def test_conflict_stops_with_instructions_then_resumes(repo: Env) -> None:
    repo.git("switch", "-q", "main")
    repo.commit("clash.txt", "main\n")
    repo.git("push", "-q", "origin", "main")
    repo.git("switch", "-q", "feat")
    repo.commit("clash.txt", "feat\n")
    repo.git("push", "-q", "origin", "feat")
    before = repo.git("rev-parse", "origin/feat")

    result = repo.run()
    assert result.returncode != 0
    assert "git rebase --continue" in result.stderr
    assert repo.git("rev-parse", "origin/feat") == before  # nothing pushed
    assert (repo.work / ".git" / "rebase-merge").exists()

    again = repo.run()  # a rebase in progress is refused, not resumed blindly
    assert again.returncode != 0
    assert "already in progress" in again.stderr

    (repo.work / "clash.txt").write_text("resolved\n", encoding="utf-8")
    repo.git("add", "clash.txt")
    subprocess.run(
        ["git", "rebase", "--continue"],
        cwd=repo.work,
        env={**repo.env, "GIT_EDITOR": "true"},
        check=True,
        capture_output=True,
    )
    done = repo.run()
    assert done.returncode == 0, done.stderr
    assert repo.git("rev-parse", "origin/feat") == repo.git("rev-parse", "HEAD")
    assert set(_statuses(repo)) <= {"G", "U"}


# -- a commit that is not replayed ------------------------------------------------------
#
# The re-signing step follows each commit of the branch in the rebase, and
# amends whatever HEAD is. A commit that the rebase drops, or that is skipped
# at a conflict, leaves HEAD on the commit before it: for the branch's first
# commit, that is the tip of main.


def _is_on_main(e: Env) -> None:
    """What was pushed is main's own tip, untouched, with the branch on top."""
    main = e.git("rev-parse", "origin/main")
    pushed = e.git("rev-parse", "origin/feat")
    assert pushed == e.git("rev-parse", "HEAD")
    assert e.git("merge-base", main, pushed) == main
    # No copy of a commit of main at the bottom of the branch.
    subjects = e.git("log", "--format=%s", f"{main}..{pushed}").splitlines()
    assert not [s for s in subjects if s.startswith("main: ")], subjects


def _main_takes(e: Env, files: dict[str, str], subject: str) -> str:
    e.git("switch", "-q", "main")
    for name, text in files.items():
        (e.work / name).write_text(text, encoding="utf-8")
        e.git("add", name)
    e.git("commit", "-q", "-m", f"main: {subject}")
    e.git("push", "-q", "origin", "main")
    e.git("switch", "-q", "feat")
    return e.git("rev-parse", "origin/main")


@needs_gpg
def test_a_first_commit_main_already_has_doesnt_get_mains_tip_amended(repo: Env) -> None:
    """The PR below this one was squash-merged: main has this branch's first
    commit inside a larger one, so replaying it changes nothing and it is
    dropped."""
    main = _main_takes(repo, {"feat1.txt": "x\n", "more.txt": "m\n"}, "the squash of another PR")
    result = repo.run()
    assert result.returncode == 0, result.stderr
    _is_on_main(repo)
    assert repo.git("rev-parse", "origin/main") == main
    assert repo.git("log", "--format=%s", "origin/main..origin/feat").splitlines() == [
        "add feat2.txt"
    ]
    assert set(_statuses(repo)) <= {"G", "U"}


@needs_gpg
def test_every_commit_main_already_has_leaves_the_branch_at_main(repo: Env) -> None:
    main = _main_takes(
        repo, {"feat1.txt": "x\n", "feat2.txt": "x\n", "more.txt": "m\n"}, "both, squashed"
    )
    result = repo.run()
    assert result.returncode == 0, result.stderr
    assert repo.git("rev-parse", "HEAD") == main
    assert repo.git("rev-parse", "origin/feat") == main


@needs_gpg
def test_a_commit_main_has_in_the_middle_leaves_the_one_before_it_signed_once(repo: Env) -> None:
    main = _main_takes(repo, {"feat2.txt": "x\n", "more.txt": "m\n"}, "the second, squashed")
    result = repo.run()
    assert result.returncode == 0, result.stderr
    _is_on_main(repo)
    assert repo.git("rev-parse", "origin/main") == main
    assert repo.git("log", "--format=%s", "origin/main..origin/feat").splitlines() == [
        "add feat1.txt"
    ]
    assert set(_statuses(repo)) <= {"G", "U"}


@needs_gpg
def test_a_first_commit_skipped_at_a_conflict_doesnt_get_mains_tip_amended(repo: Env) -> None:
    """Main has another version of the first commit's file: the rebase stops, and
    the commit is skipped as one main has taken in already."""
    main = _main_takes(repo, {"feat1.txt": "main's version\n"}, "another version of feat1")
    result = repo.run()
    assert result.returncode != 0
    assert "git rebase --continue" in result.stderr
    subprocess.run(
        ["git", "rebase", "--skip"],
        cwd=repo.work,
        env={**repo.env, "GIT_EDITOR": "true"},
        check=True,
        capture_output=True,
    )
    assert not (repo.work / ".git" / "rebase-merge").exists()
    # Before anything is pushed: main's tip is in the branch as it is on main.
    assert repo.git("merge-base", "origin/main", "HEAD") == main
    done = repo.run()
    assert done.returncode == 0, done.stderr
    _is_on_main(repo)
    assert repo.git("log", "--format=%s", "origin/main..origin/feat").splitlines() == [
        "add feat2.txt"
    ]


def test_the_resigning_step_never_amends_a_commit_of_the_base() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert (
        'resign="git merge-base --is-ancestor HEAD refs/remotes/$remote/$base '
        '|| git commit --amend --no-edit -S"'
    ) in text
    assert '--exec "$resign"' in text
    assert "--exec 'git commit --amend" not in text


def _run_with_base(e: Env, base: str) -> subprocess.CompletedProcess[str]:
    env = dict(e.env)
    env["FAKE_PR_JSON"] = json.dumps(
        {"state": "OPEN", "headRefName": "feat", "baseRefName": base, "isCrossRepository": False}
    )
    return subprocess.run(
        ["bash", str(SCRIPT), "7"], cwd=e.work, env=env, capture_output=True, text=True, check=False
    )


def _nothing_ran(e: Env) -> None:
    assert not list(e.work.glob("pwned*"))
    assert not (e.work / ".git" / "rebase-merge").exists()
    assert e.git("rev-parse", "HEAD") == e.git("rev-parse", "origin/feat")
    assert e.git("status", "--porcelain") == ""


@pytest.mark.parametrize(
    "base",
    [
        "main; touch pwned",
        "main;touch pwned",
        "$(touch pwned)",
        "`touch pwned`",
        "main||touch${IFS}pwned",
        "main&&touch${IFS}pwned",
        "main>pwned",
        "main\ntouch pwned",
        "a..b",
        "main..main",
        "..",
        "-x",
        "main main",
        "main'",
        'main"',
        "",
    ],
)
def test_a_base_that_is_no_plain_branch_name_is_refused_by_name(repo: Env, base: str) -> None:
    """Refused for what it is, before git is asked anything about it: the name
    would go into a shell command."""
    result = _run_with_base(repo, base)
    assert result.returncode == 1
    assert f"update-branch: 'origin/{base}' is not a name this script puts into a command" in (
        result.stderr
    )
    _nothing_ran(repo)


@pytest.mark.parametrize("base", ["main", "release/0.1.0a8", "feat/a-b_c.d", "v1"])
def test_a_plain_branch_name_is_not_refused_for_its_name(repo: Env, base: str) -> None:
    result = _run_with_base(repo, base)
    assert "is not a name this script puts into a command" not in result.stderr


@needs_gpg
@pytest.mark.parametrize("name", ["b;>pwned", "b||>pwned-too", "b&&>pwned"])
def test_a_branch_whose_name_is_a_command_never_reaches_the_rebase(repo: Env, name: str) -> None:
    """Such a branch can exist: git allows these characters in a name. With it
    as the PR's base and main moved on, the re-signing step would run it."""
    repo.git("push", "-q", "origin", f"origin/main:refs/heads/{name}")
    repo.git("switch", "-q", "main")
    repo.commit("on-the-base.txt")
    repo.git("push", "-q", "origin", f"main:refs/heads/{name}")
    repo.git("switch", "-q", "feat")
    repo.git("fetch", "-q", "origin")
    assert repo.git("rev-parse", "--verify", f"refs/remotes/origin/{name}")
    result = _run_with_base(repo, name)
    assert result.returncode == 1
    assert "is not a name this script puts into a command" in result.stderr
    _nothing_ran(repo)


@needs_gpg
@pytest.mark.parametrize(
    ("own", "seen"),
    [
        (None, "ssh -o ServerAliveInterval=20 -o ServerAliveCountMax=6"),
        ("ssh -i key", "ssh -i key"),
    ],
)
def test_the_push_keeps_its_ssh_connection_alive_unless_the_caller_chose_ssh(
    repo: Env, tmp_path: Path, own: str | None, seen: str
) -> None:
    _advance_main(repo, "main1.txt")
    hook = repo.work / ".git" / "hooks" / "pre-push"
    record = tmp_path / "ssh"
    hook.write_text(f'#!/bin/sh\nprintf "%s" "$GIT_SSH_COMMAND" >"{record}"\n', encoding="utf-8")
    hook.chmod(0o755)
    if own is not None:
        repo.env["GIT_SSH_COMMAND"] = own
    result = repo.run()
    assert result.returncode == 0, result.stderr
    assert record.read_text(encoding="utf-8") == seen
