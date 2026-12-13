"""Tests for scripts/hooks/signed-commits.sh: the pre-push check that every
commit a push adds is signed.

A real repository with a remote-tracking main; commits are signed with an
SSH key made for the run (git checks it against an allowed-signers file), or
not signed at all.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
HOOK = REPO / "scripts" / "hooks" / "signed-commits.sh"
CONFIG = (REPO / ".pre-commit-config.yaml").read_text(encoding="utf-8")

pytestmark = [
    pytest.mark.skipif(
        not all(shutil.which(tool) for tool in ("bash", "git", "ssh-keygen")),
        reason="needs bash, git and ssh-keygen",
    ),
    pytest.mark.timeout(20),
]


class Work:
    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.dir = tmp / "work"
        self.dir.mkdir()
        key = tmp / "key"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "t@example.com", "-f", str(key)],
            check=True,
        )
        allowed = tmp / "allowed"
        allowed.write_text(
            f"t@example.com {(tmp / 'key.pub').read_text(encoding='utf-8')}", encoding="utf-8"
        )
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        self.git("init", "-q", "-b", "main")
        for k, v in [
            ("user.name", "T"),
            ("user.email", "t@example.com"),
            ("gpg.format", "ssh"),
            ("user.signingkey", str(key)),
            ("gpg.ssh.allowedSignersFile", str(allowed)),
            ("commit.gpgsign", "false"),
        ]:
            self.git("config", k, v)
        self.n = 0

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=self.dir, env=self.env, capture_output=True, text=True, check=True
        ).stdout.strip()

    def commit(self, subject: str, *, signed: bool) -> str:
        self.n += 1
        (self.dir / f"f{self.n}.txt").write_text(subject, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-S" if signed else "--no-gpg-sign", "-m", subject)
        return self.git("rev-parse", "HEAD")

    def track_main(self) -> None:
        """Pretend the remote's main is where it is now."""
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")

    def hook(self, **env: str) -> subprocess.CompletedProcess[str]:
        run_env = (
            dict(self.env)
            | {"PRE_COMMIT_TO_REF": self.git("rev-parse", "HEAD"), "AC_PUSH_ARGS": "origin"}
            | env
        )
        return subprocess.run(
            ["bash", str(HOOK)],
            cwd=self.dir,
            env=run_env,
            capture_output=True,
            text=True,
            check=False,
        )


@pytest.fixture
def work(tmp_path: Path) -> Work:
    w = Work(tmp_path)
    w.commit("base", signed=False)  # main's own history isn't checked
    w.track_main()
    return w


def test_a_push_of_signed_commits_passes(work: Work) -> None:
    work.commit("one", signed=True)
    work.commit("two", signed=True)
    done = work.hook()
    assert done.returncode == 0, done.stderr


def test_an_unsigned_commit_stops_the_push_and_is_named(work: Work) -> None:
    work.commit("one", signed=True)
    bad = work.commit("two forgot its signature", signed=False)
    work.commit("three", signed=True)
    done = work.hook()
    assert done.returncode == 1
    assert bad[:12] in done.stderr
    assert "two forgot its signature" in done.stderr
    assert "[N]" in done.stderr
    assert "three" not in done.stderr  # the signed commits aren't listed
    assert "git rebase --exec" in done.stderr


def test_commits_already_on_main_are_not_checked(work: Work) -> None:
    work.commit("on main, unsigned", signed=False)
    work.track_main()
    work.commit("new", signed=True)
    assert work.hook().returncode == 0


def test_a_tampered_signed_commit_stops_the_push(work: Work) -> None:
    work.commit("signed", signed=True)
    raw = work.git("cat-file", "commit", "HEAD")
    assert "-----BEGIN SSH SIGNATURE-----" in raw
    # The message changed after it was signed: the signature no longer fits.
    forged = subprocess.run(
        ["git", "hash-object", "-t", "commit", "-w", "--stdin"],
        cwd=work.dir,
        env=work.env,
        input=raw.replace("\n\nsigned", "\n\nsigned, then changed") + "\n",
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    work.git("update-ref", "HEAD", forged)
    assert work.git("log", "-1", "--format=%G?") == "B"
    done = work.hook()
    assert done.returncode == 1
    assert "[B]" in done.stderr


@pytest.mark.skipif(shutil.which("gpg") is None, reason="needs gpg")
def test_a_commit_signed_by_a_key_this_machine_lacks_passes(work: Work) -> None:
    """What GitHub and Dependabot sign is state E here (the key isn't in the
    keyring), not U: it must not be refused."""
    home = Path(tempfile.mkdtemp(prefix="ac-gpg-", dir="/tmp"))
    empty = Path(tempfile.mkdtemp(prefix="ac-gpg-", dir="/tmp"))
    try:
        home.chmod(0o700)
        empty.chmod(0o700)
        gpg = ["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
        env = work.env | {"GNUPGHOME": str(home)}
        subprocess.run(
            [*gpg, "--quick-generate-key", "T <t@example.com>", "ed25519", "sign", "never"],
            env=env,
            capture_output=True,
            check=True,
        )
        work.git("config", "gpg.format", "openpgp")
        work.git("config", "user.signingkey", "t@example.com")
        work.env["GNUPGHOME"] = str(home)
        work.commit("signed by a key we then lose", signed=True)
        work.env["GNUPGHOME"] = str(empty)
        assert work.git("log", "-1", "--format=%G?") == "E"
        done = work.hook()
        assert done.returncode == 0, done.stderr
    finally:
        for d in (home, empty):
            subprocess.run(
                ["gpgconf", "--homedir", str(d), "--kill", "gpg-agent"],
                capture_output=True,
                check=False,
            )
            shutil.rmtree(d, ignore_errors=True)


def test_without_the_remotes_main_it_stops_and_says_to_fetch(work: Work) -> None:
    work.commit("one", signed=True)
    work.git("update-ref", "-d", "refs/remotes/origin/main")
    done = work.hook()
    assert done.returncode == 1
    assert "git fetch origin" in done.stderr


def test_deleting_a_branch_pushes_nothing(work: Work) -> None:
    assert work.hook(PRE_COMMIT_TO_REF="0" * 40).returncode == 0


def _malformed(work: Work, subject: str) -> str:
    """A commit on top of HEAD whose gpgsig header is not a signature: `git
    log` dies at it with a fatal error."""
    tree = work.git("rev-parse", "HEAD^{tree}")
    parent = work.git("rev-parse", "HEAD")
    raw = (
        f"tree {tree}\nparent {parent}\nauthor T <t@example.com> 1 +0000\n"
        f"committer T <t@example.com> 1 +0000\ngpgsig not a signature \n\n{subject}\n"
    )
    made = subprocess.run(
        ["git", "hash-object", "-t", "commit", "-w", "--stdin"],
        cwd=work.dir,
        env=work.env,
        input=raw,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    work.git("update-ref", "HEAD", made)
    return made


def test_a_commit_git_log_cannot_list_stops_the_push_and_hides_nothing(work: Work) -> None:
    """A commit whose signature header is garbage makes `git log` fail, and
    the unsigned commit below it must not go unseen because of that."""
    work.commit("unsigned below", signed=False)
    _malformed(work, "garbage signature header")
    assert (
        subprocess.run(
            ["git", "log", "--format=%G?", "HEAD"], cwd=work.dir, env=work.env, check=False
        ).returncode
        != 0
    )
    done = work.hook()
    assert done.returncode == 1
    assert "can't list the commits" in done.stderr


def test_a_pushed_ref_that_names_no_commit_stops_the_push(work: Work) -> None:
    work.commit("one", signed=True)
    for ref in ("f" * 40, "no-such-branch"):
        done = work.hook(PRE_COMMIT_TO_REF=ref)
        assert done.returncode == 1, ref
        assert "names no commit" in done.stderr


def test_every_refspec_of_the_push_is_checked_not_only_the_first(work: Work) -> None:
    first = work.git("rev-parse", "HEAD")
    work.git("checkout", "-q", "-b", "a")
    work.commit("on a, signed", signed=True)
    work.git("checkout", "-q", "main")
    work.git("checkout", "-q", "-b", "b")
    work.commit("on b, unsigned", signed=False)
    assert first
    args = "origin\na\nb"
    # prek hands the hook the first ref only: a.
    first_ref = work.git("rev-parse", "a")
    done = work.hook(PRE_COMMIT_TO_REF=first_ref, AC_PUSH_ARGS=args)
    assert done.returncode == 1
    assert "on b, unsigned" in done.stderr
    assert "on a, signed" not in done.stderr
    # The same push of the signed branch alone passes.
    assert work.hook(PRE_COMMIT_TO_REF=first_ref, AC_PUSH_ARGS="origin\na").returncode == 0
    # Flags and patterns that carry refs the hook can't list stop the push.
    for odd in ("--all\norigin", "origin\nrefs/heads/*:refs/heads/*", "--mirror\norigin"):
        done = work.hook(PRE_COMMIT_TO_REF=first_ref, AC_PUSH_ARGS=odd)
        assert done.returncode == 1, odd


def _install_prek_like_hook(work: Work) -> Path:
    """A git pre-push hook that does what prek does: runs ours once, with the
    first pushed ref only, and nothing on stdin."""
    remote = work.tmp / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    work.git("remote", "add", "origin", str(remote))
    hook = work.dir / ".git" / "hooks" / "pre-push"
    hook.write_text(
        "#!/bin/sh\n"
        "read -r _ sha _ _\n"
        'PRE_COMMIT_TO_REF="$sha" PRE_COMMIT_REMOTE_NAME=origin '
        f'bash "{HOOK}" </dev/null\n',
        encoding="utf-8",
    )
    hook.chmod(0o755)
    return remote


def test_a_real_push_of_two_branches_is_refused_when_only_the_second_is_unsigned(
    work: Work,
) -> None:
    _install_prek_like_hook(work)
    work.git("checkout", "-q", "-b", "a")
    work.commit("on a, signed", signed=True)
    work.git("checkout", "-q", "main")
    work.git("checkout", "-q", "-b", "b")
    work.commit("on b, unsigned", signed=False)

    def push(*refs: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "push", "origin", *refs],
            cwd=work.dir,
            env=work.env,
            capture_output=True,
            text=True,
            check=False,
        )

    both = push("a", "b")
    assert both.returncode != 0
    assert "on b, unsigned" in both.stderr
    assert work.git("ls-remote", "origin", "a") == ""
    assert push("a").returncode == 0
    assert work.git("ls-remote", "origin", "a") != ""
    assert push("b").returncode != 0
    assert push("--all").returncode != 0


def test_the_hook_is_in_the_pre_push_stage() -> None:
    entry = CONFIG.split("id: signed-commits")[1].split("- id:")[0]
    assert "scripts/hooks/signed-commits.sh" in entry
    assert "stages: [pre-push]" in entry
